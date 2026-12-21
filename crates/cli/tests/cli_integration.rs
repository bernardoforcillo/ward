use std::fs;
use std::process::Command;

use serde_json::{Value, json};
use tempfile::tempdir;
use ward_core::cache::Cache;

fn ward_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ward")
}

#[test]
fn help_lists_scan_and_subcommands() {
    let out = Command::new(ward_bin())
        .arg("--help")
        .output()
        .expect("run ward --help");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("scan"));
    assert!(stdout.contains("doctor"));
    assert!(stdout.contains("update"));
    assert!(stdout.contains("report"));
}

#[test]
fn scan_with_seeded_kev_match_triggers_fail_on_and_report_last() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("cache.db");
    let cache = Cache::open(&db_path).expect("open cache");

    let purl = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1";
    cache
        .save_kev_catalog(&json!({
            "vulnerabilities": [{
                "cveID": "CVE-2021-44228",
                "vendorProject": "Apache",
                "product": "Log4j",
                "dateAdded": "2021-12-10"
            }]
        }))
        .expect("save kev");
    cache
        .save_osv(
            purl,
            &[json!({
                "id": "GHSA-jfh8-c2jp-5v3q",
                "aliases": ["CVE-2021-44228"],
                "summary": "Log4Shell",
                "database_specific": { "severity": "CRITICAL" }
            })],
        )
        .expect("save osv");
    drop(cache);

    let cdx_path = dir.path().join("kev.cdx.json");
    fs::write(
        &cdx_path,
        json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{
                "type": "library",
                "name": "log4j-core",
                "version": "2.14.1",
                "purl": purl
            }]
        })
        .to_string(),
    )
    .expect("write cdx");

    // Default --fail-on kev exits 1, stdout stays pure JSON.
    let out = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .current_dir(dir.path())
        .env_remove("WARD_CHECKS_S3")
        .env_remove("WARD_CHECKS_DIR")
        .args([
            "scan",
            cdx_path.to_str().expect("path"),
            "--format",
            "json",
            "--save-check",
        ])
        .output()
        .expect("run scan json");
    assert_eq!(out.status.code(), Some(1));
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("valid JSON on stdout");
    assert_eq!(parsed["matches"].as_array().expect("matches").len(), 1);
    assert_eq!(parsed["matches"][0]["in_kev"], true);

    let checks = dir.path().join(".ward/checks");
    let history = fs::read_dir(checks.join("history"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let ward = || {
        let mut command = Command::new(ward_bin());
        command
            .current_dir(dir.path())
            .env_remove("WARD_CHECKS_S3")
            .env_remove("WARD_CHECKS_DIR")
            .env_remove("WARD_CHECK_BASELINE");
        command
    };
    assert!(
        ward()
            .arg("set-baseline")
            .arg(&history)
            .status()
            .unwrap()
            .success()
    );
    assert!(checks.join("base/baseline.json").exists());
    let review = ward().args(["review", "--json"]).output().unwrap();
    assert!(review.status.success());
    let report: Value = serde_json::from_slice(&review.stdout).unwrap();
    assert_eq!(report["compared"], true);
    assert_eq!(report["changes"], json!([]));
    assert_eq!(report["exploited"], 1);
    let timeline = ward().args(["history", "--limit", "1"]).output().unwrap();
    assert!(timeline.status.success());
    let timeline: Value = serde_json::from_slice(&timeline.stdout).unwrap();
    assert_eq!(timeline["total"], 1);
    assert_eq!(timeline["items"][0]["exploited"], 1);

    let id = timeline["items"][0]["check"].as_str().unwrap();
    let comparison = ward().args(["compare-checks", id, id]).output().unwrap();
    assert!(comparison.status.success(), "{:?}", comparison.stderr);
    let comparison: Value = serde_json::from_slice(&comparison.stdout).unwrap();
    assert_eq!(comparison["scope_matches"], true);
    assert_eq!(comparison["review"]["changes"], json!([]));
    assert!(
        ward()
            .env("WARD_CHECK_BASELINE", "release-1")
            .arg("set-baseline")
            .arg(&history)
            .status()
            .unwrap()
            .success()
    );
    assert!(checks.join("base/release-1.json").is_file());

    use std::{io::Write, process::Stdio};
    let mut mcp = ward()
        .env("WARD_HOME", dir.path())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = mcp.stdin.take().unwrap();
    for request in [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ward_scan"}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ward_compare_checks","arguments":{"baseline":id,"current":id}}}),
    ] {
        writeln!(input, "{request}").unwrap();
    }
    drop(input);
    let output = mcp.wait_with_output().unwrap();
    assert!(output.status.success());
    let replies: Vec<Value> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(replies[1]["error"]["code"], -32602);
    assert_eq!(
        replies[2]["result"]["structuredContent"]["scope_matches"],
        true
    );
    assert_eq!(fs::read_dir(checks.join("history")).unwrap().count(), 1);

    // --fail-on none exits 0 and SPDX format produces valid SPDX 2.3 JSON.
    let spdx_out = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args([
            "scan",
            cdx_path.to_str().expect("path"),
            "--format",
            "spdx",
            "--fail-on",
            "none",
            "--quiet",
        ])
        .output()
        .expect("run scan spdx");
    assert_eq!(spdx_out.status.code(), Some(0));
    let spdx: Value = serde_json::from_slice(&spdx_out.stdout).expect("valid SPDX JSON");
    assert_eq!(spdx["spdxVersion"], "SPDX-2.3");

    // `ward report --format json` replays the saved scan.
    let report_out = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args(["report", "--format", "json"])
        .output()
        .expect("run report");
    assert_eq!(report_out.status.code(), Some(0));
    let replayed: Value = serde_json::from_slice(&report_out.stdout).expect("valid report JSON");
    assert_eq!(replayed["matches"][0]["cve_id"], "CVE-2021-44228");
}

#[test]
fn report_without_cached_scan_and_unknown_update_argument_exit_2() {
    let dir = tempdir().expect("tempdir");

    let rep = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .arg("report")
        .output()
        .expect("run report");
    assert_eq!(rep.status.code(), Some(2));

    let update = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args(["update", "bogus"])
        .output()
        .expect("run update bogus");
    assert_eq!(update.status.code(), Some(2));
}

#[test]
fn scan_directory_natively_without_syft() {
    let dir = tempdir().expect("tempdir");
    let proj = dir.path().join("project");
    fs::create_dir_all(&proj).expect("mkdir project");
    fs::write(
        proj.join("Cargo.lock"),
        "[[package]]\nname = \"demo-crate\"\nversion = \"0.2.0\"\n",
    )
    .expect("write Cargo.lock");

    let cache = Cache::open(dir.path().join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({ "vulnerabilities": [] }))
        .expect("seed kev");
    cache
        .save_osv("pkg:cargo/demo-crate@0.2.0", &[])
        .expect("seed osv");
    drop(cache);

    let out = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args([
            "scan",
            proj.to_str().expect("proj"),
            "--format",
            "json",
            "--quiet",
        ])
        .output()
        .expect("run native dir scan");

    assert_eq!(out.status.code(), Some(0));
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_eq!(
        parsed["sbom"]["components"][0]["purl"],
        "pkg:cargo/demo-crate@0.2.0"
    );
}

#[test]
fn scan_workspace_multilanguage_monorepo_json_and_spdx() {
    let dir = tempdir().expect("tempdir");
    let mono = dir.path().join("mono");
    fs::create_dir_all(mono.join("backend")).expect("mkdir backend");
    fs::create_dir_all(mono.join("frontend")).expect("mkdir frontend");

    fs::write(mono.join("backend/requirements.txt"), "flask==3.0.0\n")
        .expect("write requirements.txt");
    fs::write(
        mono.join("frontend/package-lock.json"),
        json!({
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "frontend", "version": "1.0.0" },
                "node_modules/react": { "version": "18.2.0" }
            }
        })
        .to_string(),
    )
    .expect("write package-lock.json");

    let cache = Cache::open(dir.path().join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({ "vulnerabilities": [] }))
        .expect("seed kev");
    cache
        .save_osv("pkg:pypi/flask@3.0.0", &[])
        .expect("seed flask");
    cache
        .save_osv("pkg:npm/react@18.2.0", &[])
        .expect("seed react");
    drop(cache);

    let json_out = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args([
            "scan",
            mono.to_str().expect("mono"),
            "--format",
            "json",
            "--quiet",
        ])
        .output()
        .expect("run workspace json");
    assert_eq!(json_out.status.code(), Some(0));
    let parsed: Value = serde_json::from_slice(&json_out.stdout).expect("valid workspace JSON");
    assert_eq!(parsed["summary"]["project_count"], 2);
    assert_eq!(parsed["summary"]["total_components"], 2);

    let spdx_out = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args([
            "scan",
            mono.to_str().expect("mono"),
            "--format",
            "spdx",
            "--quiet",
        ])
        .output()
        .expect("run workspace spdx");
    assert_eq!(spdx_out.status.code(), Some(0));
    let spdx: Value = serde_json::from_slice(&spdx_out.stdout).expect("valid workspace SPDX");
    assert_eq!(spdx["spdxVersion"], "SPDX-2.3");
    // 1 root package + 2 workspace components
    assert_eq!(spdx["packages"].as_array().expect("packages").len(), 3);
    assert!(
        !spdx["relationships"]
            .as_array()
            .expect("relationships")
            .is_empty()
    );
}

#[test]
fn scan_sarif_markdown_and_output_extension_inference() {
    let dir = tempdir().expect("tempdir");
    let proj = dir.path().join("proj");
    fs::create_dir_all(&proj).expect("mkdir proj");
    fs::write(
        proj.join("Cargo.lock"),
        "[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n",
    )
    .expect("Cargo.lock");

    let cache = Cache::open(dir.path().join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({ "vulnerabilities": [] }))
        .expect("seed kev");
    cache
        .save_osv(
            "pkg:cargo/demo@1.0.0",
            &[json!({
                "id": "RUSTSEC-2026-0001",
                "aliases": ["CVE-2026-1234"],
                "summary": "Demo vuln",
                "severity": [{
                    "type": "CVSS_V3",
                    "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
                }]
            })],
        )
        .expect("seed osv");
    drop(cache);

    // 1. --output report.sarif infers SARIF 2.1.0 automatically when --format is omitted
    let sarif_path = dir.path().join("report.sarif");
    let sarif_out = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args([
            "scan",
            proj.to_str().expect("proj"),
            "--fail-on",
            "none",
            "--output",
            sarif_path.to_str().expect("sarif_path"),
            "--quiet",
        ])
        .output()
        .expect("run inferred sarif");
    assert_eq!(sarif_out.status.code(), Some(0));
    let sarif: Value = serde_json::from_str(&fs::read_to_string(&sarif_path).expect("read sarif"))
        .expect("valid SARIF JSON");
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "CVE-2026-1234");

    // 2. --format markdown renders Markdown table on stdout
    let md_out = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args([
            "scan",
            proj.to_str().expect("proj"),
            "--fail-on",
            "none",
            "--format",
            "markdown",
            "--quiet",
        ])
        .output()
        .expect("run markdown");
    assert_eq!(md_out.status.code(), Some(0));
    let md_text = String::from_utf8_lossy(&md_out.stdout);
    assert!(md_text.contains("| demo | 1.0.0 | CVE-2026-1234 | HIGH |"));

    // 3. --output with unknown extension and no --format exits 2
    let bad_ext = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args([
            "scan",
            proj.to_str().expect("proj"),
            "--output",
            dir.path().join("out.txt").to_str().expect("txt"),
        ])
        .output()
        .expect("run unknown ext");
    assert_eq!(bad_ext.status.code(), Some(2));

    // 4. Explicit `table=FILE` exits 2 (a table cannot be written to a file)
    let bad_table = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args([
            "scan",
            proj.to_str().expect("proj"),
            "--output",
            &format!("table={}", dir.path().join("out.json").display()),
        ])
        .output()
        .expect("run table + output");
    assert_eq!(bad_table.status.code(), Some(2));
}

#[test]
fn completion_banner_shows_total_matches_and_bsi_warnings_on_cyclonedx() {
    let dir = tempdir().expect("tempdir");
    let proj = dir.path().join("proj");
    fs::create_dir_all(&proj).expect("mkdir proj");
    fs::write(
        proj.join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n",
    )
    .expect("write Cargo.lock");

    let cache = Cache::open(dir.path().join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({ "vulnerabilities": [] }))
        .expect("save kev");
    cache
        .save_osv(
            "pkg:cargo/demo@1.0.0",
            &[
                json!({
                    "id": "GHSA-aaaa-bbbb-cccc",
                    "aliases": ["CVE-2026-1001"],
                    "summary": "High issue",
                    "database_specific": { "severity": "HIGH" }
                }),
                json!({
                    "id": "GHSA-dddd-eeee-ffff",
                    "aliases": ["CVE-2026-1002"],
                    "summary": "Medium issue",
                    "database_specific": { "severity": "MEDIUM" }
                }),
            ],
        )
        .expect("save osv");
    drop(cache);

    // Table mode: completion banner reports both total matches and 0 critical.
    let table_out = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args(["scan", proj.to_str().expect("proj"), "--fail-on", "none"])
        .output()
        .expect("run table scan");
    assert_eq!(table_out.status.code(), Some(0));
    let table_stdout = String::from_utf8_lossy(&table_out.stdout);
    assert!(
        table_stdout.contains("[+] Scan complete: 2 matches, 0 critical."),
        "unexpected table stdout: {table_stdout}"
    );

    // CycloneDX mode: stdout is pure JSON without NOASSERTION licenses,
    // stderr reports missing BSI license & registry-fallback supplier warnings + completion banner.
    let cdx_out = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args([
            "scan",
            proj.to_str().expect("proj"),
            "--fail-on",
            "none",
            "--format",
            "cyclonedx",
        ])
        .output()
        .expect("run cyclonedx scan");
    assert_eq!(cdx_out.status.code(), Some(0));
    let cdx: Value = serde_json::from_slice(&cdx_out.stdout).expect("valid CycloneDX JSON");
    assert!(cdx["components"][0].get("licenses").is_none());
    let cdx_stderr = String::from_utf8_lossy(&cdx_out.stderr);
    assert!(
        cdx_stderr.contains("have no known license"),
        "missing license warning on stderr: {cdx_stderr}"
    );
    assert!(
        cdx_stderr.contains("fell back to the package registry"),
        "missing supplier fallback warning on stderr: {cdx_stderr}"
    );
    assert!(
        cdx_stderr.contains("[+] Scan complete: 2 matches, 0 critical."),
        "missing completion banner on stderr: {cdx_stderr}"
    );
}

#[test]
fn lint_sbom_scores_profiles_and_strict_fails_on_gaps() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("bom.cdx.json");
    fs::write(
        &path,
        json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": { "component": { "type": "application", "name": "app", "version": "1.0.0" } },
            "components": [{ "type": "library", "name": "left-pad", "version": "1.3.0",
                             "purl": "pkg:npm/left-pad@1.3.0" }]
        })
        .to_string(),
    )
    .expect("write sbom");

    let ok = Command::new(ward_bin())
        .args(["sbom", "lint"])
        .arg(&path)
        .output()
        .expect("run lint-sbom");
    assert!(ok.status.success());
    let stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(stdout.contains("cra"), "{stdout}");
    assert!(stdout.contains("checks"), "{stdout}");
    assert!(stdout.contains("no SHA-512 hash"), "{stdout}");

    let strict = Command::new(ward_bin())
        .args(["sbom", "lint", "--strict", "--profile", "bsi"])
        .arg(&path)
        .output()
        .expect("run lint-sbom --strict");
    assert_eq!(strict.status.code(), Some(1));

    let missing = Command::new(ward_bin())
        .args(["sbom", "lint", "/definitely/not/here.json"])
        .output()
        .expect("run lint-sbom missing");
    assert_eq!(missing.status.code(), Some(2));
}

#[test]
fn license_deny_uses_looked_up_licenses_and_respects_or_alternatives() {
    let dir = tempdir().expect("tempdir");
    let cache = Cache::open(dir.path().join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({ "vulnerabilities": [] }))
        .expect("save kev");
    let seed = |purl: &str, license: &str| {
        cache.save_osv(purl, &[]).expect("save osv");
        cache
            .save_licenses(purl, &[license.to_string()])
            .expect("save licenses");
    };
    seed("pkg:npm/copyleft@1.0.0", "AGPL-3.0-only");
    seed("pkg:npm/dual@1.0.0", "MIT OR AGPL-3.0-only");
    drop(cache);

    let write_sbom = |name: &str, purl_name: &str| {
        let path = dir.path().join(name);
        fs::write(
            &path,
            json!({
                "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                "components": [{ "type": "library", "name": purl_name, "version": "1.0.0",
                                 "purl": format!("pkg:npm/{purl_name}@1.0.0") }]
            })
            .to_string(),
        )
        .expect("write sbom");
        path
    };
    let run = |path: &std::path::Path, extra: &[&str]| {
        Command::new(ward_bin())
            .env("WARD_HOME", dir.path())
            .args(["scan"])
            .arg(path)
            .args(["--fail-on", "none"])
            .args(extra)
            .output()
            .expect("run scan")
    };

    let copyleft = write_sbom("a.cdx.json", "copyleft");
    let denied = run(
        &copyleft,
        &["--enrich", "licenses", "--license-deny", "agpl-*"],
    );
    assert_eq!(denied.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&denied.stderr).contains("license denied"));

    // Without the lookup the license is unknown, so nothing is denied.
    assert!(
        run(&copyleft, &["--license-deny", "agpl-*"])
            .status
            .success()
    );

    // One permissive OR alternative keeps the dual-licensed component allowed.
    let dual = write_sbom("b.cdx.json", "dual");
    assert!(
        run(&dual, &["--enrich", "licenses", "--license-deny", "agpl-*"])
            .status
            .success()
    );
}

#[test]
fn one_scan_writes_several_outputs_and_stdout_stays_empty() {
    let dir = tempdir().expect("tempdir");
    let proj = dir.path().join("proj");
    fs::create_dir_all(&proj).expect("proj");
    fs::write(proj.join("requirements.txt"), "flask==3.0.0\n").expect("write requirements");
    let cache = Cache::open(dir.path().join("cache.db")).expect("cache");
    cache
        .save_kev_catalog(&json!({ "vulnerabilities": [] }))
        .expect("seed kev");
    cache
        .save_osv("pkg:pypi/flask@3.0.0", &[])
        .expect("seed flask");
    drop(cache);

    let sbom = dir.path().join("sbom.cdx.json");
    let vex = dir.path().join("out/vex.json");
    let out = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .args([
            "scan",
            proj.to_str().expect("proj"),
            "--fail-on",
            "none",
            "--quiet",
            "-o",
            &format!("cyclonedx={}", sbom.display()),
            "-o",
            &format!("vex={}", vex.display()),
            "-o",
            dir.path().join("report.sarif").to_str().expect("sarif"),
        ])
        .output()
        .expect("run multi-output");
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stdout.is_empty(),
        "files requested, so stdout stays empty"
    );
    let cdx: Value = serde_json::from_str(&fs::read_to_string(&sbom).expect("sbom")).expect("json");
    assert_eq!(cdx["bomFormat"], "CycloneDX");
    let vex: Value = serde_json::from_str(&fs::read_to_string(&vex).expect("vex")).expect("json");
    assert_eq!(vex["bomFormat"], "CycloneDX");
    assert!(dir.path().join("report.sarif").is_file());
}

#[test]
fn enrich_accepts_a_comma_separated_list_and_rejects_unknown_values() {
    let help = Command::new(ward_bin())
        .args(["scan", "--help"])
        .output()
        .expect("help");
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(text.contains("licenses") && text.contains("hashes"));
    let bad = Command::new(ward_bin())
        .args(["scan", ".", "--enrich", "nvd,bogus"])
        .output()
        .expect("bad enrich");
    assert_eq!(bad.status.code(), Some(2));
}

/// Monorepo with `backend` (flask), `frontend` (react) and `fixtures/sample` (left-pad), all seeded.
fn scope_fixture(dir: &std::path::Path) -> std::path::PathBuf {
    let root = dir.join("ctx");
    for d in ["backend", "frontend", "fixtures/sample"] {
        fs::create_dir_all(root.join(d)).expect("mkdir");
    }
    fs::write(root.join("backend/requirements.txt"), "flask==3.0.0\n").expect("backend");
    fs::write(
        root.join("fixtures/sample/requirements.txt"),
        "requests==2.31.0\n",
    )
    .expect("fixtures");
    fs::write(
        root.join("frontend/package-lock.json"),
        json!({
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "frontend", "version": "1.0.0" },
                "node_modules/react": { "version": "18.2.0" }
            }
        })
        .to_string(),
    )
    .expect("frontend");
    let cache = Cache::open(dir.join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({ "vulnerabilities": [] }))
        .expect("seed kev");
    for purl in [
        "pkg:pypi/flask@3.0.0",
        "pkg:pypi/requests@2.31.0",
        "pkg:npm/react@18.2.0",
    ] {
        cache.save_osv(purl, &[]).expect("seed osv");
    }
    root
}

fn scan_names(home: &std::path::Path, args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(ward_bin())
        .env("WARD_HOME", home)
        .arg("scan")
        .args(args)
        .args(["--format", "json", "--fail-on", "none", "--quiet"])
        .output()
        .expect("run scan");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn project_count(stdout: &str) -> u64 {
    let v: Value = serde_json::from_str(stdout).expect("workspace json");
    v["summary"]["project_count"].as_u64().expect("count")
}

#[test]
fn scope_excludes_selects_projects_and_reads_wardignore() {
    let dir = tempdir().expect("tempdir");
    let root = scope_fixture(dir.path());
    let ctx = root.to_str().expect("ctx");

    // Everything: three projects.
    let (code, out, _) = scan_names(dir.path(), &[ctx]);
    assert_eq!(code, Some(0));
    assert_eq!(project_count(&out), 3);

    // --exclude drops a directory (bare name matches at any depth).
    let (_, out, _) = scan_names(dir.path(), &[ctx, "--exclude", "fixtures"]);
    assert_eq!(project_count(&out), 2);

    // .wardignore does the same without a flag.
    fs::write(root.join(".wardignore"), "# test data\nfixtures\n").expect("ignore");
    let (_, out, _) = scan_names(dir.path(), &[ctx]);
    assert_eq!(project_count(&out), 2);
    fs::remove_file(root.join(".wardignore")).expect("rm");

    // --project selects by name or path; several selections stay a workspace.
    let (_, out, _) = scan_names(
        dir.path(),
        &[ctx, "--project", "backend", "--project", "frontend"],
    );
    assert_eq!(project_count(&out), 2);

    // A single selection becomes a plain single-project scan.
    let (code, out, _) = scan_names(dir.path(), &[ctx, "--project", "frontend"]);
    assert_eq!(code, Some(0));
    let single: Value = serde_json::from_str(&out).expect("single json");
    assert!(
        single.get("summary").is_none(),
        "single scan, not a workspace"
    );
    assert_eq!(single["sbom"]["components"][0]["name"], "react");

    // An unknown project is an error that lists what exists.
    let (code, _, err) = scan_names(dir.path(), &[ctx, "--project", "nope"]);
    assert_eq!(code, Some(2));
    assert!(err.contains("backend") && err.contains("frontend"), "{err}");

    // --dir is the context root; TARGET is resolved inside it.
    let (code, out, _) = scan_names(dir.path(), &["--dir", ctx, "--exclude", "fixtures"]);
    assert_eq!(code, Some(0));
    assert_eq!(project_count(&out), 2);
    let (_, out, _) = scan_names(dir.path(), &["--dir", ctx, "backend"]);
    let single: Value = serde_json::from_str(&out).expect("json");
    assert_eq!(single["sbom"]["components"][0]["name"], "flask");

    // --exclude also applies to a single-project scan (--no-workspace walks the whole tree).
    let (_, all, _) = scan_names(dir.path(), &[ctx, "--no-workspace"]);
    let (_, kept, _) = scan_names(
        dir.path(),
        &[ctx, "--no-workspace", "--exclude", "fixtures"],
    );
    let n = |s: &str| {
        serde_json::from_str::<Value>(s).expect("json")["sbom"]["components"]
            .as_array()
            .expect("components")
            .len()
    };
    assert_eq!(n(&all), 3);
    assert_eq!(n(&kept), 2);
}

#[test]
fn signed_vex_files_and_bundle_verify_and_spdx_output_lints() {
    let dir = tempdir().expect("tempdir");
    let cache = Cache::open(dir.path().join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({ "vulnerabilities": [] }))
        .expect("save kev");
    cache
        .save_osv("pkg:pypi/flask@3.0.0", &[])
        .expect("save osv");
    drop(cache);
    let project = dir.path().join("app");
    fs::create_dir_all(&project).expect("mkdir");
    fs::write(project.join("requirements.txt"), "flask==3.0.0\n").expect("write");
    let key = dir.path().join("key.pem");
    fs::write(
        &key,
        "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH\n-----END PRIVATE KEY-----\n",
    )
    .expect("key");
    let out = dir.path().join("out");

    let run = |args: &[&str]| {
        Command::new(ward_bin())
            .env("WARD_HOME", dir.path())
            .current_dir(dir.path())
            .args(args)
            .output()
            .expect("run ward")
    };
    let scan = run(&[
        "scan",
        "app",
        "--sign-key",
        "key.pem",
        "--output",
        "openvex=out/openvex.json",
        "--output",
        "spdx=out/sbom.spdx.json",
        "--bundle",
        "out/bundle",
    ]);
    assert_eq!(
        scan.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&scan.stderr)
    );

    for file in [
        "out/openvex.json",
        "out/bundle/vex.csaf.json",
        "out/bundle/manifest.json",
        "out/bundle/sbom.cdx.json",
    ] {
        let verified = run(&["sbom", "verify", file]);
        assert_eq!(
            verified.status.code(),
            Some(0),
            "{file}: {}",
            String::from_utf8_lossy(&verified.stderr)
        );
    }
    fs::write(out.join("openvex.json"), "{}").expect("tamper");
    assert_eq!(
        run(&["sbom", "verify", "out/openvex.json"]).status.code(),
        Some(1)
    );

    let lint = run(&["sbom", "lint", "out/sbom.spdx.json", "--profile", "ntia"]);
    assert_eq!(lint.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&lint.stdout).contains("1 component(s)"));
}

#[test]
fn shared_documents_of_a_workspace_scan_do_not_carry_the_local_path() {
    let dir = tempdir().expect("tempdir");
    let cache = Cache::open(dir.path().join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({ "vulnerabilities": [] }))
        .expect("save kev");
    for purl in ["pkg:pypi/flask@3.0.0", "pkg:npm/react@18.2.0"] {
        cache.save_osv(purl, &[]).expect("save osv");
    }
    drop(cache);
    let root = scope_fixture(dir.path());
    fs::remove_dir_all(root.join("fixtures")).expect("remove");
    let out = dir.path().join("out");

    let status = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .arg("scan")
        .arg(&root)
        .arg("--bundle")
        .arg(&out)
        .args(["--output"])
        .arg(out.join("sbom.spdx.json"))
        .args(["--output"])
        .arg(format!("openvex={}", out.join("openvex.json").display()))
        .output()
        .expect("run scan");
    assert_eq!(
        status.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );

    let local = dir.path().to_string_lossy().into_owned();
    let mut checked = 0;
    for entry in fs::read_dir(&out).expect("read out") {
        let path = entry.expect("entry").path();
        let text = fs::read_to_string(&path).expect("read");
        assert!(!text.contains(&local), "{} leaks {local}", path.display());
        checked += 1;
    }
    assert!(checked >= 7, "{checked}");
}

#[test]
fn review_compares_project_scoped_reports_and_escapes_untrusted_metadata() {
    let dir = tempdir().unwrap();
    let scan = json!({"target":".","scanned_at":"2026-01-01T00:00:00Z",
        "sbom":{"components":[{"name":"demo","purl":"pkg:npm/demo@1.2.0","licenses":["MIT"]}]},
        "matches":[{"purl":"pkg:npm/demo@1.2.0","osv_id":"OSV-1","in_kev":true,"fixed_versions":["1.2.1"]}]});
    let workspace = |name: &str| {
        json!({"root":".","scanned_at":"2026-01-01T00:00:00Z",
        "summary":{"project_count":1,"ecosystems":[],"total_components":1,"total_matches":1,"total_kev_hits":1,"total_unverified":0},
        "projects":[{"name":name,"relative_path":name,"ecosystems":[],"result":scan}]})
    };
    fs::write(dir.path().join("base"), workspace("a").to_string()).unwrap();
    fs::write(dir.path().join("head"), workspace("b`|\n<img>").to_string()).unwrap();
    let run = |args: &[&str]| {
        Command::new(ward_bin())
            .current_dir(dir.path())
            .arg("review")
            .args(args)
            .output()
            .unwrap()
    };
    let out = run(&["head", "--baseline", "base", "--github-output", "metrics"]);
    assert!(out.status.success(), "{:?}", out.stderr);
    let md = String::from_utf8(out.stdout).unwrap();
    assert!(md.contains("1.2.1") && !md.contains("<img>") && md.contains("MIT"));
    let metrics = fs::read_to_string(dir.path().join("metrics")).unwrap();
    assert!(
        metrics.contains("new-findings=1\nremoved-findings=1") && metrics.contains("exploited=1")
    );
    let out = run(&["head", "--baseline", "head", "--json"]);
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["changes"], json!([]));
    assert_eq!(report["removed"], json!([]));
    fs::write(dir.path().join("bad"), "{}").unwrap();
    assert_eq!(run(&["head", "--baseline", "bad"]).status.code(), Some(2));
    let mut partial = scan.clone();
    partial["unverified_components"] = json!([{"name":"missing"}]);
    fs::write(dir.path().join("partial"), partial.to_string()).unwrap();
    let out = run(&["partial"]);
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .contains("Incomplete coverage")
    );
}

#[test]
fn mcp_serves_the_selected_snapshot_over_stdio() {
    use std::{io::Write, process::Stdio};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("current.json");
    std::fs::write(
        &path,
        json!({
            "target": ".", "scanned_at": "2026-01-01T00:00:00Z", "sbom": {},
            "matches": [{"purl": "pkg:npm/demo@1.2.0", "in_kev": true}]
        })
        .to_string(),
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_ward"))
        .arg("mcp")
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let requests = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ward_summary"}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ward_findings","arguments":{"limit":1}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ward_findings","arguments":{"limit":51}}}),
    ];
    for request in requests {
        writeln!(input, "{request}").unwrap();
    }
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let replies: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(replies.len(), 5);
    assert_eq!(replies[0]["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(replies[1]["result"]["tools"].as_array().unwrap().len(), 5);
    assert_eq!(replies[2]["result"]["structuredContent"]["exploited"], 1);
    assert_eq!(
        replies[3]["result"]["structuredContent"]["items"][0]["purl"],
        "pkg:npm/demo@1.2.0"
    );
    assert_eq!(replies[4]["error"]["code"], -32602);
}
