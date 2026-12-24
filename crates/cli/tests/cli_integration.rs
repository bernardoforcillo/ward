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
        "[[package]]\nname = \"demo-crate\"\nversion = \"0.2.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )
    .expect("write Cargo.lock");

    let cache = Cache::open(dir.path().join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({ "vulnerabilities": [{"cveID": "CVE-2020-0001"}] }))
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
        .save_kev_catalog(&json!({ "vulnerabilities": [{"cveID": "CVE-2020-0001"}] }))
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
        "[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )
    .expect("Cargo.lock");

    let cache = Cache::open(dir.path().join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({ "vulnerabilities": [{"cveID": "CVE-2020-0001"}] }))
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
    assert!(md_text.contains("| `demo` | `1.0.0` | `CVE-2026-1234` | `HIGH` |"));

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
        "version = 3\n\n[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )
    .expect("write Cargo.lock");

    let cache = Cache::open(dir.path().join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({ "vulnerabilities": [{"cveID": "CVE-2020-0001"}] }))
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
    // stderr reports missing BSI license & unknown supplier warnings + completion banner.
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
        cdx_stderr.contains("their supplier is not known"),
        "missing supplier warning on stderr: {cdx_stderr}"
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
    // Nothing says which component is a direct dependency.
    assert!(
        stdout.contains("root product lists no top-level"),
        "{stdout}"
    );
    assert!(stdout.contains("note: "), "{stdout}");
    assert!(stdout.contains("no valid SHA-512 hash"), "{stdout}");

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
        .save_kev_catalog(&json!({ "vulnerabilities": [{"cveID": "CVE-2020-0001"}] }))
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
fn license_deny_names_licenses_it_cannot_read() {
    let dir = tempdir().expect("tempdir");
    let sbom = dir.path().join("a.cdx.json");
    let component = |name: &str, license: &str| json!({ "type": "library", "name": name, "version": "1", "licenses": [{ "license": { "name": license } }] });
    let content = json!({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "components": [component("a", "Public Domain"), component("b", "LGPLv2+")]
    });
    fs::write(&sbom, content.to_string()).expect("write sbom");
    let run = |extra: &[&str]| {
        Command::new(ward_bin())
            .env("WARD_HOME", dir.path())
            .arg("scan")
            .arg(&sbom)
            .args(["--fail-on", "none", "--allow-partial"])
            .args(extra)
            .output()
            .expect("run scan")
    };
    let warning = "--license-deny may miss 1 declared license(s)";
    let checked = run(&["--license-deny", "gpl-*"]);
    assert_eq!(checked.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&checked.stderr).into_owned();
    assert!(stderr.contains(warning), "{stderr}");
    assert!(stderr.contains("Public Domain (1)"), "{stderr}");
    let denied = run(&["--license-deny", "lgpl-2.1-or-later"]);
    assert_eq!(denied.status.code(), Some(1));
    let plain = run(&[]);
    assert!(!String::from_utf8_lossy(&plain.stderr).contains("--license-deny"));
}

#[test]
fn an_executable_as_the_target_names_the_product() {
    let dir = tempdir().expect("tempdir");
    let target = dir.path().join("gosu");
    let info = b"\x7fELF\x30\x77\xaf\x0c\x92\x74\x08\x02\x41\xe1\xc1\x07\xe6\xd6\x18\xe6\
        mod\texample.org/tool/v2\tv2.1.0+dirty\t\n\
        \xf9\x32\x43\x31\x86\x18\x20\x72\x00\x82\x42\x10\x41\x16\xd8\xf2";
    fs::write(&target, info).expect("write binary");
    // What lies next to it does not describe it.
    let manifest = "[package]\nname = \"other\"\nversion = \"9.9.9\"\n";
    fs::write(dir.path().join("Cargo.toml"), manifest).expect("write manifest");
    let out = dir.path().join("out.json");
    let scan = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .arg("scan")
        .arg(&target)
        .args(["--fail-on", "none", "--allow-partial", "-o"])
        .arg(format!("cyclonedx={}", out.display()))
        .output()
        .expect("run scan");
    assert_eq!(scan.status.code(), Some(0), "{scan:?}");
    let sbom: serde_json::Value =
        serde_json::from_slice(&fs::read(&out).expect("read")).expect("json");
    let product = &sbom["metadata"]["component"];
    assert_eq!(product["name"], "example.org/tool/v2");
    assert_eq!(product["version"], "v2.1.0+dirty");
    assert_eq!(sbom["metadata"]["lifecycles"][0]["phase"], "post-build");
    assert_eq!(sbom["components"][0]["type"], "application");
}

#[test]
fn one_scan_writes_several_outputs_and_stdout_stays_empty() {
    let dir = tempdir().expect("tempdir");
    let proj = dir.path().join("proj");
    fs::create_dir_all(&proj).expect("proj");
    fs::write(proj.join("requirements.txt"), "flask==3.0.0\n").expect("write requirements");
    let cache = Cache::open(dir.path().join("cache.db")).expect("cache");
    cache
        .save_kev_catalog(&json!({ "vulnerabilities": [{"cveID": "CVE-2020-0001"}] }))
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
        .save_kev_catalog(&json!({ "vulnerabilities": [{"cveID": "CVE-2020-0001"}] }))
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
        .save_kev_catalog(&json!({ "vulnerabilities": [{"cveID": "CVE-2020-0001"}] }))
        .expect("save kev");
    cache
        .save_osv(
            "pkg:pypi/flask@3.0.0",
            &[json!({"id": "OSV-1", "aliases": ["CVE-2024-1111"]})],
        )
        .expect("save osv");
    drop(cache);
    let project = dir.path().join("app");
    fs::create_dir_all(&project).expect("mkdir");
    fs::write(project.join("requirements.txt"), "flask==3.0.0\n").expect("write");
    // Read without the `git` program.
    let commit = "0123456789abcdef0123456789abcdef01234567";
    fs::create_dir_all(project.join(".git")).expect("mkdir");
    fs::write(project.join(".git/HEAD"), commit).expect("HEAD");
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
    // The key pair of `key.pem`, and another public key.
    let public = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw=\n-----END PUBLIC KEY-----\n";
    fs::write(dir.path().join("pub.pem"), public).expect("public key");
    fs::write(
        dir.path().join("other.pem"),
        "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA/RckOFqgx1tk+3jNYC+h2ZH96/drE8WO1wLqyDXp9hg=\n-----END PUBLIC KEY-----\n",
    )
    .expect("other key");
    let verify = |key: &str| run(&["bundle", "verify", "out/bundle", "--public-key", key]);
    let intact = verify("pub.pem");
    assert_eq!(intact.status.code(), Some(0), "{intact:?}");
    assert!(String::from_utf8_lossy(&intact.stdout).contains("signed by the trusted key"));
    assert_eq!(verify("other.pem").status.code(), Some(1));
    let sbom = out.join("bundle/sbom.spdx3.json");
    let original = fs::read(&sbom).expect("read");
    fs::write(&sbom, "{}").expect("tamper");
    let changed = verify("pub.pem");
    assert_eq!(changed.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&changed.stderr).contains("sbom.spdx3.json: size differs"));
    fs::write(&sbom, original).expect("restore");
    // The manifest signature covers the hashes, so rewriting both files is noticed as well.
    let manifest = out.join("bundle/manifest.json");
    let text = fs::read_to_string(&manifest).expect("read");
    assert!(text.contains(&format!("\"git_head\": \"{commit}\"")));
    fs::write(&manifest, text.replace("\"app\"", "\"other\"")).expect("tamper");
    assert_eq!(
        run(&["bundle", "verify", "out/bundle"]).status.code(),
        Some(1)
    );
    fs::remove_file(out.join("bundle/manifest.json.sig")).expect("remove");
    assert_eq!(verify("pub.pem").status.code(), Some(1));
    let stripped = run(&["bundle", "verify", "out/bundle"]);
    assert_eq!(stripped.status.code(), Some(1), "{stripped:?}");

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
fn a_scan_without_findings_writes_no_openvex_or_csaf_and_the_bundle_says_so() {
    let dir = tempdir().expect("tempdir");
    let cache = Cache::open(dir.path().join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({ "vulnerabilities": [{"cveID": "CVE-2020-0001"}] }))
        .expect("save kev");
    cache
        .save_osv(
            "pkg:pypi/flask@3.0.0",
            &[json!({"id": "OSV-1", "aliases": ["CVE-2024-1111"], "affected": [{
                "package": {"purl": "pkg:pypi/flask"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "3.0.1"}]}]
            }]})],
        )
        .expect("save osv");
    cache
        .save_osv("pkg:pypi/flask@3.0.1", &[])
        .expect("save osv");
    drop(cache);
    let project = dir.path().join("app");
    fs::create_dir_all(&project).expect("mkdir");
    fs::write(project.join("requirements.txt"), "flask==3.0.0\n").expect("write");
    let vex = json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "statements": [{
            "vulnerability": {"name": "OSV-1"},
            "products": [{"@id": "pkg:pypi/flask@3.0.0"}],
            "status": "not_affected",
            "justification": "vulnerable_code_not_present"
        }]
    })
    .to_string();
    fs::write(dir.path().join("decisions.json"), &vex).expect("vex");

    let with_finding = ward_in(
        dir.path(),
        &[
            "scan",
            "app",
            "-o",
            "app.openvex.json",
            "--bundle",
            "evidence",
        ],
    );
    assert_eq!(with_finding.status.code(), Some(0), "{with_finding:?}");
    let table = ward_in(dir.path(), &["report"]);
    assert!(String::from_utf8_lossy(&table.stdout).contains("[fixed in 3.0.1]"));
    assert!(dir.path().join("app.openvex.json").is_file());
    assert!(dir.path().join("evidence/vex.csaf.json").is_file());

    // A finding that VEX rules out is no open one, but still a statement to publish.
    let triaged = ward_in(
        dir.path(),
        &[
            "scan",
            "app",
            "--vex",
            "decisions.json",
            "--format",
            "openvex",
            "--bundle",
            "evidence",
        ],
    );
    assert_eq!(triaged.status.code(), Some(0), "{triaged:?}");
    let openvex: Value = serde_json::from_slice(&triaged.stdout).expect("OpenVEX");
    let statement = &openvex["statements"][0];
    assert_eq!(statement["status"], "not_affected");
    assert_eq!(statement["justification"], "vulnerable_code_not_present");
    let read = |name: &str| -> Value {
        let file = dir.path().join("evidence").join(name);
        serde_json::from_slice(&fs::read(file).expect(name)).expect(name)
    };
    let csaf = &read("vex.csaf.json")["vulnerabilities"][0];
    assert_eq!(csaf["flags"][0]["label"], "vulnerable_code_not_present");
    let result = read("result.json");
    assert_eq!(result["target"], "app");
    assert_eq!(result["matches"], json!([]));
    assert_eq!(result["triaged"][0]["vex_status"], "not_affected");
    assert!(
        result["warnings"]
            .to_string()
            .contains("VEX suppressed CVE-2024-1111")
    );
    let table = ward_in(dir.path(), &["report"]);
    let table = String::from_utf8_lossy(&table.stdout).into_owned();
    assert!(table.contains("Matches: 0"), "{table}");
    assert!(table.contains("Triaged by VEX (1)"), "{table}");
    assert!(
        table.contains("not_affected: vulnerable_code_not_present"),
        "{table}"
    );
    assert!(!table.contains("Clean scan"), "{table}");

    fs::write(project.join("requirements.txt"), "flask==3.0.1\n").expect("write");
    let clean = ward_in(
        dir.path(),
        &[
            "--quiet",
            "scan",
            "app",
            "--vex",
            "decisions.json",
            "--format",
            "csaf-vex",
            "-o",
            "app.openvex.json",
            "--bundle",
            "evidence",
        ],
    );
    assert_eq!(clean.status.code(), Some(0), "{clean:?}");
    assert!(clean.stdout.is_empty(), "{clean:?}");
    let stderr = String::from_utf8_lossy(&clean.stderr);
    assert!(stderr.contains("app.openvex.json: not written, and the previous file was removed"));
    assert!(stderr.contains("there is no csaf-vex statement to write"));
    assert!(!dir.path().join("app.openvex.json").exists());

    // A link may not be ours to remove, but its content is not from this scan.
    #[cfg(unix)]
    {
        fs::write(dir.path().join("old.json"), "{}").expect("old");
        std::os::unix::fs::symlink("old.json", dir.path().join("latest.openvex.json"))
            .expect("link");
        let linked = ward_in(
            dir.path(),
            &[
                "scan",
                "app",
                "--vex",
                "decisions.json",
                "-o",
                "latest.openvex.json",
                "-o",
                "openvex=/dev/stdout",
            ],
        );
        assert_eq!(linked.status.code(), Some(0), "{linked:?}");
        let stderr = String::from_utf8_lossy(&linked.stderr);
        assert_eq!(stderr.matches("left in place").count(), 1, "{stderr}");
        assert!(stderr.contains("latest.openvex.json: the existing file is not from this scan"));
        assert!(dir.path().join("latest.openvex.json").is_file());
    }

    // The input of the scan is not an old result.
    for format in ["openvex", "json"] {
        let output = format!("{format}=app/../decisions.json");
        let same = ward_in(
            dir.path(),
            &["scan", "app", "--vex", "decisions.json", "-o", &output],
        );
        assert_eq!(same.status.code(), Some(2), "{same:?}");
        assert!(String::from_utf8_lossy(&same.stderr).contains("is read with --vex"));
        assert_eq!(
            fs::read_to_string(dir.path().join("decisions.json")).expect("kept"),
            vex
        );
    }

    let evidence = dir.path().join("evidence");
    assert!(!evidence.join("vex.csaf.json").exists());
    assert_eq!(read("manifest.json")["omitted"][0]["name"], "vex.csaf.json");
    assert_eq!(
        fs::read_to_string(evidence.join("vex-input-1.json")).expect("copy"),
        vex
    );
    let verified = ward_in(dir.path(), &["bundle", "verify", "evidence"]);
    assert_eq!(verified.status.code(), Some(0), "{verified:?}");
    let stdout = String::from_utf8_lossy(&verified.stdout);
    assert!(stdout.contains("Not included: vex.csaf.json"));
    assert!(stdout.contains("OK (unsigned): 5 file(s)"), "{stdout}");

    let report = ward_in(dir.path(), &["report", "--format", "openvex"]);
    assert_eq!(report.status.code(), Some(0));
    assert!(report.stdout.is_empty());
    assert!(String::from_utf8_lossy(&report.stderr).contains("no findings"));
}

#[test]
fn review_and_mcp_report_a_known_finding_that_became_exploited() {
    use std::{io::Write, process::Stdio};

    let dir = tempdir().expect("tempdir");
    let scan = |exploited: Value| {
        let mut finding = json!({"purl": "pkg:npm/demo@1.2.0", "osv_id": "OSV-1"});
        if let (Some(finding), Some(extra)) = (finding.as_object_mut(), exploited.as_object()) {
            finding.extend(extra.clone());
        }
        json!({"target": ".", "scanned_at": "2026-01-01T00:00:00Z", "matches": [finding],
            "sbom": {"components": [{"name": "demo", "version": "1.2.0", "purl": "pkg:npm/demo@1.2.0"}]},
            "triaged": [{"purl": "pkg:npm/off@1.0.0", "osv_id": "OSV-2", "in_kev": true,
                "vex_status": "not_affected", "triage": {"impact_statement": "Not used."}}]})
            .to_string()
    };
    fs::write(dir.path().join("base.json"), scan(json!({}))).expect("base");
    fs::write(
        dir.path().join("head.json"),
        scan(json!({"in_kev": true, "kev_added_at": "2026-02-03T00:00:00Z"})),
    )
    .expect("head");
    let args = ["review", "head.json", "--baseline", "base.json"];
    let review = ward_in(
        dir.path(),
        &[&args[..], &["--github-output", "metrics"]].concat(),
    );
    let markdown = String::from_utf8(review.stdout).expect("md");
    assert!(markdown.contains("1 newly exploited · 0 new findings"));
    assert!(markdown.contains("1 findings · 1 known exploited"));
    assert!(markdown.contains("### Triaged by VEX"));
    assert!(markdown.contains("`OSV-2` | Yes | `not_affected: Not used.`"));
    assert!(markdown.contains("`pkg:npm/demo@1.2.0` | `OSV-1` | CISA KEV | 2026-02-03"));
    let metrics = fs::read_to_string(dir.path().join("metrics")).expect("metrics");
    assert!(metrics.contains("newly-exploited=1\nnew-findings=0\n"));

    let mut mcp = Command::new(ward_bin())
        .current_dir(dir.path())
        .args(["mcp", "head.json", "--baseline", "base.json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("mcp");
    let mut input = mcp.stdin.take().expect("stdin");
    for (id, params) in [
        (1, json!({"name": "ward_summary"})),
        (
            2,
            json!({"name": "ward_findings", "arguments": {"view": "newly_exploited"}}),
        ),
        (
            3,
            json!({"name": "ward_findings", "arguments": {"view": "triaged"}}),
        ),
    ] {
        writeln!(
            input,
            "{}",
            json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params})
        )
        .expect("request");
    }
    drop(input);
    let output = mcp.wait_with_output().expect("mcp output");
    let replies: Vec<Value> = String::from_utf8(output.stdout)
        .expect("utf-8")
        .lines()
        .map(|line| serde_json::from_str(line).expect("reply"))
        .collect();
    let content = |i: usize| &replies[i]["result"]["structuredContent"];
    assert_eq!(content(0)["newly_exploited"], 1);
    assert_eq!(content(0)["changes"], 0);
    assert_eq!(content(1)["total"], 1);
    assert_eq!(content(1)["items"][0]["osv_id"], "OSV-1");
    assert_eq!(content(0)["findings"], 1);
    assert_eq!(content(0)["triaged"], 1);
    assert_eq!(content(2)["items"][0]["osv_id"], "OSV-2");
    assert_eq!(
        content(2)["items"][0]["triage"]["impact_statement"],
        "Not used."
    );
}

#[test]
fn review_names_the_cve_of_an_advisory_that_became_exploited() {
    let dir = tempdir().expect("tempdir");
    let scan = |second: Value| {
        let sbom =
            json!({"components": [{"name": "x", "version": "1", "purl": "pkg:deb/debian/x@1"}]});
        json!({"target": ".", "scanned_at": "2026-01-01T00:00:00Z", "sbom": sbom, "matches": [{
            "purl": "pkg:deb/debian/x@1", "osv_id": "DSA-1", "cve_id": "CVE-2024-0001",
            "in_kev": true, "kev_added_at": "2024-02-03T00:00:00Z",
            "cves": [
                {"cve_id": "CVE-2024-0001", "in_kev": true, "kev_added_at": "2024-02-03T00:00:00Z"},
                second
            ]
        }]})
        .to_string()
    };
    fs::write(
        dir.path().join("base.json"),
        scan(json!({"cve_id": "CVE-2024-0002"})),
    )
    .expect("base");
    fs::write(
        dir.path().join("head.json"),
        scan(json!({
            "cve_id": "CVE-2024-0002", "in_kev": true, "kev_added_at": "2026-03-04T00:00:00Z"
        })),
    )
    .expect("head");
    let review = ward_in(
        dir.path(),
        &["review", "head.json", "--baseline", "base.json"],
    );
    let markdown = String::from_utf8(review.stdout).expect("md");
    assert!(
        markdown.contains("1 newly exploited · 0 new findings"),
        "{markdown}"
    );
    assert!(markdown.contains("`CVE-2024-0002` | CISA KEV | 2026-03-04"));
    assert!(!markdown.contains("2024-02-03"));
}

#[test]
fn an_advisory_with_several_cves_shows_its_vex_decisions_in_every_list() {
    let dir = tempdir().expect("tempdir");
    let cache = Cache::open(dir.path().join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({ "vulnerabilities": [{"cveID": "CVE-2024-0002"}] }))
        .expect("save kev");
    let advisory = |id: &str, cves: [&str; 3]| {
        json!({"id": id, "upstream": cves, "affected": [{
            "package": {"purl": "pkg:pypi/flask"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]})
    };
    let advisories = [
        advisory("ADV-1", ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"]),
        advisory("ADV-2", ["CVE-2024-0011", "CVE-2024-0012", "CVE-2024-0013"]),
    ];
    for (id, detail) in ["ADV-1", "ADV-2"].iter().zip(&advisories) {
        cache.save_osv_vuln(id, detail).expect("save detail");
    }
    cache
        .save_osv("pkg:pypi/flask@3.0.0", &advisories)
        .expect("save osv");
    drop(cache);
    let project = dir.path().join("app");
    fs::create_dir_all(&project).expect("mkdir");
    fs::write(project.join("requirements.txt"), "flask==3.0.0\n").expect("write");
    let vex = json!({"@context": "https://openvex.dev/ns/v0.2.0", "statements": [
        {"vulnerability": {"name": "ADV-1"}, "status": "not_affected",
            "justification": "vulnerable_code_not_present",
            "products": [{"@id": "pkg:pypi/flask@3.0.0"}]},
        {"vulnerability": {"name": "CVE-2024-0012"}, "status": "affected",
            "action_statement": "Patch it.", "products": [{"@id": "pkg:pypi/flask@3.0.0"}]},
    ]});
    fs::write(project.join("ward.openvex.json"), vex.to_string()).expect("vex");

    let scan = ward_in(
        dir.path(),
        &[
            "scan",
            "app",
            "-o",
            "scan.json",
            "-o",
            "scan.md",
            "-o",
            "scan.sarif",
        ],
    );
    assert_eq!(scan.status.code(), Some(0), "{scan:?}");
    assert!(String::from_utf8_lossy(&scan.stderr).contains("1 triaged by VEX."));
    let table = String::from_utf8(ward_in(dir.path(), &["report"]).stdout).expect("table");
    for text in [
        "Triaged by VEX (1)",
        "ADV-1 (3 CVEs)  flask 3.0.0  not_affected: vulnerable_code_not_present  [EXPLOITED: KEV, CVE-2024-0002]",
        "[VEX: CVE-2024-0012 affected]",
    ] {
        assert!(table.contains(text), "{text}: {table}");
    }
    let read = |name: &str| fs::read_to_string(dir.path().join(name)).expect(name);
    let markdown = read("scan.md");
    assert!(
        markdown.contains("| `ADV-1` (3 CVEs) | **KEV** `CVE-2024-0002` |"),
        "{markdown}"
    );
    assert!(
        markdown.contains("(VEX: `CVE-2024-0012 affected`)"),
        "{markdown}"
    );
    let sarif: Value = serde_json::from_str(&read("scan.sarif")).expect("SARIF");
    let results = &sarif["runs"][0]["results"];
    assert_eq!(results.as_array().map(Vec::len), Some(1));
    assert_eq!(
        results[0]["properties"]["vex_cves"],
        json!([{"cve_id": "CVE-2024-0012", "vex_status": "affected"}])
    );
    // The JSON report names every CVE.
    let result: Value = serde_json::from_str(&read("scan.json")).expect("JSON");
    assert_eq!(result["triaged"].as_array().map(Vec::len), Some(3));

    let review = ward_in(dir.path(), &["review", "scan.json"]);
    let review = String::from_utf8(review.stdout).expect("review");
    for text in [
        "1 more triaged by VEX statements",
        "`ADV-1` (3 CVEs) | Yes: `CVE-2024-0002` |",
        "(VEX: `CVE-2024-0012 affected`)",
    ] {
        assert!(review.contains(text), "{text}: {review}");
    }

    let mut mcp = Command::new(ward_bin())
        .current_dir(dir.path())
        .args(["mcp", "scan.json"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("mcp");
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "ward_findings"}});
    std::io::Write::write_all(
        &mut mcp.stdin.take().expect("stdin"),
        format!("{request}\n").as_bytes(),
    )
    .expect("request");
    let output = mcp.wait_with_output().expect("mcp output");
    let reply: Value = serde_json::from_slice(&output.stdout).expect("reply");
    let item = &reply["result"]["structuredContent"]["items"][0];
    assert_eq!(item["vex_status"], Value::Null);
    let cves = item["vex_cves"].as_array().expect("vex_cves");
    assert_eq!(cves.len(), 1);
    assert_eq!(cves[0]["cve_id"], "CVE-2024-0012");
    assert_eq!(cves[0]["vex_status"], "affected");
    assert_eq!(cves[0]["triage"]["action_statement"], "Patch it.");
}

#[test]
fn shared_documents_of_a_workspace_scan_do_not_carry_the_local_path() {
    let dir = tempdir().expect("tempdir");
    let cache = Cache::open(dir.path().join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({ "vulnerabilities": [{"cveID": "CVE-2020-0001"}] }))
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
    // Six bundle files with the manifest, and the SPDX file. A clean scan has no OpenVEX statement.
    assert!(checked >= 6, "{checked}");
    assert!(!out.join("openvex.json").exists());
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
    let summary = &replies[2]["result"]["structuredContent"];
    assert_eq!(summary["current_report"]["target"], ".");
    assert_eq!(
        summary["current_report"]["scanned_at"],
        "2026-01-01T00:00:00Z"
    );
    assert_eq!(summary["newer_check_available"], Value::Null);
    assert_eq!(
        replies[3]["result"]["structuredContent"]["items"][0]["purl"],
        "pkg:npm/demo@1.2.0"
    );
    assert_eq!(replies[4]["error"]["code"], -32602);
}

/// A temporary `WARD_HOME` with an empty KEV catalog and no advisories for `purls`.
fn offline_home(purls: &[&str]) -> tempfile::TempDir {
    let home = tempdir().expect("tempdir");
    let cache = Cache::open(home.path().join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({ "vulnerabilities": [{"cveID": "CVE-2020-0001"}] }))
        .expect("seed kev");
    for purl in purls {
        cache.save_osv(purl, &[]).expect("seed osv");
    }
    home
}

/// Run `ward scan` and return its exit code, stdout and stderr.
fn scan(
    home: &tempfile::TempDir,
    target: &std::path::Path,
    extra: &[&str],
) -> (Option<i32>, String, String) {
    let out = Command::new(ward_bin())
        .env("WARD_HOME", home.path())
        .arg("scan")
        .arg(target)
        .args(extra)
        .output()
        .expect("run ward scan");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn damaged_dependency_files_make_the_scan_incomplete() {
    let home = offline_home(&["pkg:pypi/django@1.0"]);
    for (name, content) in [
        (
            "package-lock.json",
            &b"{\"lockfileVersion\":3,\"packages\":{\n<<<<<<< HEAD\n"[..],
        ),
        (
            "package-lock.json",
            b"{\"lockfileVersion\":3,\"packages\":{}",
        ),
        ("bun.lock", b"{\"lockfileVersion\": 1, \"packages\": {"),
        ("pom.xml", b"<project><dependencies>"),
        ("Pipfile.lock", b"{\"_meta\": {}}"),
        ("pdm.lock", b"[metadata]\nlock_version = \"9.0\"\n"),
        ("pylock.toml", b"lock-version = \"1.0\"\n[[packages]]\nna"),
        ("deno.lock", b"{\"version\": \"99\"}"),
        ("App.csproj", b"<Project><ItemGroup>"),
        ("requirements.txt", b"d\0j\0a\0n\0g\0o\0"),
        ("app.jar", b"PK\x03\x04 cut off"),
        ("App.deps.json", b"{\"targets\": {}}"),
    ] {
        let dir = tempdir().expect("tempdir");
        let file = dir.path().join(name);
        fs::write(&file, content).expect("write");
        for target in [dir.path(), &file] {
            let (code, stdout, stderr) = scan(&home, target, &[]);
            assert_eq!(code, Some(2), "{name}: {stdout}{stderr}");
            assert!(!stdout.contains("Clean scan"), "{stdout}");
            assert!(stdout.contains(&format!("not read: {name}")), "{stdout}");
            assert!(stderr.contains("1 input(s) could not be read"), "{stderr}");
        }
        // The gate is explicit: the reason stays in the JSON and on stderr.
        let (code, stdout, stderr) =
            scan(&home, dir.path(), &["--allow-partial", "--format", "json"]);
        assert_eq!(code, Some(0));
        let parsed: Value = serde_json::from_str(&stdout).expect("JSON");
        assert_eq!(parsed["sbom"]["unread_inputs"][0]["path"], name);
        assert!(stderr.contains(&format!("not read: {name}")), "{stderr}");
    }
}

#[test]
fn byte_order_marks_and_stray_bytes_do_not_hide_dependencies() {
    let home = offline_home(&["pkg:pypi/django@1.0", "pkg:npm/lodash@4.17.21"]);
    let lock = r#"{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.21"}}}"#;
    let utf16: Vec<u8> = [0xFF, 0xFE]
        .into_iter()
        .chain("django==1.0\r\n".encode_utf16().flat_map(u16::to_le_bytes))
        .collect();
    for (name, content) in [
        ("package-lock.json", format!("\u{FEFF}{lock}").into_bytes()),
        ("npm-shrinkwrap.json", lock.as_bytes().to_vec()),
        ("requirements.txt", utf16),
        ("requirements.txt", b"# caf\xE9\ndjango==1.0\n".to_vec()),
    ] {
        let dir = tempdir().expect("tempdir");
        fs::write(dir.path().join(name), content).expect("write");
        let (code, stdout, stderr) = scan(&home, dir.path(), &["--format", "json"]);
        assert_eq!(code, Some(0), "{name}: {stderr}");
        let parsed: Value = serde_json::from_str(&stdout).expect("JSON");
        let components = parsed["sbom"]["components"].as_array().expect("components");
        assert_eq!(components.len(), 1, "{name}");
        assert!(parsed["sbom"].get("unread_inputs").is_none());
    }
}

#[test]
fn a_file_target_nothing_recognizes_is_an_error() {
    let home = offline_home(&[]);
    let dir = tempdir().expect("tempdir");
    for (name, content) in [
        (
            "sbom.cdx.json",
            "{\"bomFormat\":\"CycloneDX\",\"components\":[",
        ),
        ("other.json", "{\"a\":1}"),
        ("img.tar", "garbage"),
        ("pixi.lock", ""),
        ("package.json", "{\"dependencies\":{\"a\":\"1\"}}"),
        ("notes.txt", "hello"),
    ] {
        let file = dir.path().join(name);
        fs::write(&file, content).expect("write");
        let (code, stdout, stderr) = scan(&home, &file, &["--allow-partial"]);
        assert_eq!(code, Some(2), "{name}: {stdout}{stderr}");
        assert!(stderr.contains(name), "{name}: {stderr}");
    }
}

#[test]
fn spdx_documents_written_by_ward_can_be_scanned() {
    let purl = "pkg:pypi/django@1.0";
    let home = offline_home(&[purl]);
    let dir = tempdir().expect("tempdir");
    fs::write(dir.path().join("requirements.txt"), "django==1.0\n").expect("write");
    for name in ["a.spdx.json", "a.spdx3.json"] {
        let sbom = home.path().join(name);
        let (code, _, stderr) = scan(&home, dir.path(), &["-o", sbom.to_str().expect("path")]);
        assert_eq!(code, Some(0), "{stderr}");
        let (code, stdout, stderr) = scan(&home, &sbom, &["--format", "json"]);
        assert_eq!(code, Some(0), "{name}: {stderr}");
        let parsed: Value = serde_json::from_str(&stdout).expect("JSON");
        assert_eq!(parsed["sbom"]["components"][0]["purl"], purl, "{name}");
    }
}

#[test]
fn directories_without_supported_lockfile_are_never_clean() {
    let home = offline_home(&[]);
    let dir = tempdir().expect("tempdir");
    let (code, stdout, _) = scan(&home, dir.path(), &[]);
    assert_eq!(code, Some(0));
    assert!(!stdout.contains("Clean scan"), "{stdout}");
    assert!(
        stdout.contains("No supported dependency files were found"),
        "{stdout}"
    );

    fs::write(
        dir.path().join("package.json"),
        r#"{"dependencies":{"lodash":"^4.17.10"}}"#,
    )
    .expect("write");
    let (code, stdout, stderr) = scan(&home, dir.path(), &["--format", "json"]);
    assert_eq!(code, Some(0));
    let parsed: Value = serde_json::from_str(&stdout).expect("JSON");
    let warnings = parsed["warnings"].to_string();
    assert!(warnings.contains("package.json"), "{warnings}");
    assert!(stderr.contains("no supported lockfile for: package.json"));
}

#[test]
fn workspace_scan_names_unlocked_directories_and_spares_members() {
    let home = offline_home(&["pkg:pypi/django@1.0", "pkg:npm/lodash@4.17.21"]);
    let dir = tempdir().expect("tempdir");
    let write = |path: &str, content: &str| {
        let path = dir.path().join(path);
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        fs::write(path, content).expect("write");
    };
    let deps = r#"{"dependencies":{"lodash":"^4.17.10"}}"#;
    write("a/requirements.txt", "django==1.0\n");
    write("c/package.json", deps);
    write("old/package.json", deps);
    write("js/package.json", r#"{"workspaces":["packages/*"]}"#);
    write(
        "js/package-lock.json",
        r#"{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.21"}}}"#,
    );
    write("js/packages/ui/package.json", deps);

    let args = ["--exclude", "old", "--format", "json"];
    let (code, stdout, _) = scan(&home, dir.path(), &args);
    assert_eq!(code, Some(0));
    let parsed: Value = serde_json::from_str(&stdout).expect("JSON");
    assert_eq!(parsed["summary"]["project_count"], 2);
    let warnings = parsed["warnings"].as_array().expect("warnings");
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    let warning = warnings[0].as_str().expect("text");
    assert!(warning.contains("for: c/package.json."), "{warning}");

    // Selecting projects narrows the scope of the warnings too.
    let args = ["--project", "a", "--project", "js", "--format", "json"];
    let (_, stdout, _) = scan(&home, dir.path(), &args);
    let parsed: Value = serde_json::from_str(&stdout).expect("JSON");
    assert!(parsed.get("warnings").is_none(), "{stdout}");

    // A damaged lockfile in one project makes the whole workspace scan incomplete.
    write("js/package-lock.json", "{");
    let (code, stdout, stderr) = scan(&home, dir.path(), &[]);
    assert_eq!(code, Some(2), "{stdout}{stderr}");
    assert!(
        stdout.contains("not read: js/package-lock.json"),
        "{stdout}"
    );
    assert!(!stdout.contains("Clean workspace"), "{stdout}");
}

#[test]
fn an_outdated_kev_catalog_that_cannot_be_refreshed_makes_the_scan_partial() {
    let dir = tempdir().expect("tempdir");
    let cache = Cache::open(dir.path().join("cache.db")).expect("open cache");
    let purl = "pkg:npm/demo@1.0.0";
    cache
        .save_kev_catalog_at(
            &json!({"vulnerabilities": [{"cveID": "CVE-2020-0001"}]}),
            "2023-01-01T00:00:00Z".parse().expect("timestamp"),
        )
        .expect("save kev");
    cache
        .save_osv(purl, &[json!({"id": "CVE-2021-44228"})])
        .expect("save osv");
    drop(cache);
    let sbom = dir.path().join("demo.cdx.json");
    fs::write(
        &sbom,
        json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
            {"type": "library", "name": "demo", "version": "1.0.0", "purl": purl}]})
        .to_string(),
    )
    .expect("write sbom");

    let scan = |extra: &[&str]| {
        Command::new(ward_bin())
            .current_dir(dir.path())
            .env("WARD_HOME", dir.path())
            // Nothing listens there, so the refresh fails without leaving this machine.
            .env("HTTPS_PROXY", "http://127.0.0.1:1")
            .env("ALL_PROXY", "http://127.0.0.1:1")
            .env("NO_PROXY", "")
            .env("no_proxy", "")
            .args(["scan", "demo.cdx.json", "--format", "json"])
            .args(extra)
            .output()
            .expect("run scan")
    };
    let out = scan(&[]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("KEV catalog is over 7 days old"),
        "{stderr}"
    );
    let report: Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(report["kev_catalog"]["outdated"], true);
    assert!(
        report["warnings"][0]
            .as_str()
            .is_some_and(|w| w.contains("2023-01-01")),
        "{}",
        report["warnings"]
    );

    let out = scan(&["--allow-partial", "--fail-on", "high"]);
    assert_eq!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("1 finding(s) have no severity"), "{stderr}");
}

#[test]
fn a_known_malicious_package_fails_the_default_threshold() {
    let dir = tempdir().expect("tempdir");
    let cache = Cache::open(dir.path().join("cache.db")).expect("open cache");
    let purl = "pkg:npm/evil@1.0.0";
    cache
        .save_kev_catalog(&json!({"vulnerabilities": [{"cveID": "CVE-2020-0001"}]}))
        .expect("save kev");
    cache
        .save_osv(purl, &[json!({"id": "MAL-2024-1"})])
        .expect("save osv");
    cache
        .save_osv_vuln("MAL-2024-1", &json!({"id": "MAL-2024-1"}))
        .expect("save detail");
    drop(cache);
    fs::write(
        dir.path().join("evil.cdx.json"),
        json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
            {"type": "library", "name": "evil", "version": "1.0.0", "purl": purl}]})
        .to_string(),
    )
    .expect("write sbom");
    for (threshold, code) in [(None, 1), (Some("high"), 1), (Some("none"), 0)] {
        let mut command = Command::new(ward_bin());
        command
            .current_dir(dir.path())
            .env("WARD_HOME", dir.path())
            .args(["scan", "evil.cdx.json"]);
        if let Some(threshold) = threshold {
            command.args(["--fail-on", threshold]);
        }
        let out = command.output().expect("run scan");
        assert_eq!(out.status.code(), Some(code), "{threshold:?}");
        let (stdout, stderr) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert!(stdout.contains("CRITICAL"));
        // In the header and in the line that ends the scan.
        let named = "1 known malicious package (evil 1.0.0, MAL-2024-1)";
        assert_eq!(stdout.matches(named).count(), 2, "{stdout}");
        let failure = format!("--fail-on {}: {named}.", threshold.unwrap_or("kev"));
        assert_eq!(stderr.contains(&failure), code == 1, "{stderr}");
    }
    let markdown = ward_in(dir.path(), &["report", "--format", "markdown"]);
    let markdown = String::from_utf8_lossy(&markdown.stdout);
    assert!(markdown.contains("**Malicious packages: 1**"), "{markdown}");
}

/// Every write to `/dev/full` fails as on a full disk.
#[cfg(target_os = "linux")]
#[test]
fn output_that_cannot_be_written_exits_2() {
    let dir = tempdir().expect("tempdir");
    vulnerable_workspace(dir.path());
    let run = |args: &[&str]| {
        let full = fs::OpenOptions::new().write(true).open("/dev/full");
        let mut command = Command::new(ward_bin());
        command
            .env("WARD_HOME", dir.path())
            .current_dir(dir.path())
            .args(args)
            .stdout(full.expect("/dev/full"));
        command.output().expect("run ward")
    };
    for target in ["mono", "mono/a"] {
        for args in [
            &["scan", target, "--fail-on", "none"][..],
            &["scan", target, "--quiet", "--format", "json"],
            &["report"],
            &["report", "--quiet"],
            &["report", "--format", "json"],
        ] {
            let out = run(args);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(2), "{args:?}: {stderr}");
            assert!(stderr.contains("No space left"), "{args:?}: {stderr}");
        }
        // Prints no table, so that nothing is lost: the exit code is that of the gate.
        let quiet = run(&["scan", target, "--quiet"]);
        assert_eq!(quiet.status.code(), Some(1));
    }
}

/// Two projects: `a` with an exploited critical finding, `b` (scanned last) clean.
fn vulnerable_workspace(dir: &std::path::Path) {
    let cache = Cache::open(dir.join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({ "vulnerabilities": [{
            "cveID": "CVE-2021-44228", "vendorProject": "x", "product": "y",
            "dateAdded": "2021-12-10"
        }] }))
        .expect("seed kev");
    cache
        .save_osv(
            "pkg:pypi/flask@3.0.0",
            &[json!({
                "id": "OSV-1", "aliases": ["CVE-2021-44228"],
                "database_specific": { "severity": "CRITICAL" }
            })],
        )
        .expect("seed flask");
    cache
        .save_osv("pkg:pypi/requests@2.31.0", &[])
        .expect("seed requests");
    for (project, dep) in [("a", "flask==3.0.0\n"), ("b", "requests==2.31.0\n")] {
        fs::create_dir_all(dir.join("mono").join(project)).expect("mkdir");
        fs::write(dir.join("mono").join(project).join("requirements.txt"), dep).expect("write");
    }
}

fn ward_in(dir: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new(ward_bin())
        .env("WARD_HOME", dir)
        .env_remove("WARD_CHECKS_S3")
        .env_remove("WARD_CHECKS_DIR")
        .env_remove("WARD_CHECK_BASELINE")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run ward")
}

#[test]
fn report_renders_the_whole_workspace_scan_and_links_its_sbom() {
    let dir = tempdir().expect("tempdir");
    vulnerable_workspace(dir.path());
    let scan = ward_in(
        dir.path(),
        &["scan", "mono", "--format", "json", "-o", "mono.cdx.json"],
    );
    assert_eq!(scan.status.code(), Some(1));
    // The status line of `-o` must not end up in the JSON on stdout.
    let scanned: Value = serde_json::from_slice(&scan.stdout).expect("pure JSON on stdout");
    assert!(String::from_utf8_lossy(&scan.stderr).contains("Wrote cyclonedx to mono.cdx.json"));

    let json = ward_in(dir.path(), &["report", "--format", "json"]);
    let replayed: Value = serde_json::from_slice(&json.stdout).expect("report JSON");
    assert_eq!(replayed, scanned);
    assert_eq!(replayed["summary"]["total_kev_hits"], 1);

    let sbom: Value =
        serde_json::from_slice(&fs::read(dir.path().join("mono.cdx.json")).expect("read sbom"))
            .expect("sbom");
    let serial = sbom["serialNumber"].as_str().expect("serial");
    let vex = ward_in(dir.path(), &["report", "--format", "vex"]);
    let vex: Value = serde_json::from_slice(&vex.stdout).expect("vex");
    assert_eq!(vex["vulnerabilities"][0]["id"], "CVE-2021-44228");
    let link = format!("urn:cdx:{}/1", serial.trim_start_matches("urn:uuid:"));
    assert!(vex.to_string().contains(&link), "{link} not in {vex}");

    let cdx = ward_in(dir.path(), &["report", "--format", "cyclonedx"]);
    let cdx: Value = serde_json::from_slice(&cdx.stdout).expect("cdx");
    assert_eq!(cdx["serialNumber"], serial);
    assert_eq!(cdx["components"], sbom["components"]);

    let table = String::from_utf8(ward_in(dir.path(), &["report"]).stdout).expect("table");
    assert!(table.contains("workspace") && table.contains("CVE-2021-44228"));
}

#[test]
fn planted_checks_are_ignored_and_the_loaded_check_is_named() {
    use std::{io::Write, process::Stdio};

    let dir = tempdir().expect("tempdir");
    vulnerable_workspace(dir.path());
    let history = dir.path().join(".ward/checks/history");
    fs::create_dir_all(&history).expect("mkdir");
    let empty = json!({"target": ".", "scanned_at": "2026-01-01T00:00:00Z", "sbom": {}});
    for name in [
        "9999-z.json",
        "2999-01-01T000000.000000000Z-ward-check-a1B2c3.json",
    ] {
        fs::write(history.join(name), empty.to_string()).expect("plant");
    }
    let none = ward_in(dir.path(), &["review"]);
    assert_eq!(none.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&none.stderr).contains("ignored 2 file(s)"));

    let scan = ward_in(dir.path(), &["scan", "mono", "--save-check"]);
    let stderr = String::from_utf8_lossy(&scan.stderr).into_owned();
    let id = stderr
        .lines()
        .find_map(|line| line.strip_prefix("Saved check "))
        .expect("check ID on stderr");

    let baseline = ward_in(dir.path(), &["set-baseline", id]);
    assert!(baseline.status.success(), "{baseline:?}");
    assert_eq!(
        fs::read(dir.path().join(".ward/checks").join(id)).expect("check"),
        fs::read(dir.path().join(".ward/checks/base/baseline.json")).expect("baseline"),
    );

    let review = ward_in(dir.path(), &["review", "--json"]);
    let review: Value = serde_json::from_slice(&review.stdout).expect("review");
    assert_eq!(review["exploited"], 1);
    assert_eq!(review["current_report"]["report"], id);
    assert_eq!(review["current_report"]["target"], "mono");
    assert_eq!(review["baseline_report"]["report"], "base/baseline.json");
    let markdown = String::from_utf8(ward_in(dir.path(), &["review"]).stdout).expect("md");
    assert!(markdown.contains(&format!("Report: `{id}` · target `mono` · scanned 20")));

    // The MCP snapshot stays, and says that a later check exists.
    let mut mcp = Command::new(ward_bin())
        .env("WARD_HOME", dir.path())
        .env_remove("WARD_CHECKS_S3")
        .env_remove("WARD_CHECKS_DIR")
        .env_remove("WARD_CHECK_BASELINE")
        .current_dir(dir.path())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("mcp");
    let mut input = mcp.stdin.take().expect("stdin");
    let mut output = std::io::BufReader::new(mcp.stdout.take().expect("stdout"));
    let mut summary = || {
        let request = json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{"name":"ward_summary"}});
        writeln!(input, "{request}").expect("request");
        let mut line = String::new();
        std::io::BufRead::read_line(&mut output, &mut line).expect("reply");
        let reply: Value = serde_json::from_str(&line).expect("json");
        reply["result"]["structuredContent"].clone()
    };
    assert_eq!(summary()["newer_check_available"], false);
    ward_in(dir.path(), &["scan", "mono/b", "--save-check"]);
    let after = summary();
    assert_eq!(after["newer_check_available"], true);
    assert_eq!(after["current_report"]["report"], id);
    assert_eq!(after["exploited"], 1);
    drop(input);
    assert!(mcp.wait().expect("exit").success());
}

#[test]
fn report_errors_name_the_file() {
    let dir = tempdir().expect("tempdir");
    fs::write(
        dir.path().join("sbom.cdx.json"),
        r#"{"bomFormat":"CycloneDX"}"#,
    )
    .expect("write");
    let id = "history/2026-01-02T030405.000000000Z-ward-check-a1B2c3.json";
    for (args, expected) in [
        (vec!["set-baseline", "gone.json"], "gone.json: "),
        (vec!["set-baseline", id], id),
        (vec!["set-baseline", "sbom.cdx.json"], "--format json"),
        (vec!["review", "gone.json"], "gone.json: "),
        (vec!["compare-checks", id, id], id),
    ] {
        let out = ward_in(dir.path(), &args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(expected), "{args:?}: {stderr}");
    }
}

#[cfg(unix)]
#[test]
fn names_from_the_scanned_tree_cannot_forge_output_lines() {
    let dir = tempdir().expect("tempdir");
    vulnerable_workspace(dir.path());
    let evil = "a\n::warning::FORGED\u{1b}[2J|<img src=x>";
    fs::rename(
        dir.path().join("mono/a"),
        dir.path().join("mono").join(evil),
    )
    .expect("rename");
    fs::write(
        dir.path().join("mono/b/package-lock.json"),
        json!({"lockfileVersion": 3, "packages": {
            "node_modules/x": {"version": "1.0.0", "license": "GPL-3.0\n::error::FORGED\u{1b}]0;x"}
        }})
        .to_string(),
    )
    .expect("lock");
    Cache::open(dir.path().join("cache.db"))
        .and_then(|cache| cache.save_osv("pkg:npm/x@1.0.0", &[]))
        .expect("seed");

    for format in ["table", "markdown"] {
        let out = ward_in(
            dir.path(),
            &[
                "scan",
                "mono",
                "--format",
                format,
                "--license-deny",
                "GPL-*",
            ],
        );
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            text.contains("FORGED") && text.contains("license denied"),
            "{text}"
        );
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(!text.lines().any(|line| line.starts_with("::")), "{text}");
        assert!(format != "markdown" || !text.contains("<img"), "{text}");
    }
}

/// A proxy that refuses every connection and records the hosts it was asked for.
fn refusing_proxy() -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    let hosts = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = std::sync::Arc::clone(&hosts);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut request = String::new();
            let _ = reader.read_line(&mut request);
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                line.clear();
            }
            if let Some(host) = request.split_whitespace().nth(1) {
                seen.lock().expect("lock").push(host.to_string());
            }
            let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
        }
    });
    (url, hosts)
}

#[test]
fn an_outdated_kev_catalog_is_requested_once_and_never_called_clean() {
    let dir = tempdir().expect("tempdir");
    let cache = Cache::open(dir.path().join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog_at(
            &json!({"vulnerabilities": [{"cveID": "CVE-2020-0001"}]}),
            "2023-01-01T00:00:00Z".parse().expect("timestamp"),
        )
        .expect("save kev");
    cache
        .save_osv("pkg:pypi/flask@3.0.0", &[])
        .expect("save osv");
    drop(cache);
    for project in ["a", "b", "c"] {
        let project = dir.path().join("mono").join(project);
        fs::create_dir_all(&project).expect("mkdir");
        fs::write(project.join("requirements.txt"), "flask==3.0.0\n").expect("write");
    }
    let (proxy, hosts) = refusing_proxy();
    let ward = |args: &[&str]| {
        let out = Command::new(ward_bin())
            .current_dir(dir.path())
            .env("WARD_HOME", dir.path())
            .env("WARD_CHECKS_DIR", dir.path().join("checks"))
            .env_remove("WARD_CHECKS_S3")
            .env("HTTPS_PROXY", &proxy)
            .env("ALL_PROXY", &proxy)
            .env("NO_PROXY", "")
            .env("no_proxy", "")
            .args(args)
            .output()
            .expect("run ward");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };

    let (code, stdout, stderr) = ward(&["scan", "mono"]);
    assert_eq!(code, Some(2), "{stderr}");
    // The catalog has two sources. Neither is asked again for the other projects.
    let asked = std::mem::take(&mut *hosts.lock().expect("lock"));
    assert_eq!(asked.len(), 2, "{asked:?}");
    let (_, report, _) = ward(&["report"]);
    let (_, single, _) = ward(&["scan", "mono/a"]);
    let (_, markdown, _) = ward(&["scan", "mono", "--format", "markdown"]);
    let (_, single_markdown, _) = ward(&["scan", "mono/a", "--format", "markdown"]);
    for text in [stdout, report, single, markdown, single_markdown] {
        assert!(!text.contains("Clean"), "{text}");
        assert!(!text.contains("matches across workspace."), "{text}");
        assert!(!text.contains("matches found."), "{text}");
        assert!(
            text.contains("No vulnerability matches; the CISA KEV catalog is outdated."),
            "{text}"
        );
    }

    // A check that was asked for but not stored is reported even with --quiet.
    let (code, _, stderr) = ward(&[
        "--quiet",
        "scan",
        "mono/a",
        "--save-check",
        "--allow-partial",
    ]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stderr.contains("check not saved: the scan is incomplete (outdated CISA KEV catalog)"),
        "{stderr}"
    );
    assert!(!dir.path().join("checks").exists());
}

#[test]
fn only_the_vex_file_at_the_chosen_root_applies_on_its_own() {
    let home = offline_home(&[]);
    let cache = Cache::open(home.path().join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({"vulnerabilities": [{"cveID": "CVE-2024-0011"}]}))
        .expect("save kev");
    let purl = "pkg:pypi/flask@3.0.0";
    cache
        .save_osv(
            purl,
            &[json!({"id": "OSV-1", "aliases": ["CVE-2024-0011"]})],
        )
        .expect("save osv");
    drop(cache);
    let app = home.path().join("repo/app");
    fs::create_dir_all(&app).expect("mkdir");
    fs::write(app.join("requirements.txt"), "flask==3.0.0\n").expect("write");
    let vex = json!({"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{
        "vulnerability": {"name": "CVE-2024-0011"}, "products": [{"@id": purl}],
        "status": "not_affected", "impact_statement": "Flask is not started."}]})
    .to_string();
    fs::write(app.join("ward.openvex.json"), &vex).expect("write vex");
    let run = |args: &[&str]| {
        let mut all = vec!["--quiet", "scan"];
        all.extend(args);
        let output = ward_in(home.path(), &all);
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };

    // The file lies in a folder below the chosen root.
    let (code, stderr) = run(&["repo"]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(!stderr.contains("ward.openvex.json"), "{stderr}");

    let (code, stderr) = run(&["repo/app"]);
    assert_eq!(code, Some(0), "{stderr}");
    // Ward prints native paths: on Windows it adds the file name with a backslash.
    let applied = std::path::Path::new("repo/app").join("ward.openvex.json");
    assert!(
        stderr.contains(&format!("applied {} from", applied.display())),
        "{stderr}"
    );
    assert_eq!(run(&[".", "--dir", "repo/app"]).0, Some(0));
    let (code, stderr) = run(&["repo/app", "--no-vex"]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(!stderr.contains("applied"), "{stderr}");
    let (code, stderr) = run(&[
        "repo/app",
        "--no-vex",
        "--vex",
        "repo/app/ward.openvex.json",
    ]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stderr.contains("applied"), "{stderr}");

    let (code, stderr) = run(&["repo/app", "-o", "repo/app/ward.openvex.json"]);
    assert_eq!(code, Some(2), "{stderr}");
    let kept = fs::read_to_string(app.join("ward.openvex.json")).expect("kept");
    assert_eq!(kept, vex);
    // A file that cannot be used is not passed over in silence.
    fs::write(app.join("ward.openvex.json"), "{}").expect("write");
    assert_eq!(run(&["repo/app"]).0, Some(2));
}

#[test]
fn a_vex_statement_on_one_cve_keeps_an_advisory_with_another_exploited_one() {
    let purl = "pkg:deb/debian/libssl3@3.0.11-1";
    let home = offline_home(&[]);
    let cache = Cache::open(home.path().join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({"vulnerabilities": [
            {"cveID": "CVE-2024-0011"}, {"cveID": "CVE-2024-0012"}]}))
        .expect("save kev");
    cache
        .save_osv(
            purl,
            &[json!({"id": "DSA-1-1", "aliases": ["CVE-2024-0011"],
                "upstream": ["CVE-2024-0011", "CVE-2024-0012"]})],
        )
        .expect("save osv");
    drop(cache);
    let sbom = home.path().join("flat.spdx.json");
    // The document describes the vulnerable package directly.
    fs::write(
        &sbom,
        json!({"spdxVersion": "SPDX-2.3", "documentDescribes": ["SPDXRef-a"], "packages": [
            {"SPDXID": "SPDXRef-a", "name": "libssl3", "externalRefs": [
                {"referenceType": "purl", "referenceLocator": purl}]}]})
        .to_string(),
    )
    .expect("write sbom");
    let vex = |cve: &str| {
        let path = home.path().join(format!("{cve}.json"));
        let doc = json!({"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{
            "vulnerability": {"name": cve}, "products": [{"@id": purl}],
            "status": "not_affected", "justification": "component_not_present"}]});
        fs::write(&path, doc.to_string()).expect("write vex");
        path.to_str().expect("path").to_string()
    };
    let (first, second) = (vex("CVE-2024-0011"), vex("CVE-2024-0012"));
    let (code, stdout, stderr) = scan(&home, &sbom, &["--vex", &first]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(stdout.contains("not covered: CVE-2024-0012"), "{stdout}");
    let (code, stdout, stderr) = scan(&home, &sbom, &["--vex", &first, "--vex", &second]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
}

#[test]
fn a_vex_statement_on_the_only_exploited_cve_of_an_advisory_clears_the_kev_gate() {
    let purl = "pkg:deb/debian/libssl3@3.0.11-1";
    let home = offline_home(&[]);
    let cache = Cache::open(home.path().join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({"vulnerabilities": [
            {"cveID": "CVE-2024-0011", "dueDate": "2024-02-01"}]}))
        .expect("save kev");
    let advisory = json!({"id": "DSA-1-1", "upstream": ["CVE-2024-0011", "CVE-2024-0012"]});
    cache
        .save_osv_vuln("DSA-1-1", &advisory)
        .expect("save detail");
    cache.save_osv(purl, &[advisory]).expect("save osv");
    drop(cache);
    let sbom = home.path().join("demo.cdx.json");
    let components = json!([{"type": "library", "name": "libssl3", "purl": purl}]);
    fs::write(
        &sbom,
        json!({"bomFormat": "CycloneDX", "components": components}).to_string(),
    )
    .expect("write sbom");
    for (cve, open, expected) in [
        ("CVE-2024-0011", "CVE-2024-0012", 0),
        ("CVE-2024-0012", "CVE-2024-0011", 1),
    ] {
        let vex = home.path().join(format!("{cve}.json"));
        let doc = json!({"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{
            "vulnerability": {"name": cve}, "products": [{"@id": purl}],
            "status": "not_affected"}]});
        fs::write(&vex, doc.to_string()).expect("write vex");
        for gate in ["kev", "kev-overdue"] {
            let vex = vex.to_str().expect("path");
            let args = ["--vex", vex, "--fail-on", gate, "--format", "json"];
            let (code, stdout, stderr) = scan(&home, &sbom, &args);
            assert_eq!(code, Some(expected), "{cve} {gate}: {stderr}");
            let parsed: Value = serde_json::from_str(&stdout).expect("JSON");
            assert_eq!(parsed["matches"][0]["cve_id"], open);
        }
    }
}

#[test]
fn a_described_package_is_checked_unless_it_has_dependencies() {
    let (root, dep) = ("pkg:npm/app@1.0.0", "pkg:npm/ms@2.0.1");
    let home = offline_home(&[dep]);
    let cache = Cache::open(home.path().join("cache.db")).expect("open cache");
    let malware = json!({"id": "MAL-2024-1"});
    cache
        .save_osv_vuln("MAL-2024-1", &malware)
        .expect("save detail");
    cache.save_osv(root, &[malware]).expect("save osv");
    drop(cache);
    let spdx = |relationships: Value| {
        let package = |id: &str, purl: &str| {
            json!({"SPDXID": id, "name": id, "externalRefs": [
                {"referenceType": "purl", "referenceLocator": purl}]})
        };
        json!({"spdxVersion": "SPDX-2.3", "documentDescribes": ["SPDXRef-app"],
            "packages": [package("SPDXRef-app", root), package("SPDXRef-ms", dep)],
            "relationships": relationships})
    };
    let cyclonedx = |dependencies: Value| {
        json!({"bomFormat": "CycloneDX", "dependencies": dependencies,
            "metadata": {"component": {"type": "application", "name": "app", "version": "1.0.0",
                "bom-ref": "app@1.0.0", "purl": root}},
            "components": [{"type": "library", "name": "ms", "bom-ref": "ms@2.0.1", "purl": dep}]})
    };
    let edge = |target: &str| {
        // As `npm sbom` writes a development dependency.
        json!([{"spdxElementId": target, "relatedSpdxElement": "SPDXRef-app",
            "relationshipType": "DEV_DEPENDENCY_OF"}])
    };
    let mut from_npm = spdx(json!([]));
    from_npm["creationInfo"] = json!({"creators": ["Tool: npm/cli-10.9.9"]});
    // Statements about the list of dependencies itself.
    let states = |target: &str| {
        spdx(
            json!([{"spdxElementId": "SPDXRef-app", "relatedSpdxElement": target,
            "relationshipType": "DEPENDS_ON"}]),
        )
    };
    let composition = |aggregate: &str| {
        let mut doc = cyclonedx(json!([]));
        doc["compositions"] = json!([{"aggregate": aggregate, "dependencies": ["app@1.0.0"]}]);
        doc
    };
    let file = home.path().join("sbom.json");
    for (doc, product) in [
        (spdx(edge("SPDXRef-ms")), true),
        (spdx(json!([])), false),
        // An edge to nothing in the document does not make it a product.
        (spdx(edge("NOASSERTION")), false),
        (
            cyclonedx(json!([{"ref": "app@1.0.0", "dependsOn": ["ms@2.0.1"]}])),
            true,
        ),
        (cyclonedx(json!([])), false),
        // An entry without dependencies says that the project has none.
        (
            cyclonedx(json!([{"ref": "app@1.0.0", "dependsOn": []}])),
            true,
        ),
        (from_npm, true),
        (states("NONE"), true),
        (states("NOASSERTION"), false),
        (composition("complete"), true),
        (composition("incomplete"), true),
        (composition("unknown"), false),
    ] {
        fs::write(&file, doc.to_string()).expect("write sbom");
        let (code, stdout, stderr) = scan(&home, &file, &["--format", "json"]);
        assert_eq!(code, Some(i32::from(!product)), "{doc}: {stderr}");
        let parsed: Value = serde_json::from_str(&stdout).expect("JSON");
        let components = parsed["sbom"]["components"].as_array().expect("components");
        assert_eq!(components.len(), if product { 1 } else { 2 }, "{doc}");
        assert_eq!(
            stderr.contains("describes pkg:npm/app@1.0.0 as the product"),
            product,
            "{stderr}"
        );
    }

    // The repository a GitHub export describes is no package that can be looked up.
    let mut doc = spdx(json!([]));
    doc["packages"][0]["externalRefs"][0]["referenceLocator"] = json!("pkg:github/o/r@main");
    fs::write(&file, doc.to_string()).expect("write sbom");
    let (code, _, stderr) = scan(&home, &file, &["--format", "json"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stderr.contains("as the product"), "{stderr}");
}

#[test]
fn a_finding_that_is_only_partly_scored_is_warned_about() {
    let purl = "pkg:deb/debian/libssl3@3.0.11-1";
    let home = offline_home(&[]);
    let cache = Cache::open(home.path().join("cache.db")).expect("open cache");
    let advisory = json!({"id": "DSA-1-1", "upstream": ["CVE-2024-0011", "CVE-2024-0012"]});
    cache
        .save_osv_vuln("DSA-1-1", &advisory)
        .expect("save detail");
    cache.save_osv(purl, &[advisory]).expect("save osv");
    let record = |score| ward_core::euvd::EuvdRecord {
        euvd_id: "EUVD-1".to_string(),
        exploited: false,
        exploited_since: None,
        epss: None,
        scores: ward_core::nvd::CvssScores {
            v3: score,
            ..Default::default()
        },
    };
    cache
        .save_euvd("CVE-2024-0011", Some(&record(Some(3.1))))
        .expect("save euvd");
    let sbom = home.path().join("demo.cdx.json");
    fs::write(
        &sbom,
        json!({"bomFormat": "CycloneDX", "components": [
            {"type": "library", "name": "libssl3", "version": "3.0.11-1", "purl": purl}]})
        .to_string(),
    )
    .expect("write sbom");
    for (score, expected) in [(None, 0), (Some(9.8), 1)] {
        cache
            .save_euvd("CVE-2024-0012", Some(&record(score)))
            .expect("save euvd");
        let args = ["--enrich", "euvd", "--fail-on", "critical"];
        let (code, stdout, stderr) = scan(&home, &sbom, &args);
        assert_eq!(code, Some(expected), "{stdout}{stderr}");
        assert_eq!(
            stderr.contains("1 finding(s) cover CVEs whose CVSS v3 or v4 score is missing"),
            score.is_none(),
            "{stderr}"
        );
    }
}

#[test]
fn a_registry_tarball_pinned_by_url_still_fails_the_scan() {
    let purl = "pkg:npm/lodash@4.17.4";
    let home = offline_home(&[]);
    Cache::open(home.path().join("cache.db"))
        .expect("open cache")
        .save_osv(
            purl,
            &[json!({
                "id": "GHSA-x",
                "aliases": ["CVE-2019-10744"],
                "database_specific": { "severity": "CRITICAL" }
            })],
        )
        .expect("seed osv");
    let dir = tempdir().expect("tempdir");
    fs::write(
        dir.path().join("yarn.lock"),
        "\"lodash@https://registry.npmjs.org/lodash/-/lodash-4.17.4.tgz\":\n  version \"4.17.4\"\n",
    )
    .expect("write");
    let (code, stdout, stderr) = scan(&home, dir.path(), &["--fail-on", "critical"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(!stdout.contains("could not be looked up"), "{stdout}");
}

#[test]
fn a_monorepo_names_only_requirements_files_that_no_project_read() {
    let home = offline_home(&["pkg:pypi/django@3.2.0", "pkg:pypi/flask@3.0.0"]);
    let dir = tempdir().expect("tempdir");
    for project in ["a", "b"] {
        let reqs = dir.path().join(project).join("requirements");
        fs::create_dir_all(&reqs).expect("mkdir");
        fs::write(reqs.join("base.txt"), "django==3.2.0\n").expect("write");
        fs::write(
            dir.path().join(project).join("requirements.txt"),
            "-r requirements/base.txt\nflask==3.0.0\n",
        )
        .expect("write");
    }
    fs::write(dir.path().join("b/requirements/dev.txt"), "x==1\n").expect("write");
    let (code, stdout, stderr) = scan(&home, dir.path(), &["--format", "json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let parsed: Value = serde_json::from_str(&stdout).expect("JSON");
    assert_eq!(parsed["summary"]["project_count"], 2);
    assert_eq!(
        parsed["warnings"],
        json!(["Dependencies not checked, lockfile format not supported: b/requirements/dev.txt."])
    );
}

/// Uncompressed tar with one header per file.
fn tar_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar = Vec::new();
    for (path, data) in files {
        let mut header = [0u8; 512];
        header[..path.len()].copy_from_slice(path.as_bytes());
        header[100..107].copy_from_slice(b"0000644");
        header[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
        header[148..156].fill(b' ');
        header[156] = b'0';
        header[257..265].copy_from_slice(b"ustar\x0000");
        let sum: u32 = header.iter().map(|b| u32::from(*b)).sum();
        header[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        tar.extend(header);
        tar.extend_from_slice(data);
        tar.resize(tar.len().next_multiple_of(512), 0);
    }
    tar.resize(tar.len() + 1024, 0);
    tar
}

#[test]
fn an_image_with_unread_rpm_packages_is_never_called_clean() {
    let home = offline_home(&["pkg:pypi/flask@3.0.0"]);
    let requirements: (&str, &[u8]) = ("app/requirements.txt", b"flask==3.0.0\n");
    let manifest: (&str, &[u8]) = ("var/lib/rpmmanifest/container-manifest-1", b"glibc-2.38\n");
    let read = tar_of(&[requirements]);
    fs::write(home.path().join("read.tar"), read).expect("write");
    let rpm = tar_of(&[requirements, manifest]);
    fs::write(home.path().join("rpm.tar"), rpm).expect("write");

    for (image, clean) in [("read.tar", true), ("rpm.tar", false)] {
        for args in [
            &["scan", image][..],
            &["report"],
            &["scan", image, "--format", "markdown"],
            &["report", "--format", "markdown"],
        ] {
            let out = ward_in(home.path(), args);
            let text = String::from_utf8_lossy(&out.stdout);
            assert_eq!(out.status.code(), Some(0), "{image} {args:?}: {text}");
            assert_eq!(
                text.contains("vulnerability matches found."),
                clean,
                "{text}"
            );
            assert_eq!(
                text.contains("the RPM packages of the image were not checked"),
                !clean,
                "{text}"
            );
        }
    }
}

#[test]
fn a_long_review_says_how_severe_the_rest_is() {
    let dir = tempdir().expect("tempdir");
    let findings: Vec<Value> = (0..30)
        .map(|n| {
            let severity = if n == 29 { "CRITICAL" } else { "MEDIUM" };
            json!({"purl": "pkg:npm/a@1.0.0", "osv_id": format!("OSV-{n}"), "severity": severity})
        })
        .collect();
    let scan = json!({"target": ".", "scanned_at": "2026-01-01T00:00:00Z", "matches": findings,
        "sbom": {"components": [{"name": "a", "version": "1.0.0", "purl": "pkg:npm/a@1.0.0"}]}});
    fs::write(dir.path().join("report.json"), scan.to_string()).expect("write");
    let out = ward_in(dir.path(), &["review", "report.json"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("OSV-29"), "{text}");
    assert!(text.contains("5 more not shown: 5 medium."), "{text}");
}

#[cfg(unix)]
#[test]
fn the_cache_example_keeps_the_answers_of_osv() {
    let dir = tempdir().expect("tempdir");
    let file = dir.path().join("ward-state/feeds.db");
    fs::create_dir(dir.path().join("ward-state")).expect("mkdir");
    let purl = "pkg:npm/a@1.0.0";
    Cache::open(&file)
        .expect("cache")
        .save_osv(purl, &[])
        .expect("osv");
    let script = example_step("ward-cache.yml", "Retain current public advisory data only");
    let out = Command::new("bash")
        .args(["-e", "-c", &script])
        .current_dir(dir.path())
        .output()
        .expect("run example");
    assert!(out.status.success(), "{out:?}");
    let cache = Cache::open(&file).expect("cache");
    assert!(cache.get_osv(purl).expect("osv").is_some());
}

#[test]
fn a_bundle_of_a_signed_sbom_is_intact_without_a_key_of_its_own() {
    let dir = tempdir().expect("tempdir");
    let cache = Cache::open(dir.path().join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({ "vulnerabilities": [{"cveID": "CVE-2020-0001"}] }))
        .expect("save kev");
    cache.save_osv("pkg:npm/a@1.0.0", &[]).expect("save osv");
    drop(cache);
    let sbom = json!({
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "app", "type": "application", "name": "app"}},
        "components": [{"type": "library", "name": "a", "version": "1.0.0", "purl": "pkg:npm/a@1.0.0"}]
    });
    let key = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH\n-----END PRIVATE KEY-----\n";
    let signed =
        ward_core::sbom::signature::sign_cyclonedx_payload(&sbom.to_string(), key).expect("sign");
    fs::write(dir.path().join("supplier.cdx.json"), signed).expect("write");
    fs::write(dir.path().join("key.pem"), key).expect("write");
    let commit = "0123456789abcdef0123456789abcdef01234567";
    fs::create_dir_all(dir.path().join(".git/refs/heads")).expect("mkdir");
    fs::write(dir.path().join(".git/HEAD"), "ref: refs/heads/x/main\n").expect("write");
    fs::create_dir_all(dir.path().join(".git/refs/heads/x")).expect("mkdir");
    fs::write(dir.path().join(".git/refs/heads/x/main"), commit).expect("write");
    let scan = |extra: &[&str]| {
        let mut args = vec!["scan", "supplier.cdx.json", "--bundle", "evidence"];
        args.extend(extra);
        let out = Command::new(ward_bin())
            .env("WARD_HOME", dir.path())
            .current_dir(dir.path())
            .env_remove("WARD_CHECKS_S3")
            .env_remove("WARD_CHECKS_DIR")
            // No `git` program.
            .env("PATH", dir.path())
            .args(&args)
            .output()
            .expect("run ward");
        assert!(
            dir.path().join("evidence/manifest.json").exists(),
            "{out:?}"
        );
        out
    };
    let verify = || ward_in(dir.path(), &["bundle", "verify", "evidence"]);

    scan(&[]);
    let intact = verify();
    assert_eq!(intact.status.code(), Some(0), "{intact:?}");
    let stdout = String::from_utf8_lossy(&intact.stdout);
    assert!(stdout.contains("Note: sbom.cdx.json: has the signature of the scanned SBOM"));
    assert!(stdout.contains("OK (unsigned)"));
    let kept = ward_in(dir.path(), &["sbom", "verify", "evidence/sbom.cdx.json"]);
    assert_eq!(kept.status.code(), Some(0), "{kept:?}");
    // Another version is another document, which the author did not sign.
    scan(&["--spec-version", "1.7"]);
    let retargeted = verify();
    assert_eq!(retargeted.status.code(), Some(0), "{retargeted:?}");

    scan(&["--sign-key", "key.pem"]);
    assert_eq!(verify().status.code(), Some(0));
    fs::remove_file(dir.path().join("evidence/manifest.json.sig")).expect("remove");
    assert_eq!(verify().status.code(), Some(1));

    let saved = scan(&["--save-check"]);
    let history = fs::read_dir(dir.path().join(".ward/checks/history"));
    let check = history
        .unwrap_or_else(|_| panic!("{saved:?}"))
        .next()
        .expect("check")
        .expect("entry");
    let check: Value =
        serde_json::from_slice(&fs::read(check.path()).expect("read")).expect("json");
    assert_eq!(check["ward_check"]["commit"], commit);
    assert_eq!(check["ward_check"]["ref"], "x/main");
}

#[test]
fn an_exploited_red_hat_package_of_an_sbom_file_fails_the_gate() {
    let glibc = "pkg:rpm/redhat/glibc@2.28-225.el8";
    let bash = "pkg:rpm/redhat/bash@4.4.20-4.el8";
    let full = |purl: &str| format!("{purl}?arch=x86_64&distro=rhel-8.8");
    let home = offline_home(&[glibc, bash, &full(glibc), &full(bash)]);
    let cache = Cache::open(home.path().join("cache.db")).expect("open cache");
    let kev = json!({ "vulnerabilities": [{ "cveID": "CVE-2023-4911" }] });
    cache.save_kev_catalog(&kev).expect("save kev");
    // OSV does not read the qualifiers, so the answer is that for the bare PURL.
    let advisory = json!({"id": "RHSA-2023:5455", "aliases": ["CVE-2023-4911"]});
    cache.save_osv(glibc, &[advisory]).expect("save osv");
    drop(cache);
    for (purl, code, expected) in [
        (glibc, 1, "EXPLOITED: KEV"),
        (bash, 0, "advisories for 1 RPM package(s) may be missing"),
    ] {
        let sbom = json!({
            "bomFormat": "CycloneDX", "specVersion": "1.6",
            "components": [{"type": "library", "name": "x", "version": "1", "purl": full(purl)}]
        });
        fs::write(home.path().join("rhel.cdx.json"), sbom.to_string()).expect("write");
        let out = ward_in(home.path(), &["scan", "rhel.cdx.json"]);
        let text = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(code), "{text}");
        assert!(text.contains(expected), "{text}");
        assert!(!text.contains("vulnerability matches found."), "{text}");
    }
}

#[test]
fn rpm_packages_without_osv_advisories_are_listed_and_never_called_clean() {
    let home = offline_home(&["pkg:rpm/rocky/bash@5.1.8-9.el9?arch=x86_64&distro=rocky-9.4"]);
    let line: &[u8] = b"bash\t5.1.8-9.el9\t1\t1\t(none)\t(none)\t1\tx86_64\t0\t(none)\n";
    let manifest = "var/lib/rpmmanifest/container-manifest-2";
    for (image, release, content, code) in [
        ("rocky.tar", "ID=rocky\nVERSION_ID=9.4\n", line, 0),
        ("fedora.tar", "ID=fedora\nVERSION_ID=41\n", line, 0),
        ("damaged.tar", "ID=rocky\nVERSION_ID=9.4\n", b"bash", 2),
    ] {
        let files = [("etc/os-release", release.as_bytes()), (manifest, content)];
        fs::write(home.path().join(image), tar_of(&files)).expect("write");
        for format in ["table", "markdown"] {
            let out = ward_in(home.path(), &["scan", image, "--format", format]);
            let text = String::from_utf8_lossy(&out.stdout);
            assert_eq!(out.status.code(), Some(code), "{image}: {text}");
            let clean = image == "rocky.tar";
            assert_eq!(
                text.contains("vulnerability matches found."),
                clean,
                "{text}"
            );
            let unchecked = image == "fedora.tar";
            assert_eq!(
                text.contains("1 RPM package(s) were not checked"),
                unchecked,
                "{text}"
            );
            assert_eq!(
                text.contains("no OSV advisories for RPM packages of fedora-41"),
                unchecked
            );
        }
    }

    // The same database in an unpacked root filesystem.
    let root = home.path().join("rootfs");
    for (name, content) in [
        ("etc/os-release", &b"ID=fedora\nVERSION_ID=41\n"[..]),
        (manifest, line),
    ] {
        let path = root.join(name);
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        fs::write(path, content).expect("write");
    }
    let out = ward_in(home.path(), &["scan", "rootfs", "--format", "json"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0));
    assert!(
        text.contains("pkg:rpm/fedora/bash@5.1.8-9.el9?arch=x86_64&distro=fedora-41"),
        "{text}"
    );
}

#[test]
fn sbom_diff_lists_changes_and_never_hides_unread_entries() {
    let dir = tempdir().expect("tempdir");
    let write = |name: &str, components: Value| {
        let sbom = json!({"bomFormat": "CycloneDX", "specVersion": "1.6",
            "metadata": {"component": {"type": "application", "name": "app", "version": name}},
            "components": components});
        fs::write(dir.path().join(name), sbom.to_string()).expect("write");
    };
    write(
        "1.json",
        json!([
            {"name": "a", "version": "1.0.0", "purl": "pkg:npm/a@1.0.0"},
            {"name": "b", "version": "1.0.0", "purl": "pkg:npm/b@1.0.0"},
        ]),
    );
    write(
        "2.json",
        json!([
            {"name": "a", "version": "1.1.0", "purl": "pkg:npm/a@1.1.0",
             "licenses": [{"license": {"id": "MIT"}}]},
            {"name": "evil|x\n::error::", "version": "1"},
        ]),
    );
    write("damaged.json", json!([{"version": "1"}]));
    fs::write(dir.path().join("other.json"), r#"{"target": "."}"#).expect("write");

    let diff = |args: &[&str]| {
        let out = ward_in(dir.path(), &[&["sbom", "diff"], args].concat());
        let text = |bytes: Vec<u8>| String::from_utf8(bytes).expect("utf-8");
        (out.status.code(), text(out.stdout), text(out.stderr))
    };
    let (code, table, _) = diff(&["1.json", "2.json"]);
    assert_eq!(code, Some(0));
    assert!(table.contains("1 added, 1 removed, 1 changed, 0 without a difference."));
    assert!(table.contains("license not stated -> MIT"), "{table}");
    assert!(
        !table.lines().any(|line| line.starts_with("::error")),
        "{table}"
    );
    let (_, markdown, _) = diff(&["1.json", "2.json", "--format", "markdown"]);
    assert!(
        markdown.contains(
            "| changed | `pkg:npm/a` | `1.0.0` | `1.1.0` | license not stated -> `MIT` |"
        )
    );
    assert!(markdown.contains("| added | `evil_x_::error::` |  | `1` |"));
    let (code, text, _) = diff(&["1.json", "2.json", "--format", "json"]);
    assert_eq!(code, Some(0));
    let value: Value = serde_json::from_str(&text).expect("json");
    assert_eq!(value["removed"][0]["package"], "pkg:npm/b");
    assert_eq!(value["changed"][0]["new_versions"], json!(["1.1.0"]));
    assert_eq!(
        (&value["product_changed"], &value["incomplete"]),
        (&json!(true), &json!(false))
    );
    let (code, text, stderr) = diff(&["damaged.json", "damaged.json"]);
    assert_eq!(code, Some(2));
    assert!(text.contains("Incomplete: 1 component(s) of the old and 1 of the new"));
    assert!(stderr.contains("SBOM comparison incomplete"));
    for file in ["other.json", "missing.json"] {
        let (code, text, stderr) = diff(&["1.json", file]);
        assert_eq!((code, text.as_str()), (Some(2), ""));
        assert!(stderr.contains(file), "{stderr}");
    }
}

/// The commands of a step in an example workflow.
#[cfg(unix)]
fn example_step(file: &str, step: &str) -> String {
    let path = format!("{}/../../examples/{file}", env!("CARGO_MANIFEST_DIR"));
    let text = fs::read_to_string(path).expect("example");
    let (_, rest) = text.split_once(&format!("- name: {step}\n")).expect("step");
    let (_, rest) = rest.split_once("        run: |\n").expect("commands");
    rest.lines()
        .map_while(|line| line.strip_prefix("          "))
        .map(|line| format!("{line}\n"))
        .collect()
}

#[cfg(unix)]
#[test]
fn the_release_watch_example_reports_newly_exploited_findings_until_they_are_assessed() {
    let dir = tempdir().expect("tempdir");
    let releases = dir.path().join("releases");
    fs::create_dir(&releases).expect("mkdir");
    let cache = Cache::open(dir.path().join("cache.db")).expect("cache");
    let kev = |cve: &str| {
        cache
            .save_kev_catalog(
                &json!({"vulnerabilities": [{"cveID": cve, "dateAdded": "2026-01-02"}]}),
            )
            .expect("kev");
    };
    let purl = |name: &str| format!("pkg:npm/{name}@1.0.0");
    cache
        .save_osv(
            &purl("a"),
            &[json!({"id": "OSV-1", "aliases": ["CVE-2024-0001"]})],
        )
        .expect("osv");
    cache.save_osv(&purl("b"), &[]).expect("osv");
    cache.save_euvd("CVE-2024-0001", None).expect("euvd");
    let script = example_step("ward-watch.yml", "Check every release");
    let bin = std::path::Path::new(ward_bin()).parent().expect("bin");
    let path = std::env::join_paths(std::iter::once(bin.to_path_buf()).chain(
        std::env::split_paths(&std::env::var_os("PATH").expect("PATH")),
    ))
    .expect("path");
    let watch_with = |env: &[(&str, &str)]| {
        let summary = dir.path().join("summary.md");
        let _ = fs::remove_file(&summary);
        let out = Command::new("bash")
            .args(["-e", "-c", &script])
            .current_dir(dir.path())
            .env("PATH", &path)
            .env("WARD_HOME", dir.path())
            .env("GITHUB_STEP_SUMMARY", &summary)
            .envs(env.iter().copied())
            .output()
            .expect("run example");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
            fs::read_to_string(&summary).unwrap_or_default(),
        )
    };
    let watch = || watch_with(&[]);
    let (code, stderr, _) = watch();
    assert_eq!(code, Some(2), "{stderr}");

    kev("CVE-2020-0001");
    for (release, component) in [("app 1", "a"), ("app-2", "b")] {
        let sbom = json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
            {"name": component, "version": "1.0.0", "purl": purl(component)}]});
        let sbom_name = format!("releases/{release}.cdx.json");
        fs::write(dir.path().join(&sbom_name), sbom.to_string()).expect("sbom");
        let output = format!("json=releases/{release}.baseline.json");
        let out = ward_in(
            dir.path(),
            &["scan", &sbom_name, "--fail-on", "none", "--output", &output],
        );
        assert!(out.status.success());
    }
    let (code, stderr, summary) = watch();
    assert_eq!(code, Some(0), "{stderr}");
    assert!(summary.contains("# app 1\n") && summary.contains("# app-2\n"));

    kev("CVE-2024-0001");
    // Reported again until somebody has assessed it.
    for _ in 0..2 {
        let (code, stderr, summary) = watch();
        assert_eq!(code, Some(1), "{stderr}");
        assert!(stderr.contains("Newly exploited: app 1\n"), "{stderr}");
        assert!(summary.contains("### Newly exploited since the baseline"));
    }
    let baseline = releases.join("app 1.baseline.json");
    fs::copy(dir.path().join("watch/app 1.json"), &baseline).expect("assess");
    assert_eq!(watch().0, Some(0));

    // Without a KEV catalog, no release is newly exploited, and none is clean.
    let blind = dir.path().join("blind.db");
    let blind = blind.to_str().expect("path");
    {
        let cache = Cache::open(blind).expect("cache");
        cache.save_osv(&purl("a"), &[]).expect("osv");
        cache.save_osv(&purl("b"), &[]).expect("osv");
    }
    let (proxy, _) = refusing_proxy();
    let offline = [
        ("WARD_CACHE", blind),
        ("HTTPS_PROXY", &proxy),
        ("NO_PROXY", ""),
        ("no_proxy", ""),
    ];
    let (code, stderr, _) = watch_with(&offline);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(
        stderr.contains("Not checked completely: app 1 app-2\n"),
        "{stderr}"
    );
    assert!(!stderr.contains("Newly exploited:"), "{stderr}");

    // Nor is one with components that were not looked up, until somebody has accepted exactly that.
    let sbom = releases.join("app-2.cdx.json");
    let accepted = releases.join("app-2.accepted");
    let own = json!({"name": "own", "version": "1"});
    let known = json!({"name": "b", "version": "1.0.0", "purl": purl("b")});
    for (components, coverage) in [
        (json!([known, own]), "components=2 skipped=1 unread=0"),
        (
            json!([known, {"version": "1"}, 5]),
            "components=1 skipped=0 unread=2",
        ),
    ] {
        let text = json!({"bomFormat": "CycloneDX", "specVersion": "1.6",
            "components": components});
        fs::write(&sbom, text.to_string()).expect("sbom");
        let (code, stderr, summary) = watch();
        assert_eq!(code, Some(2), "{coverage}: {stderr}");
        assert!(stderr.contains("Not checked completely: app-2\n"));
        assert!(summary.contains(coverage), "{summary}");
        fs::write(&accepted, format!("{coverage}\n")).expect("accept");
        assert_eq!(watch().0, Some(0), "{coverage}");
    }
    // Nobody can accept that nothing at all was looked up.
    for (components, coverage) in [
        (json!([own]), "components=1 skipped=1 unread=0"),
        (json!([]), "components=0 skipped=0 unread=0"),
    ] {
        let text = json!({"bomFormat": "CycloneDX", "specVersion": "1.6",
            "components": components});
        fs::write(&sbom, text.to_string()).expect("sbom");
        fs::write(&accepted, format!("{coverage}\n")).expect("accept");
        let (code, _, summary) = watch();
        assert_eq!(code, Some(2), "{coverage}");
        let note = format!("app-2: no component could be looked up ({coverage}).");
        assert!(summary.contains(&note), "{summary}");
    }
    let text = json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [known]});
    fs::write(&sbom, text.to_string()).expect("sbom");

    // A release that cannot be compared is no clean result.
    fs::remove_file(&baseline).expect("remove");
    let (code, stderr, _) = watch();
    assert_eq!(code, Some(2), "{stderr}");
    assert!(
        stderr.contains("Not checked completely: app 1\n"),
        "{stderr}"
    );
}

#[test]
fn files_shared_by_workspace_projects_are_read_as_in_a_plain_scan() {
    let home = offline_home(&["pkg:nuget/Good@1.0.0", "pkg:pypi/flask@1.0"]);
    let advisory = json!({"id": "GHSA-1", "aliases": ["CVE-2024-1"],
        "database_specific": {"severity": "CRITICAL"}});
    let cache = Cache::open(home.path().join("cache.db")).expect("open cache");
    for purl in ["pkg:nuget/Evil@1.0.0", "pkg:pypi/django@1.0"] {
        cache
            .save_osv(purl, std::slice::from_ref(&advisory))
            .expect("seed osv");
    }
    drop(cache);
    let write = |dir: &std::path::Path, files: &[(&str, &str)]| {
        for (path, content) in files {
            let path = dir.join(path);
            fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            fs::write(path, content).expect("write");
        }
    };
    let project = r#"<Project Sdk="Microsoft.NET.Sdk"><Import Project="..\..\build\common.props"/>
        <ItemGroup><PackageReference Include="Good" Version="1.0.0"/></ItemGroup></Project>"#;
    let uses_property = project.replace(
        "</ItemGroup>",
        r#"<PackageReference Include="Evil" Version="$(EvilV)"/></ItemGroup>"#,
    );
    let names_package = r#"<Project><ItemGroup><PackageReference Include="Evil" Version="1.0.0"/>
        </ItemGroup></Project>"#;
    let sets_property = "<Project><PropertyGroup><EvilV>1.0.0</EvilV></PropertyGroup></Project>";
    let unread = "not read: build/common.props";
    // Files, exit code, and what the output says.
    type Case<'a> = (&'a [(&'a str, &'a str)], i32, &'a str);
    let cases: [Case; 5] = [
        (
            &[
                ("build/common.props", names_package),
                ("src/App/App.csproj", project),
                ("src/Lib/Lib.csproj", project),
            ],
            1,
            "Evil",
        ),
        (
            &[
                ("build/common.props", sets_property),
                ("src/App/App.csproj", &uses_property),
                ("src/Lib/Lib.csproj", &uses_property),
            ],
            1,
            "Evil",
        ),
        (
            &[
                ("build/common.props", "<Project><ItemGroup>"),
                ("src/App/App.csproj", project),
                ("src/Lib/Lib.csproj", project),
            ],
            2,
            unread,
        ),
        (
            &[
                ("src/App/App.csproj", project),
                ("src/Lib/Lib.csproj", project),
            ],
            0,
            "Direct packages may be missing",
        ),
        (
            &[
                ("shared/base.in", "django==1.0\n"),
                ("a/requirements.txt", "-r ../shared/base.in\n"),
                ("b/requirements.txt", "flask==1.0\n"),
            ],
            1,
            "django",
        ),
    ];
    for (files, expected, text) in cases {
        let dir = tempdir().expect("tempdir");
        write(dir.path(), files);
        // Several projects make a workspace scan by default.
        for mode in [&[][..], &["--no-workspace"]] {
            let args = [&["--fail-on", "critical"], mode].concat();
            let (code, stdout, stderr) = scan(&home, dir.path(), &args);
            assert_eq!(code, Some(expected), "{mode:?}: {stdout}{stderr}");
            assert!(stdout.contains(text), "{mode:?}: {stdout}");
            if expected == 2 {
                assert_eq!(stdout.matches("not read:").count(), 1, "{stdout}");
                assert!(stderr.contains("1 input(s) could not be read"), "{stderr}");
            }
        }
    }
}

/// An empty ZIP archive: a Java archive that states no coordinates.
fn unnamed_archive() -> Vec<u8> {
    [b"PK\x05\x06".as_slice(), &[0; 18]].concat()
}

fn write_tree(root: &std::path::Path, files: &[(&str, &[u8])]) {
    for (path, content) in files {
        let path = root.join(path);
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        fs::write(path, content).expect("write");
    }
}

#[test]
fn a_scan_that_looked_up_nothing_is_never_called_clean() {
    let home = offline_home(&["pkg:pypi/flask@3.0.0"]);
    let archive = &unnamed_archive()[..];
    let gradle: [(&str, &[u8]); 2] = [
        ("app/build.gradle", b"plugins { id 'java' }\n"),
        ("app/gradle/wrapper/gradle-wrapper.jar", archive),
    ];
    let library = [("lib.jar", archive)];
    let workspace = [("a/lib.jar", archive), ("b/lib.jar", archive)];
    for (files, no_files) in [
        (&gradle[..], true),
        (&library[..], false),
        (&workspace[..], false),
    ] {
        let dir = tempdir().expect("tempdir");
        write_tree(dir.path(), files);
        for format in ["table", "markdown"] {
            let (code, stdout, stderr) = scan(&home, dir.path(), &["--format", format]);
            let all = format!("{stdout}{stderr}");
            assert_eq!(code, Some(0), "{all}");
            assert!(!all.contains("Clean"), "{all}");
            assert!(all.contains("Nothing was checked"), "{all}");
            assert!(all.contains("no components were checked"), "{all}");
            assert!(all.contains("could not be looked up"), "{all}");
            let warned = all.contains("No supported dependency files were found");
            assert_eq!(warned, no_files, "{all}");
        }
    }
    // One package that was looked up is enough.
    let dir = tempdir().expect("tempdir");
    write_tree(dir.path(), &gradle);
    write_tree(dir.path(), &[("app/requirements.txt", b"flask==3.0.0\n")]);
    let (_, stdout, _) = scan(&home, dir.path(), &[]);
    assert!(stdout.contains("Clean"), "{stdout}");
}

#[test]
fn archives_of_a_test_folder_that_is_a_project_are_left_out_too() {
    let home = offline_home(&["pkg:pypi/flask@3.0.0", "pkg:pypi/pytest@8.0.0"]);
    let dir = tempdir().expect("tempdir");
    write_tree(
        dir.path(),
        &[
            (
                "package-lock.json",
                br#"{"lockfileVersion":3,"packages":{}}"#,
            ),
            ("svc/requirements.txt", b"flask==3.0.0\n"),
            ("tests/requirements.txt", b"pytest==8.0.0\n"),
            ("tests/broken.jar", b"broken on purpose"),
            ("tests/data/x.jar", b"broken on purpose"),
        ],
    );
    let warning = "test data not read: tests/broken.jar, tests/data/x.jar.";
    for extra in [&[][..], &["--no-workspace"]] {
        let (code, stdout, stderr) = scan(&home, dir.path(), extra);
        assert_eq!(code, Some(0), "{extra:?}: {stdout}{stderr}");
        assert!(stdout.contains(warning), "{extra:?}: {stdout}");
    }
    // Asked for by name, the folder is read.
    for (target, extra) in [
        (dir.path().join("tests"), &[][..]),
        (dir.path().to_path_buf(), &["--project", "tests"]),
    ] {
        let (code, stdout, _) = scan(&home, &target, extra);
        assert_eq!(code, Some(2), "{stdout}");
        assert!(stdout.contains("not read: broken.jar"), "{stdout}");
    }
}

#[test]
fn a_reader_that_leaves_changes_neither_the_result_nor_the_exit_code() {
    let dir = tempdir().expect("tempdir");
    vulnerable_workspace(dir.path());
    let first = ["scan", "mono", "--format", "json", "--output", "scan.json"];
    assert_eq!(ward_in(dir.path(), &first).status.code(), Some(1));
    let gate = [&["scan", "mono"][..], &["--fail-on", "none"]].concat();
    let cases: [(&[&str], i32); 10] = [
        (&["report"], 0),
        (&["scan", "mono"], 1),
        (&["scan", "mono/a"], 1),
        (&["scan", "mono", "--format", "json"], 1),
        (&["scan", "mono", "--format", "markdown", "--save-check"], 1),
        (&gate, 0),
        (&["report", "--format", "json"], 0),
        (&["review", "scan.json", "--github-output", "out.txt"], 0),
        (&["review", "scan.json", "--json"], 0),
        (&["history"], 0),
    ];
    for (args, code) in cases {
        for stderr_too in [false, true] {
            // Closed before the start, so that every write fails.
            let closed = || {
                let (reader, writer) = std::io::pipe().expect("pipe");
                drop(reader);
                writer
            };
            let mut command = Command::new(ward_bin());
            command
                .current_dir(dir.path())
                .env("WARD_HOME", dir.path())
                .env_remove("WARD_CHECKS_S3")
                .env_remove("WARD_CHECKS_DIR")
                .env_remove("WARD_CHECK_BASELINE")
                .args(args)
                .stdout(closed());
            if stderr_too {
                command.stderr(closed());
            }
            let out = command.output().expect("run ward");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(code), "{args:?}: {stderr}");
            assert!(!stderr.contains("panicked"), "{args:?}: {stderr}");
            assert!(!stderr.contains("roken pipe"), "{args:?}: {stderr}");
        }
    }
    let outputs = fs::read_to_string(dir.path().join("out.txt")).expect("outputs");
    assert!(outputs.contains("exploited=1"), "{outputs}");
}

#[test]
fn deprecated_packages_are_shown_without_failing_the_scan() {
    let dir = tempdir().expect("tempdir");
    let cache = Cache::open(dir.path().join("cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({"vulnerabilities": [{"cveID": "CVE-2020-0001"}]}))
        .expect("save kev");
    for purl in [
        "pkg:npm/request@2.88.2",
        "pkg:npm/ok@1.0.0",
        "pkg:composer/x/old@1.0",
    ] {
        cache.save_osv(purl, &[]).expect("save osv");
    }
    drop(cache);
    let npm = json!({"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"request": "^2", "ok": "1"}},
        "node_modules/request": {"version": "2.88.2", "deprecated": "see |issue|\n::error::x"},
        "node_modules/ok": {"version": "1.0.0"},
    }});
    let composer = json!({"packages": [{"name": "x/old", "version": "1.0", "abandoned": "x/new"}]});
    for (path, content) in [
        ("mono/js/package-lock.json", npm),
        ("mono/php/composer.lock", composer),
    ] {
        let path = dir.path().join(path);
        fs::create_dir_all(path.parent().expect("dir")).expect("mkdir");
        fs::write(path, content.to_string()).expect("write");
    }
    let scan = |target: &str, args: &[&str]| {
        let out = ward_in(dir.path(), &[&["scan", target][..], args].concat());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{stderr}");
        String::from_utf8(out.stdout).expect("utf8")
    };

    let table = scan("mono", &[]);
    assert!(table.contains("Deprecated packages (2)"), "{table}");
    assert!(
        table.contains("[js] request 2.88.2  deprecated: see |issue| ::error::x"),
        "{table}"
    );
    assert!(
        table.contains("[php] x/old 1.0  abandoned: suggested replacement: x/new"),
        "{table}"
    );
    assert!(table.contains("Clean workspace"), "{table}");
    assert!(scan("mono/js", &[]).contains("Deprecated packages (1)"));

    let markdown = scan("mono", &["--format", "markdown"]);
    assert!(
        markdown.contains("| `js` | `request` | `2.88.2` | `deprecated: see _issue_ ::error::x` |"),
        "{markdown}"
    );
    let markdown = scan("mono/php", &["--format", "markdown"]);
    assert!(
        markdown.contains("| `x/old` | `1.0` | `abandoned: suggested replacement: x/new` |"),
        "{markdown}"
    );

    let result: Value =
        serde_json::from_str(&scan("mono/js", &["--format", "json"])).expect("json");
    let components = result["sbom"]["components"].as_array().expect("list");
    let marked: Vec<_> = components
        .iter()
        .filter(|c| c["properties"]["ward:lifecycle:status"] == "deprecated")
        .collect();
    assert_eq!(marked.len(), 1);
    assert_eq!(marked[0]["name"], "request");

    // The statement survives a conversion.
    let sbom = scan("mono", &["--format", "cyclonedx"]);
    fs::write(dir.path().join("mono.cdx.json"), &sbom).expect("write");
    let sbom: Value = serde_json::from_str(&sbom).expect("json");
    let list = sbom["components"].as_array().expect("components");
    let old = list
        .iter()
        .find(|c| c["name"] == "x/old" || c["name"] == "old");
    let properties = old.expect("package")["properties"].to_string();
    assert!(properties.contains("ward:lifecycle:status"), "{properties}");
    assert!(properties.contains("suggested replacement: x/new"));
    assert!(scan("mono.cdx.json", &[]).contains("Deprecated packages (2)"));
}

fn ward_behind(dir: &std::path::Path, proxy: &str, args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(ward_bin())
        .current_dir(dir)
        .env("WARD_HOME", dir.join("home"))
        .env("WARD_CHECKS_DIR", dir.join("checks"))
        .env_remove("WARD_CHECKS_S3")
        .env("HTTPS_PROXY", proxy)
        .env("ALL_PROXY", proxy)
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .args(args)
        .output()
        .expect("run ward");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn lodash(version: &str) -> String {
    json!({"lockfileVersion": 3, "packages": {"node_modules/lodash": {"version": version}}})
        .to_string()
}

fn read_json(path: &std::path::Path) -> Value {
    serde_json::from_slice(&fs::read(path).expect("read")).expect("JSON")
}

#[test]
fn an_inventory_needs_no_network_and_never_passes_for_a_clean_scan() {
    let dir = tempdir().expect("tempdir");
    write_tree(
        dir.path(),
        &[
            ("mono/a/package-lock.json", lodash("4.17.20").as_bytes()),
            ("mono/b/package-lock.json", lodash("4.17.21").as_bytes()),
            ("mono/ward.openvex.json", b"not applied, so not read"),
        ],
    );
    let (proxy, hosts) = refusing_proxy();
    let ward = |args: &[&str]| ward_behind(dir.path(), &proxy, args);
    for (target, name) in [("mono", "mono"), ("mono/a", "single")] {
        let output = |kind: &str| format!("{kind}={name}.{kind}.json");
        let (code, table, stderr) = ward(&[
            "scan",
            target,
            "--sbom-only",
            "--format",
            "table",
            "-o",
            &output("cyclonedx"),
            "-o",
            &output("spdx"),
            "-o",
            &output("spdx3"),
            "-o",
            &output("json"),
        ]);
        assert_eq!(code, Some(0), "{stderr}");
        assert!(table.contains("Inventory only"), "{table}");
        assert!(table.contains("not looked up"), "{table}");
        let file = |kind: &str| read_json(&dir.path().join(format!("{name}.{kind}.json")));
        let property = &file("cyclonedx")["metadata"]["properties"];
        let stated = property.as_array().expect("properties").iter();
        assert_eq!(
            stated
                .filter(|p| p["name"] == "ward:vulnerability-lookup")
                .count(),
            1
        );
        let spdx = file("spdx");
        let comment = spdx["creationInfo"]["comment"].as_str().expect("comment");
        assert!(comment.contains("Inventory only"), "{comment}");
        let spdx3 = file("spdx3");
        let graph = spdx3["@graph"].as_array().expect("graph");
        let document = graph.iter().find(|e| e["type"] == "SpdxDocument");
        assert_eq!(document.expect("document")["comment"], json!(comment));

        // Readers of the saved result.
        let result = format!("{name}.json.json");
        let (_, review, _) = ward(&["review", &result, "--github-output", "out"]);
        assert!(review.contains("Inventory only"), "{review}");
        assert!(!review.contains(" findings"), "{review}");
        let outputs = fs::read_to_string(dir.path().join("out")).expect("read");
        assert!(outputs.contains("findings=\nexploited=\n"), "{outputs}");
        assert!(outputs.contains("looked-up=false"), "{outputs}");
        let (_, review, _) = ward(&["review", &result, "--json"]);
        let review: Value = serde_json::from_str(&review).expect("JSON");
        assert_eq!(review["not_looked_up"], json!(true));
        assert!(review["findings"].is_null() && review["exploited"].is_null());
        let (code, _, stderr) = ward(&["set-baseline", &result]);
        assert_eq!(code, Some(2), "{stderr}");
        let (_, report, _) = ward(&["report"]);
        assert!(report.contains("Inventory only"), "{report}");
        for format in ["vex", "openvex", "csaf-vex", "sarif", "markdown"] {
            let (code, stdout, stderr) = ward(&["report", "--format", format]);
            assert_eq!((code, stdout.as_str()), (Some(2), ""), "{format}: {stderr}");
        }
        for text in [&table, &report] {
            assert!(!text.contains("Clean"), "{text}");
            assert!(!text.contains("0 matches"), "{text}");
        }
    }
    assert!(hosts.lock().expect("lock").is_empty());

    for refused in [
        &["--format", "vex"][..],
        &["--format", "markdown"],
        &["-o", "x.sarif"],
        &["--bundle", "bundle"],
        &["--fail-on", "kev"],
        &["--fail-on-ignore-dev"],
        &["--license-deny", "MIT"],
        &["--enrich", "licenses"],
        &["--save-check"],
        &["--vex", "mono/ward.openvex.json"],
    ] {
        let (code, _, stderr) = ward(&[&["scan", "mono", "--sbom-only"], refused].concat());
        assert_eq!(code, Some(2), "{refused:?}: {stderr}");
        assert!(stderr.contains("--sbom-only"), "{refused:?}: {stderr}");
    }
    assert!(!dir.path().join("x.sarif").exists() && !dir.path().join("bundle").exists());
}

#[test]
fn findings_that_an_inventory_did_not_look_for_do_not_count_as_gone() {
    let dir = tempdir().expect("tempdir");
    vulnerable_workspace(dir.path());
    let run = |args: &[&str]| ward_in(dir.path(), args);
    run(&["scan", "mono", "-o", "full.json", "--fail-on", "none"]);
    run(&["scan", "mono", "-o", "only.json", "--sbom-only"]);
    let review = |current: &str, baseline: &str| {
        let out = run(&["review", current, "--baseline", baseline, "--json"]);
        serde_json::from_slice::<Value>(&out.stdout).expect("JSON")
    };
    let after = review("only.json", "full.json");
    assert_eq!(after["removed"], json!([]));
    assert_eq!(after["findings"], Value::Null);
    let outputs = |current: &str, baseline: &str| {
        let _ = fs::remove_file(dir.path().join("out"));
        let args = ["review", current, "--baseline", baseline];
        let out = run(&[&args[..], &["--github-output", "out"]].concat());
        let markdown = String::from_utf8_lossy(&out.stdout).into_owned();
        let written = fs::read_to_string(dir.path().join("out")).expect("outputs");
        (markdown, written)
    };
    let (_, written) = outputs("only.json", "full.json");
    assert!(
        written.contains("newly-exploited=\nnew-findings=\nremoved-findings=\n"),
        "{written}"
    );
    // Nobody knows what the baseline had.
    let (markdown, written) = outputs("full.json", "only.json");
    assert!(
        written.contains("newly-exploited=1\nnew-findings=1\nremoved-findings=\n"),
        "{written}"
    );
    assert!(
        markdown.contains("no longer observed: not known"),
        "{markdown}"
    );
    let before = review("full.json", "only.json");
    assert_eq!(before["baseline_not_looked_up"], json!(true));
    assert_eq!(before["findings"], json!(1));
    assert_eq!(before["changes"].as_array().map(Vec::len), Some(1));
}

#[test]
fn a_scan_without_a_kev_catalog_writes_its_files_and_still_fails() {
    let dir = tempdir().expect("tempdir");
    write_tree(
        dir.path(),
        &[
            ("mono/a/package-lock.json", lodash("4.17.20").as_bytes()),
            ("mono/b/package-lock.json", lodash("4.17.21").as_bytes()),
        ],
    );
    let (proxy, hosts) = refusing_proxy();
    let (code, table, stderr) = ward_behind(
        dir.path(),
        &proxy,
        &[
            "scan",
            "mono",
            "--allow-partial",
            "--fail-on",
            "none",
            "--format",
            "table",
            "-o",
            "cyclonedx=sbom.json",
            "-o",
            "json=result.json",
            "-o",
            "report.md",
            "--save-check",
        ],
    );
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("catalog could not be loaded"), "{stderr}");
    assert!(!dir.path().join("checks").exists());
    let sbom = read_json(&dir.path().join("sbom.json"));
    assert_eq!(sbom["components"].as_array().map(Vec::len), Some(2));
    let report = fs::read_to_string(dir.path().join("report.md")).expect("read");
    for text in [&table, &report] {
        assert!(text.contains("unknown, no KEV catalog"), "{text}");
        assert!(text.contains("there was no CISA KEV catalog"), "{text}");
    }
    let asked = hosts.lock().expect("lock").clone();
    let kev = asked.iter().filter(|host| !host.contains("osv.dev"));
    assert_eq!(kev.count(), 2, "{asked:?}");
    let (_, review, _) = ward_behind(dir.path(), &proxy, &["review", "result.json"]);
    assert!(review.contains("findings not known"), "{review}");
    assert!(
        review.contains("**No component could be verified**"),
        "{review}"
    );
}

/// The structured answers of `ward mcp` to calls of tools.
fn mcp_calls(dir: &std::path::Path, args: &[&str], calls: &[Value]) -> Vec<Value> {
    use std::{io::Write, process::Stdio};
    let mut child = Command::new(ward_bin())
        .current_dir(dir)
        .env("WARD_HOME", dir)
        .arg("mcp")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("run ward mcp");
    let mut input = child.stdin.take().expect("stdin");
    for (id, params) in calls.iter().enumerate() {
        let request = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params});
        writeln!(input, "{request}").expect("write");
    }
    drop(input);
    let output = child.wait_with_output().expect("mcp");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| {
            let mut reply: Value = serde_json::from_str(line).expect("JSON");
            reply["result"]["structuredContent"].take()
        })
        .collect()
}

#[test]
fn without_a_kev_catalog_no_reader_says_that_nothing_is_exploited() {
    let dir = tempdir().expect("tempdir");
    let home = dir.path().join("home");
    for name in ["tool", "lib", "other"] {
        fs::create_dir_all(&home).expect("mkdir");
        let advisories: &[Value] = match name {
            "tool" => &[json!({"id": "OSV-1", "aliases": ["CVE-2024-0001"]})],
            _ => &[],
        };
        let cache = Cache::open(home.join("cache.db")).expect("cache");
        cache
            .save_osv(&format!("pkg:npm/{name}@1.0.0"), advisories)
            .expect("save osv");
    }
    let detail = json!({"id": "OSV-1", "aliases": ["CVE-2024-0001"]});
    seed(&home, "pkg:npm/tool@1.0.0", &detail);
    npm_project(&dir.path().join("mono/a"), "tool", "lib");
    npm_project(&dir.path().join("mono/b"), "other", "lib");
    let (proxy, _) = refusing_proxy();
    let ward = |args: &[&str]| ward_behind(dir.path(), &proxy, args);
    let (code, _, stderr) = ward(&[
        "scan",
        "mono",
        "--fail-on-ignore-dev",
        "-o",
        "json=blind.json",
        "-o",
        "blind.md",
    ]);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(
        stderr.contains("leaves out 1 finding(s)") && stderr.contains("it is not known how many"),
        "{stderr}"
    );
    let blind = read_json(&dir.path().join("blind.json"));
    assert_eq!(blind["summary"]["total_matches"], json!(1));
    assert_eq!(blind["summary"]["total_kev_hits"], Value::Null);
    let markdown = fs::read_to_string(dir.path().join("blind.md")).expect("read");
    for project in ["| `a` | `a` | npm | 2 | 1 |", "| `b` | `b` | npm | 2 | 0 |"] {
        assert!(
            markdown.contains(&format!("{project} unknown, no KEV catalog |")),
            "{markdown}"
        );
    }

    let cache = Cache::open(home.join("cache.db")).expect("cache");
    cache
        .save_kev_catalog(
            &json!({"vulnerabilities": [{"cveID": "CVE-2024-0001", "dateAdded": "2026-01-02"}]}),
        )
        .expect("kev");
    drop(cache);
    let (code, _, stderr) = ward(&["scan", "mono", "-o", "json=full.json"]);
    assert_eq!(code, Some(1), "{stderr}");

    let review = |current: &str, baseline: &str| {
        let _ = fs::remove_file(dir.path().join("out"));
        let args = [
            "review",
            current,
            "--baseline",
            baseline,
            "--github-output",
            "out",
        ];
        let (code, markdown, stderr) = ward(&args);
        assert_eq!(code, Some(0), "{stderr}");
        let outputs = fs::read_to_string(dir.path().join("out")).expect("outputs");
        (markdown, outputs)
    };
    let (markdown, outputs) = review("blind.json", "blind.json");
    assert!(outputs.contains("\nexploited=\n"), "{outputs}");
    assert!(
        outputs.contains("\nnewly-exploited=\nnew-findings=0\nremoved-findings=0\n"),
        "{outputs}"
    );
    assert!(markdown.contains("newly exploited: not known · 0 new findings"));

    // What the baseline did not know is not presented as news.
    let (markdown, outputs) = review("full.json", "blind.json");
    assert!(outputs.contains("\nnewly-exploited=1\n"), "{outputs}");
    assert!(
        markdown.contains("may have been exploited before"),
        "{markdown}"
    );
    let (markdown, _) = review("blind.json", "full.json");
    assert!(
        !markdown.contains("may have been exploited before"),
        "{markdown}"
    );
    let (code, _, stderr) = ward(&["set-baseline", "blind.json"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stderr.contains("had no CISA KEV catalog"), "{stderr}");

    let find = |arguments: Value| json!({"name": "ward_findings", "arguments": arguments});
    let calls = [
        json!({"name": "ward_summary"}),
        find(json!({"view": "newly_exploited"})),
        find(json!({"view": "current", "exploited_only": true})),
        find(json!({"view": "current"})),
        find(json!({"view": "removed"})),
    ];
    let blind = mcp_calls(
        dir.path(),
        &["blind.json", "--baseline", "blind.json"],
        &calls,
    );
    assert_eq!(blind[0]["newly_exploited"], Value::Null);
    assert_eq!(blind[0]["exploited"], Value::Null);
    assert_eq!(blind[0]["changes"], json!(0));
    let totals: Vec<&Value> = blind[1..].iter().map(|answer| &answer["total"]).collect();
    assert_eq!(totals, [&Value::Null, &Value::Null, &json!(1), &json!(0)]);
    assert!(
        blind[1..]
            .iter()
            .all(|a| a["kev_unavailable"] == json!(true))
    );
    let full = mcp_calls(
        dir.path(),
        &["full.json", "--baseline", "blind.json"],
        &calls,
    );
    assert_eq!(full[0]["newly_exploited"], json!(1));
    assert_eq!(full[1]["baseline_kev_unavailable"], json!(true));

    // An inventory has no count of findings at all.
    let (code, _, stderr) = ward(&["scan", "mono", "--sbom-only", "-o", "json=only.json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let only = read_json(&dir.path().join("only.json"));
    for count in ["total_matches", "total_kev_hits"] {
        assert_eq!(only["summary"][count], Value::Null, "{count}");
    }
    let only = mcp_calls(
        dir.path(),
        &["only.json", "--baseline", "full.json"],
        &calls,
    );
    for count in [
        "findings",
        "newly_exploited",
        "changes",
        "triaged",
        "removed",
    ] {
        assert_eq!(only[0][count], Value::Null, "{count}");
    }
    assert!(only[1..].iter().all(|answer| answer["total"].is_null()));
}

#[test]
fn vex_commands_do_not_take_a_scan_that_did_not_look_for_a_clean_one() {
    let dir = tempdir().expect("tempdir");
    let home = dir.path().join("home");
    fs::create_dir_all(&home).expect("mkdir");
    let advisory = json!({"id": "OSV-1", "aliases": ["CVE-2024-0001"]});
    seed(&home, "pkg:npm/tool@1.0.0", &advisory);
    npm_project(&dir.path().join("app"), "tool", "never-looked-up");
    let (proxy, _) = refusing_proxy();
    let ward = |args: &[&str]| ward_behind(dir.path(), &proxy, args);
    let add = [
        "vex",
        "add",
        "CVE-2024-0001",
        "--dir",
        "app",
        "--status",
        "fixed",
    ];
    let list = ["vex", "list", "--dir", "app"];

    // Without a KEV catalog, and with a package that OSV was not asked for.
    assert_eq!(ward(&["scan", "app"]).0, Some(2));
    let (code, _, stderr) = ward(&add);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stderr.contains("had no CISA KEV catalog"), "{stderr}");
    let other = ["--product", "pkg:npm/never-looked-up@1.0.0", "--force"];
    assert_eq!(ward(&[&add[..], &other].concat()).0, Some(0));
    let (_, stdout, stderr) = ward(&list);
    assert!(stderr.contains("had no CISA KEV catalog"), "{stderr}");
    assert!(stdout.contains("-> matches 1 finding(s)\n"), "{stdout}");
    assert!(
        stdout.contains("-> not checked: that scan did not look up the package"),
        "{stdout}"
    );

    assert_eq!(
        ward(&["scan", "app", "--sbom-only", "-o", "json=only.json"]).0,
        Some(0)
    );
    fs::copy(dir.path().join("only.json"), dir.path().join("named.json")).expect("copy");
    for source in [&[][..], &["--report", "named.json"]] {
        let (code, stdout, stderr) = ward(&[&list[..], source].concat());
        assert_eq!(code, Some(0), "{stderr}");
        assert!(stdout.contains("Not compared with findings"), "{stdout}");
        assert_eq!(stdout.matches("-> not checked").count(), 2, "{stdout}");
        assert!(!stdout.contains("matches"), "{stdout}");
        let (code, _, stderr) = ward(&[&add[..], source].concat());
        assert_eq!(code, Some(2), "{stderr}");
        assert!(stderr.contains("without --sbom-only"), "{stderr}");
    }
}

#[test]
fn an_own_signature_covers_what_is_true_of_the_lookup() {
    let dir = tempdir().expect("tempdir");
    let home = dir.path();
    let cache = Cache::open(home.join("cache.db")).expect("cache");
    cache
        .save_kev_catalog(&json!({"vulnerabilities": [{"cveID": "CVE-2020-0001"}]}))
        .expect("kev");
    cache.save_osv("pkg:npm/lib@1.0.0", &[]).expect("osv");
    drop(cache);
    let pem = |byte: &str| {
        format!(
            "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEI{byte}\n-----END PRIVATE KEY-----\n"
        )
    };
    let theirs = pem("AcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH");
    let own = pem("AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI");
    fs::write(home.join("own.pem"), &own).expect("write");
    let sbom = json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"name": "lib", "version": "1.0.0", "purl": "pkg:npm/lib@1.0.0"}]});
    let sign = ward_core::sbom::signature::sign_cyclonedx_payload;
    let signed = sign(&sbom.to_string(), &theirs).expect("sign");
    fs::write(home.join("ext.cdx.json"), &signed).expect("write");
    let states = |file: &str| {
        let sbom = read_json(&home.join(file));
        assert!(sbom["signature"].is_object(), "{file}");
        sbom.to_string().contains("ward:vulnerability-lookup")
    };
    let run = |args: &[&str], out: &str| {
        let output = format!("cyclonedx={out}");
        let (code, _, stderr) = ward_text(home, &[args, &["-o", &output]].concat());
        assert_eq!(code, Some(0), "{stderr}");
        stderr
    };
    let key = ["--sign-key", "own.pem"];

    let stderr = run(&["scan", "ext.cdx.json", "--sbom-only"], "kept.json");
    assert!(stderr.contains("left unchanged"), "{stderr}");
    assert!(!states("kept.json"));
    let with_key = [&["scan", "ext.cdx.json", "--sbom-only"][..], &key].concat();
    let stderr = run(&with_key, "inventory.cdx.json");
    assert!(!stderr.contains("left unchanged"), "{stderr}");
    assert!(states("inventory.cdx.json"));
    let (code, _, stderr) = ward_text(home, &["sbom", "verify", "inventory.cdx.json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let (_, report, _) = ward_text(
        home,
        &[&["report", "--format", "cyclonedx"][..], &key].concat(),
    );
    assert!(report.contains("ward:vulnerability-lookup"), "{report}");

    // A scan that looks takes the statement out, or says that it could not.
    let stderr = run(&["scan", "inventory.cdx.json"], "kept.json");
    assert!(
        stderr.contains("still says that nothing was looked up"),
        "{stderr}"
    );
    assert!(states("kept.json"));
    let stderr = run(
        &[&["scan", "inventory.cdx.json"][..], &key].concat(),
        "scanned.json",
    );
    assert!(!stderr.contains("left unchanged"), "{stderr}");
    assert!(!states("scanned.json"));
}

#[test]
fn every_component_names_the_files_it_was_found_in() {
    let dir = tempdir().expect("tempdir");
    let both = json!({"lockfileVersion": 3, "packages": {
        "node_modules/lodash": {"version": "4.17.20"},
        "node_modules/left-pad": {"version": "1.3.0"}
    }})
    .to_string();
    write_tree(
        dir.path(),
        &[
            ("mono/a/package-lock.json", both.as_bytes()),
            (
                "mono/a/nested/package-lock.json",
                lodash("4.17.20").as_bytes(),
            ),
            ("mono/b/package-lock.json", lodash("4.17.21").as_bytes()),
            ("mono/c/package-lock.json", lodash("4.17.20").as_bytes()),
            (
                "mono/d/requirements.txt",
                b"-r more/base.txt\nflask==3.0.0\n",
            ),
            ("mono/d/more/base.txt", b"requests==2.31.0\n"),
        ],
    );
    let out = ward_in(
        dir.path(),
        &[
            "scan",
            "mono",
            "--sbom-only",
            "-o",
            "cyclonedx=sbom.json",
            "-o",
            "spdx=spdx.json",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let text = fs::read_to_string(dir.path().join("sbom.json")).expect("read");
    let root = dir.path().to_string_lossy().into_owned();
    assert!(!text.contains(&root), "absolute path in {text}");
    let sbom: Value = serde_json::from_str(&text).expect("JSON");
    let files = |purl: &str| -> Vec<String> {
        let components = sbom["components"].as_array().expect("components");
        let component = components.iter().find(|c| c["purl"] == purl);
        let occurrences = &component.expect(purl)["evidence"]["occurrences"];
        let occurrences = occurrences.as_array().expect("occurrences").iter();
        occurrences
            .map(|o| o["location"].as_str().expect("location").to_string())
            .collect()
    };
    assert_eq!(
        files("pkg:npm/lodash@4.17.20"),
        [
            "a/nested/package-lock.json",
            "a/package-lock.json",
            "c/package-lock.json"
        ]
    );
    assert_eq!(files("pkg:npm/lodash@4.17.21"), ["b/package-lock.json"]);
    assert_eq!(files("pkg:npm/left-pad@1.3.0"), ["a/package-lock.json"]);
    assert_eq!(files("pkg:pypi/flask@3.0.0"), ["d/requirements.txt"]);
    assert_eq!(files("pkg:pypi/requests@2.31.0"), ["d/more/base.txt"]);
    let spdx = read_json(&dir.path().join("spdx.json"));
    let packages = spdx["packages"].as_array().expect("packages");
    assert!(
        packages
            .iter()
            .any(|p| p["sourceInfo"] == "Found in: b/package-lock.json")
    );

    // A single file as the target is named by its own name, not by its path.
    let out = ward_in(
        dir.path(),
        &[
            "scan",
            "mono/b/package-lock.json",
            "--sbom-only",
            "--format",
            "cyclonedx",
        ],
    );
    let sbom: Value = serde_json::from_slice(&out.stdout).expect("JSON");
    assert_eq!(
        sbom["components"][0]["evidence"]["occurrences"],
        json!([{"location": "package-lock.json"}])
    );
}

/// Run `ward` in `dir`, and return its exit code, stdout and stderr.
fn ward_text(dir: &std::path::Path, args: &[&str]) -> (Option<i32>, String, String) {
    let output = ward_in(dir, args);
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn vex_add_records_a_decision_that_the_next_scan_of_the_monorepo_applies() {
    let dir = tempdir().expect("tempdir");
    vulnerable_workspace(dir.path());
    let ward = |args: &[&str]| ward_text(dir.path(), args);
    let file = dir.path().join("mono/ward.openvex.json");
    let id = "CVE-2021-44228";
    let decide = |more: &[&str]| {
        let mut args = vec!["vex", "add", id, "--dir", "mono", "--status"];
        args.extend(more);
        ward(&args)
    };

    let (code, _, stderr) = decide(&["fixed"]);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("Run `ward scan` first"), "{stderr}");
    assert_eq!(ward(&["scan", "mono"]).0, Some(1));

    // Nothing that is refused leaves a file.
    assert_eq!(decide(&["ignored"]).0, Some(2));
    assert_eq!(decide(&["not_affected"]).0, Some(2));
    let (code, _, stderr) = ward(&[
        "vex",
        "add",
        "CVE-1999-1",
        "--dir",
        "mono",
        "--status",
        "fixed",
    ]);
    assert_eq!(code, Some(2));
    assert!(stderr.contains("no finding CVE-1999-1"), "{stderr}");
    assert!(!file.exists());

    let reason = [
        "not_affected",
        "--justification",
        "vulnerable_code_not_present",
    ];
    let (code, stdout, stderr) = decide(&reason);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.contains("Product: pkg:pypi/flask@3.0.0  [a]"),
        "{stdout}"
    );
    assert!(stderr.contains("Unknown Author"), "{stderr}");
    assert_eq!(ward(&["scan", "mono"]).0, Some(0));

    // The finding is ruled out now, and still one that can be decided on.
    let (code, stdout, stderr) = decide(&["affected", "--action", "Update flask."]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.contains("Earlier decision, kept in the file: not_affected"),
        "{stdout}"
    );
    assert_eq!(ward(&["scan", "mono"]).0, Some(1));
    let (code, stdout, _) = ward(&["vex", "list", "--dir", "mono"]);
    assert_eq!(code, Some(0));
    assert!(
        stdout.contains("matches 1 finding(s), but does not count"),
        "{stdout}"
    );
    assert!(stdout.contains("-> matches 1 finding(s)\n"), "{stdout}");

    fs::write(
        dir.path().join("mono/a/requirements.txt"),
        "requests==2.31.0\n",
    )
    .expect("write");
    assert_eq!(ward(&["scan", "mono"]).0, Some(0));
    let (_, stdout, _) = ward(&["vex", "list", "--dir", "mono"]);
    assert_eq!(stdout.matches("matches no finding").count(), 2, "{stdout}");

    let left: Vec<_> = fs::read_dir(dir.path().join("mono"))
        .expect("read dir")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert_eq!(left.len(), 3, "no temporary file stays: {left:?}");
}

#[test]
fn vex_commands_use_a_named_report_and_never_touch_a_damaged_file() {
    let dir = tempdir().expect("tempdir");
    vulnerable_workspace(dir.path());
    let ward = |args: &[&str]| ward_text(dir.path(), args);
    let (_, report, _) = ward(&["scan", "mono", "--format", "json"]);
    fs::write(dir.path().join("report.json"), report).expect("write");
    fs::remove_file(dir.path().join("cache.db")).expect("remove cache");

    let (code, stdout, _) = ward(&["vex", "list", "--dir", "mono"]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains("No decisions"), "{stdout}");
    let add = [
        "vex",
        "add",
        "OSV-1",
        "--status",
        "fixed",
        "--report",
        "report.json",
    ];
    let (code, stdout, stderr) = ward(&add);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("CVE-2021-44228 (OSV-1): fixed"), "{stdout}");
    // The file is in the current directory, and the report of the one below it.
    assert!(stderr.contains("name it with --vex"), "{stderr}");
    let (_, stdout, _) = ward(&["vex", "list"]);
    assert!(stdout.contains("not checked"), "{stdout}");

    let file = dir.path().join("ward.openvex.json");
    fs::write(&file, "{\"statements\": [").expect("write");
    assert_eq!(ward(&add).0, Some(2));
    assert_eq!(ward(&["vex", "list"]).0, Some(2));
    let kept = fs::read_to_string(&file).expect("kept");
    assert_eq!(kept, "{\"statements\": [");
}

/// A `package-lock.json` with one development package and one for runtime use.
fn npm_project(dir: &std::path::Path, dev: &str, runtime: &str) {
    fs::create_dir_all(dir).expect("mkdir");
    let mut packages = json!({"": {"name": "app", "version": "1.0.0"}});
    packages["node_modules/".to_string() + dev] = json!({"version": "1.0.0", "dev": true});
    packages["node_modules/".to_string() + runtime] = json!({"version": "1.0.0"});
    let lock =
        json!({"name": "app", "version": "1.0.0", "lockfileVersion": 3, "packages": packages});
    fs::write(dir.join("package-lock.json"), lock.to_string()).expect("write lock");
}

fn seed(home: &std::path::Path, purl: &str, advisory: &Value) {
    let cache = Cache::open(home.join("cache.db")).expect("open cache");
    cache
        .save_osv(purl, std::slice::from_ref(advisory))
        .expect("save osv");
    let id = advisory["id"].as_str().expect("id");
    cache.save_osv_vuln(id, advisory).expect("save detail");
}

#[test]
fn the_gate_can_leave_out_development_packages_but_says_how_many() {
    let home = offline_home(&["pkg:npm/lib@1.0.0"]);
    let high = json!({"id": "OSV-1", "aliases": ["CVE-2024-0001"],
        "database_specific": {"severity": "HIGH"}});
    seed(home.path(), "pkg:npm/tool@1.0.0", &high);
    npm_project(&home.path().join("one"), "tool", "lib");
    let ward = |args: &[&str]| ward_text(home.path(), args);
    let gate = ["scan", "one", "--fail-on", "high"];

    let (code, stdout, stderr) = ward(&gate);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stdout.contains("[development only]"), "{stdout}");
    assert!(
        stdout.contains("1 in packages that the lockfiles list only for development or tests"),
        "{stdout}"
    );
    let left_out = "leaves out 1 finding(s)";
    assert!(!stderr.contains(left_out), "{stderr}");
    for quiet in [false, true] {
        let mut args = if quiet { vec!["--quiet"] } else { Vec::new() };
        args.extend(gate);
        args.push("--fail-on-ignore-dev");
        let (code, stdout, stderr) = ward(&args);
        assert_eq!(code, Some(0), "{stderr}");
        assert!(stderr.contains(left_out), "{stderr}");
        assert!(
            stderr.contains("1 of them would meet --fail-on high"),
            "{stderr}"
        );
        // `--quiet` prints no table.
        assert!(quiet || stdout.contains("CVE-2024-0001"), "{stdout}");
    }

    // Another project of the workspace needs the same package at runtime.
    npm_project(&home.path().join("two/a"), "tool", "lib");
    npm_project(&home.path().join("two/b"), "lib", "tool");
    let (code, _, stderr) = ward(&["scan", "two", "--fail-on", "high", "--fail-on-ignore-dev"]);
    assert_eq!(code, Some(1), "{stderr}");
}

#[test]
fn a_malicious_development_package_always_fails_the_gate() {
    let home = offline_home(&["pkg:npm/lib@1.0.0"]);
    seed(
        home.path(),
        "pkg:npm/evil@1.0.0",
        &json!({"id": "MAL-2024-1"}),
    );
    npm_project(&home.path().join("app"), "evil", "lib");
    let args = ["scan", "app", "--fail-on-ignore-dev"];
    let (code, _, stderr) = ward_text(home.path(), &args);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("1 known malicious package"), "{stderr}");
}

#[test]
fn a_scan_that_got_no_answer_writes_no_document_that_reads_as_clean() {
    let dir = tempdir().expect("tempdir");
    let home = dir.path().join("home");
    fs::create_dir_all(&home).expect("mkdir");
    let cache = Cache::open(home.join("cache.db")).expect("cache");
    let catalog = json!({"vulnerabilities": [{"cveID": "CVE-2020-0001"}]});
    cache.save_kev_catalog(&catalog).expect("kev");
    drop(cache);
    let advisory = json!({"id": "OSV-1", "aliases": ["CVE-2024-0001"]});
    seed(&home, "pkg:npm/tool@1.0.0", &advisory);
    npm_project(&dir.path().join("known"), "tool", "tool");
    npm_project(&dir.path().join("partly"), "tool", "unknown");
    npm_project(&dir.path().join("offline"), "other", "unknown");
    let (proxy, _) = refusing_proxy();
    let ward = |args: &[&str]| ward_behind(dir.path(), &proxy, args);
    let scan = |target: &str, more: &[&str]| {
        let args = [
            "scan",
            target,
            "--allow-partial",
            "--fail-on",
            "none",
            "-o",
            "ward.sarif",
            "-o",
            "vex=vex.json",
            "-o",
        ];
        let json = format!("json={target}.json");
        let (code, _, stderr) = ward(&[&args[..], &[json.as_str()], more].concat());
        assert_eq!(code, Some(0), "{stderr}");
        stderr
    };
    let sarif = dir.path().join("ward.sarif");

    scan("known", &[]);
    assert!(read_json(&sarif)["runs"][0]["invocations"].is_null());

    // With findings the file is written, and says that others can be missing.
    scan("partly", &[]);
    let run = &read_json(&sarif)["runs"][0];
    assert_eq!(run["results"].as_array().map(Vec::len), Some(1));
    let invocation = &run["invocations"][0];
    assert_eq!(invocation["executionSuccessful"], json!(false));
    let notification = &invocation["toolExecutionNotifications"][0];
    assert_eq!(notification["level"], "error");
    let text = notification["message"]["text"].as_str().expect("text");
    assert!(
        text.contains("1 component(s) could not be verified"),
        "{text}"
    );
    let vex = read_json(&dir.path().join("vex.json"));
    assert!(
        vex["metadata"]["properties"]
            .to_string()
            .contains("could not be verified")
    );

    // Without any, the file of the scan before must not stay either.
    let stderr = scan("offline", &["--bundle", "evidence"]);
    assert!(stderr.contains("the previous file was removed"), "{stderr}");
    assert!(stderr.contains("would read as a clean result"), "{stderr}");
    assert!(!sarif.exists() && !dir.path().join("vex.json").exists());
    let manifest = read_json(&dir.path().join("evidence/manifest.json"));
    assert!(manifest.to_string().contains("vex.cdx.json"), "{manifest}");
    for format in ["sarif", "vex"] {
        let (code, stdout, stderr) = ward(&["report", "--format", format]);
        assert_eq!(code, Some(2), "{stderr}");
        assert!(stdout.is_empty(), "{stdout}");
    }

    let args = [
        "review",
        "offline.json",
        "--baseline",
        "known.json",
        "--github-output",
        "out",
    ];
    let (_, markdown, _) = ward(&args);
    assert!(markdown.contains("findings not known"), "{markdown}");
    let outputs = fs::read_to_string(dir.path().join("out")).expect("outputs");
    assert!(outputs.contains("\nfindings=\nexploited=\n"), "{outputs}");
    assert!(outputs.contains("\nlooked-up=false\n"), "{outputs}");
    assert!(
        outputs.contains("newly-exploited=\nnew-findings=\n"),
        "{outputs}"
    );

    let calls = [
        json!({"name": "ward_summary"}),
        json!({"name": "ward_findings", "arguments": {"view": "current"}}),
        json!({"name": "ward_findings", "arguments": {"view": "removed"}}),
        json!({"name": "ward_license_changes"}),
    ];
    let answers = mcp_calls(dir.path(), &["offline.json"], &calls);
    for answer in &answers[..3] {
        assert_eq!(answer["nothing_answered"], json!(true));
        assert_eq!(answer["unverified"], json!(2));
    }
    assert!(answers[1..].iter().all(|answer| answer["total"].is_null()));
    assert_eq!(answers[0]["findings"], Value::Null);
}

#[test]
fn an_outdated_kev_catalog_is_said_by_every_reader_of_the_report() {
    let dir = tempdir().expect("tempdir");
    let home = dir.path().join("home");
    fs::create_dir_all(&home).expect("mkdir");
    let cache = Cache::open(home.join("cache.db")).expect("cache");
    let catalog = json!({"vulnerabilities": [{"cveID": "CVE-2020-0001"}]});
    let then = "2023-01-01T00:00:00Z".parse().expect("timestamp");
    cache.save_kev_catalog_at(&catalog, then).expect("kev");
    drop(cache);
    let advisory = json!({"id": "OSV-1", "aliases": ["CVE-2024-0001"]});
    seed(&home, "pkg:npm/tool@1.0.0", &advisory);
    npm_project(&dir.path().join("app"), "tool", "tool");
    let (proxy, _) = refusing_proxy();
    let ward = |args: &[&str]| ward_behind(dir.path(), &proxy, args);
    let args = [
        "scan",
        "app",
        "-o",
        "json=old.json",
        "-o",
        "sarif=old.sarif",
    ];
    assert_eq!(ward(&args).0, Some(2));
    let run = &read_json(&dir.path().join("old.sarif"))["runs"][0];
    assert_eq!(run["invocations"][0]["executionSuccessful"], json!(false));
    assert!(run["results"][0]["properties"]["in_kev"].is_null(), "{run}");

    let args = [
        "review",
        "old.json",
        "--baseline",
        "old.json",
        "--github-output",
        "out",
    ];
    let (_, markdown, _) = ward(&args);
    assert!(
        markdown.contains("**The CISA KEV catalog was outdated** (downloaded 2023-01-01)"),
        "{markdown}"
    );
    assert!(
        markdown.contains("The baseline had an outdated CISA KEV catalog"),
        "{markdown}"
    );
    let outputs = fs::read_to_string(dir.path().join("out")).expect("outputs");
    assert!(outputs.contains("\nfindings=1\nexploited=\n"), "{outputs}");
    assert!(
        outputs.contains("\nnewly-exploited=\nnew-findings=0\n"),
        "{outputs}"
    );
    let calls = [
        json!({"name": "ward_summary"}),
        json!({"name": "ward_findings", "arguments": {"view": "current"}}),
    ];
    let answers = mcp_calls(dir.path(), &["old.json"], &calls);
    for answer in &answers {
        assert_eq!(answer["kev_outdated"], json!(true));
        assert_eq!(answer["kev_fetched_at"], json!("2023-01-01T00:00:00Z"));
    }
    assert_eq!(answers[1]["items"][0]["in_kev"], Value::Null);
    let (_, _, stderr) = ward(&["set-baseline", "old.json"]);
    assert!(stderr.contains("an outdated CISA KEV catalog"), "{stderr}");
}

#[test]
fn parallel_vex_decisions_are_all_kept_and_a_left_over_lock_file_blocks_nobody() {
    let dir = tempdir().expect("tempdir");
    vulnerable_workspace(dir.path());
    // As after a run that was killed.
    fs::write(dir.path().join("vex.lock"), "123").expect("write");
    let runs: Vec<_> = (0..12)
        .map(|n| {
            let id = format!("CVE-2024-{n:04}");
            Command::new(ward_bin())
                .current_dir(dir.path())
                .env("WARD_HOME", dir.path())
                .args([
                    "vex", "add", &id, "--dir", "mono", "--status", "fixed", "--force",
                ])
                .args(["--product", "pkg:npm/a@1.0.0"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("run ward")
        })
        .collect();
    for run in runs {
        let out = run.wait_with_output().expect("ward");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{stderr}");
    }
    let file = read_json(&dir.path().join("mono/ward.openvex.json"));
    assert_eq!(file["statements"].as_array().map(Vec::len), Some(12));
    assert_eq!(file["version"], json!(12));
}

#[test]
fn github_actions_are_listed_and_gated_only_on_request() {
    let dir = tempdir().expect("tempdir");
    let write = |path: &str, text: &str| {
        let path = dir.path().join(path);
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        fs::write(path, text).expect("write");
    };
    let lock = "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
    // Two projects and no root project: the workflows belong to neither.
    write("x/Cargo.lock", lock);
    write("y/Cargo.lock", lock);
    write(
        ".github/workflows/ci.yml",
        "jobs:\n  a:\n    steps:\n      - uses: ./.github/actions/build\n      - uses: a/b@v1\n",
    );
    // `build` is also the name of a folder that scans pass over.
    write(
        ".github/actions/build/action.yml",
        "runs:\n  steps:\n    - uses: tj-actions/changed-files@v45.0.7\n",
    );
    let purl = "pkg:github/tj-actions/changed-files@v45.0.7";
    let home = offline_home(&["pkg:cargo/a@1.0.0"]);
    let cache = Cache::open(home.path().join("cache.db")).expect("open cache");
    let advisory = |id: &str, fixed: &str| {
        json!({"id": id, "aliases": [format!("CVE-2025-{fixed}")], "database_specific": {"severity": "HIGH"},
        "affected": [{
            "package": {"ecosystem": "GitHub Actions", "name": "tj-actions/changed-files"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": format!("{fixed}.0.1")}]}],
        }]})
    };
    cache
        .save_osv(
            purl,
            &[advisory("GHSA-new", "4600"), advisory("GHSA-old", "0041")],
        )
        .expect("seed osv");
    drop(cache);

    let gate = ["--format", "json", "--fail-on", "high"];
    let (code, stdout, stderr) = scan(&home, dir.path(), &gate);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stdout.contains("pkg:github"), "{stdout}");
    assert!(
        stderr.contains("GitHub Actions not listed or checked") && stderr.contains("ci.yml"),
        "{stderr}"
    );

    let listed = [&gate[..], &["--github-actions"]].concat();
    let (code, stdout, stderr) = scan(&home, dir.path(), &listed);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stdout.contains("GHSA-new"), "{stdout}");
    // Fixed long before the version in use.
    assert!(!stdout.contains("GHSA-old"), "{stdout}");
    assert!(stderr.contains("a/b@v1"), "{stderr}");
    assert!(!stderr.contains("not listed or checked"), "{stderr}");
    let without_dev = [&listed[..], &["--fail-on-ignore-dev"]].concat();
    assert_eq!(scan(&home, dir.path(), &without_dev).0, Some(0));

    let workflow = dir.path().join(".github/workflows/ci.yml");
    let (code, _, stderr) = scan(&home, &workflow, &[]);
    assert_eq!(code, Some(2));
    assert!(stderr.contains("add --github-actions"), "{stderr}");
    let single = ["--sbom-only", "--github-actions"];
    assert_eq!(scan(&home, &workflow, &single).0, Some(0));
}
