use std::collections::HashMap;
use std::fs;

use jiff::Timestamp;
use serde_json::json;
use tempfile::tempdir;
use ward_core::cache::Cache;
use ward_core::kev::{extract_cves, index_kev_by_cve, parse_kev_catalog};
use ward_core::matcher::merge_matches;
use ward_core::models::{FailOn, OutputFormat, ScanResult};
use ward_core::nvd::{CvssScores, scores_from_nvd};
use ward_core::report::{export_report, format_payload};
use ward_core::sbom::{
    cyclonedx_to_spdx, load_cyclonedx_file, normalize_purl, parse_cyclonedx, serialize_cyclonedx,
};

#[test]
fn normalize_purl_handles_valid_broken_and_invalid() {
    assert_eq!(
        normalize_purl(Some("pkg:PyPI/requests@2.31.0")),
        Some("pkg:pypi/requests@2.31.0".to_string())
    );
    assert_eq!(
        normalize_purl(Some("pkg:npm/lodash@4.17.21?broken=%ZZ")),
        Some("pkg:npm/lodash@4.17.21".to_string())
    );
    assert_eq!(normalize_purl(Some("not-a-purl")), None);
    assert_eq!(normalize_purl(Some("")), None);
    assert_eq!(normalize_purl(None), None);
}

#[test]
fn parse_cyclonedx_and_convert_to_spdx() {
    let payload = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:11111111-1111-1111-1111-111111111111",
        "version": 1,
        "metadata": {
            "timestamp": "2026-01-01T00:00:00Z",
            "component": {
                "type": "application",
                "name": "demo-app",
                "version": "1.0.0"
            },
            "tools": {
                "components": [
                    { "name": "syft", "version": "1.2.0" }
                ]
            }
        },
        "components": [
            {
                "type": "library",
                "name": "log4j-core",
                "version": "2.14.1",
                "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                "licenses": [{ "license": { "id": "Apache-2.0" } }]
            },
            {
                "type": "library",
                "name": "unknown-lib"
            }
        ]
    });

    let doc = parse_cyclonedx(payload.as_object().expect("object"));
    assert_eq!(doc.components.len(), 2);
    assert_eq!(
        doc.components[0].purl.as_deref(),
        Some("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")
    );
    assert!(doc.components[1].purl.is_none());
    assert!(doc.components[1].skipped_reason.is_some());

    let cdx = serialize_cyclonedx(&doc);
    assert_eq!(cdx["bomFormat"], "CycloneDX");

    let spdx = cyclonedx_to_spdx(&doc);
    assert_eq!(spdx["spdxVersion"], "SPDX-2.3");
    // 1 root package (SPDXRef-Root) + 2 components
    assert_eq!(spdx["packages"].as_array().expect("packages").len(), 3);
    // The file states no dependencies, so none are made up.
    let relationships = spdx["relationships"].as_array().expect("relationships");
    assert_eq!(relationships.len(), 1);
    assert_eq!(relationships[0]["relationshipType"], "DESCRIBES");
}

#[test]
fn kev_and_matcher_merge_and_thresholds() {
    let kev_payload = json!({
        "vulnerabilities": [
            {
                "cveID": "CVE-2021-44228",
                "vendorProject": "Apache",
                "product": "Log4j",
                "dateAdded": "2021-12-10",
                "knownRansomwareCampaignUse": "Known"
            }
        ]
    });
    let entries = parse_kev_catalog(&kev_payload);
    assert_eq!(entries.len(), 1);
    let kev_index = index_kev_by_cve(entries);

    assert_eq!(
        extract_cves(&["cve-2021-44228".to_string()], Some("GHSA-jfh8-c2jp-5v3q")),
        vec!["CVE-2021-44228".to_string()]
    );

    let cdx = json!({
        "bomFormat": "CycloneDX",
        "components": [
            {
                "name": "log4j-core",
                "version": "2.14.1",
                "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
            }
        ]
    });
    let doc = parse_cyclonedx(cdx.as_object().expect("object"));

    let mut osv_by_purl = HashMap::new();
    osv_by_purl.insert(
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1".to_string(),
        vec![json!({
            "id": "GHSA-jfh8-c2jp-5v3q",
            "aliases": ["CVE-2021-44228"],
            "summary": "Remote code injection in Log4j",
            "database_specific": { "severity": "CRITICAL" }
        })],
    );

    let matches = merge_matches(&doc.components, &osv_by_purl, &kev_index);
    assert_eq!(matches.len(), 1);
    assert!(matches[0].in_kev);
    assert_eq!(matches[0].cve_id.as_deref(), Some("CVE-2021-44228"));
    assert_eq!(matches[0].severity.as_deref(), Some("CRITICAL"));

    let result = ScanResult {
        target: "sample.cdx.json".to_string(),
        scanned_at: Timestamp::now(),
        sbom: doc,
        matches,
        triaged: Vec::new(),
        skipped_components: Vec::new(),
        unverified_components: Vec::new(),
        warnings: Vec::new(),
        kev_catalog: None,
    };

    assert!(!result.fails(FailOn::None));
    assert!(result.fails(FailOn::Kev));
    assert!(result.fails(FailOn::Critical));
    assert!(result.fails(FailOn::High));
}

#[test]
fn cache_round_trips_kev_osv_and_scans() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("cache.db");
    let cache = Cache::open(&db_path).expect("open cache");

    let kev = json!({ "vulnerabilities": [] });
    cache.save_kev_catalog(&kev).expect("save kev");
    assert!(cache.get_kev_catalog().expect("get kev").is_some());
    assert!(cache.get_kev_fetched_at().expect("fetched").is_some());

    cache
        .save_osv("pkg:cargo/serde@1.0.0", &[])
        .expect("save osv");
    assert_eq!(
        cache.get_osv("pkg:cargo/serde@1.0.0").expect("get osv"),
        Some(Vec::new())
    );

    let result = ScanResult {
        target: ".".to_string(),
        scanned_at: Timestamp::now(),
        sbom: Default::default(),
        matches: Vec::new(),
        triaged: Vec::new(),
        skipped_components: Vec::new(),
        unverified_components: Vec::new(),
        warnings: Vec::new(),
        kev_catalog: None,
    };
    cache.save_scan(&result).expect("save scan");
    let last = cache.last_scan().expect("last scan").expect("present");
    assert_eq!(last.target(), ".");
}

#[test]
fn nvd_cdx_loader_and_report_export_work() {
    let nvd = json!({
        "vulnerabilities": [{
            "cve": {
                "metrics": {
                    "cvssMetricV31": [{
                        "cvssData": { "baseScore": 9.8 }
                    }]
                }
            }
        }]
    });
    assert_eq!(scores_from_nvd(&nvd).and_then(|s| s.v3), Some(9.8));

    let dir = tempdir().expect("tempdir");
    let cdx_path = dir.path().join("sample.cdx.json");
    fs::write(&cdx_path, r#"{"bomFormat":"CycloneDX","components":[]}"#).expect("write cdx");
    assert!(load_cyclonedx_file(&cdx_path).is_some());

    let result = ScanResult {
        target: "sample.cdx.json".to_string(),
        scanned_at: Timestamp::now(),
        sbom: Default::default(),
        matches: Vec::new(),
        triaged: Vec::new(),
        skipped_components: Vec::new(),
        unverified_components: Vec::new(),
        warnings: Vec::new(),
        kev_catalog: None,
    };
    let json_text = format_payload(&result, OutputFormat::Json).expect("json");
    assert!(json_text.contains("sample.cdx.json"));

    let out_md = dir.path().join("report.md");
    let written_md = export_report(&result, &out_md).expect("export md");
    assert!(written_md.is_file());
}

#[test]
fn native_sbom_scanner_parses_multiple_lockfile_ecosystems() {
    use ward_core::sbom::NativeSbomScanner;

    let dir = tempdir().expect("tempdir");
    fs::write(
        dir.path().join("Cargo.lock"),
        "[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\nchecksum = \"deadbeef\"\n",
    )
    .expect("write Cargo.lock");
    fs::write(
        dir.path().join("package-lock.json"),
        json!({
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "app", "version": "1.0.0" },
                "node_modules/lodash": { "version": "4.17.21" }
            }
        })
        .to_string(),
    )
    .expect("write package-lock.json");
    fs::write(
        dir.path().join("requirements.txt"),
        "# comment\nrequests==2.31.0\n",
    )
    .expect("write requirements.txt");
    fs::write(
        dir.path().join("go.mod"),
        "module example.com/app\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n)\n",
    )
    .expect("write go.mod");
    fs::write(
        dir.path().join("composer.lock"),
        json!({
            "packages": [
                { "name": "symfony/http-kernel", "version": "v6.4.0" }
            ]
        })
        .to_string(),
    )
    .expect("write composer.lock");

    let doc = NativeSbomScanner::with_default_parsers()
        .scan_path(dir.path())
        .expect("scan dir");
    let purls: Vec<&str> = doc
        .components
        .iter()
        .filter_map(|c| c.purl.as_deref())
        .collect();

    assert!(purls.contains(&"pkg:cargo/serde@1.0.200"));
    assert!(purls.contains(&"pkg:npm/lodash@4.17.21"));
    assert!(purls.contains(&"pkg:pypi/requests@2.31.0"));
    assert!(purls.contains(&"pkg:golang/github.com/gin-gonic/gin@v1.9.1"));
    assert!(purls.contains(&"pkg:composer/symfony/http-kernel@6.4.0"));
}

#[test]
fn scan_pipeline_supports_custom_providers_and_enrichers() {
    use std::collections::BTreeMap;
    use ward_core::error::Result;
    use ward_core::models::{Component, KevEntry, SbomDocument, VulnMatch};
    use ward_core::pipeline::ScanPipeline;
    use ward_core::providers::{
        AdvisoryBatchResult, AdvisoryProvider, MatchEnricher, SbomProvider, ThreatIntelProvider,
    };

    struct StaticSbom;
    impl SbomProvider for StaticSbom {
        fn load_sbom(&self, _target: &str) -> Result<SbomDocument> {
            Ok(SbomDocument {
                components: vec![
                    Component {
                        component_type: "library".to_string(),
                        bom_ref: Some("pkg:cargo/demo@1.0.0".to_string()),
                        name: "demo".to_string(),
                        version: Some("1.0.0".to_string()),
                        purl: Some("pkg:cargo/demo@1.0.0".to_string()),
                        supplier: None,
                        licenses: Vec::new(),
                        hashes: BTreeMap::new(),
                        dependencies: Vec::new(),
                        properties: BTreeMap::new(),
                        skipped_reason: None,
                    },
                    Component {
                        component_type: "library".to_string(),
                        bom_ref: None,
                        name: "no-purl".to_string(),
                        version: None,
                        purl: None,
                        supplier: None,
                        licenses: Vec::new(),
                        hashes: BTreeMap::new(),
                        dependencies: Vec::new(),
                        properties: BTreeMap::new(),
                        skipped_reason: Some("missing".to_string()),
                    },
                ],
                ..SbomDocument::default()
            })
        }
    }

    struct StaticAdvisories;
    impl AdvisoryProvider for StaticAdvisories {
        fn query_purls(&self, purls: &[String]) -> Result<AdvisoryBatchResult> {
            assert_eq!(purls, &["pkg:cargo/demo@1.0.0".to_string()]);
            let mut advisories = HashMap::new();
            advisories.insert(
                "pkg:cargo/demo@1.0.0".to_string(),
                vec![
                    json!({
                        "id": "RUSTSEC-2026-0001",
                        "aliases": ["CVE-2026-9999"],
                        "database_specific": { "severity": "HIGH" }
                    })
                    .into(),
                ],
            );
            Ok(AdvisoryBatchResult {
                advisories,
                unverified_purls: Vec::new(),
                warnings: Vec::new(),
            })
        }
    }

    struct StaticKev;
    impl ThreatIntelProvider for StaticKev {
        fn load_kev_index(&self) -> Result<HashMap<String, KevEntry>> {
            let mut map = HashMap::new();
            map.insert(
                "CVE-2026-9999".to_string(),
                KevEntry {
                    cve_id: "CVE-2026-9999".to_string(),
                    vendor: None,
                    product: None,
                    vulnerability_name: None,
                    date_added: None,
                    short_description: None,
                    required_action: None,
                    due_date: None,
                    known_ransomware: Some("Known".to_string()),
                    notes: None,
                },
            );
            Ok(map)
        }
    }

    struct FixedScoreEnricher;
    impl MatchEnricher for FixedScoreEnricher {
        fn enrich(&self, matches: &mut [VulnMatch]) {
            for m in matches {
                m.cvss_v3 = Some(8.8);
            }
        }
    }

    let sbom = StaticSbom;
    let advisories = StaticAdvisories;
    let kev = StaticKev;
    let enricher = FixedScoreEnricher;

    let result = ScanPipeline::new(&sbom, &advisories, &kev)
        .with_enricher(&enricher)
        .execute("custom-target")
        .expect("pipeline executes");

    assert_eq!(result.target, "custom-target");
    assert_eq!(result.skipped_components.len(), 1);
    assert_eq!(result.warnings.len(), 1);
    assert_eq!(result.matches.len(), 1);
    assert!(result.matches[0].in_kev);
    assert_eq!(result.matches[0].cvss_v3, Some(8.8));
}

#[test]
fn workspace_discovers_and_scans_multilanguage_monorepo_without_double_counting() {
    use ward_core::ScanOptions;
    use ward_core::workspace::{discover_workspace, run_workspace_scan};

    let dir = tempdir().expect("tempdir");
    let root = dir.path();

    // Rust workspace at root with a Cargo.lock and two crates
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/*\"]\n",
    )
    .expect("write Cargo.toml");
    fs::write(
        root.join("Cargo.lock"),
        "[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\n",
    )
    .expect("write Cargo.lock");
    fs::create_dir_all(root.join("crates/core")).expect("mkdir crates/core");
    fs::write(
        root.join("crates/core/Cargo.toml"),
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\n",
    )
    .expect("write crates/core/Cargo.toml");

    // Node app in apps/web
    fs::create_dir_all(root.join("apps/web")).expect("mkdir apps/web");
    fs::write(
        root.join("apps/web/package-lock.json"),
        json!({
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "web", "version": "1.0.0" },
                "node_modules/lodash": { "version": "4.17.21" }
            }
        })
        .to_string(),
    )
    .expect("write package-lock.json");

    // Python service in services/ml
    fs::create_dir_all(root.join("services/ml")).expect("mkdir services/ml");
    fs::write(
        root.join("services/ml/requirements.txt"),
        "requests==2.31.0\n",
    )
    .expect("write requirements.txt");

    // Go service in services/gateway
    fs::create_dir_all(root.join("services/gateway")).expect("mkdir services/gateway");
    fs::write(
        root.join("services/gateway/go.mod"),
        "module example.com/gateway\n\nrequire github.com/gin-gonic/gin v1.9.1\n",
    )
    .expect("write go.mod");

    let discovered = discover_workspace(root).expect("discover workspace");
    let rels: Vec<&str> = discovered
        .iter()
        .map(|p| p.relative_path.as_str())
        .collect();
    assert_eq!(rels[0], ".");
    assert!(rels.contains(&"crates/core"));
    assert!(rels.contains(&"apps/web"));
    assert!(rels.contains(&"services/ml"));
    assert!(rels.contains(&"services/gateway"));

    let cache = Cache::open(root.join(".cache.db")).expect("open cache");
    cache
        .save_kev_catalog(&json!({
            "vulnerabilities": [{ "cveID": "CVE-2023-0001" }]
        }))
        .expect("seed kev");
    cache
        .save_osv("pkg:cargo/serde@1.0.200", &[])
        .expect("seed serde");
    cache
        .save_osv("pkg:npm/lodash@4.17.21", &[])
        .expect("seed lodash");
    cache
        .save_osv(
            "pkg:pypi/requests@2.31.0",
            &[json!({
                "id": "PYSEC-2023-1",
                "aliases": ["CVE-2023-0001"],
                "database_specific": { "severity": "CRITICAL" }
            })],
        )
        .expect("seed requests");
    cache
        .save_osv("pkg:golang/github.com/gin-gonic/gin@v1.9.1", &[])
        .expect("seed gin");

    let opts = ScanOptions {
        target: root.to_string_lossy().to_string(),
        enrich: Vec::new(),
        sbom_author: None,
        sbom_supplier: None,
        hash_download: false,
        license_lookup: false,
        sbom_only: false,
        scope: Default::default(),
        notice: None,
    };
    let ws = run_workspace_scan(&opts, &cache).expect("workspace scan");

    // Total components = 4 (1 each in root, web, ml, gateway; 0 duplicated in crates/core)
    assert_eq!(ws.summary.total_components, 4);
    assert_eq!(ws.summary.total_matches, Some(1));
    assert_eq!(ws.summary.total_kev_hits, Some(1));
    assert!(ws.fails(FailOn::Kev));
    assert!(!ws.fails(FailOn::None));
    assert_eq!(ws.merged_sbom().components.len(), 4);
}

#[test]
fn native_scanner_supports_extended_ecosystems_os_dbs_and_binaries() {
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;
    use ward_core::sbom::NativeSbomScanner;
    use ward_core::sbom::native::binaries::inspect_binary_bytes;
    use ward_core::sbom::native::os_packages::{
        detect_os_distro, parse_apk_installed, parse_dpkg_status,
    };

    let dir = tempdir().expect("tempdir");

    fs::write(
        dir.path().join("yarn.lock"),
        "\"@scope/pkg@^1.0.0\":\n  version \"1.2.3\"\n",
    )
    .expect("yarn.lock");
    fs::write(
        dir.path().join("pnpm-lock.yaml"),
        "lockfileVersion: '9.0'\npackages:\n  chalk@5.3.0:\n    resolution: {}\n",
    )
    .expect("pnpm-lock.yaml");
    fs::write(
        dir.path().join("pom.xml"),
        "<project><dependencies><dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><version>2.0.12</version></dependency></dependencies></project>",
    )
    .expect("pom.xml");
    fs::write(
        dir.path().join("gradle.lockfile"),
        "com.google.guava:guava:33.0.0-jre=compileClasspath\n",
    )
    .expect("gradle.lockfile");
    fs::write(
        dir.path().join("Gemfile.lock"),
        "GEM\n  specs:\n    rack (3.0.9)\n",
    )
    .expect("Gemfile.lock");
    fs::write(
        dir.path().join("packages.lock.json"),
        json!({
            "version": 1,
            "dependencies": {
                "net8.0": {
                    "Newtonsoft.Json": { "resolved": "13.0.3" }
                }
            }
        })
        .to_string(),
    )
    .expect("packages.lock.json");
    fs::write(
        dir.path().join("pubspec.lock"),
        "packages:\n  http:\n    version: \"1.2.0\"\n",
    )
    .expect("pubspec.lock");
    fs::write(
        dir.path().join("Package.resolved"),
        json!({
            "pins": [{ "identity": "swift-nio", "location": "https://github.com/apple/swift-nio.git", "state": { "version": "2.64.0" } }]
        })
        .to_string(),
    )
    .expect("Package.resolved");
    fs::write(
        dir.path().join("mix.lock"),
        "%{\n  \"jason\": {:hex, :jason, \"1.4.1\", \"abc\", [:mix], [], \"hexpm\"},\n}\n",
    )
    .expect("mix.lock");

    let doc = NativeSbomScanner::with_default_parsers()
        .scan_path(dir.path())
        .expect("scan extended ecosystems");
    let purls: Vec<&str> = doc
        .components
        .iter()
        .filter_map(|c| c.purl.as_deref())
        .collect();

    assert!(purls.contains(&"pkg:npm/@scope/pkg@1.2.3"));
    assert!(purls.contains(&"pkg:npm/chalk@5.3.0"));
    assert!(purls.contains(&"pkg:maven/org.slf4j/slf4j-api@2.0.12"));
    assert!(purls.contains(&"pkg:maven/com.google.guava/guava@33.0.0-jre"));
    assert!(purls.contains(&"pkg:gem/rack@3.0.9"));
    assert!(purls.contains(&"pkg:nuget/Newtonsoft.Json@13.0.3"));
    assert!(purls.contains(&"pkg:pub/http@1.2.0"));
    assert!(purls.contains(&"pkg:swift/github.com/apple/swift-nio@2.64.0"));
    assert!(purls.contains(&"pkg:hex/jason@1.4.1"));

    // OS package DBs
    assert_eq!(
        detect_os_distro("NAME=\"Ubuntu\"\nID=ubuntu\n"),
        Some("ubuntu".to_string())
    );
    let dpkg = parse_dpkg_status(
        "Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.13-0ubuntu3\n\n",
        "ubuntu",
    );
    assert_eq!(
        dpkg[0].purl.as_deref(),
        Some("pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3?arch=amd64")
    );
    let apk = parse_apk_installed(
        "P:busybox\nV:1.36.1-r29\nA:x86_64\nL:GPL-2.0-only\n\n",
        "alpine",
    );
    assert_eq!(
        apk[0].purl.as_deref(),
        Some("pkg:apk/alpine/busybox@1.36.1-r29?arch=x86_64")
    );
    assert_eq!(apk[0].licenses, vec!["GPL-2.0-only"]);

    // Compiled binaries: Go BuildInfo + Rust cargo-auditable (zlib)
    let mut fake_elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
    fake_elf.extend_from_slice(b"dep\tgithub.com/spf13/cobra\tv1.8.0\th1:abc\n");
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(br#"{"packages":[{"name":"tokio","version":"1.37.0"}]}"#)
        .expect("zlib write");
    fake_elf.extend_from_slice(&encoder.finish().expect("zlib finish"));

    let bin_components = inspect_binary_bytes(&fake_elf);
    let bin_purls: Vec<&str> = bin_components
        .iter()
        .filter_map(|c| c.purl.as_deref())
        .collect();
    assert!(bin_purls.contains(&"pkg:golang/github.com/spf13/cobra@v1.8.0"));
    assert!(bin_purls.contains(&"pkg:cargo/tokio@1.37.0"));
}

#[test]
fn native_container_scanner_handles_docker_tar_whiteouts_and_oci_layout() {
    use ward_core::sbom::NativeSbomScanner;
    use ward_core::sbom::native::container::{
        ImageReference, parse_image_reference, split_image_name_version,
    };

    // Image reference parsing & name/version splitting
    assert_eq!(
        parse_image_reference("alpine:3.20"),
        Some(ImageReference {
            registry: "registry-1.docker.io".to_string(),
            repository: "library/alpine".to_string(),
            reference: "3.20".to_string(),
        })
    );
    assert_eq!(
        parse_image_reference("oci://ghcr.io/org/app:v1.2.3"),
        Some(ImageReference {
            registry: "ghcr.io".to_string(),
            repository: "org/app".to_string(),
            reference: "v1.2.3".to_string(),
        })
    );
    assert_eq!(
        split_image_name_version("alpine:3.20"),
        ("alpine".to_string(), Some("3.20".to_string()))
    );
    assert_eq!(
        split_image_name_version("oci://ghcr.io/org/app:v1.2.3"),
        ("ghcr.io/org/app".to_string(), Some("v1.2.3".to_string()))
    );
    assert_eq!(
        split_image_name_version("alpine@sha256:abc123"),
        ("alpine".to_string(), Some("sha256:abc123".to_string()))
    );

    fn build_tar_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, *path, *data)
                .expect("append tar entry");
        }
        builder.into_inner().expect("finish tar")
    }

    // Layer 1: Alpine OS + stale requirements.txt + apk DB
    let layer1 = build_tar_bytes(&[
        ("etc/os-release", b"ID=alpine\n"),
        ("lib/apk/db/installed", b"P:musl\nV:1.2.5-r0\nA:x86_64\n\n"),
        ("app/requirements.txt", b"oldpkg==1.0.0\n"),
    ]);
    // Layer 2: whiteouts oldpkg requirements.txt, adds new Cargo.lock
    let layer2 = build_tar_bytes(&[
        ("app/.wh.requirements.txt", b""),
        (
            "app/Cargo.lock",
            b"[[package]]\nname = \"ring\"\nversion = \"0.17.8\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
        ),
    ]);

    let manifest = json!([{
        "RepoTags": ["demo/app:2.1.0"],
        "Layers": ["layer1.tar", "layer2.tar"]
    }])
    .to_string();

    let docker_tar = build_tar_bytes(&[
        ("manifest.json", manifest.as_bytes()),
        ("layer1.tar", &layer1),
        ("layer2.tar", &layer2),
    ]);

    let dir = tempdir().expect("tempdir");
    let tar_path = dir.path().join("image.tar");
    fs::write(&tar_path, &docker_tar).expect("write image.tar");

    let doc = NativeSbomScanner::with_default_parsers()
        .scan_path(&tar_path)
        .expect("scan docker tar");
    assert_eq!(doc.metadata.name.as_deref(), Some("demo/app"));
    assert_eq!(doc.metadata.version.as_deref(), Some("2.1.0"));
    let cdx = serialize_cyclonedx(&doc);
    assert_eq!(cdx["metadata"]["component"]["name"], "demo/app");
    assert_eq!(cdx["metadata"]["component"]["version"], "2.1.0");
    let purls: Vec<&str> = doc
        .components
        .iter()
        .filter_map(|c| c.purl.as_deref())
        .collect();
    assert!(purls.contains(&"pkg:apk/alpine/musl@1.2.5-r0?arch=x86_64"));
    assert!(purls.contains(&"pkg:cargo/ring@0.17.8"));
    // Whiteout in layer2 removed app/requirements.txt from layer1!
    assert!(!purls.contains(&"pkg:pypi/oldpkg@1.0.0"));

    // OCI Image Layout directory
    let oci_dir = dir.path().join("oci-img");
    let blobs = oci_dir.join("blobs/sha256");
    fs::create_dir_all(&blobs).expect("mkdir blobs");
    fs::write(
        oci_dir.join("oci-layout"),
        r#"{"imageLayoutVersion":"1.0.0"}"#,
    )
    .expect("oci-layout");
    let write_blob = |data: &[u8]| {
        use sha2::Digest;
        let hex: String = sha2::Sha256::digest(data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        fs::write(blobs.join(&hex), data).expect("write blob");
        format!("sha256:{hex}")
    };
    let oci_manifest = json!({
        "layers": [{ "digest": write_blob(&layer1) }]
    })
    .to_string();
    let manifest_digest = write_blob(oci_manifest.as_bytes());
    fs::write(
        oci_dir.join("index.json"),
        json!({ "manifests": [{ "digest": manifest_digest }] }).to_string(),
    )
    .expect("write index.json");

    let oci_doc = NativeSbomScanner::with_default_parsers()
        .scan_path(&oci_dir)
        .expect("scan oci layout");
    assert_eq!(
        oci_doc.metadata.version.as_deref(),
        Some(manifest_digest.as_str())
    );
    let oci_purls: Vec<&str> = oci_doc
        .components
        .iter()
        .filter_map(|c| c.purl.as_deref())
        .collect();
    assert!(oci_purls.contains(&"pkg:apk/alpine/musl@1.2.5-r0?arch=x86_64"));
    assert!(oci_purls.contains(&"pkg:pypi/oldpkg@1.0.0"));
}

#[test]
fn native_scanner_supports_cpp_embedded_arduino_and_top50_ecosystems() {
    use ward_core::sbom::NativeSbomScanner;

    let dir = tempdir().expect("tempdir");

    // C/C++ & Embedded / Arduino / IoT
    fs::write(
        dir.path().join("conan.lock"),
        json!({ "requires": ["zlib/1.3.1#abc123"] }).to_string(),
    )
    .expect("conan.lock");
    fs::write(
        dir.path().join("vcpkg.json"),
        json!({ "overrides": [{ "name": "fmt", "version": "10.2.1" }] }).to_string(),
    )
    .expect("vcpkg.json");
    fs::write(
        dir.path().join("sketch.yaml"),
        "profiles:\n  uno:\n    platforms:\n      - platform: arduino:avr (1.8.6)\n    libraries:\n      - WiFiNINA (1.8.14)\n",
    )
    .expect("sketch.yaml");
    fs::write(
        dir.path().join("library.properties"),
        "name=ArduinoJson\nversion=7.0.4\n",
    )
    .expect("library.properties");
    fs::write(
        dir.path().join("platformio.ini"),
        "[env:esp32]\nplatform = espressif32@6.5.0\nlib_deps =\n    bblanchon/ArduinoJson@^7.0.4\n",
    )
    .expect("platformio.ini");
    fs::write(
        dir.path().join("dependencies.lock"),
        "dependencies:\n  espressif/led_strip:\n    version: 2.5.3\n",
    )
    .expect("dependencies.lock");
    fs::write(
        dir.path().join("west.yml"),
        "manifest:\n  projects:\n    - name: zephyr\n      revision: v3.6.0\n",
    )
    .expect("west.yml");
    fs::create_dir_all(dir.path().join("usr/lib/opkg")).expect("mkdir opkg");
    fs::write(
        dir.path().join("usr/lib/opkg/status"),
        "Package: dnsmasq\nVersion: 2.90-1\nArchitecture: mips_24kc\n\n",
    )
    .expect("opkg status");

    // Top-50 additional languages & IaC
    fs::write(
        dir.path().join("Podfile.lock"),
        "PODS:\n  - Alamofire (5.9.1)\n",
    )
    .expect("Podfile.lock");
    fs::write(
        dir.path().join("renv.lock"),
        json!({ "Packages": { "ggplot2": { "Package": "ggplot2", "Version": "3.5.0" } } })
            .to_string(),
    )
    .expect("renv.lock");
    fs::write(
        dir.path().join("Manifest.toml"),
        "[[deps.DataFrames]]\nversion = \"1.6.1\"\n",
    )
    .expect("Manifest.toml");
    fs::write(
        dir.path().join("build.zig.zon"),
        ".{\n  .dependencies = .{\n    .zap = .{\n      .url = \"https://github.com/zigzap/zap/archive/refs/tags/v0.5.0.tar.gz\",\n    },\n  },\n}\n",
    )
    .expect("build.zig.zon");
    fs::write(
        dir.path().join("rebar.lock"),
        "[{\"1.2.0\",[{<<\"cowboy\">>,{pkg,<<\"cowboy\">>,<<\"2.12.0\">>},0}]}].\n",
    )
    .expect("rebar.lock");
    fs::write(
        dir.path().join("shard.lock"),
        "version: 2.0\nshards:\n  kemal:\n    version: 1.4.0\n",
    )
    .expect("shard.lock");
    fs::write(
        dir.path().join("cabal.project.freeze"),
        "constraints: any.aeson ==2.2.1.0,\n",
    )
    .expect("cabal.project.freeze");
    fs::write(
        dir.path().join("cpanfile.snapshot"),
        "DISTRIBUTIONS\n  Mojolicious-9.36\n",
    )
    .expect("cpanfile.snapshot");
    fs::write(
        dir.path().join(".terraform.lock.hcl"),
        "provider \"registry.terraform.io/hashicorp/aws\" {\n  version = \"5.46.0\"\n}\n",
    )
    .expect(".terraform.lock.hcl");

    let doc = NativeSbomScanner::with_default_parsers()
        .scan_path(dir.path())
        .expect("scan embedded and top-50 ecosystems");
    let purls: Vec<&str> = doc
        .components
        .iter()
        .filter_map(|c| c.purl.as_deref())
        .collect();

    assert!(purls.contains(&"pkg:conan/zlib@1.3.1"));
    assert!(purls.contains(&"pkg:generic/vcpkg/fmt@10.2.1"));
    assert!(purls.contains(&"pkg:generic/arduino/arduino-avr@1.8.6"));
    assert!(purls.contains(&"pkg:generic/arduino/WiFiNINA@1.8.14"));
    assert!(purls.contains(&"pkg:generic/arduino/ArduinoJson@7.0.4"));
    assert!(purls.contains(&"pkg:generic/platformio/espressif32@6.5.0"));
    assert!(purls.contains(&"pkg:github/bblanchon/ArduinoJson@7.0.4"));
    assert!(purls.contains(&"pkg:generic/espidf/espressif/led_strip@2.5.3"));
    assert!(purls.contains(&"pkg:generic/zephyr/zephyr@v3.6.0"));
    assert!(purls.contains(&"pkg:generic/opkg/dnsmasq@2.90-1?arch=mips_24kc"));
    assert!(purls.contains(&"pkg:cocoapods/Alamofire@5.9.1"));
    assert!(purls.contains(&"pkg:cran/ggplot2@3.5.0"));
    assert!(purls.contains(&"pkg:generic/julia/DataFrames@1.6.1"));
    assert!(purls.contains(&"pkg:generic/zig/zap@0.5.0"));
    assert!(purls.contains(&"pkg:hex/cowboy@2.12.0"));
    assert!(purls.contains(&"pkg:generic/shards/kemal@1.4.0"));
    assert!(purls.contains(&"pkg:hackage/aeson@2.2.1.0"));
    assert!(purls.contains(&"pkg:cpan/Mojolicious@9.36"));
    assert!(purls.contains(&"pkg:generic/terraform/registry.terraform.io/hashicorp/aws@5.46.0"));
}

#[test]
fn cvss_vector_scoring_moderate_mapping_and_real_osv_advisories() {
    let cdx = json!({
        "bomFormat": "CycloneDX",
        "components": [
            {
                "name": "urllib3",
                "version": "1.26.4",
                "purl": "pkg:pypi/urllib3@1.26.4"
            },
            {
                "name": "lodash",
                "version": "4.17.20",
                "purl": "pkg:npm/lodash@4.17.20"
            }
        ]
    });
    let doc = parse_cyclonedx(cdx.as_object().expect("object"));

    // Real-world OSV payloads:
    // 1. PyPI advisory with CVSS v3.1 vector ONLY (no database_specific.severity) -> CRITICAL (9.8)
    // 2. GHSA advisory with database_specific.severity = "MODERATE" -> mapped to "MEDIUM"
    let mut osv_by_purl = HashMap::new();
    osv_by_purl.insert(
        "pkg:pypi/urllib3@1.26.4".to_string(),
        vec![json!({
            "id": "PYSEC-2021-108",
            "aliases": ["CVE-2021-33503"],
            "severity": [{
                "type": "CVSS_V3",
                "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
            }]
        })],
    );
    osv_by_purl.insert(
        "pkg:npm/lodash@4.17.20".to_string(),
        vec![json!({
            "id": "GHSA-35jh-r3h4-6jhm",
            "aliases": ["CVE-2021-23337"],
            "database_specific": { "severity": "MODERATE" }
        })],
    );

    let matches = merge_matches(&doc.components, &osv_by_purl, &HashMap::new());
    let py = matches
        .iter()
        .find(|m| m.osv_id.as_deref() == Some("PYSEC-2021-108"))
        .expect("py match");
    assert_eq!(py.cvss_v3, Some(9.8));
    assert_eq!(py.severity.as_deref(), Some("CRITICAL"));

    let ghsa = matches
        .iter()
        .find(|m| m.osv_id.as_deref() == Some("GHSA-35jh-r3h4-6jhm"))
        .expect("ghsa match");
    assert_eq!(ghsa.severity.as_deref(), Some("MEDIUM"));

    let result = ScanResult {
        target: "real-osv".to_string(),
        scanned_at: Timestamp::now(),
        sbom: doc,
        matches,
        triaged: Vec::new(),
        skipped_components: Vec::new(),
        unverified_components: Vec::new(),
        warnings: Vec::new(),
        kev_catalog: None,
    };
    assert!(result.fails(FailOn::Critical));
    assert!(result.fails(FailOn::High));
}

#[test]
fn sbom_includes_dependency_graph_hashes_and_complete_spdx_relationships() {
    use ward_core::sbom::NativeSbomScanner;

    let dir = tempdir().expect("tempdir");

    // Cargo.lock with dependency relationship + SHA-256 checksum
    fs::write(
        dir.path().join("Cargo.lock"),
        "\
[[package]]
name = \"app\"
version = \"0.1.0\"
dependencies = [
 \"serde 1.0.200\",
]

[[package]]
name = \"serde\"
version = \"1.0.200\"
checksum = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"
",
    )
    .expect("Cargo.lock");

    // Go go.mod + sibling go.sum
    fs::write(
        dir.path().join("go.mod"),
        "module example.com/app\n\nrequire github.com/gin-gonic/gin v1.9.1\n",
    )
    .expect("go.mod");
    fs::write(
        dir.path().join("go.sum"),
        "github.com/gin-gonic/gin v1.9.1 h1:AQIDBA==\ngithub.com/gin-gonic/gin v1.9.1/go.mod h1:BQYHCA==\n",
    )
    .expect("go.sum");

    // package-lock.json with SRI integrity decoded to hex + dependency link + license
    fs::write(
        dir.path().join("package-lock.json"),
        json!({
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "web", "version": "1.0.0" },
                "node_modules/a": {
                    "version": "1.0.0",
                    "license": "MIT",
                    "integrity": "sha256-AQIDBA==",
                    "dependencies": { "b": "^2.0.0" }
                },
                "node_modules/b": {
                    "version": "2.0.0"
                }
            }
        })
        .to_string(),
    )
    .expect("package-lock.json");

    let doc = NativeSbomScanner::with_default_parsers()
        .scan_path(dir.path())
        .expect("scan");

    // The go.sum hash covers the module's files, not the archive, so it is a property.
    let gin = doc
        .components
        .iter()
        .find(|c| c.name == "github.com/gin-gonic/gin")
        .expect("gin");
    assert_eq!(
        gin.properties.get("go:h1").map(String::as_str),
        Some("h1:AQIDBA==")
    );
    assert!(gin.hashes.is_empty());

    // Verify npm hex hash + dependency link
    let pkg_a = doc
        .components
        .iter()
        .find(|c| c.name == "a")
        .expect("pkg a");
    assert_eq!(
        pkg_a.hashes.get("SHA-256").map(String::as_str),
        Some("01020304")
    );
    assert!(pkg_a.dependencies.contains(&"pkg:npm/b@2.0.0".to_string()));

    // Verify CycloneDX 1.6 emits top-level `dependencies` array
    let cdx = serialize_cyclonedx(&doc);
    let cdx_deps = cdx["dependencies"].as_array().expect("cdx dependencies");
    assert!(cdx_deps.iter().any(|d| {
        // `app` has no `source`, so it is a local package and gets no registry PURL.
        d["ref"] == "cargo:app@0.1.0"
            && d["dependsOn"]
                .as_array()
                .map(|a| a.contains(&json!("pkg:cargo/serde@1.0.200")))
                .unwrap_or(false)
    }));

    // Verify SPDX 2.3 emits checksums + DESCRIBES + DEPENDS_ON relationships
    let spdx = cyclonedx_to_spdx(&doc);
    let rels = spdx["relationships"]
        .as_array()
        .expect("spdx relationships");
    assert!(
        rels.iter()
            .any(|r| r["relationshipType"] == "DESCRIBES"
                && r["relatedSpdxElement"] == "SPDXRef-Root")
    );
    assert!(rels.iter().any(|r| {
        r["spdxElementId"] == "SPDXRef-app-0-1-0"
            && r["relationshipType"] == "DEPENDS_ON"
            && r["relatedSpdxElement"] == "SPDXRef-serde-1-0-200"
    }));
    let spdx_pkgs = spdx["packages"].as_array().expect("spdx packages");
    let spdx_serde = spdx_pkgs
        .iter()
        .find(|p| p["name"] == "serde")
        .expect("spdx serde");
    assert_eq!(spdx_serde["checksums"][0]["algorithm"], "SHA256");
}

#[test]
fn sarif_markdown_and_extension_inference_work() {
    use std::path::Path;
    use ward_core::models::VulnMatch;
    use ward_core::report::{infer_format_from_path, render_markdown, render_sarif};

    assert_eq!(
        infer_format_from_path(Path::new("results.sarif")),
        Some(OutputFormat::Sarif)
    );
    assert_eq!(
        infer_format_from_path(Path::new("results.sarif.json")),
        Some(OutputFormat::Sarif)
    );
    assert_eq!(
        infer_format_from_path(Path::new("comment.md")),
        Some(OutputFormat::Markdown)
    );
    assert_eq!(
        infer_format_from_path(Path::new("sbom.cdx.json")),
        Some(OutputFormat::Cyclonedx)
    );
    assert_eq!(
        infer_format_from_path(Path::new("sbom.spdx.json")),
        Some(OutputFormat::Spdx)
    );
    assert_eq!(
        infer_format_from_path(Path::new("scan.json")),
        Some(OutputFormat::Json)
    );
    assert_eq!(infer_format_from_path(Path::new("scan.txt")), None);

    let result = ScanResult {
        target: "app".to_string(),
        scanned_at: Timestamp::now(),
        sbom: Default::default(),
        triaged: Vec::new(),
        matches: vec![VulnMatch {
            dependency_scope: None,
            purl: "pkg:pypi/urllib3@1.26.4".to_string(),
            component_name: Some("urllib3".to_string()),
            component_version: Some("1.26.4".to_string()),
            osv_id: Some("PYSEC-2021-108".to_string()),
            cve_id: Some("CVE-2021-33503".to_string()),
            severity: Some("CRITICAL".to_string()),
            cvss_v3: Some(9.8),
            cvss_v4: None,
            cvss_v2: None,
            score_incomplete: false,
            score_lookup_failed: false,
            score_missing: false,
            euvd_exploited_since: None,
            kev_due_date: None,
            epss: None,
            epss_percentile: None,
            euvd_id: None,
            in_euvd_kev: false,
            fixed_versions: Vec::new(),
            in_kev: true,
            kev_added_at: None,
            kev_ransomware: None,
            aliases: vec!["CVE-2021-33503".to_string()],
            upstream: Vec::new(),
            advisory_cves: None,
            distributor_rating: None,
            severity_source: None,
            merged_advisories: Vec::new(),
            cves: Vec::new(),
            malicious: false,
            status: "open".to_string(),
            vex_status: None,
            triage: None,
            summary: Some("ReDoS in urllib3".to_string()),
        }],
        skipped_components: Vec::new(),
        unverified_components: Vec::new(),
        warnings: Vec::new(),
        kev_catalog: None,
    };

    let sarif = render_sarif(&result);
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "Ward");
    assert_eq!(
        sarif["runs"][0]["tool"]["driver"]["rules"][0]["id"],
        "CVE-2021-33503"
    );
    assert_eq!(
        sarif["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"],
        "9.8"
    );
    assert_eq!(sarif["runs"][0]["results"][0]["level"], "error");

    let md = render_markdown(&result);
    assert!(md.contains("| Package | Version | ID | Severity | Exploited (KEV/EUVD) | Fix |"));
    assert!(md.contains("| `urllib3` | `1.26.4` | `CVE-2021-33503` | `CRITICAL` | **KEV** |"));

    let unverified_only = ScanResult {
        target: "offline-app".to_string(),
        scanned_at: Timestamp::now(),
        sbom: Default::default(),
        matches: Vec::new(),
        triaged: Vec::new(),
        skipped_components: Vec::new(),
        unverified_components: vec![ward_core::models::Component {
            component_type: "library".to_string(),
            bom_ref: Some("pkg:cargo/foo@1.0.0".to_string()),
            name: "foo".to_string(),
            version: Some("1.0.0".to_string()),
            purl: Some("pkg:cargo/foo@1.0.0".to_string()),
            supplier: None,
            licenses: Vec::new(),
            hashes: std::collections::BTreeMap::new(),
            dependencies: Vec::new(),
            properties: std::collections::BTreeMap::new(),
            skipped_reason: None,
        }],
        warnings: Vec::new(),
        kev_catalog: None,
    };
    let unverified_md = render_markdown(&unverified_only);
    assert!(unverified_md.contains(
        "No vulnerability matches among verified components; 1 component(s) could not be verified."
    ));
    assert!(!unverified_md.contains("No vulnerability matches found."));
}

#[test]
fn embedded_dependency_graphs_arduino_platformio_zephyr_conan_opkg_espidf() {
    use ward_core::sbom::native::NativeSbomScanner;

    let dir = tempdir().expect("tempdir");

    // Arduino: sketch.yaml (library -> platform) + library.properties (depends= cross-file)
    fs::write(
        dir.path().join("sketch.yaml"),
        "profiles:\n  uno:\n    platforms:\n      - platform: arduino:avr (1.8.6)\n    libraries:\n      - WiFiNINA (1.8.14)\n      - Adafruit BusIO (1.16.1)\n",
    )
    .expect("sketch.yaml");
    fs::create_dir_all(dir.path().join("libs/sensor")).expect("mkdir arduino lib");
    fs::write(
        dir.path().join("libs/sensor/library.properties"),
        "name=Adafruit BME280\nversion=2.2.4\ndepends=Adafruit BusIO (>= 1.14.0), Wire\n",
    )
    .expect("library.properties");

    // PlatformIO: platformio.ini (lib_deps -> platform) + library.json (dependencies cross-file)
    fs::write(
        dir.path().join("platformio.ini"),
        "[env:esp32]\nplatform = espressif32@6.5.0\nlib_deps =\n    bblanchon/ArduinoJson@^7.0.4\n",
    )
    .expect("platformio.ini");
    fs::create_dir_all(dir.path().join("pio_lib")).expect("mkdir pio lib");
    fs::write(
        dir.path().join("pio_lib/library.json"),
        json!({
            "name": "MyTelemetry",
            "version": "1.2.0",
            "dependencies": [
                { "owner": "bblanchon", "name": "ArduinoJson", "version": "^7.0.0" }
            ]
        })
        .to_string(),
    )
    .expect("library.json");

    // Zephyr: west.yml (zephyr import: true -> mbedtls, cmsis) + zephyr/module.yml (mbedtls -> cmsis)
    fs::write(
        dir.path().join("west.yml"),
        "manifest:\n  projects:\n    - name: zephyr\n      revision: v3.6.0\n      import: true\n    - name: mbedtls\n      revision: v3.5.2\n    - name: cmsis\n      revision: v5.9.0\n",
    )
    .expect("west.yml");
    fs::create_dir_all(dir.path().join("modules/mbedtls/zephyr")).expect("mkdir zephyr module");
    fs::write(
        dir.path().join("modules/mbedtls/zephyr/module.yml"),
        "name: mbedtls\ndepends:\n  - cmsis\n",
    )
    .expect("module.yml");

    // Conan v1 graph_lock.nodes
    fs::write(
        dir.path().join("conan.lock"),
        json!({
            "graph_lock": {
                "nodes": {
                    "1": { "ref": "openssl/3.2.1#abc", "requires": ["2"] },
                    "2": { "ref": "zlib/1.3.1#def" }
                }
            }
        })
        .to_string(),
    )
    .expect("conan.lock");

    // opkg status with Depends + Provides
    fs::create_dir_all(dir.path().join("usr/lib/opkg")).expect("mkdir opkg");
    fs::write(
        dir.path().join("usr/lib/opkg/status"),
        "Package: curl\nVersion: 8.6.0-1\nArchitecture: mips_24kc\nDepends: libopenssl3 (>= 3.0.0), libc\n\n\
         Package: libopenssl3\nVersion: 3.0.13-1\nArchitecture: mips_24kc\nProvides: libcrypto\nDepends: zlib\n\n\
         Package: zlib\nVersion: 1.3.1-1\nArchitecture: mips_24kc\n\n",
    )
    .expect("opkg status");

    // ESP-IDF dependencies.lock with nested dependencies
    fs::write(
        dir.path().join("dependencies.lock"),
        "dependencies:\n  espressif/mdns:\n    version: 1.2.3\n    dependencies:\n      espressif/esp_netif:\n        version: \"^1.0\"\n  espressif/esp_netif:\n    version: 1.0.2\n",
    )
    .expect("dependencies.lock");

    let doc = NativeSbomScanner::with_default_parsers()
        .scan_path(dir.path())
        .expect("scan embedded graphs");

    let deps_of = |purl: &str| -> Vec<String> {
        doc.components
            .iter()
            .find(|c| c.purl.as_deref() == Some(purl))
            .unwrap_or_else(|| panic!("missing component {purl}"))
            .dependencies
            .clone()
    };

    // Arduino
    assert!(
        deps_of("pkg:generic/arduino/WiFiNINA@1.8.14")
            .contains(&"pkg:generic/arduino/arduino-avr@1.8.6".to_string())
    );
    assert!(
        deps_of("pkg:generic/arduino/Adafruit-BME280@2.2.4")
            .contains(&"pkg:generic/arduino/Adafruit-BusIO@1.16.1".to_string())
    );

    // PlatformIO
    assert!(
        deps_of("pkg:github/bblanchon/ArduinoJson@7.0.4")
            .contains(&"pkg:generic/platformio/espressif32@6.5.0".to_string())
    );
    assert!(
        deps_of("pkg:generic/platformio/MyTelemetry@1.2.0")
            .contains(&"pkg:github/bblanchon/ArduinoJson@7.0.4".to_string())
    );

    // Zephyr
    let zephyr_deps = deps_of("pkg:generic/zephyr/zephyr@v3.6.0");
    assert!(zephyr_deps.contains(&"pkg:generic/zephyr/mbedtls@v3.5.2".to_string()));
    assert!(zephyr_deps.contains(&"pkg:generic/zephyr/cmsis@v5.9.0".to_string()));
    assert!(
        deps_of("pkg:generic/zephyr/mbedtls@v3.5.2")
            .contains(&"pkg:generic/zephyr/cmsis@v5.9.0".to_string())
    );

    // Conan v1
    assert!(deps_of("pkg:conan/openssl@3.2.1").contains(&"pkg:conan/zlib@1.3.1".to_string()));

    // opkg
    assert!(
        deps_of("pkg:generic/opkg/curl@8.6.0-1?arch=mips_24kc")
            .contains(&"pkg:generic/opkg/libopenssl3@3.0.13-1?arch=mips_24kc".to_string())
    );
    assert!(
        deps_of("pkg:generic/opkg/libopenssl3@3.0.13-1?arch=mips_24kc")
            .contains(&"pkg:generic/opkg/zlib@1.3.1-1?arch=mips_24kc".to_string())
    );

    // ESP-IDF
    assert!(
        deps_of("pkg:generic/espidf/espressif/mdns@1.2.3")
            .contains(&"pkg:generic/espidf/espressif/esp_netif@1.0.2".to_string())
    );

    // Verify CycloneDX 1.6 & SPDX 2.3 serialization preserve the graph without unresolved placeholders
    let cdx = serialize_cyclonedx(&doc);
    let cdx_deps = cdx["dependencies"].as_array().expect("cdx dependencies");
    assert!(cdx_deps.iter().all(|entry| {
        entry["dependsOn"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .all(|v| !v.as_str().unwrap_or("").starts_with("dep:"))
            })
            .unwrap_or(true)
    }));
    let spdx = cyclonedx_to_spdx(&doc);
    let rels = spdx["relationships"].as_array().expect("spdx rels");
    assert!(rels.iter().any(|r| {
        r["spdxElementId"] == "SPDXRef-openssl-3-2-1"
            && r["relationshipType"] == "DEPENDS_ON"
            && r["relatedSpdxElement"] == "SPDXRef-zlib-1-3-1"
    }));
}

#[test]
fn os_and_language_lockfile_dependency_graphs() {
    use ward_core::sbom::native::NativeSbomScanner;

    let dir = tempdir().expect("tempdir");

    // dpkg
    fs::create_dir_all(dir.path().join("var/lib/dpkg")).expect("mkdir dpkg");
    fs::write(
        dir.path().join("var/lib/dpkg/status"),
        "Package: curl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 7.88.1-10\nDepends: libssl3 (>= 3.0.0)\n\n\
         Package: libssl3\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.11-1\n\n",
    )
    .expect("dpkg status");

    // apk
    fs::create_dir_all(dir.path().join("lib/apk/db")).expect("mkdir apk");
    fs::write(
        dir.path().join("lib/apk/db/installed"),
        "P:curl\nV:8.5.0-r0\nA:x86_64\nD:so:libssl.so.3\n\n\
         P:libssl3\nV:3.1.4-r5\nA:x86_64\np:so:libssl.so.3=3.1.4-r5\n\n",
    )
    .expect("apk installed");

    // Composer
    fs::write(
        dir.path().join("composer.lock"),
        json!({
            "packages": [
                {
                    "name": "guzzlehttp/guzzle",
                    "version": "7.8.1",
                    "require": { "php": "^7.2.5 || ^8.0", "psr/http-client": "^1.0" }
                },
                { "name": "psr/http-client", "version": "1.0.3" }
            ]
        })
        .to_string(),
    )
    .expect("composer.lock");

    // NuGet packages.lock.json
    fs::write(
        dir.path().join("packages.lock.json"),
        json!({
            "version": 1,
            "dependencies": {
                "net8.0": {
                    "Serilog.Sinks.Console": {
                        "resolved": "5.0.1",
                        "dependencies": { "Serilog": "3.1.1" }
                    },
                    "Serilog": { "resolved": "3.1.1" }
                }
            }
        })
        .to_string(),
    )
    .expect("packages.lock.json");

    // Ruby Gemfile.lock
    fs::write(
        dir.path().join("Gemfile.lock"),
        "GEM\n  specs:\n    rails (7.1.3)\n      rack (>= 2.2.4)\n    rack (3.0.9)\n",
    )
    .expect("Gemfile.lock");

    // Python poetry.lock & uv.lock
    fs::write(
        dir.path().join("poetry.lock"),
        "[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\n\n[package.dependencies]\nurllib3 = \">=1.21.1\"\n\n[[package]]\nname = \"urllib3\"\nversion = \"2.2.1\"\n",
    )
    .expect("poetry.lock");
    fs::write(
        dir.path().join("uv.lock"),
        "[[package]]\nname = \"httpx\"\nversion = \"0.27.0\"\ndependencies = [\n    { name = \"anyio\" },\n]\n\n[[package]]\nname = \"anyio\"\nversion = \"4.3.0\"\n",
    )
    .expect("uv.lock");

    let doc = NativeSbomScanner::with_default_parsers()
        .scan_path(dir.path())
        .expect("scan os and language graphs");

    let deps_of = |purl: &str| -> Vec<String> {
        doc.components
            .iter()
            .find(|c| c.purl.as_deref() == Some(purl))
            .unwrap_or_else(|| panic!("missing component {purl}"))
            .dependencies
            .clone()
    };

    assert!(
        deps_of("pkg:deb/debian/curl@7.88.1-10?arch=amd64")
            .contains(&"pkg:deb/debian/libssl3@3.0.11-1?arch=amd64".to_string())
    );
    assert!(
        deps_of("pkg:apk/alpine/curl@8.5.0-r0?arch=x86_64")
            .contains(&"pkg:apk/alpine/libssl3@3.1.4-r5?arch=x86_64".to_string())
    );
    assert!(
        deps_of("pkg:composer/guzzlehttp/guzzle@7.8.1")
            .contains(&"pkg:composer/psr/http-client@1.0.3".to_string())
    );
    assert!(
        deps_of("pkg:nuget/Serilog.Sinks.Console@5.0.1")
            .contains(&"pkg:nuget/Serilog@3.1.1".to_string())
    );
    assert!(deps_of("pkg:gem/rails@7.1.3").contains(&"pkg:gem/rack@3.0.9".to_string()));
    assert!(deps_of("pkg:pypi/requests@2.31.0").contains(&"pkg:pypi/urllib3@2.2.1".to_string()));
    assert!(deps_of("pkg:pypi/httpx@0.27.0").contains(&"pkg:pypi/anyio@4.3.0".to_string()));
}

#[test]
fn epss_and_euvd_parsers_and_report_rendering() {
    use ward_core::epss::parse_epss_response;
    use ward_core::euvd::parse_euvd_response;
    use ward_core::models::{FailOn, ScanResult, VulnMatch};
    use ward_core::providers::apply_euvd_record;
    use ward_core::report::{render_markdown, render_sarif};

    let epss_payload = json!({
        "status": "OK",
        "data": [
            {
                "cve": "CVE-2021-40438",
                "epss": "0.972240000",
                "percentile": "0.999900000",
                "date": "2026-01-01"
            }
        ]
    });
    let epss_map = parse_epss_response(&epss_payload);
    let score = epss_map.get("CVE-2021-40438").expect("epss score");
    assert!((score.epss - 0.97224).abs() < 1e-6);
    assert!((score.percentile - 0.9999).abs() < 1e-6);

    let euvd_payload = json!({
        "total": 1,
        "items": [
            {
                "id": "EUVD-2021-40438",
                "aliases": "CVE-2021-40438\n",
                "baseScore": 9.0,
                "baseScoreVersion": "3.1",
                "epss": 97.22,
                "exploitedSince": "Dec 1, 2021, 12:00:00 AM"
            }
        ]
    });
    let euvd = parse_euvd_response(&euvd_payload, "CVE-2021-40438").expect("euvd record");
    assert_eq!(euvd.euvd_id, "EUVD-2021-40438");
    assert!(euvd.exploited);
    assert_eq!(euvd.scores.v3, Some(9.0));

    // Start with empty severity and cvss_v3 (typical for advisories without OSV severity)
    // and apply the EUVD record via apply_euvd_record.
    let mut enriched_match = VulnMatch {
        dependency_scope: None,
        purl: "pkg:cargo/demo@1.0.0".to_string(),
        component_name: Some("demo".to_string()),
        component_version: Some("1.0.0".to_string()),
        osv_id: Some("RUSTSEC-2021-0001".to_string()),
        cve_id: Some("CVE-2021-40438".to_string()),
        severity: None,
        cvss_v3: None,
        cvss_v4: None,
        cvss_v2: None,
        score_incomplete: false,
        score_lookup_failed: false,
        score_missing: false,
        euvd_exploited_since: None,
        kev_due_date: None,
        epss: Some(score.epss),
        epss_percentile: Some(score.percentile),
        euvd_id: None,
        in_euvd_kev: false,
        fixed_versions: Vec::new(),
        in_kev: false,
        kev_added_at: None,
        kev_ransomware: None,
        aliases: vec!["CVE-2021-40438".to_string()],
        upstream: Vec::new(),
        advisory_cves: None,
        distributor_rating: None,
        severity_source: None,
        merged_advisories: Vec::new(),
        cves: Vec::new(),
        malicious: false,
        status: "open".to_string(),
        vex_status: None,
        triage: None,
        summary: Some("SSRF vulnerability".to_string()),
    };
    apply_euvd_record(&mut enriched_match, euvd);
    assert_eq!(enriched_match.cvss_v3, Some(9.0));
    assert_eq!(enriched_match.severity.as_deref(), Some("CRITICAL"));
    assert!(enriched_match.in_euvd_kev);
    assert!(enriched_match.is_exploited());

    let result = ScanResult {
        target: "demo".to_string(),
        scanned_at: Timestamp::now(),
        sbom: Default::default(),
        matches: vec![enriched_match],
        triaged: Vec::new(),
        skipped_components: Vec::new(),
        unverified_components: Vec::new(),
        warnings: Vec::new(),
        kev_catalog: None,
    };

    // ENISA EUVD exploited vulnerabilities must block --fail-on kev, and derived severity must block high/critical.
    assert_eq!(result.kev_hits().len(), 1);
    assert!(result.fails(FailOn::Kev));
    assert!(result.fails(FailOn::High));
    assert!(result.fails(FailOn::Critical));

    let md = render_markdown(&result);
    assert!(md.contains("Exploited (KEV/EUVD): 1"));
    assert!(md.contains(
        "| Package | Version | ID | Severity | EPSS | EUVD | Exploited (KEV/EUVD) | Fix |"
    ));
    assert!(md.contains(
        "| `demo` | `1.0.0` | `CVE-2021-40438` | `CRITICAL` | 97.2% | `EUVD-2021-40438` | **EUVD** |"
    ));

    let sarif = render_sarif(&result);
    let props = &sarif["runs"][0]["results"][0]["properties"];
    assert_eq!(props["euvd_id"], "EUVD-2021-40438");
    assert_eq!(props["in_euvd_kev"], true);
    assert_eq!(props["euvd_exploited_since"], "2021-12-01T00:00:00Z");
    assert!(props["epss"].as_f64().unwrap() > 0.97);
    let tags = sarif["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["tags"]
        .as_array()
        .expect("tags");
    assert!(tags.iter().any(|t| t == "enisa-euvd-kev"));
}

#[test]
fn bsi_tr_03183_2_cyclonedx_creator_supplier_licenses_and_properties() {
    use ward_core::models::SbomEntity;
    use ward_core::sbom::bsi_compliance_warnings;
    use ward_core::sbom::native::NativeSbomScanner;

    let dir = tempdir().expect("tempdir");
    fs::write(
        dir.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/acme-core\"]\n\n[workspace.package]\nversion = \"2.5.0\"\nlicense = \"MIT OR Apache-2.0\"\nauthors = [\"Acme Devs <dev@acme.example>\"]\nrepository = \"https://github.com/acme/acme-core\"\n",
    )
    .expect("root Cargo.toml");
    fs::create_dir_all(dir.path().join("crates/acme-core")).expect("mkdir member");
    fs::write(
        dir.path().join("crates/acme-core/Cargo.toml"),
        "[package]\nname = \"acme-core\"\nversion.workspace = true\nlicense.workspace = true\nauthors.workspace = true\nrepository.workspace = true\n",
    )
    .expect("member Cargo.toml");
    fs::write(
        dir.path().join("library.properties"),
        "name=ArduinoJson\nversion=7.0.4\nauthor=Benoit Blanchon\nurl=https://arduinojson.org\nlicense=MIT\n",
    )
    .expect("library.properties");
    fs::write(
        dir.path().join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"acme-core\"\nversion = \"2.5.0\"\n\n[[package]]\nname = \"mystery-crate\"\nversion = \"0.0.1\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )
    .expect("Cargo.lock");

    let mut doc = NativeSbomScanner::with_default_parsers()
        .scan_path(dir.path())
        .expect("scan bsi project");
    doc.metadata.author = Some(SbomEntity {
        name: "Acme Security GmbH".to_string(),
        email: Some("sbom@acme.example".to_string()),
        url: None,
    });
    doc.metadata.supplier = Some(SbomEntity {
        name: "Acme Embedded Systems GmbH".to_string(),
        email: None,
        url: Some("https://acme.example".to_string()),
    });

    let cdx = serialize_cyclonedx(&doc);
    assert_eq!(cdx["specVersion"], "1.6");
    assert_eq!(cdx["metadata"]["component"]["version"], "2.5.0");
    assert_eq!(cdx["metadata"]["authors"][0]["name"], "Acme Security GmbH");
    assert_eq!(cdx["metadata"]["authors"][0]["email"], "sbom@acme.example");
    assert_eq!(
        cdx["metadata"]["supplier"]["name"],
        "Acme Embedded Systems GmbH"
    );
    assert_eq!(
        cdx["metadata"]["supplier"]["url"][0],
        "https://acme.example"
    );

    let components = cdx["components"].as_array().expect("components");
    assert_eq!(components.len(), 3);
    for comp in components {
        let props = comp["properties"].as_array().expect("properties");
        assert!(
            !props.iter().any(|p| p["name"] == "ward:vcs_url"),
            "internal vcs property must not leak into serialized properties: {comp}"
        );
    }

    let acme_comp = components
        .iter()
        .find(|c| c["name"] == "acme-core")
        .expect("acme-core");
    assert_eq!(acme_comp["supplier"]["name"], "Acme Devs");
    assert_eq!(
        acme_comp["supplier"]["contact"][0]["email"],
        "dev@acme.example"
    );
    assert_eq!(acme_comp["licenses"][0]["expression"], "MIT OR Apache-2.0");
    let acme_ext = acme_comp["externalReferences"]
        .as_array()
        .expect("externalReferences");
    // A workspace member is not distributed through crates.io, whatever its name.
    assert!(acme_comp.get("purl").is_none());
    assert!(!acme_ext.iter().any(|r| r["type"] == "distribution"));
    assert!(
        acme_ext
            .iter()
            .any(|r| r["type"] == "vcs" && r["url"] == "https://github.com/acme/acme-core")
    );

    let arduino_comp = components
        .iter()
        .find(|c| c["name"] == "ArduinoJson")
        .expect("ArduinoJson");
    assert_eq!(arduino_comp["supplier"]["name"], "Benoit Blanchon");
    assert_eq!(arduino_comp["licenses"][0]["license"]["id"], "MIT");
    assert!(
        !arduino_comp["properties"]
            .as_array()
            .expect("props")
            .iter()
            // No PURL type tells what kind of file it is, so nothing is claimed.
            .any(|p| p["name"]
                .as_str()
                .is_some_and(|n| n.starts_with("bsi:component:")))
    );

    let mystery_comp = components
        .iter()
        .find(|c| c["name"] == "mystery-crate")
        .expect("mystery-crate");
    // Unknown fields are left out and listed, not filled with placeholders.
    assert!(mystery_comp.get("supplier").is_none());
    assert!(mystery_comp.get("licenses").is_none());
    let property = |name: &str| {
        mystery_comp["properties"]
            .as_array()
            .expect("props")
            .iter()
            .find(|p| p["name"] == name)
            .and_then(|p| p["value"].as_str())
    };
    assert_eq!(property("ward:unknown"), Some("supplier,license,hash"));
    assert_eq!(
        property("bsi:component:filename"),
        Some("mystery-crate-0.0.1.crate")
    );
    assert_eq!(property("bsi:component:archive"), Some("archive"));
    assert_eq!(
        property("ward:bsi:inferred"),
        Some("archive,executable,structured,filename")
    );
    let has_reference = |kind: &str, url: &str| {
        mystery_comp["externalReferences"]
            .as_array()
            .expect("ext refs")
            .iter()
            .any(|r| r["type"] == kind && r["url"] == url)
    };
    assert!(has_reference(
        "distribution",
        "https://static.crates.io/crates/mystery-crate/mystery-crate-0.0.1.crate"
    ));
    assert!(has_reference(
        "website",
        "https://crates.io/crates/mystery-crate/0.0.1"
    ));

    let bsi_warnings = bsi_compliance_warnings(&doc);
    assert_eq!(bsi_warnings.len(), 2);
    assert!(
        bsi_warnings
            .iter()
            .any(|w| w.contains("1 of 3 component(s) have no known license"))
    );
    assert!(
        bsi_warnings
            .iter()
            .any(|w| w.contains("1 of 3 component(s) have no explicit creator/author metadata"))
    );

    let spdx = cyclonedx_to_spdx(&doc);
    let creators = spdx["creationInfo"]["creators"]
        .as_array()
        .expect("creators");
    assert!(
        creators
            .iter()
            .any(|c| c == "Organization: Acme Security GmbH (sbom@acme.example)")
    );
    let spdx_pkgs = spdx["packages"].as_array().expect("packages");
    assert!(spdx_pkgs
        .iter()
        .any(|p| p["name"] == "ArduinoJson" && p["supplier"] == "Organization: Benoit Blanchon"));
}

#[test]
fn euvd_cache_persists_records_negative_hits_and_serves_offline() {
    use jiff::{SignedDuration, Timestamp};
    use ward_core::euvd::EuvdRecord;
    use ward_core::models::VulnMatch;
    use ward_core::providers::{EuvdEnricher, MatchEnricher};

    let dir = tempdir().expect("tempdir");
    let cache = Cache::open(dir.path().join("cache.db")).expect("open cache");

    let rec = EuvdRecord {
        euvd_id: "EUVD-2024-99999".to_string(),
        exploited: true,
        exploited_since: "2026-10-10T00:00:00Z".parse().ok(),
        epss: Some(0.85),
        scores: CvssScores {
            v3: Some(9.1),
            ..CvssScores::default()
        },
    };
    cache
        .save_euvd("cve-2024-99999", Some(&rec))
        .expect("save euvd positive");
    cache
        .save_euvd("CVE-2024-00000", None)
        .expect("save euvd negative");

    // Fresh positive and negative hits round-trip (case-insensitive key).
    assert_eq!(
        cache.get_euvd("CVE-2024-99999").expect("get positive"),
        Some(Some(rec.clone()))
    );
    assert_eq!(
        cache.get_euvd("cve-2024-00000").expect("get negative"),
        Some(None)
    );
    assert_eq!(cache.get_euvd("CVE-2024-11111").expect("get miss"), None);

    // Stale entry (>24h) is hidden online but served when allow_stale=true (offline).
    let old_ts = Timestamp::now() - SignedDuration::from_hours(48);
    cache
        .save_euvd_at("CVE-2024-88888", Some(&rec), old_ts)
        .expect("save stale euvd");
    assert_eq!(
        cache.get_euvd("CVE-2024-88888").expect("stale hidden"),
        None
    );
    let stale_entry = cache
        .get_euvd_with_meta("CVE-2024-88888", true)
        .expect("stale allowed")
        .expect("entry present");
    assert!(stale_entry.stale);
    assert_eq!(stale_entry.value, Some(rec));

    // Cached EuvdEnricher applies fresh cached records without network calls.
    let mut matches = vec![VulnMatch {
        dependency_scope: None,
        purl: "pkg:cargo/demo@1.0.0".to_string(),
        component_name: Some("demo".to_string()),
        component_version: Some("1.0.0".to_string()),
        osv_id: Some("GHSA-test".to_string()),
        cve_id: Some("CVE-2024-99999".to_string()),
        severity: None,
        cvss_v3: None,
        cvss_v4: None,
        cvss_v2: None,
        score_incomplete: false,
        score_lookup_failed: false,
        score_missing: false,
        euvd_exploited_since: None,
        kev_due_date: None,
        epss: None,
        epss_percentile: None,
        euvd_id: None,
        in_euvd_kev: false,
        fixed_versions: Vec::new(),
        in_kev: false,
        kev_added_at: None,
        kev_ransomware: None,
        aliases: Vec::new(),
        upstream: Vec::new(),
        advisory_cves: None,
        distributor_rating: None,
        severity_source: None,
        merged_advisories: Vec::new(),
        cves: Vec::new(),
        malicious: false,
        status: "open".to_string(),
        vex_status: None,
        triage: None,
        summary: None,
    }];
    let enricher = EuvdEnricher::new(&cache);
    enricher.enrich(&mut matches);
    assert_eq!(matches[0].euvd_id.as_deref(), Some("EUVD-2024-99999"));
    assert!(matches[0].in_euvd_kev);
    assert_eq!(matches[0].cvss_v3, Some(9.1));
    assert_eq!(matches[0].severity.as_deref(), Some("CRITICAL"));
}

#[test]
fn multi_ecosystem_local_enrichment_npm_python_os_php_and_root_versions() {
    use ward_core::sbom::native::NativeSbomScanner;
    use ward_core::sbom::native::os_packages::{parse_apk_installed, parse_dpkg_status};

    // 1. npm: package.json root version + node_modules enrichment (license, author, vcs)
    let npm_dir = tempdir().expect("npm dir");
    fs::write(
        npm_dir.path().join("package.json"),
        r#"{"name":"web-app","version":"3.4.0"}"#,
    )
    .expect("package.json");
    fs::write(
        npm_dir.path().join("package-lock.json"),
        json!({
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "web-app", "version": "3.4.0" },
                "node_modules/lodash": { "version": "4.17.21" }
            }
        })
        .to_string(),
    )
    .expect("package-lock.json");
    fs::create_dir_all(npm_dir.path().join("node_modules/lodash")).expect("mkdir lodash");
    fs::write(
        npm_dir.path().join("node_modules/lodash/package.json"),
        json!({
            "name": "lodash",
            "version": "4.17.21",
            "license": "MIT",
            "author": "John-David Dalton <john.david.dalton@gmail.com>",
            "repository": { "type": "git", "url": "git+https://github.com/lodash/lodash.git" }
        })
        .to_string(),
    )
    .expect("lodash package.json");

    let npm_doc = NativeSbomScanner::with_default_parsers()
        .scan_path(npm_dir.path())
        .expect("scan npm");
    let npm_cdx = serialize_cyclonedx(&npm_doc);
    assert_eq!(npm_cdx["metadata"]["component"]["name"], "web-app");
    assert_eq!(npm_cdx["metadata"]["component"]["version"], "3.4.0");
    let lodash = &npm_cdx["components"][0];
    assert_eq!(lodash["supplier"]["name"], "John-David Dalton");
    assert_eq!(
        lodash["supplier"]["contact"][0]["email"],
        "john.david.dalton@gmail.com"
    );
    assert_eq!(lodash["licenses"][0]["license"]["id"], "MIT");
    assert!(
        lodash["externalReferences"]
            .as_array()
            .expect("ext refs")
            .iter()
            .any(|r| r["type"] == "vcs" && r["url"] == "https://github.com/lodash/lodash")
    );

    // 2. Python: pyproject.toml root version + .venv dist-info METADATA enrichment
    let py_dir = tempdir().expect("py dir");
    fs::write(
        py_dir.path().join("pyproject.toml"),
        "[project]\nname = \"py-service\"\nversion = \"1.9.0\"\n",
    )
    .expect("pyproject.toml");
    fs::write(py_dir.path().join("requirements.txt"), "requests==2.32.3\n")
        .expect("requirements.txt");
    let dist_info = py_dir
        .path()
        .join(".venv/Lib/site-packages/requests-2.32.3.dist-info");
    fs::create_dir_all(&dist_info).expect("mkdir dist-info");
    fs::write(
        dist_info.join("METADATA"),
        "Metadata-Version: 2.1\nName: requests\nVersion: 2.32.3\nLicense-Expression: Apache-2.0\nAuthor-email: Kenneth Reitz <me@kennethreitz.org>\nProject-URL: Repository, https://github.com/psf/requests\n\nBody text\n",
    )
    .expect("METADATA");

    let py_doc = NativeSbomScanner::with_default_parsers()
        .scan_path(py_dir.path())
        .expect("scan py");
    let py_cdx = serialize_cyclonedx(&py_doc);
    assert_eq!(py_cdx["metadata"]["component"]["name"], "py-service");
    assert_eq!(py_cdx["metadata"]["component"]["version"], "1.9.0");
    let req = &py_cdx["components"][0];
    assert_eq!(req["supplier"]["name"], "Kenneth Reitz");
    assert_eq!(req["licenses"][0]["license"]["id"], "Apache-2.0");
    assert!(
        req["externalReferences"]
            .as_array()
            .expect("ext refs")
            .iter()
            .any(|r| r["type"] == "vcs" && r["url"] == "https://github.com/psf/requests")
    );

    // 3. OS packages: dpkg Maintainer/Homepage, apk m:/U:/L:, opkg Maintainer/License
    let dpkg = parse_dpkg_status(
        "Package: curl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 8.5.0-2ubuntu10\nMaintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\nHomepage: https://curl.se/\n\n",
        "ubuntu",
    );
    assert_eq!(
        dpkg[0].supplier.as_ref().expect("dpkg supplier").name,
        "Ubuntu Developers"
    );
    assert_eq!(
        dpkg[0]
            .supplier
            .as_ref()
            .expect("dpkg supplier")
            .url
            .as_deref(),
        Some("https://curl.se/")
    );

    let apk = parse_apk_installed(
        "P:busybox\nV:1.36.1-r29\nA:x86_64\nL:GPL-2.0-only\nm:Sören Tempel <soeren+alpine@soeren-tempel.net>\nU:https://busybox.net/\n\n",
        "alpine",
    );
    assert_eq!(
        apk[0].supplier.as_ref().expect("apk supplier").name,
        "Sören Tempel"
    );
    assert_eq!(apk[0].licenses, vec!["GPL-2.0-only"]);

    // 4. PHP composer.lock source.url -> vcs externalReference
    let php_dir = tempdir().expect("php dir");
    fs::write(
        php_dir.path().join("composer.json"),
        r#"{"name":"acme/shop","version":"4.2.0"}"#,
    )
    .expect("composer.json");
    fs::write(
        php_dir.path().join("composer.lock"),
        json!({
            "packages": [{
                "name": "monolog/monolog",
                "version": "3.6.0",
                "license": ["MIT"],
                "authors": [{"name": "Jordi Boggiano", "email": "j.boggiano@seld.be"}],
                "source": {"type": "git", "url": "https://github.com/Seldaek/monolog.git"}
            }]
        })
        .to_string(),
    )
    .expect("composer.lock");
    let php_doc = NativeSbomScanner::with_default_parsers()
        .scan_path(php_dir.path())
        .expect("scan php");
    let php_cdx = serialize_cyclonedx(&php_doc);
    assert_eq!(php_cdx["metadata"]["component"]["name"], "acme/shop");
    assert_eq!(php_cdx["metadata"]["component"]["version"], "4.2.0");
    assert!(
        php_cdx["components"][0]["externalReferences"]
            .as_array()
            .expect("ext refs")
            .iter()
            .any(|r| r["type"] == "vcs" && r["url"] == "https://github.com/Seldaek/monolog")
    );

    // 5. pom.xml root version detection
    let java_dir = tempdir().expect("java dir");
    fs::write(
        java_dir.path().join("pom.xml"),
        "<project><artifactId>billing-api</artifactId><version>5.1.0</version><dependencies><dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><version>2.0.12</version></dependency></dependencies></project>",
    )
    .expect("pom.xml");
    let java_doc = NativeSbomScanner::with_default_parsers()
        .scan_path(java_dir.path())
        .expect("scan java");
    assert_eq!(java_doc.metadata.name.as_deref(), Some("billing-api"));
    assert_eq!(java_doc.metadata.version.as_deref(), Some("5.1.0"));
}

#[test]
fn container_scan_reports_installed_python_and_npm_packages_and_large_go_binaries() {
    use ward_core::sbom::NativeSbomScanner;

    fn build_tar_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, *path, *data)
                .expect("append tar entry");
        }
        builder.into_inner().expect("finish tar")
    }

    // A Go binary larger than the 32 MiB in-memory cap, with an inline BuildInfo block.
    let modinfo = "path\tx\nmod\tx\t(devel)\t\ndep\texample.com/dep\tv1.4.0\th1:abc=\n";
    let mut info = vec![
        0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02, 0x41, 0xe1, 0xc1, 0x07, 0xe6, 0xd6, 0x18,
        0xe6,
    ];
    info.extend(modinfo.as_bytes());
    info.extend([
        0xf9, 0x32, 0x43, 0x31, 0x86, 0x18, 0x20, 0x72, 0x00, 0x82, 0x42, 0x10, 0x41, 0x16, 0xd8,
        0xf2,
    ]);
    let mut go_bin = b"\x7fELF".to_vec();
    go_bin.resize(40 * 1024 * 1024, 0x90);
    go_bin.extend(b"\xff Go buildinf:");
    go_bin.extend([8u8, 2]);
    go_bin.resize(go_bin.len() + 16, 0);
    go_bin.push(8);
    go_bin.extend(b"go1.22.3");
    go_bin.push(info.len() as u8);
    go_bin.extend(&info);

    let layer = build_tar_bytes(&[
        ("etc/os-release", b"ID=debian\nVERSION_ID=12\n"),
        (
            "var/lib/dpkg/status",
            b"Package: libssl3\nStatus: install ok installed\nSource: openssl\nArchitecture: amd64\nVersion: 3.0.11-1\n",
        ),
        (
            "usr/local/lib/python3.12/site-packages/requests-2.31.0.dist-info/METADATA",
            b"Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\nLicense: Apache-2.0\n\nbody",
        ),
        (
            "app/node_modules/@scope/pkg/package.json",
            br#"{"name":"@scope/pkg","version":"1.2.3","license":"MIT"}"#,
        ),
        (
            "app/package.json",
            br#"{"name":"my-app","version":"9.9.9"}"#,
        ),
        ("usr/local/bin/server", &go_bin),
    ]);
    let manifest = json!([{ "RepoTags": ["demo/app:1.0"], "Layers": ["layer.tar"] }]).to_string();
    let docker_tar = build_tar_bytes(&[
        ("manifest.json", manifest.as_bytes()),
        ("layer.tar", &layer),
    ]);

    let dir = tempdir().expect("tempdir");
    let tar_path = dir.path().join("image.tar");
    fs::write(&tar_path, &docker_tar).expect("write image.tar");
    let doc = NativeSbomScanner::with_default_parsers()
        .scan_path(&tar_path)
        .expect("scan docker tar");

    let purls: Vec<&str> = doc
        .components
        .iter()
        .filter_map(|c| c.purl.as_deref())
        .collect();
    assert!(purls.contains(&"pkg:pypi/requests@2.31.0"), "{purls:?}");
    // The image's release and the source package travel with the binary package.
    assert!(
        purls.contains(
            &"pkg:deb/debian/libssl3@3.0.11-1?arch=amd64&distro=debian-12&upstream=openssl"
        ),
        "{purls:?}"
    );
    assert!(purls.contains(&"pkg:npm/@scope/pkg@1.2.3"), "{purls:?}");
    assert!(
        purls.contains(&"pkg:golang/example.com/dep@v1.4.0"),
        "{purls:?}"
    );
    assert!(purls.contains(&"pkg:golang/stdlib@1.22.3"), "{purls:?}");
    // The application's own package.json is not an installed dependency.
    assert!(!purls.iter().any(|p| p.contains("my-app")), "{purls:?}");
}

fn cargo_workspace_without_root_package() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("demo");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"1.2.3\"\n",
    )
    .unwrap();
    std::fs::write(root.join("Cargo.lock"), "version = 4\n").unwrap();
    (dir, root)
}

#[test]
fn lockfile_target_is_named_after_its_project_not_the_file() {
    let (_dir, root) = cargo_workspace_without_root_package();
    let sbom = ward_core::sbom::native::NativeSbomScanner::with_default_parsers()
        .scan_path(&root.join("Cargo.lock"))
        .unwrap();
    assert_eq!(sbom.metadata.name.as_deref(), Some("demo"));
    assert_eq!(sbom.metadata.version.as_deref(), Some("1.2.3"));
}

#[test]
fn workspace_sbom_takes_the_product_version_from_the_root_manifest() {
    let (_dir, root) = cargo_workspace_without_root_package();
    let result = ward_core::workspace::WorkspaceScanResult {
        root: root.display().to_string(),
        scanned_at: jiff::Timestamp::now(),
        summary: ward_core::workspace::WorkspaceSummary {
            project_count: 0,
            ecosystems: Vec::new(),
            total_components: 0,
            total_matches: Some(0),
            total_kev_hits: Some(0),
            total_unverified: 0,
        },
        projects: Vec::new(),
        warnings: Vec::new(),
        unread_inputs: Vec::new(),
    };
    let sbom = result.merged_sbom();
    assert_eq!(sbom.metadata.name.as_deref(), Some("demo"));
    assert_eq!(sbom.metadata.version.as_deref(), Some("1.2.3"));
}

#[test]
fn sarif_points_each_finding_at_the_lockfile_that_declares_it() {
    use ward_core::report::render_sarif;

    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("web")).unwrap();
    std::fs::write(
        dir.path().join("web/package.json"),
        r#"{"name":"web","dependencies":{"left-pad":"1.3.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        dir.path().join("web/package-lock.json"),
        r#"{"name":"web","lockfileVersion":3,"packages":{"":{"name":"web"},"node_modules/left-pad":{"version":"1.3.0"}}}"#,
    )
    .unwrap();
    let sbom = ward_core::sbom::native::NativeSbomScanner::with_default_parsers()
        .scan_path(dir.path())
        .unwrap();

    let found = serde_json::json!({
        "purl": "pkg:npm/left-pad@1.3.0",
        "component_name": "left-pad",
        "component_version": "1.3.0",
        "osv_id": "GHSA-test",
    });
    let result = ScanResult {
        target: ".".to_string(),
        scanned_at: Timestamp::now(),
        sbom,
        matches: vec![serde_json::from_value(found).unwrap()],
        triaged: Vec::new(),
        skipped_components: Vec::new(),
        unverified_components: Vec::new(),
        warnings: Vec::new(),
        kev_catalog: None,
    };

    let sarif = render_sarif(&result);
    assert_eq!(
        sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "web/package-lock.json"
    );
}

#[test]
fn markdown_lists_triaged_findings_apart() {
    let scan = serde_json::json!({
        "target": ".", "scanned_at": "2026-01-01T00:00:00Z",
        "sbom": {"components": [{"name": "a", "version": "1.0.0", "purl": "pkg:npm/a@1.0.0"}]},
        "matches": [{"purl": "pkg:npm/a@1.0.0", "osv_id": "OSV-1", "vex_status": "affected"}],
        "triaged": [{"purl": "pkg:npm/b@1.0.0", "osv_id": "OSV-2", "in_kev": true,
            "vex_status": "not_affected", "triage": {"impact_statement": "Not used."}}],
    });
    let result: ScanResult = serde_json::from_value(scan.clone()).unwrap();
    let text = ward_core::report::render_markdown(&result);
    assert!(text.contains("Matches: 1 · Exploited (KEV/EUVD): 0"));
    let (open, triaged) = text.split_once("## Triaged by VEX").expect("section");
    assert!(open.contains("`OSV-1` (VEX: `affected`)") && !open.contains("OSV-2"));
    assert!(
        triaged.contains("| `OSV-2` | **KEV** | `not_affected: Not used.` |"),
        "{triaged}"
    );

    let workspace = serde_json::from_value(serde_json::json!({
        "root": ".", "scanned_at": "2026-01-01T00:00:00Z", "projects": [
            {"name": "web", "relative_path": "web", "ecosystems": [], "result": scan}],
        "summary": {"project_count": 1, "ecosystems": [], "total_components": 1,
            "total_matches": 1, "total_kev_hits": 0, "total_unverified": 0},
    }))
    .unwrap();
    let text = ward_core::report::render_workspace_markdown(&workspace);
    let (_, triaged) = text.split_once("## Triaged by VEX").expect("section");
    assert!(
        triaged.contains("| `web` | `pkg:npm/b@1.0.0` |"),
        "{triaged}"
    );
}

#[test]
fn workspace_markdown_names_unread_rpm_packages() {
    use ward_core::workspace::{ProjectScanResult, WorkspaceScanResult, WorkspaceSummary};

    let report = |rpm: &[&str]| {
        let result = ScanResult {
            target: "image".to_string(),
            scanned_at: Timestamp::now(),
            sbom: ward_core::models::SbomDocument {
                components: vec![
                    serde_json::from_value(serde_json::json!({
                        "name": "a", "version": "1.0.0", "purl": "pkg:npm/a@1.0.0"
                    }))
                    .expect("component"),
                ],
                unread_rpm_databases: rpm.iter().map(ToString::to_string).collect(),
                ..Default::default()
            },
            matches: Vec::new(),
            triaged: Vec::new(),
            skipped_components: Vec::new(),
            unverified_components: Vec::new(),
            warnings: Vec::new(),
            kev_catalog: None,
        };
        ward_core::report::render_workspace_markdown(&WorkspaceScanResult {
            root: ".".to_string(),
            scanned_at: Timestamp::now(),
            summary: WorkspaceSummary {
                project_count: 1,
                ecosystems: Vec::new(),
                total_components: 1,
                total_matches: Some(0),
                total_kev_hits: Some(0),
                total_unverified: 0,
            },
            projects: vec![ProjectScanResult {
                name: "image".to_string(),
                relative_path: "image".to_string(),
                ecosystems: Vec::new(),
                result,
            }],
            warnings: Vec::new(),
            unread_inputs: Vec::new(),
        })
    };
    let clean = "No vulnerability matches across workspace.";
    assert!(report(&[]).contains(clean));
    let text = report(&["var/lib/rpm/rpmdb.sqlite"]);
    assert!(!text.contains(clean), "{text}");
    assert!(text.contains("the RPM packages of the image were not checked"));
}
