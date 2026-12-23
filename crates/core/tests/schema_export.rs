//! Writes one fixed, feature-rich scan and one empty scan in every schema-validated format.
//!
//! Set `WARD_SCHEMA_EXPORT_DIR` to a directory to export the files; `scripts/validate-schemas.py`
//! then validates them against the official CycloneDX, SPDX 2.3, SPDX 3.0.1, CSAF 2.0 and
//! OpenVEX JSON schemas (CI runs it). Without the variable the test still checks that every format serializes.

use std::path::PathBuf;

use serde_json::json;
use ward_core::models::{OutputFormat, ScanResult};
use ward_core::report::{format_payload, requires_findings, states_findings};
use ward_core::review::Report;
use ward_core::vexfile::decisions::{Decision, record};

fn fixture() -> ScanResult {
    serde_json::from_value(json!({
        "target": "fixture",
        "scanned_at": "2026-12-01T10:00:00Z",
        "sbom": {
            "metadata": {
                "name": "fixture", "version": "1.0.0",
                "author": {"name": "Acme", "email": "sbom@acme.example"},
                "supplier": {"name": "Acme", "url": "https://acme.example"}
            },
            "root_dependencies": ["pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"],
            "root_completeness": "incomplete",
            "occurrences": {
                "pkg:cargo/serde@1.0.0": {
                    "files": ["a/Cargo.lock", "b/Cargo.lock"], "more": true},
                "pkg:npm/odd@0.1": {"files": ["web/package-lock.json"]}
            },
            "dependency_completeness": {
                "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1": "complete",
                "pkg:cargo/serde@1.0.0": "complete"
            },
            "components": [
                {
                    "type": "library", "name": "log4j-core", "version": "2.14.1",
                    "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                    "supplier": {"name": "Apache", "url": "https://logging.apache.org"},
                    "dependencies": ["pkg:cargo/serde@1.0.0"],
                    "licenses": ["Apache-2.0"],
                    "hashes": {"SHA-256": "a".repeat(64), "SHA-512": "b".repeat(128)}
                },
                {
                    "type": "library", "name": "serde", "version": "1.0.0",
                    "purl": "pkg:cargo/serde@1.0.0",
                    "properties": {"ward:dependency:scope": "runtime"},
                    "licenses": ["MIT/Apache-2.0"],
                    "hashes": {"SHA-256": "zz"}
                },
                {
                    "type": "library", "name": "odd", "version": "0.1",
                    "purl": "pkg:npm/odd@0.1",
                    "properties": {"ward:dependency:scope": "development"},
                    "licenses": ["Custom Internal License"]
                },
                {
                    "type": "library", "name": "libdual", "version": "1.0-1",
                    "purl": "pkg:deb/debian/libdual@1.0-1",
                    "licenses": ["BSD-3-Clause", "MIT OR GPL-3.0-or-later"]
                },
                {
                    "type": "library", "name": "libodd", "version": "1.0-1",
                    "purl": "pkg:deb/debian/libodd@1.0-1",
                    "properties": {"ward:dependency:scope": "test"},
                    "licenses": ["MIT", "MIT OR GPL-3.0-or-later", "Custom Internal License"]
                }
            ]
        },
        "matches": [
            {
                "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                "component_name": "log4j-core", "component_version": "2.14.1",
                "osv_id": "GHSA-jfh8-c2jp-5v3q", "cve_id": "CVE-2021-44228",
                "severity": "CRITICAL", "cvss_v3": 10.0, "cvss_v4": 9.3, "epss": 0.97,
                "in_kev": true, "kev_due_date": "2021-12-24T00:00:00Z",
                "aliases": ["CVE-2021-44228"], "status": "open",
                "summary": "Remote code execution in Log4j",
                "fixed_versions": ["2.15.0"]
            },
            {
                "purl": "pkg:cargo/serde@1.0.0", "osv_id": "RUSTSEC-2099-0001",
                "severity": "LOW", "cvss_v3": 3.1, "aliases": [], "status": "open",
                "vex_status": "fixed", "triage": {
                    "action_statement": "Rebuild.", "notes": "Patched here."}
            },
            {
                "purl": "pkg:npm/odd@0.1", "osv_id": "DSA-1-1", "cve_id": "CVE-2024-0012",
                "severity": "HIGH", "cvss_v3": 7.5, "cvss_v4": 7.1,
                "dependency_scope": "development",
                "upstream": ["CVE-2024-0011", "CVE-2024-0012", "CVE-2024-0013"],
                "cves": [
                    {"cve_id": "CVE-2024-0012", "vex_status": "affected", "triage": {
                        "action_statement": "Disable it.",
                        "decided_at": "2026-01-01T00:00:00Z"}},
                    {"cve_id": "CVE-2024-0013", "vex_status": "under_investigation",
                        "triage": {"action_statement": "Workaround."}}
                ]
            }
        ],
        "triaged": [
            {
                "purl": "pkg:npm/odd@0.1", "osv_id": "DSA-1-1", "cve_id": "CVE-2024-0011",
                "status": "triaged", "vex_status": "not_affected", "triage": {
                    "justification": "vulnerable_code_not_present",
                    "impact_statement": "Not built.", "notes": "Checked twice.",
                    "decided_at": "2026-01-01T00:00:00Z"}
            },
            {
                "purl": "pkg:npm/odd@0.1", "osv_id": "OSV-2", "cve_id": "CVE-2024-0020",
                "status": "triaged", "vex_status": "false_positive",
                "triage": {"action_statement": "Keep the flag."}
            }
        ]
    }))
    .expect("fixture parses")
}

/// The file that `ward vex add` writes, after a first decision and after more of them.
#[test]
fn recorded_decisions_are_valid_openvex() {
    let report = Report::Single(Box::new(fixture()));
    let mut text = None;
    let decisions = [
        ("CVE-2021-44228", "not_affected"),
        ("RUSTSEC-2099-0001", "affected"),
        ("CVE-2024-0011", "fixed"),
        ("CVE-2021-44228", "under_investigation"),
    ];
    for (hour, (id, status)) in decisions.into_iter().enumerate() {
        let decision = Decision {
            id: id.to_string(),
            status: status.to_string(),
            justification: (status == "not_affected")
                .then(|| "vulnerable_code_not_present".to_string()),
            impact_statement: (status == "not_affected").then(|| "Not built.".to_string()),
            action_statement: (status == "affected").then(|| "Update.".to_string()),
            notes: Some("Checked.".to_string()),
            ..Decision::default()
        };
        let now = format!("2026-12-02T0{hour}:00:00Z").parse().expect("time");
        let recorded = record(text.as_deref(), Some(&report), &decision, None, now);
        text = Some(recorded.expect("recorded").text);
    }
    let text = text.expect("a file");
    let document: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
    assert_eq!(document["statements"].as_array().map(Vec::len), Some(4));
    assert_eq!(document["version"], 4);
    if let Some(dir) = std::env::var_os("WARD_SCHEMA_EXPORT_DIR").map(PathBuf::from) {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("decisions.openvex.json"), text).unwrap();
    }
}

const OUTPUTS: [(OutputFormat, &str); 6] = [
    (OutputFormat::Cyclonedx, "sbom.cdx.json"),
    (OutputFormat::Spdx, "sbom.spdx.json"),
    (OutputFormat::Spdx3, "sbom.spdx3.json"),
    (OutputFormat::Vex, "vex.cdx.json"),
    (OutputFormat::CsafVex, "vex.csaf.json"),
    (OutputFormat::Openvex, "vex.openvex.json"),
];

fn export(result: &ScanResult, format: OutputFormat, name: &str) {
    let payload = format_payload(result, format).expect("serializes");
    let mut doc: serde_json::Value = serde_json::from_str(&payload).expect("valid JSON");
    let Some(dir) = std::env::var_os("WARD_SCHEMA_EXPORT_DIR").map(PathBuf::from) else {
        return;
    };
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(name), &payload).unwrap();
    if matches!(format, OutputFormat::Cyclonedx | OutputFormat::Vex) {
        doc["specVersion"] = json!("1.7");
        let v17 = name.replace(".cdx.", ".cdx17.");
        std::fs::write(dir.join(v17), serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    }
}

/// The inventory of a container image, for which nothing was looked up.
fn image_inventory() -> ScanResult {
    let digest = |digit: &str| format!("sha256:{}", digit.repeat(64));
    let mut result = fixture();
    result.matches.clear();
    result.triaged.clear();
    result.sbom.not_looked_up = true;
    result.sbom.metadata.component_type = "container".to_string();
    // Without an author, the metadata lists what is unknown next to the other properties.
    result.sbom.metadata.author = None;
    result.sbom.metadata.image = Some(
        serde_json::from_value(json!({
            "repository_url": "docker.io/library/fixture", "tag": "1.0",
            "manifest_digest": digest("a"), "image_id": digest("b"),
            "os": "linux", "architecture": "arm64", "variant": "v8",
            "layers": [digest("c"), digest("d")], "diff_ids": [digest("e")],
            "distribution": "alpine", "distribution_version": "3.20",
            "distribution_name": "Alpine Linux v3.20",
            "labels": {"org.opencontainers.image.source": "https://acme.example/src"},
            "labels_left_out": 2
        }))
        .expect("image parses"),
    );
    result
}

#[test]
fn an_inventory_exports_only_documents_without_findings() {
    for (format, name) in OUTPUTS {
        if states_findings(format) {
            let error = format_payload(&image_inventory(), format).expect_err(name);
            assert!(error.to_string().contains("--sbom-only"), "{error}");
        } else {
            export(&image_inventory(), format, &format!("image-{name}"));
        }
    }
}

#[test]
fn every_format_serializes_and_optionally_exports() {
    // With a gap, which the documents about findings state.
    let mut result = fixture();
    result.unverified_components = result.sbom.components[..1].to_vec();
    for (format, name) in OUTPUTS {
        export(&result, format, name);
    }
}

#[test]
fn an_empty_scan_exports_only_documents_that_can_be_valid() {
    let empty: ScanResult = serde_json::from_value(json!({
        "target": "empty", "scanned_at": "2026-12-01T10:00:00Z", "sbom": {"metadata": {}}
    }))
    .expect("fixture parses");
    for (format, name) in OUTPUTS {
        if requires_findings(format) {
            // Their schemas require at least one vulnerability statement.
            let error = format_payload(&empty, format).expect_err(name);
            assert!(error.to_string().contains("no findings"), "{error}");
        } else if format == OutputFormat::Vex {
            let error = format_payload(&empty, format).expect_err(name).to_string();
            assert!(error.contains("no components checked"), "{error}");
            // A scan that checked something and found nothing has one.
            let mut clean = empty.clone();
            let component = json!({"name": "a", "version": "1.0.0", "purl": "pkg:npm/a@1.0.0"});
            let component = serde_json::from_value(component).expect("component");
            clean.sbom.components.push(component);
            export(&clean, format, &format!("empty-{name}"));
        } else {
            export(&empty, format, &format!("empty-{name}"));
        }
    }
}
