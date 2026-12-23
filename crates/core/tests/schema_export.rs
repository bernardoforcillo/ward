//! Writes one fixed, feature-rich scan and one empty scan in every schema-validated format.
//!
//! Set `WARD_SCHEMA_EXPORT_DIR` to a directory to export the files; `scripts/validate-schemas.py`
//! then validates them against the official CycloneDX, SPDX 2.3, SPDX 3.0.1, CSAF 2.0 and
//! OpenVEX JSON schemas (CI runs it). Without the variable the test still checks that every format serializes.

use std::path::PathBuf;

use serde_json::json;
use ward_core::models::{OutputFormat, ScanResult};
use ward_core::report::{format_payload, requires_findings};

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
                    "licenses": ["MIT/Apache-2.0"],
                    "hashes": {"SHA-256": "zz"}
                },
                {
                    "type": "library", "name": "odd", "version": "0.1",
                    "purl": "pkg:npm/odd@0.1",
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

#[test]
fn every_format_serializes_and_optionally_exports() {
    for (format, name) in OUTPUTS {
        export(&fixture(), format, name);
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
        } else {
            export(&empty, format, &format!("empty-{name}"));
        }
    }
}
