//! SARIF 2.1.0 JSON exporter for GitHub Code Scanning and GitLab Security views.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::models::{Coverage, ScanResult, VulnMatch};
use crate::report::{cves_with_status, fixed_in, scope_note};
use crate::sanitize;
use crate::workspace::WorkspaceScanResult;

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const REPO_URI: &str = "https://github.com/bernardoforcillo/ward";

fn sarif_level(m: &VulnMatch) -> &'static str {
    if m.is_exploited() || m.is_malicious() {
        return "error";
    }
    match m
        .severity
        .as_deref()
        .map(str::to_ascii_uppercase)
        .as_deref()
    {
        Some("CRITICAL" | "HIGH") => "error",
        Some("MEDIUM" | "MODERATE") => "warning",
        _ => "note",
    }
}

fn security_severity_score(m: &VulnMatch) -> String {
    if m.is_malicious() {
        return "10.0".to_string();
    }
    if let Some(score) = m.max_cvss() {
        return format!("{score:.1}");
    }
    if m.in_kev {
        return "9.5".to_string();
    }
    match m
        .severity
        .as_deref()
        .map(str::to_ascii_uppercase)
        .as_deref()
    {
        Some("CRITICAL") => "9.5",
        Some("HIGH") => "7.5",
        Some("MEDIUM" | "MODERATE") => "5.0",
        Some("LOW") => "2.0",
        _ => "0.0",
    }
    .to_string()
}

fn rule_id_for(m: &VulnMatch) -> String {
    m.cve_id
        .clone()
        .or_else(|| m.osv_id.clone())
        .unwrap_or_else(|| format!("WARD-{}", m.purl))
}

fn help_uri_for(m: &VulnMatch) -> String {
    if let Some(osv) = &m.osv_id {
        format!("https://osv.dev/vulnerability/{osv}")
    } else if let Some(cve) = &m.cve_id {
        format!("https://nvd.nist.gov/vuln/detail/{cve}")
    } else {
        REPO_URI.to_string()
    }
}

/// Join the parts of a path as code scanning expects it: relative, with `/`, without `.`.
/// An absolute part is dropped, so a report does not carry the local path.
fn repository_path(parts: &[&str]) -> String {
    parts
        .iter()
        .filter(|part| !std::path::Path::new(part).has_root())
        .flat_map(|part| part.split(['/', '\\']))
        .filter(|segment| !segment.is_empty() && *segment != ".")
        .collect::<Vec<_>>()
        .join("/")
}

/// Untrusted text for a SARIF message: safe on one line, and with the brackets escaped that would
/// otherwise start an embedded link (SARIF 2.1.0, section 3.11.6).
fn message_text(value: &str) -> String {
    sanitize::terminal(value)
        .replace('\\', "\\\\")
        .replace('[', "\\[")
        .replace(']', "\\]")
}

/// One document for `entries`, each with the file it is reported on.
///
/// Findings a VEX statement rules out are not among them: GitHub code scanning does not read
/// `suppressions`, so a suppressed result would become an open alert.
///
/// Gaps of the scan are notifications of its `invocations`, which say that an incomplete scan failed.
/// Code scanning does not read them either, so an incomplete scan without results has no document at all
/// (see [`crate::report::missing_document`]).
fn build_sarif_document(entries: &[(String, &VulnMatch)], coverage: &Coverage) -> Value {
    let mut rules_by_id: BTreeMap<String, Value> = BTreeMap::new();
    let mut results: Vec<Value> = Vec::with_capacity(entries.len());

    for (artifact_uri, m) in entries {
        let rule_id = rule_id_for(m);
        let level = sarif_level(m);
        let pkg = message_text(m.component_name.as_deref().unwrap_or(&m.purl));
        let ver = message_text(m.component_version.as_deref().unwrap_or("unknown"));
        let summary = message_text(
            m.summary
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("Known vulnerability in software dependency"),
        );
        let rule = message_text(&rule_id);

        rules_by_id.entry(rule_id.clone()).or_insert_with(|| {
            let mut tags = vec!["security", "vulnerability", "sca"];
            if m.in_kev {
                tags.push("cisa-kev");
                tags.push("eu-cra-candidate");
            }
            if m.in_euvd_kev {
                tags.push("enisa-euvd-kev");
            }
            if m.is_malicious() {
                tags.push("malicious-package");
            }
            json!({
                "id": rule_id,
                "name": rule_id,
                "shortDescription": { "text": summary },
                "fullDescription": {
                    "text": format!("{rule}: {summary} (package {pkg}@{ver})")
                },
                "helpUri": help_uri_for(m),
                "defaultConfiguration": { "level": level },
                "properties": {
                    "tags": tags,
                    "precision": "high",
                    "security-severity": security_severity_score(m),
                }
            })
        });

        let kev_note = if m.in_kev {
            " [CISA KEV — CRA Article 14 candidate]"
        } else if m.in_euvd_kev {
            " [ENISA EUVD Exploited — CRA Article 14 candidate]"
        } else {
            ""
        };
        let scope = scope_note(m).map_or_else(String::new, |note| format!(" ({note})"));
        let message = format!(
            "{rule} in {pkg}@{ver} ({}){scope} — {summary}{kev_note} ({})",
            message_text(&m.purl),
            message_text(&fixed_in(m))
        );

        let clean_uri = artifact_uri.replace('\\', "/");
        let mut result = json!({
            "ruleId": rule_id,
            "level": level,
            "message": { "text": message },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": clean_uri }
                }
            }],
            "properties": {
                "purl": m.purl,
                "severity": m.severity,
                "cvss_v3": m.cvss_v3,
                "cvss_v4": m.cvss_v4,
                "cvss_v2": m.cvss_v2,
                "epss": m.epss,
                "epss_percentile": m.epss_percentile,
                "euvd_id": m.euvd_id,
                "in_euvd_kev": m.in_euvd_kev,
                "euvd_exploited_since": m.euvd_exploited_since,
                "in_kev": coverage.in_kev(m),
                "fixed_versions": m.fixed_versions,
                "vex_status": m.vex_status,
            }
        });
        if let Some(scope) = m.dependency_scope {
            result["properties"]["dependency_scope"] = json!(scope);
        }
        if let Some(stated) = &m.distributor_rating {
            result["properties"]["distributor_rating"] = json!(stated);
        }
        if let Some(source) = &m.severity_source {
            result["properties"]["severity_source"] = json!(source);
        }
        if !m.merged_advisories.is_empty() {
            result["properties"]["merged_advisories"] = json!(m.merged_advisories);
        }
        let cves: Vec<Value> = cves_with_status(m)
            .map(|c| json!({ "cve_id": c.cve_id, "vex_status": c.vex_status }))
            .collect();
        if !cves.is_empty() {
            result["properties"]["vex_cves"] = json!(cves);
        }
        results.push(result);
    }

    let rules: Vec<Value> = rules_by_id.into_values().collect();

    let mut document = json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Ward",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": REPO_URI,
                    "rules": rules,
                }
            },
            "results": results,
        }]
    });
    if let Some(note) = coverage.note() {
        let failed = !coverage.is_complete() || !coverage.has_current_kev();
        document["runs"][0]["invocations"] = json!([{
            "executionSuccessful": !failed,
            "toolExecutionNotifications": [{
                "level": if failed { "error" } else { "warning" },
                "message": { "text": message_text(&note) },
            }],
        }]);
    }
    document
}

/// Render a single-target [`ScanResult`] as a SARIF 2.1.0 JSON value.
pub fn render_sarif(result: &ScanResult) -> Value {
    let entries: Vec<(String, &VulnMatch)> = result
        .matches
        .iter()
        .map(|m| {
            let uri = match result.sbom.sources.get(&m.purl) {
                Some(file) => repository_path(&[&result.target, file]),
                None => result.target.clone(),
            };
            (uri, m)
        })
        .collect();
    build_sarif_document(&entries, &result.coverage())
}

/// Render a [`WorkspaceScanResult`] as a unified SARIF 2.1.0 JSON value.
pub fn render_workspace_sarif(result: &WorkspaceScanResult) -> Value {
    let entries: Vec<(String, &VulnMatch)> = result
        .projects
        .iter()
        .flat_map(|p| {
            p.result.matches.iter().map(|m| {
                let uri = match p.result.sbom.sources.get(&m.purl) {
                    Some(file) => repository_path(&[&result.root, &p.relative_path, file]),
                    None => p.relative_path.clone(),
                };
                (uri, m)
            })
        })
        .collect();
    build_sarif_document(&entries, &result.coverage())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_formats_name_the_merged_advisories_and_the_source_of_the_severity() {
        use crate::report::{render_csaf, render_markdown, render_vex};
        let result: ScanResult = serde_json::from_value(json!({
            "target": ".", "scanned_at": "2026-01-01T00:00:00Z", "sbom": {},
            "matches": [{
                "purl": "pkg:golang/stdlib@1.21.0", "osv_id": "GO-1", "cve_id": "CVE-2024-1",
                "merged_advisories": [{"id": "GHSA-1"}], "severity": "CRITICAL", "cvss_v3": 9.8,
                "severity_source": "OSV record of CVE-2024-1",
            }],
        }))
        .unwrap();
        let sarif = render_sarif(&result).to_string();
        let vex = render_vex(&result).to_string();
        let csaf = render_csaf(&result).to_string();
        let markdown = render_markdown(&result);
        for text in [&sarif, &vex, &markdown] {
            assert!(text.contains("OSV record of CVE-2024-1"), "{text}");
        }
        for text in [&sarif, &csaf] {
            assert!(text.contains("GHSA-1"), "{text}");
        }
    }

    #[test]
    fn message_names_the_fixed_version() {
        let result: ScanResult = serde_json::from_value(json!({
            "target": ".", "scanned_at": "2026-01-01T00:00:00Z", "sbom": {},
            "matches": [
                {"purl": "pkg:npm/a@1.2.0", "osv_id": "OSV-1", "fixed_versions": ["1.2.6"]},
                {"purl": "pkg:npm/b@1.2.0", "osv_id": "OSV-2"},
            ],
        }))
        .unwrap();
        let results = &render_sarif(&result)["runs"][0]["results"];
        let message = |i: usize| results[i]["message"]["text"].as_str().unwrap().to_string();
        assert!(message(0).ends_with("(fixed in 1.2.6)"), "{}", message(0));
        assert!(message(1).ends_with("(fix unknown)"), "{}", message(1));
        assert_eq!(results[0]["properties"]["fixed_versions"][0], "1.2.6");
    }

    #[test]
    fn a_triaged_finding_is_left_out() {
        let scan = json!({
            "target": ".", "scanned_at": "2026-01-01T00:00:00Z", "sbom": {},
            "matches": [{"purl": "pkg:npm/a@1.2.0", "osv_id": "OSV-1"}],
            "triaged": [{"purl": "pkg:npm/b@1.2.0", "osv_id": "OSV-2", "in_kev": true,
                "vex_status": "not_affected", "triage": {"impact_statement": "Not used."}}],
        });
        let single: ScanResult = serde_json::from_value(scan.clone()).unwrap();
        let workspace: WorkspaceScanResult = serde_json::from_value(json!({
            "root": ".", "scanned_at": "2026-01-01T00:00:00Z", "projects": [
                {"name": "web", "relative_path": "web", "ecosystems": [], "result": scan}],
            "summary": {"project_count": 1, "ecosystems": [], "total_components": 0,
                "total_matches": 1, "total_kev_hits": 0, "total_unverified": 0},
        }))
        .unwrap();
        for doc in [render_sarif(&single), render_workspace_sarif(&workspace)] {
            let run = &doc["runs"][0];
            assert_eq!(run["results"].as_array().map(Vec::len), Some(1));
            assert_eq!(run["results"][0]["ruleId"], "OSV-1");
            let rules = &run["tool"]["driver"]["rules"];
            assert_eq!(rules.as_array().map(Vec::len), Some(1));
        }
    }

    #[test]
    fn malware_is_critical_even_without_a_stored_severity() {
        let result: ScanResult = serde_json::from_value(json!({
            "target": ".", "scanned_at": "2026-01-01T00:00:00Z", "sbom": {},
            "matches": [{"purl": "pkg:npm/evil@1.0.0", "osv_id": "MAL-2024-1"}],
        }))
        .unwrap();
        let run = &render_sarif(&result)["runs"][0];
        assert_eq!(run["results"][0]["level"], "error");
        let rule = &run["tool"]["driver"]["rules"][0];
        assert_eq!(rule["properties"]["security-severity"], "10.0");
    }

    #[test]
    fn untrusted_text_cannot_add_links_or_control_characters() {
        let purl = "pkg:npm/lod[x](http://e)@1";
        let result: ScanResult = serde_json::from_value(json!({
            "target": ".", "scanned_at": "2026-01-01T00:00:00Z", "sbom": {},
            "matches": [{
                "purl": purl,
                "osv_id": "GHSA-1",
                "component_name": "lod\u{1b}[2J\u{202e}ash",
                "component_version": "1\n::error::x",
                "summary": "##[error]s [click](https://evil.example) C:\\x",
            }],
        }))
        .unwrap();
        let run = &render_sarif(&result)["runs"][0];
        let rule = &run["tool"]["driver"]["rules"][0];
        for text in [
            &run["results"][0]["message"]["text"],
            &rule["shortDescription"]["text"],
            &rule["fullDescription"]["text"],
        ] {
            let text = text.as_str().unwrap();
            assert!(!text.contains(['\n', '\u{1b}', '\u{202e}']), "{text}");
            assert!(!text.contains("##["), "{text}");
            assert!(
                text.contains(r"\[click\](https://evil.example) C:\\x"),
                "{text}"
            );
            assert_eq!(text.matches('[').count(), text.matches(r"\[").count());
        }
        assert_eq!(run["results"][0]["ruleId"], "GHSA-1");
        assert_eq!(run["results"][0]["properties"]["purl"], purl);
    }
}
