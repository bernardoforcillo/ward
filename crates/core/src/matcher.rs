//! Merge OSV vulnerability responses with the CISA KEV index, including CVSS vector scoring.

use std::collections::{HashMap, HashSet};
use std::str::FromStr;

use serde_json::Value;

use crate::kev::extract_cves;
use crate::models::{Component, KevEntry, VulnMatch};

fn normalize_severity_label(raw: &str) -> Option<String> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => Some("CRITICAL".to_string()),
        "HIGH" => Some("HIGH".to_string()),
        "MEDIUM" | "MODERATE" => Some("MEDIUM".to_string()),
        "LOW" => Some("LOW".to_string()),
        "NONE" | "INFO" | "INFORMATIONAL" => Some("NONE".to_string()),
        _ => None,
    }
}

/// Map a numeric CVSS v3 base score to its qualitative severity label.
pub fn severity_from_cvss(score: f64) -> String {
    if score >= 9.0 {
        "CRITICAL"
    } else if score >= 7.0 {
        "HIGH"
    } else if score >= 4.0 {
        "MEDIUM"
    } else if score > 0.0 {
        "LOW"
    } else {
        "NONE"
    }
    .to_string()
}

fn parse_cvss_score(raw: &Value) -> Option<f64> {
    if let Some(num) = raw.as_f64() {
        return Some(num);
    }
    let text = raw.as_str()?.trim();
    if let Ok(num) = text.parse::<f64>() {
        return Some(num);
    }
    if text.starts_with("CVSS:3.") {
        if let Ok(v3) = cvss::v3::Vector::from_str(text) {
            return Some(v3.score().value());
        }
    }
    None
}

fn extract_severity(vuln: &Value) -> (Option<String>, Option<f64>) {
    let mut severity: Option<String> = None;
    let mut best_score: Option<f64> = None;

    if let Some(items) = vuln.get("severity").and_then(Value::as_array) {
        for item in items {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let typ = obj
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_uppercase();
            if typ.starts_with("CVSS") {
                if let Some(score) = obj.get("score").and_then(parse_cvss_score) {
                    best_score = Some(match best_score {
                        Some(prev) if prev >= score => prev,
                        _ => score,
                    });
                }
            }
        }
    }

    if let Some(sev) = vuln
        .get("database_specific")
        .and_then(|db| db.get("severity"))
        .and_then(Value::as_str)
    {
        severity = normalize_severity_label(sev);
    }

    if let (Some(cvss), None) = (best_score, &severity) {
        severity = Some(severity_from_cvss(cvss));
    }

    (severity, best_score)
}

/// Merge component PURLs, OSV advisories, and the CISA KEV index into deduplicated [`VulnMatch`] rows.
pub fn merge_matches(
    components: &[Component],
    osv_by_purl: &HashMap<String, Vec<Value>>,
    kev_index: &HashMap<String, KevEntry>,
) -> Vec<VulnMatch> {
    let mut matches = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    for component in components {
        let Some(purl) = &component.purl else {
            continue;
        };
        let Some(vulns) = osv_by_purl.get(purl) else {
            continue;
        };
        for vuln in vulns {
            let osv_id = vuln
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let aliases: Vec<String> = vuln
                .get("aliases")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();

            let cves = extract_cves(
                &aliases,
                if osv_id.is_empty() {
                    None
                } else {
                    Some(&osv_id)
                },
            );
            let mut cve_id = cves.first().cloned();
            let dedup_id = if !osv_id.is_empty() {
                osv_id.clone()
            } else {
                cve_id.clone().unwrap_or_default()
            };

            if !seen.insert((purl.clone(), dedup_id)) {
                continue;
            }

            let mut kev: Option<&KevEntry> = None;
            for cve in &cves {
                if let Some(entry) = kev_index.get(cve) {
                    kev = Some(entry);
                    cve_id = Some(cve.clone());
                    break;
                }
            }

            let (severity, cvss_v3) = extract_severity(vuln);
            matches.push(VulnMatch {
                purl: purl.clone(),
                component_name: Some(component.name.clone()),
                component_version: component.version.clone(),
                osv_id: if osv_id.is_empty() {
                    None
                } else {
                    Some(osv_id)
                },
                cve_id,
                severity,
                cvss_v3,
                epss: None,
                epss_percentile: None,
                euvd_id: None,
                in_euvd_kev: false,
                in_kev: kev.is_some(),
                kev_added_at: kev.and_then(|k| k.date_added),
                kev_ransomware: kev.and_then(|k| k.known_ransomware.clone()),
                aliases,
                status: "open".to_string(),
                vex_status: None,
                summary: vuln
                    .get("summary")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
            });
        }
    }

    matches
}
