//! Merge OSV vulnerability responses with the CISA KEV index, including CVSS vector scoring.

use std::borrow::Borrow;
use std::collections::{HashMap, HashSet};
use std::str::FromStr;

use serde_json::Value;

use crate::fixes::{fixed_versions, rules_out_action, rules_out_build};
use crate::kev::extract_cves;
use crate::merge::merge_same_problem;
use crate::models::{
    Component, CveStatus, DependencyScope, DistributorRating, KevEntry, VulnMatch,
};
use crate::rpm_advisory::InstalledRpms;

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

/// Ordering of severity labels (higher is more severe).
pub(crate) fn severity_rank(label: &str) -> u8 {
    match label {
        "CRITICAL" => 4,
        "HIGH" => 3,
        "MEDIUM" => 2,
        "LOW" => 1,
        _ => 0,
    }
}

/// Map a CVSS v2.0 base score to the severity label NVD uses for it.
pub(crate) fn severity_from_cvss_v2(score: f64) -> &'static str {
    match score {
        s if s >= 7.0 => "HIGH",
        s if s >= 4.0 => "MEDIUM",
        _ => "LOW",
    }
}

/// Map a numeric CVSS v3 or v4 base score to its qualitative severity label.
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

/// Which CVSS generation a score came from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CvssGen {
    V3,
    V4,
}

fn parse_cvss_score(raw: &Value) -> Option<(f64, CvssGen)> {
    if let Some(num) = raw.as_f64() {
        return Some((num, CvssGen::V3));
    }
    let text = raw.as_str()?.trim();
    if let Ok(num) = text.parse::<f64>() {
        return Some((num, CvssGen::V3));
    }
    if text.starts_with("CVSS:3.")
        && let Ok(v3) = cvss::v3::Vector::from_str(text)
    {
        return Some((v3.score().value(), CvssGen::V3));
    }
    if text.starts_with("CVSS:4.0")
        && let Ok(v4) = cvss::v4::Vector::from_str(text)
    {
        return Some((v4.score().value(), CvssGen::V4));
    }
    None
}

fn extract_severity(vuln: &Value) -> (Option<String>, Option<f64>, Option<f64>) {
    let mut severity: Option<String> = None;
    let mut best_v3: Option<f64> = None;
    let mut best_v4: Option<f64> = None;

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
            if typ.starts_with("CVSS")
                && let Some((score, generation)) = obj.get("score").and_then(parse_cvss_score)
            {
                let slot = match generation {
                    CvssGen::V3 => &mut best_v3,
                    CvssGen::V4 => &mut best_v4,
                };
                *slot = Some(match *slot {
                    Some(prev) if prev >= score => prev,
                    _ => score,
                });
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

    let best = match (best_v3, best_v4) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    // A CVSS score and an advisory label can disagree (e.g. label LOW, CVSS v3 5.3). Never
    // understate: keep whichever is more severe, so `--fail-on` and SARIF levels follow the score.
    if let Some(cvss) = best {
        let from_score = severity_from_cvss(cvss);
        severity = Some(match severity {
            Some(label) if severity_rank(&label) >= severity_rank(&from_score) => label,
            _ => from_score,
        });
    }

    (severity, best_v3, best_v4)
}

/// Severity that a distributor states only as the first word of the summary, as in
/// `Important: glibc security update`. Red Hat defined the four words and its rebuilds use them.
fn distributor_rating(id: &str, summary: &str) -> Option<(&'static str, DistributorRating)> {
    let (rating, _) = summary.split_once(':')?;
    let severity = match rating {
        "Critical" => "CRITICAL",
        "Important" => "HIGH",
        "Moderate" => "MEDIUM",
        "Low" => "LOW",
        _ => return None,
    };
    // Security advisories only: `ALSA-2024:1`, `RLSA-2024:1`, and `RXSA` for Rocky Linux SIGs.
    let distributor = match id.split_once('-')?.0 {
        "ALSA" => "AlmaLinux",
        "RLSA" | "RXSA" => "Rocky Linux",
        _ => return None,
    };
    let stated = DistributorRating {
        distributor: distributor.to_string(),
        rating: rating.to_string(),
    };
    Some((severity, stated))
}

/// The highest Ubuntu priority of a record. Ubuntu rates its CVEs itself, and some have no score.
fn ubuntu_priority(vuln: &Value) -> Option<(&'static str, DistributorRating)> {
    let items = vuln.get("severity").and_then(Value::as_array)?;
    let ubuntu = items.iter().filter(|item| item["type"] == "Ubuntu");
    ubuntu
        .filter_map(|item| {
            let priority = item["score"].as_str()?;
            let severity = match priority.to_ascii_lowercase().as_str() {
                "critical" => "CRITICAL",
                "high" => "HIGH",
                "medium" => "MEDIUM",
                "low" | "negligible" => "LOW",
                _ => return None,
            };
            let stated = DistributorRating {
                distributor: "Ubuntu".to_string(),
                rating: priority.to_string(),
            };
            Some((severity, stated))
        })
        .max_by_key(|(severity, _)| severity_rank(severity))
}

/// Give a finding the highest severity of `records`, the OSV records of the CVEs it covers, unless its
/// own is at least as high. `None` stands for a CVE without a record.
pub(crate) fn rate_from_cves(m: &mut VulnMatch, records: &[(String, Option<&Value>)]) {
    let mut unrated = 0;
    let mut highest: Option<(u8, f64, &str)> = None;
    for (cve, record) in records {
        let record = record.filter(|r| r.get("withdrawn").is_none_or(Value::is_null));
        let (severity, v3, v4) = record.map(extract_severity).unwrap_or_default();
        let Some(severity) = severity else {
            unrated += 1;
            continue;
        };
        let score = v3.into_iter().chain(v4).fold(0.0, f64::max);
        let rank = severity_rank(&severity);
        let own = (m.severity_rank(), m.max_cvss().unwrap_or(0.0));
        if !m.is_unscored() && highest.is_none() && (rank, score) <= own {
            continue;
        }
        m.cvss_v3 = v3.into_iter().chain(m.cvss_v3).reduce(f64::max);
        m.cvss_v4 = v4.into_iter().chain(m.cvss_v4).reduce(f64::max);
        if highest.is_none_or(|(known, best, _)| (rank, score) > (known, best)) {
            highest = Some((rank, score, cve));
            m.severity = Some(severity);
        }
    }
    if let Some((_, _, cve)) = highest {
        m.severity_source = Some(format!("OSV record of {cve}"));
        m.distributor_rating = None;
        m.score_incomplete = unrated > 0;
    }
}

/// Merge component PURLs, OSV advisories, and the CISA KEV index into deduplicated [`VulnMatch`] rows.
///
/// Advisories of one package about the same problem become one row, see [`VulnMatch::merged_advisories`].
/// Advisories of RPM packages and of builds of Bitnami whose own record shows that the package is not
/// affected are left out, and so are those of GitHub Actions for other versions.
pub fn merge_matches<V: Borrow<Value>>(
    components: &[Component],
    osv_by_purl: &HashMap<String, Vec<V>>,
    kev_index: &HashMap<String, KevEntry>,
) -> Vec<VulnMatch> {
    let mut matches = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    let rpms = InstalledRpms::new(components);
    // An SBOM can list a package several times.
    let mut scopes: HashMap<&str, Option<DependencyScope>> = HashMap::new();
    for component in components {
        let scope = component.dependency_scope();
        if let Some(purl) = &component.purl {
            scopes
                .entry(purl)
                .and_modify(|known| *known = DependencyScope::merge(*known, scope))
                .or_insert(scope);
        }
    }

    for component in components {
        let Some(purl) = &component.purl else {
            continue;
        };
        let Some(vulns) = osv_by_purl.get(purl) else {
            continue;
        };
        if !seen.insert(purl) {
            continue;
        }
        let mut rows = Vec::new();
        let mut known: HashSet<String> = HashSet::new();
        for vuln in vulns {
            let vuln = vuln.borrow();
            if rpms.rules_out(purl, vuln)
                || rules_out_action(purl, vuln)
                || rules_out_build(vuln, purl)
            {
                continue;
            }
            let osv_id = vuln
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let ids = |key: &str| -> Vec<String> {
                vuln.get(key)
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            };
            let aliases = ids("aliases");
            let upstream = ids("upstream");

            let mut cves = extract_cves(
                &aliases,
                if osv_id.is_empty() {
                    None
                } else {
                    Some(&osv_id)
                },
            );
            // Distribution advisories name their CVEs in `upstream`, not in `aliases`.
            for cve in extract_cves(&upstream, None) {
                if !cves.contains(&cve) {
                    cves.push(cve);
                }
            }
            let cve_id = cves.first().cloned();
            let dedup_id = if !osv_id.is_empty() {
                osv_id.clone()
            } else {
                cve_id.clone().unwrap_or_default()
            };

            if !known.insert(dedup_id) {
                continue;
            }

            let cves = cves
                .into_iter()
                .map(|cve_id| {
                    let kev = kev_index.get(&cve_id);
                    CveStatus {
                        cve_id,
                        in_kev: kev.is_some(),
                        kev_due_date: kev.and_then(|k| k.due_date),
                        kev_added_at: kev.and_then(|k| k.date_added),
                        kev_ransomware: kev.and_then(|k| k.known_ransomware.clone()),
                        ..CveStatus::default()
                    }
                })
                .collect();

            let (mut severity, cvss_v3, cvss_v4) = extract_severity(vuln);
            let summary = vuln.get("summary").and_then(Value::as_str);
            let mut stated = None;
            if severity.is_none()
                && let Some((label, rating)) = distributor_rating(&osv_id, summary.unwrap_or(""))
                    .or_else(|| ubuntu_priority(vuln))
            {
                severity = Some(label.to_string());
                stated = Some(rating);
            }
            let mut found = VulnMatch {
                fixed_versions: fixed_versions(vuln, purl),
                purl: purl.clone(),
                component_name: Some(component.name.clone()),
                component_version: component.version.clone(),
                dependency_scope: scopes.get(purl.as_str()).copied().flatten(),
                osv_id: if osv_id.is_empty() {
                    None
                } else {
                    Some(osv_id)
                },
                merged_advisories: Vec::new(),
                cve_id,
                severity,
                distributor_rating: stated,
                severity_source: None,
                cvss_v3,
                cvss_v4,
                cvss_v2: None,
                score_incomplete: false,
                score_lookup_failed: false,
                score_missing: false,
                epss: None,
                epss_percentile: None,
                euvd_id: None,
                in_euvd_kev: false,
                euvd_exploited_since: None,
                in_kev: false,
                kev_due_date: None,
                kev_added_at: None,
                kev_ransomware: None,
                aliases,
                upstream,
                cves,
                advisory_cves: None,
                malicious: false,
                status: "open".to_string(),
                vex_status: None,
                triage: None,
                summary: summary.map(ToString::to_string),
            };
            // An advisory may cover several exploited CVEs: report the most urgent one.
            found.report_most_urgent_cve();
            if found.cves.len() < 2 {
                found.cves.clear();
            }
            // Malware advisories carry no score, but there is no milder reading of them.
            if found.is_malicious() {
                found.malicious = true;
                found.severity = Some("CRITICAL".to_string());
            }
            rows.push(found);
        }
        matches.extend(merge_same_problem(rows));
    }

    matches
}

/// Real records of OSV, shortened to the fields and entries the tests need.
#[cfg(test)]
pub(crate) fn real_record(id: &str) -> Value {
    let records = include_str!("../tests/fixtures/osv/records.json");
    let mut records: Value = serde_json::from_str(records).expect("records");
    let record = records[id].take();
    assert!(record.is_object(), "no record {id}");
    record
}

/// The findings of the package `purl` for these records.
#[cfg(test)]
pub(crate) fn findings(purl: &str, records: Vec<Value>) -> Vec<VulnMatch> {
    let component: Component =
        serde_json::from_value(serde_json::json!({"name": "x", "purl": purl})).expect("component");
    let answers = HashMap::from([(purl.to_string(), records)]);
    merge_matches(&[component], &answers, &HashMap::new())
}

#[cfg(test)]
mod cvss_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn score_never_understated_by_a_lower_advisory_label() {
        let vuln = json!({
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
            "database_specific": {"severity": "LOW"}
        });
        assert_eq!(extract_severity(&vuln).0.as_deref(), Some("CRITICAL"));
        let higher_label = json!({
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:N/A:N"}],
            "database_specific": {"severity": "HIGH"}
        });
        assert_eq!(extract_severity(&higher_label).0.as_deref(), Some("HIGH"));
    }

    #[test]
    fn cvss_v4_vector_is_scored_when_no_v3_is_present() {
        let vuln = json!({
            "severity": [{
                "type": "CVSS_V4",
                "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
            }]
        });
        let (severity, v3, v4) = extract_severity(&vuln);
        assert_eq!(v3, None);
        assert_eq!(v4, Some(9.3));
        assert_eq!(severity.as_deref(), Some("CRITICAL"));
    }

    #[test]
    fn v3_and_v4_are_kept_separately_and_severity_uses_the_highest() {
        let vuln = json!({
            "severity": [
                { "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N" },
                { "type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" }
            ]
        });
        let (severity, v3, v4) = extract_severity(&vuln);
        assert!(v3.is_some_and(|s| s < 6.0));
        assert_eq!(v4, Some(9.3));
        assert_eq!(severity.as_deref(), Some("CRITICAL"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kev::{index_kev_by_cve, parse_kev_catalog};
    use serde_json::json;

    fn merge(vuln: Value, kev: Value) -> VulnMatch {
        let component: Component = serde_json::from_value(json!({
            "name": "pkg", "version": "1.0.0", "purl": "pkg:npm/pkg@1.0.0",
        }))
        .unwrap();
        let advisories = HashMap::from([("pkg:npm/pkg@1.0.0".to_string(), vec![vuln])]);
        let kev = index_kev_by_cve(parse_kev_catalog(&json!({ "vulnerabilities": kev })));
        merge_matches(&[component], &advisories, &kev).remove(0)
    }

    #[test]
    fn every_upstream_cve_is_checked_against_kev() {
        let found = merge(
            json!({"id": "DSA-1-1", "aliases": [],
                "upstream": ["CVE-2020-0001", "CVE-2020-0002", "CVE-2020-0003"]}),
            json!([{"cveID": "CVE-2020-0002", "dueDate": "2024-06-01"},
                {"cveID": "CVE-2020-0003", "dueDate": "2022-01-01"}]),
        );
        assert!(found.in_kev);
        // The earliest due date decides `--fail-on kev-overdue`.
        assert_eq!(found.cve_id.as_deref(), Some("CVE-2020-0003"));
        assert_eq!(found.upstream.len(), 3);
        let exploited: Vec<bool> = found.cves.iter().map(|c| c.in_kev).collect();
        assert_eq!(exploited, [false, true, true]);
        assert!(found.aliases.is_empty());

        let found = merge(
            json!({"id": "DEBIAN-CVE-2021-44228", "upstream": ["CVE-2021-44228"]}),
            json!([]),
        );
        assert!(!found.in_kev);
        assert_eq!(found.cve_id.as_deref(), Some("CVE-2021-44228"));
    }

    #[test]
    fn a_severity_word_of_the_distributor_counts_when_there_is_no_score() {
        use crate::models::FailOn;

        let rated = |id: &str, summary: &str, score: Option<&str>| {
            let severity: Vec<Value> = score
                .iter()
                .map(|score| json!({"type": "CVSS_V3", "score": score}))
                .collect();
            let found = merge(
                json!({"id": id, "summary": summary, "severity": severity}),
                json!([]),
            );
            let word = found
                .distributor_rating
                .map(|r| format!("{}: {}", r.distributor, r.rating));
            (found.severity.unwrap_or_default(), word.unwrap_or_default())
        };
        let text = |a: &str, b: &str| (a.to_string(), b.to_string());
        // Summaries as they are in the OSV export of AlmaLinux and Rocky Linux.
        assert_eq!(
            rated("ALSA-2023:5453", "Important: glibc security update", None),
            text("HIGH", "AlmaLinux: Important")
        );
        assert_eq!(
            rated("ALSA-2024:1", "Moderate: openssl security update", None),
            text("MEDIUM", "AlmaLinux: Moderate")
        );
        assert_eq!(
            rated("RLSA-2024:1", "Critical: firefox security update", None),
            text("CRITICAL", "Rocky Linux: Critical")
        );
        // A score decides, and other records have no such word.
        assert_eq!(
            rated("RLSA-2024:1", "Important: x", Some("5.0")),
            text("MEDIUM", "")
        );
        assert_eq!(
            rated("ALBA-2019:0973", "container-tools bug fix update", None),
            text("", "")
        );
        assert_eq!(
            rated("GHSA-1", "Critical: remote code execution", None),
            text("", "")
        );
        assert_eq!(
            rated("AZL-1", "CVE-2023-44487 affecting package nginx", None),
            text("", "")
        );

        let mut scan: crate::models::ScanResult = serde_json::from_value(json!({
            "target": "x", "scanned_at": "2026-12-01T10:00:00Z", "sbom": {},
        }))
        .unwrap();
        let summary = "Important: glibc security update";
        scan.matches = vec![merge(
            json!({"id": "ALSA-1", "summary": summary}),
            json!([]),
        )];
        assert!(scan.fails(FailOn::High) && !scan.fails(FailOn::Critical));
        assert!(!scan.matches[0].is_unscored());
    }

    #[test]
    fn an_rpm_advisory_that_shows_the_package_is_fixed_is_no_match() {
        let versions = ["5.3.20-11.1", "4.3-1.1"];
        let purl =
            |v: &str| format!("pkg:rpm/opensuse/bash@{v}?distro=opensuse-tumbleweed-20261221");
        let components: Vec<Component> = versions
            .iter()
            .map(|v| serde_json::from_value(json!({"name": "bash", "purl": purl(v)})).unwrap())
            .collect();
        let advisory = json!({"id": "openSUSE-SU-2024:10106-1", "affected": [{
            "package": {"ecosystem": "openSUSE:Tumbleweed", "name": "bash"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "7.0-92.1"}]}],
            "ecosystem_specific": {"binaries": [{"bash": "4.4-92.1", "libreadline7": "7.0-92.1"}]},
        }]});
        let advisories: HashMap<String, Vec<Value>> =
            versions.map(|v| (purl(v), vec![advisory.clone()])).into();
        let found = merge_matches(&components, &advisories, &HashMap::new());
        let found: Vec<String> = found.into_iter().map(|m| m.purl).collect();
        assert_eq!(found, [purl("4.3-1.1")]);
    }

    #[test]
    fn malicious_packages_are_flagged_and_critical() {
        let found = merge(json!({"id": "MAL-2024-1"}), json!([]));
        assert!(found.malicious);
        assert_eq!(found.severity.as_deref(), Some("CRITICAL"));
        let found = merge(json!({"id": "GHSA-1"}), json!([]));
        assert!(!found.malicious);
        assert!(found.severity.is_none());
    }

    #[test]
    fn the_ubuntu_priority_counts_when_there_is_no_score() {
        let purl = "pkg:deb/ubuntu/libtirpc3@1.3.2-2?distro=ubuntu-22.04&upstream=libtirpc";
        let rated = |record: Value| findings(purl, vec![record]).remove(0);
        let m = rated(real_record("UBUNTU-CVE-2026-141999"));
        assert_eq!(m.severity.as_deref(), Some("MEDIUM"));
        let stated = m.distributor_rating.expect("rating");
        assert_eq!(
            (stated.distributor.as_str(), stated.rating.as_str()),
            ("Ubuntu", "medium")
        );
        // A score decides when there is one.
        let m = rated(real_record("UBUNTU-CVE-2024-45490"));
        assert_eq!(m.severity.as_deref(), Some("CRITICAL"));
        assert!(m.distributor_rating.is_none());
        let unknown = serde_json::json!({"id": "UBUNTU-CVE-1", "severity": [{"type": "Ubuntu", "score": "untriaged"}]});
        assert!(rated(unknown).is_unscored());
    }
}
