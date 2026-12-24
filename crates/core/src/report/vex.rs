//! CycloneDX 1.6 VEX exporter: vulnerability findings kept apart from the SBOM inventory.
//!
//! BSI TR-03183-2 and the CISA/CRA guidance treat an SBOM as an immutable inventory of one
//! software version; vulnerability status changes over time and belongs in a separate VEX
//! document that references the SBOM by serial number and version.

use std::collections::HashMap;
use std::collections::hash_map::Entry;

use serde_json::{Value, json};
use uuid::Uuid;

use crate::matcher::{severity_from_cvss, severity_from_cvss_v2};
use crate::models::{Coverage, SbomDocument, ScanResult, VulnMatch};
use crate::report::triage::{cyclonedx_reason, fixed_text, statements};
use crate::sbom::cyclonedx::component_ref;
use crate::vexfile::separate_cves;
use crate::workspace::WorkspaceScanResult;

const VALID_STATES: [&str; 6] = [
    "resolved",
    "resolved_with_pedigree",
    "exploitable",
    "in_triage",
    "false_positive",
    "not_affected",
];

fn analysis_state(m: &VulnMatch) -> &'static str {
    let raw = m.vex_status.as_deref().unwrap_or(m.status.as_str());
    let norm = raw.trim().to_ascii_lowercase().replace([' ', '-'], "_");
    if let Some(state) = VALID_STATES.iter().find(|s| **s == norm) {
        return state;
    }
    match norm.as_str() {
        "fixed" => "resolved",
        "affected" => "exploitable",
        _ => "in_triage",
    }
}

fn vulnerability_id(m: &VulnMatch) -> (String, &'static str) {
    if let Some(cve) = &m.cve_id {
        return (cve.clone(), "NVD");
    }
    if let Some(osv) = &m.osv_id {
        return (osv.clone(), "OSV");
    }
    if let Some(euvd) = &m.euvd_id {
        return (euvd.clone(), "EUVD");
    }
    ("UNKNOWN".to_string(), "unknown")
}

fn rating_severity(m: &VulnMatch) -> &'static str {
    match m
        .severity
        .as_deref()
        .map(str::to_ascii_uppercase)
        .as_deref()
    {
        Some("CRITICAL") => "critical",
        Some("HIGH") => "high",
        Some("MEDIUM") => "medium",
        Some("LOW") => "low",
        Some("NONE") => "none",
        _ => "unknown",
    }
}

/// The analysis block. Details of a VEX statement are kept as given.
fn analysis(m: &VulnMatch) -> Value {
    let mut analysis = json!({ "state": analysis_state(m) });
    let Some(triage) = &m.triage else {
        return analysis;
    };
    let (justification, impact) = cyclonedx_reason(triage);
    if let Some(code) = justification {
        analysis["justification"] = json!(code);
    }
    let detail: Vec<String> = impact.into_iter().chain(triage.notes.clone()).collect();
    if !detail.is_empty() {
        analysis["detail"] = json!(detail.join(" "));
    }
    if let Some(time) = triage.decided_at {
        analysis["lastUpdated"] = json!(time.to_string());
    }
    analysis
}

fn vulnerability(m: &VulnMatch, target: &str) -> Value {
    let (id, source) = vulnerability_id(m);
    let mut v = json!({
        "id": id,
        "source": { "name": source },
        "ratings": [{
            "source": { "name": source },
            "severity": rating_severity(m),
        }],
        "analysis": analysis(m),
        "affects": [{ "ref": target }],
    });
    if let Some(score) = m.cvss_v3 {
        v["ratings"][0]["score"] = json!(score);
        v["ratings"][0]["method"] = json!("CVSSv3");
    }
    if let Some(score) = m.cvss_v4 {
        let rating = json!({
            "source": { "name": source },
            "score": score,
            "severity": rating_severity(m),
            "method": "CVSSv4",
        });
        if let Some(ratings) = v["ratings"].as_array_mut() {
            ratings.push(rating);
        }
    }
    if let Some(score) = m.cvss_v2
        && let Some(ratings) = v["ratings"].as_array_mut()
    {
        ratings.push(json!({
            "source": { "name": source },
            "score": score,
            "severity": severity_from_cvss_v2(score).to_ascii_lowercase(),
            "method": "CVSSv2",
        }));
    }
    if m.advisory_cves.is_some() || !separate_cves(m).is_empty() {
        for rating in v["ratings"].as_array_mut().into_iter().flatten() {
            rating["justification"] =
                json!("Rating of the whole advisory, which covers several CVEs.");
        }
    }
    if let Some(source) = &m.severity_source {
        for rating in v["ratings"].as_array_mut().into_iter().flatten() {
            rating["source"]["name"] = json!("OSV");
            rating["justification"] = json!(format!(
                "The advisory states no severity. This is the highest known for the CVEs it covers, from the {source}."
            ));
        }
    }
    if let Some(stated) = &m.distributor_rating {
        // A score comes from another source and may call for a lower severity.
        let rating = json!({
            "source": { "name": stated.distributor },
            "severity": rating_severity(m),
            "justification": format!(
                "{} rates the whole advisory \"{}\".", stated.distributor, stated.rating
            ),
        });
        if let Some(ratings) = v["ratings"].as_array_mut() {
            match m.max_cvss() {
                None => ratings.clear(),
                Some(score) => {
                    for other in ratings.iter_mut() {
                        other["severity"] = json!(severity_from_cvss(score).to_ascii_lowercase());
                    }
                }
            }
            ratings.insert(0, rating);
        }
    }
    if let Some(summary) = &m.summary {
        v["description"] = json!(summary);
    }
    if let Some(action) = m.triage.as_ref().and_then(|t| t.action_statement.as_ref()) {
        v["recommendation"] = json!(action);
    } else if !m.fixed_versions.is_empty() {
        v["recommendation"] = json!(fixed_text(m));
    }
    let mut properties = Vec::new();
    if m.is_exploited() {
        properties.push(json!({ "name": "ward:exploited", "value": "true" }));
    }
    if m.in_kev {
        properties.push(json!({ "name": "ward:kev", "value": "true" }));
    }
    if let Some(due) = m.kev_due_date {
        properties.push(
            json!({ "name": "ward:kev-due-date", "value": due.strftime("%Y-%m-%d").to_string() }),
        );
    }
    if let Some(since) = m.euvd_exploited_since {
        let since = since.strftime("%Y-%m-%d").to_string();
        properties.push(json!({ "name": "ward:euvd-exploited-since", "value": since }));
    }
    if let Some(epss) = m.epss {
        properties.push(json!({ "name": "ward:epss", "value": format!("{epss:.5}") }));
    }
    if !properties.is_empty() {
        v["properties"] = Value::Array(properties);
    }
    if !m.aliases.is_empty() {
        v["references"] = Value::Array(
            m.aliases
                .iter()
                .map(|a| json!({ "id": a, "source": { "name": "alias" } }))
                .collect(),
        );
    }
    v
}

/// Add what `other` says to `entry`, about the same vulnerability of the same component with the same
/// analysis: two advisories may cover one CVE.
fn merge(entry: &mut Value, other: Value) {
    let Value::Object(other) = other else {
        return;
    };
    for (key, value) in other {
        match (entry.get_mut(&key), value) {
            (Some(Value::Array(known)), Value::Array(items)) => {
                for item in items {
                    let same_name =
                        |p: &&mut Value| p["name"].is_string() && p["name"] == item["name"];
                    if let Some(property) = known.iter_mut().find(same_name) {
                        // Only EPSS can differ: it is the highest of each advisory.
                        if property["value"].as_str() < item["value"].as_str() {
                            *property = item;
                        }
                    } else if !known.contains(&item) {
                        known.push(item);
                    }
                }
            }
            (Some(Value::String(known)), Value::String(text)) => {
                if !known.contains(&text) {
                    known.push(' ');
                    known.push_str(&text);
                }
            }
            (Some(_), _) => {}
            (None, value) => entry[key] = value,
        }
    }
}

/// Property of the metadata that says what the scan did not check.
const GAPS_PROP: &str = "ward:scan:incomplete";

fn build<'a>(
    sbom: &SbomDocument,
    findings: impl Iterator<Item = &'a VulnMatch>,
    coverage: &Coverage,
) -> Value {
    let sbom_uuid = sbom
        .serial_number
        .strip_prefix("urn:uuid:")
        .unwrap_or(&sbom.serial_number);
    let mut refs: HashMap<&str, String> = HashMap::new();
    for component in &sbom.components {
        if let Some(purl) = &component.purl {
            refs.entry(purl).or_insert_with(|| component_ref(component));
        }
    }
    // The schema forbids equal entries.
    let mut vulns: Vec<Value> = Vec::new();
    let mut known: HashMap<(String, String, String), usize> = HashMap::new();
    for m in statements(findings) {
        let target = refs.get(m.purl.as_str()).unwrap_or(&m.purl);
        let entry = vulnerability(&m, target);
        let key = (
            entry["id"].to_string(),
            target.clone(),
            entry["analysis"].to_string(),
        );
        match known.entry(key) {
            Entry::Occupied(at) => merge(&mut vulns[*at.get()], entry),
            Entry::Vacant(at) => {
                at.insert(vulns.len());
                vulns.push(entry);
            }
        }
    }
    vulns.sort_by_key(|v| v["id"].as_str().unwrap_or_default().to_string());
    let mut product = json!({
        "type": sbom.metadata.component_type,
        // The schema requires a name.
        "name": sbom.metadata.name.as_deref().unwrap_or("unknown"),
    });
    if let Some(version) = &sbom.metadata.version {
        product["version"] = json!(version);
    }
    let mut vex = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": format!("urn:uuid:{}", Uuid::new_v4()),
        "version": 1,
        "metadata": {
            "timestamp": jiff::Timestamp::now().to_string(),
            "tools": { "components": [{ "type": "application", "name": "ward" }] },
            "component": product,
        },
        "vulnerabilities": vulns,
    });
    if let Some(note) = coverage.note() {
        vex["metadata"]["properties"] = json!([{ "name": GAPS_PROP, "value": note }]);
    }
    // A signed SBOM without a serial number is written without one, so there is nothing to link to.
    if !sbom.raw.contains_key("signature") || sbom.raw.contains_key("serialNumber") {
        vex["externalReferences"] = json!([{
            "type": "bom",
            "url": format!("urn:cdx:{sbom_uuid}/{}", sbom.version),
            "comment": "SBOM this VEX document refers to",
        }]);
    }
    vex
}

/// Render a CycloneDX VEX document for one scan.
pub fn render_vex(result: &ScanResult) -> Value {
    build(&result.sbom, result.all_findings(), &result.coverage())
}

/// Render one VEX document for a whole workspace, referencing the merged SBOM.
pub fn render_workspace_vex(result: &WorkspaceScanResult) -> Value {
    build(
        &result.merged_sbom(),
        result.all_findings(),
        &result.coverage(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vuln(cve: Option<&str>, status: &str, vex: Option<&str>) -> VulnMatch {
        serde_json::from_value(serde_json::json!({
            "purl": "pkg:cargo/a@1.0.0",
            "cve_id": cve,
            "osv_id": "GHSA-xxxx",
            "severity": "HIGH",
            "cvss_v3": 7.5,
            "in_kev": true,
            "status": status,
            "vex_status": vex,
        }))
        .expect("vuln")
    }

    #[test]
    fn state_maps_to_cyclonedx_analysis_states() {
        assert_eq!(analysis_state(&vuln(None, "open", None)), "in_triage");
        assert_eq!(
            analysis_state(&vuln(None, "open", Some("not_affected"))),
            "not_affected"
        );
        assert_eq!(
            analysis_state(&vuln(None, "open", Some("Fixed"))),
            "resolved"
        );
        assert_eq!(
            analysis_state(&vuln(None, "open", Some("garbage"))),
            "in_triage"
        );
    }

    /// Two advisories of one component that share a CVE, as follow-up updates do.
    fn overlapping() -> Vec<VulnMatch> {
        let advisory = |id: &str, cves: [&str; 2], severity: &str, epss: f64| -> VulnMatch {
            serde_json::from_value(json!({
                "purl": "pkg:rpm/almalinux/openssl@3.0.7-1.el9", "osv_id": id, "cve_id": cves[0],
                "severity": severity, "summary": format!("{severity}: openssl"), "epss": epss,
                "upstream": cves, "cves": cves.map(|cve| json!({ "cve_id": cve })),
            }))
            .expect("vuln")
        };
        vec![
            advisory("ALSA-1", ["CVE-2024-3001", "CVE-2024-3002"], "HIGH", 0.1),
            advisory("ALSA-2", ["CVE-2024-3002", "CVE-2024-3003"], "HIGH", 0.1),
            advisory("ALSA-3", ["CVE-2024-3002", "CVE-2024-3004"], "LOW", 0.2),
        ]
    }

    #[test]
    fn a_cve_of_two_advisories_has_one_entry_per_component() {
        let found = overlapping();
        // A second project of a workspace may have the same findings.
        let doc = build(
            &SbomDocument::default(),
            found.iter().chain(&found),
            &Coverage::default(),
        );
        let entries = doc["vulnerabilities"].as_array().expect("entries");
        let ids: Vec<_> = entries.iter().filter_map(|v| v["id"].as_str()).collect();
        assert_eq!(
            ids,
            [
                "CVE-2024-3001",
                "CVE-2024-3002",
                "CVE-2024-3003",
                "CVE-2024-3004"
            ]
        );
        let shared = &entries[1];
        let rated = |v: &Value| v["severity"].as_str().map(ToString::to_string);
        let ratings: Vec<_> = shared["ratings"].as_array().into_iter().flatten().collect();
        assert_eq!(
            ratings.iter().filter_map(|v| rated(v)).collect::<Vec<_>>(),
            ["high", "low"]
        );
        let note = "Rating of the whole advisory, which covers several CVEs.";
        assert!(ratings.iter().all(|r| r["justification"] == note));
        assert_eq!(shared["description"], "HIGH: openssl LOW: openssl");
        assert_eq!(
            shared["properties"],
            json!([{ "name": "ward:epss", "value": "0.20000" }])
        );

        // Another status is another statement.
        let mut found = [
            vuln(Some("CVE-1"), "open", None),
            vuln(Some("CVE-1"), "open", None),
        ];
        found[1].purl = "pkg:cargo/b@1.0.0".to_string();
        let doc = build(&SbomDocument::default(), found.iter(), &Coverage::default());
        assert_eq!(doc["vulnerabilities"].as_array().map(Vec::len), Some(2));
    }

    #[test]
    fn a_v2_score_is_no_v3_score_and_the_euvd_date_is_kept() {
        let mut m = vuln(Some("CVE-2014-0474"), "open", None);
        m.cvss_v3 = None;
        m.cvss_v2 = Some(10.0);
        m.in_euvd_kev = true;
        m.euvd_exploited_since = "2026-10-10T00:00:00Z".parse().ok();
        let entry = vulnerability(&m, "ref");
        assert_eq!(
            entry["ratings"],
            json!([
                { "source": { "name": "NVD" }, "severity": "high" },
                { "source": { "name": "NVD" }, "severity": "high", "score": 10.0, "method": "CVSSv2" },
            ])
        );
        let since = json!({ "name": "ward:euvd-exploited-since", "value": "2026-10-10" });
        assert!(
            entry["properties"]
                .as_array()
                .is_some_and(|all| all.contains(&since))
        );
    }

    #[test]
    fn the_word_of_a_distributor_is_no_rating_of_another_source() {
        let mut m = vuln(Some("CVE-2024-1"), "open", None);
        m.cvss_v3 = None;
        m.distributor_rating = Some(crate::models::DistributorRating {
            distributor: "AlmaLinux".to_string(),
            rating: "Important".to_string(),
        });
        let rating = |m: &VulnMatch| vulnerability(m, "ref")["ratings"].clone();
        let stated = json!({
            "source": { "name": "AlmaLinux" }, "severity": "high",
            "justification": "AlmaLinux rates the whole advisory \"Important\".",
        });
        assert_eq!(rating(&m), json!([stated]));
        m.cvss_v3 = Some(5.0);
        assert_eq!(
            rating(&m),
            json!([stated, { "source": { "name": "NVD" }, "severity": "medium", "score": 5.0,
                "method": "CVSSv3" }])
        );
    }

    #[test]
    fn vex_has_no_link_to_a_signed_sbom_without_serial_number() {
        let mut sbom = SbomDocument::default();
        sbom.raw.insert("signature".into(), json!({}));
        assert!(
            build(&sbom, std::iter::empty(), &Coverage::default())
                .get("externalReferences")
                .is_none()
        );
        sbom.raw.insert("serialNumber".into(), json!("urn:uuid:1"));
        assert!(
            build(&sbom, std::iter::empty(), &Coverage::default())
                .get("externalReferences")
                .is_some()
        );
    }

    #[test]
    fn vex_links_sbom_and_keeps_inventory_out() {
        let sbom = SbomDocument {
            serial_number: "urn:uuid:1111-2222".into(),
            ..SbomDocument::default()
        };
        let mut fixable = vuln(Some("CVE-2025-1"), "open", None);
        let unknown = build(&sbom, std::iter::once(&fixable), &Coverage::default());
        assert!(
            unknown["vulnerabilities"][0]
                .get("recommendation")
                .is_none()
        );
        fixable.fixed_versions = vec!["1.0.1".to_string()];
        let doc = build(&sbom, std::iter::once(&fixable), &Coverage::default());
        assert_eq!(doc["externalReferences"][0]["url"], "urn:cdx:1111-2222/1");
        assert!(doc.get("components").is_none());
        let v = &doc["vulnerabilities"][0];
        assert_eq!(v["id"], "CVE-2025-1");
        assert_eq!(v["ratings"][0]["score"], 7.5);
        assert_eq!(v["affects"][0]["ref"], "pkg:cargo/a@1.0.0");
        assert_eq!(v["analysis"]["state"], "in_triage");
        assert!(
            v["recommendation"]
                .as_str()
                .is_some_and(|r| r.contains("1.0.1"))
        );
    }
}
