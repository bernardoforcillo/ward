//! CycloneDX 1.6 VEX exporter: vulnerability findings kept apart from the SBOM inventory.
//!
//! BSI TR-03183-2 and the CISA/CRA guidance treat an SBOM as an immutable inventory of one
//! software version; vulnerability status changes over time and belongs in a separate VEX
//! document that references the SBOM by serial number and version.

use serde_json::{Value, json};
use uuid::Uuid;

use crate::models::{SbomDocument, ScanResult, VulnMatch};
use crate::sbom::cyclonedx::component_ref;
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

fn vulnerability(m: &VulnMatch, sbom: &SbomDocument) -> Value {
    let (id, source) = vulnerability_id(m);
    let target = sbom
        .components
        .iter()
        .find(|c| c.purl.as_deref() == Some(m.purl.as_str()))
        .map(component_ref)
        .unwrap_or_else(|| m.purl.clone());

    let mut v = json!({
        "id": id,
        "source": { "name": source },
        "ratings": [{
            "source": { "name": source },
            "severity": rating_severity(m),
        }],
        "analysis": { "state": analysis_state(m) },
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
    if let Some(summary) = &m.summary {
        v["description"] = json!(summary);
    }
    if !m.fixed_versions.is_empty() {
        v["recommendation"] = json!(format!(
            "The advisory lists these releases as fixed: {}. Check compatibility before upgrading.",
            m.fixed_versions.join(", ")
        ));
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

fn build(sbom: &SbomDocument, matches: &[VulnMatch]) -> Value {
    let sbom_uuid = sbom
        .serial_number
        .strip_prefix("urn:uuid:")
        .unwrap_or(&sbom.serial_number);
    let mut vulns: Vec<Value> = matches.iter().map(|m| vulnerability(m, sbom)).collect();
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
    build(&result.sbom, &result.matches)
}

/// Render one VEX document for a whole workspace, referencing the merged SBOM.
pub fn render_workspace_vex(result: &WorkspaceScanResult) -> Value {
    let matches: Vec<VulnMatch> = result
        .projects
        .iter()
        .flat_map(|p| p.result.matches.iter().cloned())
        .collect();
    build(&result.merged_sbom(), &matches)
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

    #[test]
    fn vex_has_no_link_to_a_signed_sbom_without_serial_number() {
        let mut sbom = SbomDocument::default();
        sbom.raw.insert("signature".into(), json!({}));
        assert!(build(&sbom, &[]).get("externalReferences").is_none());
        sbom.raw.insert("serialNumber".into(), json!("urn:uuid:1"));
        assert!(build(&sbom, &[]).get("externalReferences").is_some());
    }

    #[test]
    fn vex_links_sbom_and_keeps_inventory_out() {
        let sbom = SbomDocument {
            serial_number: "urn:uuid:1111-2222".into(),
            ..SbomDocument::default()
        };
        let mut fixable = vuln(Some("CVE-2025-1"), "open", None);
        let unknown = build(&sbom, std::slice::from_ref(&fixable));
        assert!(
            unknown["vulnerabilities"][0]
                .get("recommendation")
                .is_none()
        );
        fixable.fixed_versions = vec!["1.0.1".to_string()];
        let doc = build(&sbom, &[fixable]);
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
