//! CSAF 2.0 `csaf_vex` exporter.
//!
//! CSAF is the advisory format recommended by BSI TR-03183-2 for distributing vulnerability
//! information separately from the SBOM, and the one used by CERT-Bund and many vendor PSIRTs.
//! Product identification uses PURLs, so the document can be joined with the SBOM.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use jiff::Timestamp;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::models::{Coverage, SbomDocument, ScanResult, VulnMatch};
use crate::report::openvex::{VexState, vex_state};
use crate::report::triage::{NO_REASON, action_text, openvex_reason, statements, status_notes};
use crate::workspace::WorkspaceScanResult;

fn is_cve(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("CVE-") else {
        return false;
    };
    let mut parts = rest.splitn(2, '-');
    let year = parts.next().unwrap_or("");
    let seq = parts.next().unwrap_or("");
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && seq.len() >= 4
        && seq.bytes().all(|b| b.is_ascii_digit())
}

/// Primary identifier for grouping: a CVE when known, otherwise the OSV/EUVD id.
fn primary_id(m: &VulnMatch) -> String {
    m.cve_id
        .clone()
        .filter(|c| is_cve(c))
        .or_else(|| m.aliases.iter().find(|a| is_cve(a)).cloned())
        .or_else(|| m.osv_id.clone())
        .or_else(|| m.euvd_id.clone())
        .unwrap_or_else(|| "UNKNOWN".to_string())
}

#[derive(Default)]
struct Group {
    products: BTreeMap<VexStateKey, BTreeSet<String>>,
    ids: Vec<(String, String)>,
    summary: Option<String>,
    kev: bool,
    /// Notes of VEX statements, which name their product.
    notes: Vec<String>,
    /// Products by justification label and date.
    flags: BTreeMap<(&'static str, Option<Timestamp>), BTreeSet<String>>,
    /// Products by impact text and date.
    threats: BTreeMap<(String, Option<Timestamp>), BTreeSet<String>>,
    /// Products by category, text and date.
    remediations: BTreeMap<(&'static str, String, Option<Timestamp>), BTreeSet<String>>,
}

/// An entry about `products`, with the date of the decision if it is known.
fn dated(mut entry: Value, date: Option<Timestamp>, products: BTreeSet<String>) -> Value {
    entry["product_ids"] = json!(products);
    if let Some(date) = date {
        entry["date"] = json!(date.to_string());
    }
    entry
}

/// `VexState` is not `Ord`; this wrapper gives the statuses a stable output order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct VexStateKey(u8);

impl VexStateKey {
    fn of(state: VexState) -> Self {
        Self(match state {
            VexState::Affected => 0,
            VexState::NotAffected => 1,
            VexState::Fixed => 2,
            VexState::UnderInvestigation => 3,
        })
    }
}

fn add_id(group: &mut Group, system: &str, text: &str) {
    let entry = (system.to_string(), text.to_string());
    if !group.ids.contains(&entry) {
        group.ids.push(entry);
    }
}

fn build<'a>(
    sbom: &SbomDocument,
    findings: impl Iterator<Item = &'a VulnMatch>,
    coverage: &Coverage,
) -> Value {
    let matches = statements(findings);
    // Stable product ids, one per distinct PURL.
    let mut purls: Vec<&str> = matches.iter().map(|m| m.purl.as_str()).collect();
    purls.sort_unstable();
    purls.dedup();
    let product_id = |purl: &str| -> String {
        let idx = purls.binary_search(&purl).unwrap_or(0);
        format!("CSAFPID-{:04}", idx + 1)
    };
    let mut components = HashMap::new();
    for component in &sbom.components {
        if let Some(purl) = &component.purl {
            components.entry(purl.as_str()).or_insert(component);
        }
    }
    let full_product_names: Vec<Value> = purls
        .iter()
        .map(|purl| {
            let name = components
                .get(purl)
                .map(|c| match &c.version {
                    Some(v) => format!("{} {v}", c.name),
                    None => c.name.clone(),
                })
                .unwrap_or_else(|| (*purl).to_string());
            json!({
                "name": name,
                "product_id": product_id(purl),
                "product_identification_helper": { "purl": purl },
            })
        })
        .collect();

    let mut groups: BTreeMap<String, Group> = BTreeMap::new();
    for m in &matches {
        let id = primary_id(m);
        let g = groups.entry(id).or_default();
        for osv in m.advisory_ids() {
            add_id(g, "OSV", osv);
        }
        if let Some(euvd) = &m.euvd_id {
            add_id(g, "EUVD", euvd);
        }
        if g.summary.is_none() {
            g.summary.clone_from(&m.summary);
        }
        g.kev |= m.in_kev;
        let state = vex_state(m);
        let pid = product_id(&m.purl);
        g.products
            .entry(VexStateKey::of(state))
            .or_default()
            .insert(pid.clone());

        let triage = m.triage.clone().unwrap_or_default();
        let date = triage.decided_at;
        let (flag, impact) = openvex_reason(&triage);
        let mut impact = impact;
        if state == VexState::NotAffected {
            // The VEX profile requires a flag or an impact statement.
            if let Some(label) = flag {
                g.flags
                    .entry((label, date))
                    .or_default()
                    .insert(pid.clone());
            } else if impact.is_none() {
                impact = Some(NO_REASON.to_string());
            }
        }
        if let Some(text) = impact {
            g.threats
                .entry((text, date))
                .or_default()
                .insert(pid.clone());
        }
        if state == VexState::Affected {
            let category = if triage.action_statement.is_none() && !m.fixed_versions.is_empty() {
                "vendor_fix"
            } else {
                "mitigation"
            };
            let key = (category, action_text(m), date);
            g.remediations.entry(key).or_default().insert(pid.clone());
        }
        if let Some(text) = status_notes(&triage, state) {
            let note = format!("{}: {text}", m.purl);
            if !g.notes.contains(&note) {
                g.notes.push(note);
            }
        }
    }

    let vulnerabilities: Vec<Value> = groups
        .into_iter()
        .map(|(id, g)| {
            let mut v = serde_json::Map::new();
            if is_cve(&id) {
                v.insert("cve".into(), json!(id));
            } else {
                add_id_front(&mut v, &id);
            }
            if !g.ids.is_empty() {
                let mut ids: Vec<Value> = v
                    .remove("ids")
                    .and_then(|x| x.as_array().cloned())
                    .unwrap_or_default();
                for (system, text) in &g.ids {
                    if !ids.iter().any(|i| i["text"] == json!(text)) {
                        ids.push(json!({ "system_name": system, "text": text }));
                    }
                }
                v.insert("ids".into(), Value::Array(ids));
            }
            let mut notes = Vec::new();
            if let Some(summary) = &g.summary {
                notes.push(json!({ "category": "summary", "text": summary }));
            }
            if g.kev {
                notes.push(json!({
                    "category": "other",
                    "title": "Exploitation",
                    "text": "Listed in the CISA Known Exploited Vulnerabilities catalog.",
                }));
            }
            for text in &g.notes {
                notes.push(json!({ "category": "details", "title": "Status", "text": text }));
            }
            if !notes.is_empty() {
                v.insert("notes".into(), Value::Array(notes));
            }

            let mut status = serde_json::Map::new();
            for (key, ids) in &g.products {
                let name = match key.0 {
                    0 => "known_affected",
                    1 => "known_not_affected",
                    2 => "fixed",
                    _ => "under_investigation",
                };
                status.insert(name.into(), json!(ids));
            }
            let flags: Vec<Value> = g
                .flags
                .into_iter()
                .map(|((label, date), ids)| dated(json!({ "label": label }), date, ids))
                .collect();
            let threats: Vec<Value> = g
                .threats
                .into_iter()
                .map(|((text, date), ids)| {
                    dated(json!({ "category": "impact", "details": text }), date, ids)
                })
                .collect();
            let remediations: Vec<Value> = g
                .remediations
                .into_iter()
                .map(|((category, text, date), ids)| {
                    dated(json!({ "category": category, "details": text }), date, ids)
                })
                .collect();
            if !flags.is_empty() {
                v.insert("flags".into(), Value::Array(flags));
            }
            v.insert("product_status".into(), Value::Object(status));
            if !remediations.is_empty() {
                v.insert("remediations".into(), Value::Array(remediations));
            }
            if !threats.is_empty() {
                v.insert("threats".into(), Value::Array(threats));
            }
            Value::Object(v)
        })
        .collect();

    let now = Timestamp::now().to_string();
    let (publisher_name, publisher_namespace, publisher_category) = publisher(sbom);
    let title = format!(
        "Ward VEX for {} {}",
        sbom.metadata.name.as_deref().unwrap_or("unknown product"),
        sbom.metadata.version.as_deref().unwrap_or("")
    );
    let mut document = json!({
        "document": {
            "category": "csaf_vex",
            "csaf_version": "2.0",
            "title": title.trim(),
            "publisher": {
                "category": publisher_category,
                "name": publisher_name,
                "namespace": publisher_namespace,
            },
            "tracking": {
                "id": format!("ward-{}", Uuid::new_v4()),
                "status": "final",
                "version": "1",
                "initial_release_date": now,
                "current_release_date": now,
                "revision_history": [{
                    "date": now,
                    "number": "1",
                    "summary": "Initial release generated by Ward",
                }],
                "generator": {
                    "date": now,
                    "engine": { "name": "ward", "version": env!("CARGO_PKG_VERSION") },
                },
            },
        },
        "product_tree": { "full_product_names": full_product_names },
        "vulnerabilities": vulnerabilities,
    });
    if let Some(note) = coverage.note() {
        let note = json!({ "category": "general", "title": "Incomplete scan", "text": note });
        document["document"]["notes"] = json!([note]);
    }
    document
}

fn add_id_front(v: &mut serde_json::Map<String, Value>, id: &str) {
    let system = if id.starts_with("EUVD-") {
        "EUVD"
    } else {
        "OSV"
    };
    v.insert("ids".into(), json!([{ "system_name": system, "text": id }]));
}

/// Publisher block: the supplier when set, else the author, else an explicit "unspecified".
fn publisher(sbom: &SbomDocument) -> (String, String, &'static str) {
    if let Some(s) = &sbom.metadata.supplier {
        return (
            s.name.clone(),
            s.url
                .clone()
                .unwrap_or_else(|| "urn:ward:unspecified".to_string()),
            "vendor",
        );
    }
    if let Some(a) = &sbom.metadata.author {
        return (a.name.clone(), "urn:ward:unspecified".to_string(), "other");
    }
    (
        "unspecified".to_string(),
        "urn:ward:unspecified".to_string(),
        "other",
    )
}

/// Render a CSAF 2.0 `csaf_vex` document for one scan.
pub fn render_csaf(result: &ScanResult) -> Value {
    build(&result.sbom, result.all_findings(), &result.coverage())
}

/// Render one CSAF 2.0 `csaf_vex` document for a whole workspace.
pub fn render_workspace_csaf(result: &WorkspaceScanResult) -> Value {
    build(
        &result.merged_sbom(),
        result.all_findings(),
        &result.coverage(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vuln(purl: &str, cve: Option<&str>, osv: &str, vex: Option<&str>) -> VulnMatch {
        serde_json::from_value(json!({
            "purl": purl, "cve_id": cve, "osv_id": osv, "status": "open", "vex_status": vex,
        }))
        .expect("vuln")
    }

    #[test]
    fn document_has_required_csaf_vex_structure() {
        let doc = build(
            &SbomDocument::default(),
            [
                vuln("pkg:cargo/a@1.0.0", Some("CVE-2024-0001"), "GHSA-1", None),
                vuln(
                    "pkg:cargo/b@1.0.0",
                    Some("CVE-2024-0001"),
                    "GHSA-1",
                    Some("fixed"),
                ),
                vuln("pkg:cargo/a@1.0.0", None, "GHSA-2", Some("exploitable")),
                vuln("pkg:cargo/c@1.0.0", None, "GHSA-3", Some("not_affected")),
            ]
            .iter(),
            &Coverage::default(),
        );
        assert_eq!(doc["document"]["category"], "csaf_vex");
        assert_eq!(doc["document"]["csaf_version"], "2.0");
        assert!(doc["document"]["publisher"]["namespace"].is_string());
        assert_eq!(
            doc["product_tree"]["full_product_names"]
                .as_array()
                .map(Vec::len),
            Some(3)
        );

        let vulns = doc["vulnerabilities"].as_array().expect("vulns");
        assert_eq!(vulns.len(), 3);
        let cve = vulns
            .iter()
            .find(|v| v["cve"] == "CVE-2024-0001")
            .expect("cve");
        // One product still under investigation, one fixed.
        assert!(cve["product_status"]["under_investigation"].is_array());
        assert!(cve["product_status"]["fixed"].is_array());
        let affected = vulns
            .iter()
            .find(|v| v["ids"][0]["text"] == "GHSA-2")
            .expect("ghsa-2");
        assert!(affected["product_status"]["known_affected"].is_array());
        assert!(
            affected["remediations"].is_array(),
            "known_affected needs a remediation"
        );
        let na = vulns
            .iter()
            .find(|v| v["ids"][0]["text"] == "GHSA-3")
            .expect("ghsa-3");
        assert_eq!(na["threats"][0]["category"], "impact");
    }

    #[test]
    fn cve_pattern_is_strict() {
        assert!(is_cve("CVE-2024-12345"));
        assert!(!is_cve("CVE-24-1"));
        assert!(!is_cve("GHSA-xxxx"));
    }
}
