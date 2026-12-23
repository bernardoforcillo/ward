//! OpenVEX v0.2.0 exporter: the lightweight VEX format consumed by Trivy, Grype, vexctl and
//! Docker Scout. Statements are derived from the same analysis state as the CycloneDX VEX.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use uuid::Uuid;

use crate::models::{ScanResult, VulnMatch};
use crate::report::triage::{NO_REASON, action_text, openvex_reason, statements, status_notes};
use crate::workspace::WorkspaceScanResult;

const CONTEXT: &str = "https://openvex.dev/ns/v0.2.0";

/// VEX analysis state shared by the OpenVEX and CSAF exporters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VexState {
    Fixed,
    NotAffected,
    Affected,
    UnderInvestigation,
}

/// Normalize a match's `vex_status` (falling back to `status`) into a [`VexState`].
pub(crate) fn vex_state(m: &VulnMatch) -> VexState {
    state_of(m.vex_status.as_deref().unwrap_or(m.status.as_str()))
}

/// The [`VexState`] a status of either vocabulary stands for.
pub(crate) fn state_of(raw: &str) -> VexState {
    let norm = raw.trim().to_ascii_lowercase().replace([' ', '-'], "_");
    match norm.as_str() {
        "fixed" | "resolved" | "resolved_with_pedigree" => VexState::Fixed,
        "not_affected" | "false_positive" => VexState::NotAffected,
        "affected" | "exploitable" => VexState::Affected,
        _ => VexState::UnderInvestigation,
    }
}

/// OpenVEX status for a match, plus the fields that explain it. The specification requires a
/// justification or an impact statement for `not_affected`, and an action statement for `affected`.
fn status_fields(m: &VulnMatch) -> (&'static str, Vec<(&'static str, String)>) {
    let triage = m.triage.clone().unwrap_or_default();
    let (justification, impact) = openvex_reason(&triage);
    let state = vex_state(m);
    let notes = status_notes(&triage, state);
    let mut fields = Vec::new();
    let status = match state {
        VexState::NotAffected => {
            if let Some(code) = justification {
                fields.push(("justification", code.to_string()));
            }
            if let Some(text) = impact.or(justification.is_none().then(|| NO_REASON.to_string())) {
                fields.push(("impact_statement", text));
            }
            fields.extend(notes.map(|text| ("status_notes", text)));
            return ("not_affected", fields);
        }
        VexState::Affected => {
            fields.push(("action_statement", action_text(m)));
            "affected"
        }
        VexState::Fixed => "fixed",
        VexState::UnderInvestigation => "under_investigation",
    };
    // Only `not_affected` has fields for a reason.
    let mut note: Vec<String> = impact.into_iter().chain(notes).collect();
    if m.triage.is_none() && status == "under_investigation" {
        note.push("Awaiting triage by the maintainer.".to_string());
    }
    if !note.is_empty() {
        fields.push(("status_notes", note.join(" ")));
    }
    (status, fields)
}

pub(crate) fn vulnerability_name(m: &VulnMatch) -> String {
    m.cve_id
        .clone()
        .or_else(|| m.osv_id.clone())
        .or_else(|| m.euvd_id.clone())
        .unwrap_or_else(|| "UNKNOWN".to_string())
}

/// One statement: vulnerability, status, time of the decision and the fields that explain it.
type Key = (
    String,
    &'static str,
    Option<jiff::Timestamp>,
    Vec<(&'static str, String)>,
);

fn build<'a>(author: &str, findings: impl Iterator<Item = &'a VulnMatch>) -> Value {
    // Products with the same statement are aggregated and de-duplicated, and so are aliases.
    let mut grouped: BTreeMap<Key, (Vec<String>, Vec<String>)> = BTreeMap::new();
    for m in statements(findings) {
        let name = vulnerability_name(&m);
        let (status, fields) = status_fields(&m);
        let time = m.triage.as_ref().and_then(|t| t.decided_at);
        let entry = grouped
            .entry((name.clone(), status, time, fields))
            .or_default();
        if !entry.0.contains(&m.purl) {
            entry.0.push(m.purl.clone());
        }
        for alias in &m.aliases {
            if *alias != name && !entry.1.contains(alias) {
                entry.1.push(alias.clone());
            }
        }
    }

    let timestamp = jiff::Timestamp::now().to_string();
    let statements: Vec<Value> = grouped
        .into_iter()
        .map(|((name, status, time, fields), (mut products, aliases))| {
            products.sort();
            let mut vulnerability = json!({ "name": name });
            if !aliases.is_empty() {
                vulnerability["aliases"] = json!(aliases);
            }
            let mut statement = json!({
                "vulnerability": vulnerability,
                "products": products.iter().map(|p| json!({ "@id": p })).collect::<Vec<_>>(),
                "status": status,
            });
            // Without it the time of the document counts, which is later than the decision.
            if let Some(time) = time {
                statement["timestamp"] = json!(time.to_string());
            }
            for (field, text) in fields {
                statement[field] = json!(text);
            }
            statement
        })
        .collect();

    json!({
        "@context": CONTEXT,
        "@id": format!("urn:uuid:{}", Uuid::new_v4()),
        "author": author,
        "role": "Document Creator",
        "timestamp": timestamp,
        "version": 1,
        "tooling": format!("ward {}", env!("CARGO_PKG_VERSION")),
        "statements": statements,
    })
}

fn author_of(result: &ScanResult) -> String {
    result
        .sbom
        .metadata
        .author
        .as_ref()
        .map(|a| a.name.clone())
        .unwrap_or_else(|| "ward".to_string())
}

/// Render an OpenVEX document for one scan.
pub fn render_openvex(result: &ScanResult) -> Value {
    build(&author_of(result), result.all_findings())
}

/// Render one OpenVEX document for a whole workspace.
pub fn render_workspace_openvex(result: &WorkspaceScanResult) -> Value {
    let author = result
        .projects
        .first()
        .map(|p| author_of(&p.result))
        .unwrap_or_else(|| "ward".to_string());
    build(&author, result.all_findings())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vuln(purl: &str, cve: &str, vex: Option<&str>) -> VulnMatch {
        serde_json::from_value(json!({
            "purl": purl, "cve_id": cve, "status": "open", "vex_status": vex,
        }))
        .expect("vuln")
    }

    #[test]
    fn statements_group_products_and_carry_required_fields() {
        let doc = build(
            "acme",
            [
                vuln("pkg:cargo/a@1.0.0", "CVE-2024-1", None),
                vuln("pkg:cargo/b@2.0.0", "CVE-2024-1", None),
                vuln("pkg:cargo/a@1.0.0", "CVE-2024-2", Some("not_affected")),
                vuln("pkg:cargo/a@1.0.0", "CVE-2024-3", Some("exploitable")),
            ]
            .iter(),
        );
        assert_eq!(doc["@context"], CONTEXT);
        assert_eq!(doc["author"], "acme");
        let statements = doc["statements"].as_array().expect("statements");
        assert_eq!(statements.len(), 3);
        let first = &statements[0];
        assert_eq!(first["vulnerability"]["name"], "CVE-2024-1");
        assert_eq!(first["status"], "under_investigation");
        assert_eq!(first["products"].as_array().map(Vec::len), Some(2));
        let na = &statements[1];
        assert_eq!(na["status"], "not_affected");
        assert!(na.get("impact_statement").is_some());
        let affected = &statements[2];
        assert_eq!(affected["status"], "affected");
        assert!(affected.get("action_statement").is_some());
    }

    /// Like `vexctl`, which refuses an action statement for any other status.
    #[test]
    fn the_action_of_a_statement_that_is_not_affected_is_kept_in_the_notes() {
        for (status, notes) in [
            ("under_investigation", "Action: Keep the flag. Checked."),
            ("not_affected", "Action: Keep the flag. Checked."),
            ("fixed", "Action: Keep the flag. Checked."),
            ("affected", "Checked."),
        ] {
            let mut found = vuln("pkg:cargo/a@1.0.0", "CVE-2024-1", Some(status));
            found.triage = Some(crate::models::Triage {
                action_statement: Some("Keep the flag.".to_string()),
                notes: Some("Checked.".to_string()),
                ..Default::default()
            });
            let statement = &build("acme", [&found].into_iter())["statements"][0];
            assert_eq!(statement["status"], status);
            assert_eq!(statement["status_notes"], notes);
            let action = (status == "affected").then(|| json!("Keep the flag."));
            assert_eq!(statement.get("action_statement"), action.as_ref());

            let result: ScanResult = serde_json::from_value(json!({
                "target": ".", "scanned_at": "2026-01-01T00:00:00Z", "sbom": {},
                "matches": [found],
            }))
            .expect("result");
            let csaf = &crate::report::render_csaf(&result)["vulnerabilities"][0];
            let text = format!("pkg:cargo/a@1.0.0: {notes}");
            assert_eq!(csaf["notes"][0]["text"], text);
            assert_eq!(csaf.get("remediations").is_some(), status == "affected");
        }
    }
}
