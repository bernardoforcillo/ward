//! What an applied VEX statement says about a finding, in the terms of each output format.

use std::cmp::Reverse;
use std::collections::HashMap;

use crate::models::{CveStatus, Triage, VulnMatch};
use crate::report::openvex::{VexState, state_of, vex_state, vulnerability_name};
use crate::vexfile::separate_cves;

/// Stands for the impact statement OpenVEX and CSAF require when the applied VEX has none.
pub(crate) const NO_REASON: &str = "The applied VEX statement gives no justification.";

/// The OpenVEX justification a code of either vocabulary stands for. CSAF flags have the same names.
/// CycloneDX values without a counterpart have none, and neither has other text.
fn openvex_justification(code: &str) -> Option<&'static str> {
    Some(match code {
        "component_not_present" => "component_not_present",
        "vulnerable_code_not_present" | "code_not_present" => "vulnerable_code_not_present",
        "vulnerable_code_not_in_execute_path" | "code_not_reachable" => {
            "vulnerable_code_not_in_execute_path"
        }
        "vulnerable_code_cannot_be_controlled_by_adversary" => {
            "vulnerable_code_cannot_be_controlled_by_adversary"
        }
        "inline_mitigations_already_exist" => "inline_mitigations_already_exist",
        _ => return None,
    })
}

/// The CycloneDX justification a code of either vocabulary stands for, if there is one.
fn cyclonedx_justification(code: &str) -> Option<&'static str> {
    const CODES: [&str; 9] = [
        "code_not_present",
        "code_not_reachable",
        "requires_configuration",
        "requires_dependency",
        "requires_environment",
        "protected_by_compiler",
        "protected_at_runtime",
        "protected_at_perimeter",
        "protected_by_mitigating_control",
    ];
    match code {
        "component_not_present" | "vulnerable_code_not_present" => Some("code_not_present"),
        "vulnerable_code_not_in_execute_path" => Some("code_not_reachable"),
        _ => CODES.into_iter().find(|known| *known == code),
    }
}

/// The justification code for the target format, and the impact text. A code the format does not
/// know, or knows only by a broader name, is kept in the text.
fn justify(
    triage: &Triage,
    known: fn(&str) -> Option<&'static str>,
) -> (Option<&'static str>, Option<String>) {
    let given = triage.justification.as_deref();
    let code = given.and_then(known);
    let mut text: Vec<String> = triage.impact_statement.iter().cloned().collect();
    if let Some(given) = given
        && code != Some(given)
    {
        text.push(format!("Justification: {given}."));
    }
    (code, (!text.is_empty()).then(|| text.join(" ")))
}

/// OpenVEX justification or CSAF flag, and the impact text.
pub(crate) fn openvex_reason(triage: &Triage) -> (Option<&'static str>, Option<String>) {
    justify(triage, openvex_justification)
}

/// CycloneDX justification and the impact text.
pub(crate) fn cyclonedx_reason(triage: &Triage) -> (Option<&'static str>, Option<String>) {
    justify(triage, cyclonedx_justification)
}

/// What to do about an affected component.
pub(crate) fn action_text(m: &VulnMatch) -> String {
    if let Some(action) = m.triage.as_ref().and_then(|t| t.action_statement.clone()) {
        action
    } else if m.fixed_versions.is_empty() {
        "Review the advisory and upgrade the component to a version that is not affected.".into()
    } else {
        fixed_text(m)
    }
}

/// The fixed releases the advisory names, as a sentence.
pub(crate) fn fixed_text(m: &VulnMatch) -> String {
    format!(
        "The advisory lists these releases as fixed: {}. Check compatibility before upgrading.",
        m.fixed_versions.join(", ")
    )
}

/// The notes of a statement. Only `affected` has a field for an action (validators such as `vexctl`
/// refuse it for other statuses, and a CSAF remediation is for affected products), so the action of
/// other statements is kept in the text.
pub(crate) fn status_notes(triage: &Triage, state: VexState) -> Option<String> {
    let action = triage
        .action_statement
        .as_ref()
        .filter(|_| state != VexState::Affected)
        .map(|text| format!("Action: {text}"));
    let text: Vec<String> = action.into_iter().chain(triage.notes.clone()).collect();
    (!text.is_empty()).then(|| text.join(" "))
}

/// The first of `items` on one line, with the number of those left out.
fn first_few(items: &[String]) -> String {
    const SHOWN: usize = 5;
    match items.len().checked_sub(SHOWN) {
        Some(more @ 1..) => format!("{} and {more} more", items[..SHOWN].join(", ")),
        _ => items.join(", "),
    }
}

/// The open CVEs of a finding a VEX statement gives a status, when the finding as a whole has none
/// because the others have another status or no statement.
pub fn cves_with_status(m: &VulnMatch) -> impl Iterator<Item = &CveStatus> {
    m.cves
        .iter()
        .filter(|c| m.vex_status.is_none() && c.vex_status.is_some())
}

/// The status that VEX statements give an open finding, or single CVEs of it, on one line for people.
pub fn open_vex_status(m: &VulnMatch) -> Option<String> {
    if m.vex_status.is_some() {
        return m.vex_status.clone();
    }
    let mut cves: Vec<&CveStatus> = cves_with_status(m).collect();
    // The line may not have room for all of them.
    cves.sort_by_key(|c| Reverse(rank(state_of(c.vex_status.as_deref().unwrap_or_default()))));
    let cves: Vec<String> = cves
        .iter()
        .map(|c| {
            let status = c.vex_status.as_deref().unwrap_or_default();
            format!("{} {status}", c.cve_id)
        })
        .collect();
    (!cves.is_empty()).then(|| first_few(&cves))
}

/// One line in a list of findings that VEX statements rule out: a finding, or all CVEs of an advisory
/// for one package.
pub struct TriagedRow<'a, P> {
    /// The project of the finding, as given to [`triaged_rows`].
    pub project: P,
    entries: Vec<&'a VulnMatch>,
}

impl<'a, P> TriagedRow<'a, P> {
    /// The finding, or the first of the CVEs. Package, status and reason are the same for all.
    pub fn finding(&self) -> &'a VulnMatch {
        self.entries[0]
    }

    /// The CVE or advisory ID.
    pub fn id(&self) -> Option<&'a str> {
        let m = self.finding();
        match self.cves() {
            1 => m.cve_id.as_deref().or(m.osv_id.as_deref()),
            _ => m.osv_id.as_deref(),
        }
    }

    /// The number of CVEs the line stands for.
    pub fn cves(&self) -> usize {
        self.entries.len()
    }

    /// Whether CISA KEV, and whether ENISA EUVD, lists one of the CVEs as exploited.
    pub fn exploited(&self) -> (bool, bool) {
        (
            self.entries.iter().any(|m| m.in_kev),
            self.entries.iter().any(|m| m.in_euvd_kev),
        )
    }

    /// Which of several CVEs are exploited, when not all of them are.
    pub fn exploited_cves(&self) -> Option<String> {
        let cves: Vec<String> = self
            .entries
            .iter()
            .filter(|m| m.is_exploited())
            .filter_map(|m| m.cve_id.clone())
            .collect();
        (!cves.is_empty() && cves.len() < self.cves()).then(|| first_few(&cves))
    }
}

/// The lines for `findings`, each with its project. An advisory gets a single line for a package when
/// all its CVEs are ruled out with the same status and reason, and a line for each CVE otherwise.
pub fn triaged_rows<'a, P: Copy + PartialEq>(
    findings: impl IntoIterator<Item = (P, &'a VulnMatch)>,
) -> Vec<TriagedRow<'a, P>> {
    let findings: Vec<_> = findings.into_iter().collect();
    let keys: Vec<_> = findings
        .iter()
        .map(|(project, m)| (*project, &m.purl, &m.osv_id, vex_summary(m)))
        .collect();
    let mut rows = Vec::new();
    let mut start = 0;
    while start < findings.len() {
        let (project, m) = findings[start];
        let all = m.advisory_cves.filter(|_| m.osv_id.is_some()).unwrap_or(1);
        // An advisory adds its CVEs one after the other.
        let same = keys[start..]
            .iter()
            .take(all.max(1))
            .take_while(|key| **key == keys[start])
            .count();
        let entries = findings[start..start + same].iter().map(|(_, m)| *m);
        if same == all {
            let entries = entries.collect();
            rows.push(TriagedRow { project, entries });
        } else {
            rows.extend(entries.map(|m| TriagedRow {
                project,
                entries: vec![m],
            }));
        }
        start += same;
    }
    rows
}

/// The VEX status of a finding with its reason, on one line for people.
pub fn vex_summary(m: &VulnMatch) -> String {
    let status = m.vex_status.as_deref().unwrap_or("no VEX status");
    let given = m.triage.iter().flat_map(|t| {
        [
            &t.justification,
            &t.impact_statement,
            &t.action_statement,
            &t.notes,
        ]
        .into_iter()
        .flatten()
        .map(String::as_str)
    });
    let reason: Vec<&str> = given.collect();
    if reason.is_empty() {
        format!("{status} (no reason given)")
    } else {
        format!("{status}: {}", reason.join("; "))
    }
}

/// How unfavourable a status is.
fn rank(state: VexState) -> u8 {
    match state {
        VexState::NotAffected => 0,
        VexState::Fixed => 1,
        VexState::UnderInvestigation => 2,
        VexState::Affected => 3,
    }
}

/// The findings as VEX statements: one for each vulnerability of an advisory that covers several.
///
/// Two advisories can name the same CVE of a component while a VEX statement names only one of
/// them. The less favourable status is kept then, so that a document does not contradict itself.
pub(crate) fn statements<'a>(findings: impl Iterator<Item = &'a VulnMatch>) -> Vec<VulnMatch> {
    let mut all: Vec<VulnMatch> = Vec::new();
    for m in findings {
        let separate = separate_cves(m).len();
        if m.cves.is_empty() || separate == 0 {
            all.push(m.clone());
        } else {
            let ids = m.cves.iter().map(|c| c.cve_id.as_str());
            all.extend(m.for_each_cve(ids, separate));
        }
    }
    let rank = |m: &VulnMatch| rank(vex_state(m));
    let key = |m: &VulnMatch| (vulnerability_name(m), m.purl.clone());
    let mut worst: HashMap<(String, String), u8> = HashMap::new();
    for m in &all {
        let entry = worst.entry(key(m)).or_default();
        *entry = rank(m).max(*entry);
    }
    all.retain(|m| worst.get(&key(m)) == Some(&rank(m)));
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_cve_of_a_component_has_one_status() {
        let found = |osv: &str, status: Option<&str>| -> VulnMatch {
            serde_json::from_value(serde_json::json!({
                "purl": "pkg:npm/a@1.0.0", "cve_id": "CVE-2024-1", "osv_id": osv,
                "vex_status": status,
            }))
            .expect("vuln")
        };
        let ruled_out = found("GHSA-1", Some("not_affected"));
        let kept = |other: VulnMatch| {
            let all = statements([&ruled_out, &other].into_iter());
            all.iter()
                .map(|m| m.osv_id.clone().unwrap_or_default())
                .collect::<Vec<_>>()
        };
        assert_eq!(kept(found("DSA-1", None)), ["DSA-1"]);
        assert_eq!(kept(found("DSA-1", Some("fixed"))), ["DSA-1"]);
        assert_eq!(
            kept(found("DSA-1", Some("false_positive"))),
            ["GHSA-1", "DSA-1"]
        );
    }

    #[test]
    fn an_advisory_has_one_line_when_one_decision_covers_all_its_cves() {
        let entry = |purl: &str, osv: &str, cve: usize, reason: &str| -> VulnMatch {
            serde_json::from_value(serde_json::json!({
                "purl": purl, "osv_id": osv, "cve_id": format!("CVE-2024-{cve}"),
                "advisory_cves": 3, "vex_status": "not_affected", "in_kev": cve == 2,
                "triage": {"impact_statement": reason},
            }))
            .expect("vuln")
        };
        let of = |purl: &str, osv: &str| (1..=3).map(|n| entry(purl, osv, n, "Same.")).collect();
        let rows = |projects: &[(&str, Vec<VulnMatch>)]| -> Vec<String> {
            let all = projects
                .iter()
                .flat_map(|(p, list)| list.iter().map(move |m| (*p, m)));
            triaged_rows(all)
                .iter()
                .map(|r| format!("{} {} {}", r.project, r.id().unwrap_or("?"), r.cves()))
                .collect()
        };
        let whole: Vec<VulnMatch> = of("pkg:deb/debian/a@1", "DSA-1");
        // Two projects, two packages and two advisories do not run into each other.
        let more = [
            whole.clone(),
            of("pkg:deb/debian/b@1", "DSA-1"),
            of("pkg:deb/debian/b@1", "DSA-2"),
        ]
        .concat();
        assert_eq!(
            rows(&[("x", whole.clone()), ("y", more)]),
            ["x DSA-1 3", "y DSA-1 3", "y DSA-1 3", "y DSA-2 3"]
        );
        let list = triaged_rows(whole.iter().map(|m| ((), m)));
        assert_eq!(list[0].exploited(), (true, false));
        assert_eq!(list[0].exploited_cves().as_deref(), Some("CVE-2024-2"));

        // Another reason for one CVE, or a CVE that is still open.
        let mut mixed = whole.clone();
        mixed[2] = entry("pkg:deb/debian/a@1", "DSA-1", 3, "Other.");
        let single = ["x CVE-2024-1 1", "x CVE-2024-2 1", "x CVE-2024-3 1"];
        assert_eq!(rows(&[("x", mixed)]), single);
        assert_eq!(rows(&[("x", whole[..2].to_vec())]), single[..2]);
        // A report is untrusted input.
        let mut odd = whole;
        odd[0].advisory_cves = Some(0);
        odd[1].advisory_cves = Some(usize::MAX);
        odd[2].advisory_cves = None;
        assert_eq!(rows(&[("x", odd)]), single);
    }

    #[test]
    fn single_cves_show_their_status_on_the_open_finding() {
        let mut found: VulnMatch = serde_json::from_value(serde_json::json!({
            "purl": "pkg:deb/debian/libssl3@1", "osv_id": "DSA-1",
            "cves": [{"cve_id": "CVE-1", "vex_status": "fixed"}, {"cve_id": "CVE-2"},
                {"cve_id": "CVE-3", "vex_status": "affected"}],
        }))
        .expect("vuln");
        assert_eq!(
            open_vex_status(&found).as_deref(),
            Some("CVE-3 affected, CVE-1 fixed")
        );
        let six: Vec<CveStatus> = vec![found.cves[0].clone(); 6];
        found.cves.extend(six);
        let text = open_vex_status(&found).expect("status");
        assert!(text.starts_with("CVE-3 affected, ") && text.ends_with(" and 3 more"));
        found.vex_status = Some("affected".to_string());
        assert_eq!(open_vex_status(&found).as_deref(), Some("affected"));
        found.vex_status = None;
        found.cves.clear();
        assert_eq!(open_vex_status(&found), None);
    }

    #[test]
    fn justifications_are_translated_only_when_they_mean_the_same() {
        let triage = |code: &str| Triage {
            justification: Some(code.to_string()),
            impact_statement: Some("Not used.".to_string()),
            ..Triage::default()
        };
        assert_eq!(
            openvex_reason(&triage("inline_mitigations_already_exist")),
            (
                Some("inline_mitigations_already_exist"),
                Some("Not used.".to_string())
            )
        );
        assert_eq!(
            openvex_reason(&triage("requires_environment")),
            (
                None,
                Some("Not used. Justification: requires_environment.".to_string())
            )
        );
        assert_eq!(
            cyclonedx_reason(&triage("vulnerable_code_not_in_execute_path")).0,
            Some("code_not_reachable")
        );
        assert_eq!(cyclonedx_reason(&triage("made up")).0, None);
    }
}
