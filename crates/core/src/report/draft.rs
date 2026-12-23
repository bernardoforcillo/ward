//! Markdown draft about an exploited finding, for a person to complete.
//!
//! It holds what a Ward report states, each fact with its source, and marks everything else as open.

use std::collections::HashSet;

use jiff::Timestamp;

use crate::kev::extract_cves;
use crate::models::{ScanResult, VulnMatch};
use crate::providers::match_cves;
use crate::report::{fixed_in, severity_text, vex_summary};
use crate::review::Report;
use crate::sanitize::{markdown_code, without_credentials};

/// Marks a field that Ward cannot fill.
const OPEN: &str = "**TO COMPLETE BY A PERSON**";

/// Whether a report says that a catalog lists the CVE as exploited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Listed {
    Yes,
    No,
    /// The report flags an advisory that covers several CVEs, without saying which one.
    Unclear,
}

/// A finding about one CVE.
struct Entry<'a> {
    /// Relative path of the project in a workspace scan.
    project: Option<&'a str>,
    /// The finding, limited to the CVE.
    finding: VulnMatch,
    kev: Listed,
    euvd: Listed,
}

impl Entry<'_> {
    fn is_exploited(&self) -> bool {
        self.kev == Listed::Yes || self.euvd == Listed::Yes
    }
}

/// `raw` as an uppercase CVE identifier, if it is one.
pub fn parse_cve(raw: &str) -> Option<String> {
    let id = extract_cves(&[raw.trim().to_string()], None).pop()?;
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    let (year, number) = id.strip_prefix("CVE-")?.split_once('-')?;
    (year.len() == 4 && digits(year) && (4..=19).contains(&number.len()) && digits(number))
        .then_some(id)
}

fn entry<'a>(project: Option<&'a str>, m: &VulnMatch, cve: &str) -> Option<Entry<'a>> {
    let covered = match_cves(m);
    if !covered.iter().any(|id| id == cve) {
        return None;
    }
    let several = covered.len() > 1;
    let status = m.cves.iter().find(|c| c.cve_id.eq_ignore_ascii_case(cve));
    let listed = |of_cve: Option<bool>, flag: bool, explained: bool| match of_cve {
        Some(true) => Listed::Yes,
        _ if !several && flag => Listed::Yes,
        // The flag may be about another CVE of the advisory.
        _ if several && flag && !explained => Listed::Unclear,
        _ => Listed::No,
    };
    let kev = listed(
        status.map(|c| c.in_kev),
        m.in_kev,
        m.cves.iter().any(|c| c.in_kev),
    );
    let euvd = listed(
        status.map(|c| c.in_euvd_kev),
        m.in_euvd_kev,
        m.cves.iter().any(|c| c.in_euvd_kev),
    );
    let finding = match several {
        true => m.for_each_cve([cve], covered.len()).next()?,
        false => m.clone(),
    };
    Some(Entry {
        project,
        finding,
        kev,
        euvd,
    })
}

fn scans(report: &Report) -> Vec<(Option<&str>, &ScanResult)> {
    match report {
        Report::Single(scan) => vec![(None, scan)],
        Report::Workspace(ws) => ws
            .projects
            .iter()
            .map(|p| (Some(p.relative_path.as_str()), &p.result))
            .collect(),
    }
}

/// The findings about `cve`, open ones first. An open advisory does not count for a CVE that a VEX
/// statement took out of it, which is a triaged finding of its own.
fn entries<'a>(report: &'a Report, cve: &str) -> Vec<Entry<'a>> {
    let mut open = Vec::new();
    let mut triaged = Vec::new();
    for (project, scan) in scans(report) {
        let ruled_out: Vec<Entry<'a>> = scan
            .triaged
            .iter()
            .filter_map(|m| entry(project, m, cve))
            .collect();
        open.extend(
            scan.matches
                .iter()
                .filter_map(|m| entry(project, m, cve))
                .filter(|e| {
                    !ruled_out.iter().any(|t| {
                        t.finding.purl == e.finding.purl && t.finding.osv_id == e.finding.osv_id
                    })
                }),
        );
        triaged.extend(ruled_out);
    }
    open.extend(triaged);
    open
}

/// Whether `report` has a finding about `cve`, and whether it says that the CVE is exploited.
pub fn sees_cve(report: &Report, cve: &str) -> Option<bool> {
    let found = entries(report, cve);
    (!found.is_empty()).then(|| found.iter().any(Entry::is_exploited))
}

/// A saved check that has a finding.
#[derive(Debug, Clone)]
pub struct Sighting {
    /// Check ID.
    pub check: String,
    /// When the scan completed, as the check states.
    pub scanned_at: Timestamp,
}

/// What the saved checks say about when a finding was first seen.
#[derive(Debug, Clone, Default)]
pub struct Sightings {
    /// Earliest check that has a finding about the CVE.
    pub first: Option<Sighting>,
    /// Earliest check that lists the CVE as exploited.
    pub first_exploited: Option<Sighting>,
    /// Number of checks of the same target that were read.
    pub read: usize,
    /// Why some checks, or all, could not be read.
    pub problems: Vec<String>,
}

/// Untrusted text as a code span, without credentials.
fn code(text: &str) -> String {
    match markdown_code(&without_credentials(text)) {
        empty if empty.is_empty() => "not stated".to_string(),
        shown => shown,
    }
}

fn stated(text: Option<&str>) -> String {
    text.map_or_else(|| "not stated in the report".to_string(), code)
}

fn day(time: Option<Timestamp>) -> String {
    time.map_or_else(
        || "date not in the report".to_string(),
        |t| t.strftime("%Y-%m-%d").to_string(),
    )
}

/// Values of all entries without repetitions.
fn distinct(values: impl Iterator<Item = String>) -> String {
    let mut out: Vec<String> = Vec::new();
    for value in values {
        if !out.contains(&value) {
            out.push(value);
        }
    }
    out.join("; ")
}

fn push_product(lines: &mut Vec<String>, report: &Report) {
    lines.extend(["## Product".to_string(), String::new()]);
    match report {
        Report::Single(scan) => {
            let product = &scan.sbom.metadata;
            let supplier = product.supplier.as_ref().map(|s| s.name.as_str());
            lines.extend([
                format!(
                    "- Name in the scanned SBOM: {}",
                    stated(product.name.as_deref())
                ),
                format!(
                    "- Version in the scanned SBOM: {}",
                    stated(product.version.as_deref())
                ),
                format!("- Supplier in the scanned SBOM: {}", stated(supplier)),
            ]);
        }
        Report::Workspace(ws) => lines.push(format!(
            "- The report covers {} projects of {} and names no product for all of them. The affected ones are in the table below.",
            ws.projects.len(),
            code(&ws.root)
        )),
    }
    lines.extend(
        [
            "Product name as placed on the market",
            "Affected product versions on the market (Ward checked only the scanned one)",
            "Product type, category and identifiers",
            "Where the product is available (Member States)",
            "Manufacturer, contact person and contact details",
        ]
        .map(|field| format!("- {field}: {OPEN}")),
    );
    lines.push(String::new());
}

fn push_vulnerability(lines: &mut Vec<String>, cve: &str, found: &[Entry<'_>]) {
    let all = |value: fn(&VulnMatch) -> Option<String>| {
        let text = distinct(found.iter().filter_map(|e| value(&e.finding)));
        if text.is_empty() {
            "not stated in the report".to_string()
        } else {
            text
        }
    };
    lines.extend([
        "## Vulnerability".to_string(),
        String::new(),
        format!("- CVE: {}", code(cve)),
        format!("- EUVD ID: {}", all(|m| m.euvd_id.as_deref().map(code))),
        format!("- Advisories: {}", all(|m| m.osv_id.as_deref().map(code))),
        format!("- Summary: {}", all(|m| m.summary.as_deref().map(code))),
        format!(
            "- Severity: {}",
            all(|m| severity_text(m).map(|s| code(&s)))
        ),
        format!(
            "- CVSS: {}",
            all(|m| {
                let scores: Vec<String> = [("v3", m.cvss_v3), ("v4.0", m.cvss_v4)]
                    .into_iter()
                    .filter_map(|(version, score)| Some(format!("{version} {}", score?)))
                    .collect();
                (!scores.is_empty()).then(|| scores.join(", "))
            })
        ),
    ]);
    if found.iter().any(|e| e.finding.advisory_cves.is_some()) {
        lines.push(
            "- Note: an advisory covers several CVEs; summary, severity, scores and fixed releases are those of the whole advisory."
                .to_string(),
        );
    }
    lines.extend([
        format!("- General description of the vulnerability and of its exploitation: {OPEN}"),
        String::new(),
    ]);
}

fn push_evidence(lines: &mut Vec<String>, report: &Report, found: &[Entry<'_>]) {
    let worst = |of: fn(&Entry<'_>) -> Listed| {
        let any = |state| found.iter().any(|e| of(e) == state);
        match (any(Listed::Yes), any(Listed::Unclear)) {
            (true, _) => Listed::Yes,
            (false, true) => Listed::Unclear,
            _ => Listed::No,
        }
    };
    const UNCLEAR: &str =
        "the report flags an advisory that covers several CVEs, without saying which one";
    let kev = match worst(|e| e.kev) {
        Listed::Yes => {
            let of_kev = || found.iter().filter(|e| e.kev == Listed::Yes);
            let added = distinct(of_kev().map(|e| day(e.finding.kev_added_at)));
            let ransomware =
                distinct(of_kev().filter_map(|e| e.finding.kev_ransomware.as_deref().map(code)));
            let mut text = format!("listed; added to the catalog: {added}");
            if !ransomware.is_empty() {
                text.push_str(&format!("; ransomware campaign use: {ransomware}"));
            }
            text
        }
        Listed::Unclear => UNCLEAR.to_string(),
        Listed::No => "not listed in the catalog the scan used".to_string(),
    };
    let euvd = match worst(|e| e.euvd) {
        Listed::Yes => "marked as exploited; Ward keeps no date from this source".to_string(),
        Listed::Unclear => UNCLEAR.to_string(),
        Listed::No => {
            "not marked as exploited, not looked up (Ward asks EUVD only with `--enrich euvd`), or the lookup failed (see the warnings of the scan)"
                .to_string()
        }
    };
    let catalogs = distinct(scans(report).iter().filter_map(|(_, scan)| {
        let catalog = scan.kev_catalog.as_ref()?;
        let fetched = catalog.fetched_at?.to_string();
        Some(match catalog.outdated {
            true => format!("{fetched} (outdated at the time of the scan)"),
            false => fetched,
        })
    }));
    lines.extend([
        "## Evidence of exploitation".to_string(),
        String::new(),
        format!("- CISA KEV: {kev}"),
        format!(
            "- CISA KEV catalog downloaded: {}",
            if catalogs.is_empty() {
                "not stated in the report"
            } else {
                &catalogs
            }
        ),
        format!("- ENISA EUVD: {euvd}"),
    ]);
    if !found.iter().any(Entry::is_exploited) {
        lines.push(
            "- **This report does not show that the CVE is exploited.** Any other evidence has to be added below."
                .to_string(),
        );
    }
    lines.extend([
        "- These catalogs say that the vulnerability was exploited somewhere. They do not say that it was exploited in this product.".to_string(),
        format!("- Is it exploited in this product, and what shows it: {OPEN}"),
        format!("- Other evidence, with source and date: {OPEN}"),
        String::new(),
    ]);
}

fn push_components(lines: &mut Vec<String>, found: &[Entry<'_>]) {
    let has_projects = found.iter().any(|e| e.project.is_some());
    let (head, rule) = if has_projects {
        ("| Project ", "|---")
    } else {
        ("", "")
    };
    lines.extend([
        "## Affected component".to_string(),
        String::new(),
        format!("{head}| Component | Version found | Advisory | Fixed releases in the advisory | Triage |"),
        format!("{rule}|---|---|---|---|---|"),
    ]);
    for Entry {
        project,
        finding: m,
        ..
    } in found
    {
        let project = project.map_or_else(String::new, |p| format!("| {} ", code(p)));
        let triage = match m.vex_status {
            Some(_) => code(&vex_summary(m)),
            None => "open, no VEX statement".to_string(),
        };
        lines.push(format!(
            "{project}| {} | {} | {} | {} | {triage} |",
            code(&m.purl),
            stated(m.component_version.as_deref()),
            stated(m.osv_id.as_deref()),
            code(&fixed_in(m)),
        ));
    }
    lines.extend([
        String::new(),
        "`fix unknown` means that Ward has no such data, not that there is no fix. The report has no list of all affected versions of the component; the advisory does.".to_string(),
        String::new(),
        format!("- Is the vulnerable code present and reachable in the product: {OPEN}"),
        String::new(),
    ]);
}

fn push_times(lines: &mut Vec<String>, name: &str, report: &Report, seen: &Sightings) {
    let sighting = |found: &Option<Sighting>| match found {
        Some(s) => format!("{} ({})", s.scanned_at, code(&s.check)),
        None => format!(
            "none of the {} saved checks of this target that were read",
            seen.read
        ),
    };
    lines.extend([
        "## Times".to_string(),
        String::new(),
        format!(
            "- This report: {}, scan of {} completed {}",
            code(name),
            code(report.target()),
            report.scanned_at()
        ),
        format!(
            "- Earliest saved check with this finding: {}",
            sighting(&seen.first)
        ),
        format!(
            "- Earliest saved check that lists it as exploited: {}",
            sighting(&seen.first_exploited)
        ),
    ]);
    lines.extend(seen.problems.iter().map(|p| {
        format!(
            "- **Not read:** {}. An earlier check may have the finding.",
            code(p)
        )
    }));
    lines.extend([
        "- A saved check shows when Ward listed the finding. It does not show that anybody knew of it then.".to_string(),
        format!("- When, how and by whom the manufacturer became aware of the exploitation: {OPEN}"),
        String::new(),
    ]);
}

fn push_gaps(lines: &mut Vec<String>, report: &Report) {
    let (mut unverified, mut unread, mut skipped) = (0, 0, 0);
    for (_, scan) in scans(report) {
        unverified += scan.unverified_components.len();
        unread += scan.sbom.unread_rpm_databases.len();
        skipped += scan.skipped_components.len();
    }
    unread += match report {
        Report::Single(scan) => scan.sbom.unread_inputs.len(),
        Report::Workspace(ws) => ws.all_unread_inputs().len(),
    };
    if unverified + unread + skipped > 0 {
        lines.extend([
            format!(
                "> **The scan is incomplete:** {unverified} component(s) not verified, {skipped} skipped or checked only in part, {unread} input(s) not read. Other affected components may be missing here."
            ),
            String::new(),
        ]);
    }
    push_warnings(lines, report);
}

/// What the scan warned about, such as a failed lookup in a catalog of exploited vulnerabilities.
fn push_warnings(lines: &mut Vec<String>, report: &Report) {
    let of_workspace = match report {
        Report::Single(_) => &[][..],
        Report::Workspace(ws) => &ws.warnings,
    };
    let scans = scans(report);
    let mut seen = HashSet::new();
    let warnings: Vec<String> = scans
        .iter()
        .flat_map(|(_, scan)| &scan.warnings)
        .chain(of_workspace)
        .filter(|warning| seen.insert(warning.as_str()))
        .map(|warning| format!("> - {}", code(warning)))
        .collect();
    if !warnings.is_empty() {
        lines.push("> **Warnings of the scan:** what they name may be missing here.".to_string());
        lines.push(">".to_string());
        lines.extend(warnings);
        lines.push(String::new());
    }
}

/// The draft about `cve`, or `None` when `report` has no finding about it.
///
/// `name` says which report it is, `seen` what the saved checks state.
pub fn render_draft(report: &Report, name: &str, cve: &str, seen: &Sightings) -> Option<String> {
    let found = entries(report, cve);
    if found.is_empty() {
        return None;
    }
    let mut lines = vec![
        format!("# DRAFT for a person to complete: {cve}"),
        String::new(),
        "> **This is a draft, not a report.** Ward has sent it to nobody: Ward sends no reports. A person decides whether something has to be reported, what, to whom and by when, and checks every line first.".to_string(),
        ">".to_string(),
        format!("> Ward filled in only what its scan report states. Fields marked {OPEN} are not known to Ward."),
        ">".to_string(),
        "> Ward states no deadlines and no legal requirements. Check them, and the fields of the current form, in the official sources: Regulation (EU) 2024/2847 at <https://eur-lex.europa.eu/eli/reg/2024/2847/oj> and the pages of ENISA on the Single Reporting Platform at <https://www.enisa.europa.eu/>.".to_string(),
        String::new(),
    ];
    push_gaps(&mut lines, report);
    push_product(&mut lines, report);
    push_vulnerability(&mut lines, cve, &found);
    push_evidence(&mut lines, report, &found);
    push_components(&mut lines, &found);
    push_times(&mut lines, name, report, seen);
    for (title, fields) in [
        (
            "Impact and measures",
            &[
                "Impact on the product and its users",
                "Corrective or mitigating measures taken, and since when they are available",
                "Measures users can take",
                "Were users informed, when and how",
            ][..],
        ),
        (
            "Decision",
            &[
                "Does this have to be reported, and why or why not",
                "To whom, and which deadlines apply according to the official text",
                "How sensitive the information is, and who may receive it",
                "Decided by, and when",
                "Reference number and time of each submission",
            ][..],
        ),
    ] {
        lines.extend([format!("## {title}"), String::new()]);
        lines.extend(fields.iter().map(|field| format!("- {field}: {OPEN}")));
        lines.push(String::new());
    }
    Some(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const CVE: &str = "CVE-2024-0001";

    fn report(matches: Value, triaged: Value) -> Report {
        serde_json::from_value(json!({
            "target": "https://u:SECRET@h/app", "scanned_at": "2026-02-03T04:05:06Z",
            "sbom": {"metadata": {"name": "Acme|Router", "version": "1.4.0"}},
            "matches": matches, "triaged": triaged,
        }))
        .expect("report")
    }

    fn draft(matches: Value, triaged: Value) -> Option<String> {
        let report = report(matches, triaged);
        render_draft(&report, "now.json", CVE, &Sightings::default())
    }

    #[test]
    fn a_draft_has_the_known_facts_and_marks_the_rest_as_open() {
        let text = draft(
            json!([{
                "purl": "pkg:npm/a@1.0.0?vcs_url=https:%2F%2Fu:SECRET%40h", "component_version": "1.0.0",
                "osv_id": "GHSA-1", "aliases": [CVE], "cve_id": CVE, "cvss_v3": 9.8,
                "severity": "CRITICAL", "in_kev": true, "kev_added_at": "2026-01-02T00:00:00Z",
                "fixed_versions": ["1.0.1"], "summary": "bad\n# <b>title</b>",
            }]),
            json!([]),
        )
        .expect("draft");
        for part in [
            "**This is a draft, not a report.**",
            "Ward has sent it to nobody: Ward sends no reports.",
            "A person decides whether",
            "Name in the scanned SBOM: `Acme_Router`",
            "Version in the scanned SBOM: `1.4.0`",
            "listed; added to the catalog: 2026-01-02",
            "not looked up (Ward asks EUVD only with `--enrich euvd`)",
            "`fixed in 1.0.1` | open, no VEX statement |",
            "scan of `https://h/app` completed 2026-02-03T04:05:06Z",
            "became aware of the exploitation: **TO COMPLETE BY A PERSON**",
            "`bad_# _b_title_/b_`",
        ] {
            assert!(text.contains(part), "{part}\n{text}");
        }
        assert!(!text.contains("SECRET"), "{text}");
        // No deadline is stated as a fact.
        for claim in ["24 h", "72 h", "14 days", "Article 14", "Art. 14"] {
            assert!(!text.contains(claim), "{claim}");
        }
    }

    #[test]
    fn nothing_is_drafted_for_a_cve_the_report_does_not_have() {
        assert!(
            draft(
                json!([{"purl": "pkg:npm/a@1", "osv_id": "OSV-1"}]),
                json!([])
            )
            .is_none()
        );
        for (raw, id) in [
            (" cve-2024-0001", Some(CVE)),
            ("GHSA-1", None),
            ("CVE-2024-x\n", None),
            ("CVE-24-0001", None),
        ] {
            assert_eq!(parse_cve(raw).as_deref(), id, "{raw}");
        }
    }

    #[test]
    fn exploitation_of_another_cve_of_the_advisory_is_not_claimed() {
        let advisory = |cves: Value| {
            json!([{
                "purl": "pkg:deb/debian/x@1", "osv_id": "DSA-1", "cve_id": "CVE-2024-0002",
                "upstream": [CVE, "CVE-2024-0002"], "in_kev": true,
                "kev_added_at": "2026-01-02T00:00:00Z", "cves": cves,
            }])
        };
        let status = |id: &str, kev: bool| json!({"cve_id": id, "in_kev": kev});
        let known = advisory(json!([status(CVE, false), status("CVE-2024-0002", true)]));
        let text = draft(known.clone(), json!([])).expect("draft");
        assert!(text.contains("- CISA KEV: not listed"), "{text}");
        assert!(text.contains("does not show that the CVE is exploited"));
        assert!(!text.contains("2026-01-02"));
        assert_eq!(
            sees_cve(&report(known.clone(), json!([])), CVE),
            Some(false)
        );
        assert_eq!(
            sees_cve(&report(known, json!([])), "CVE-2024-0002"),
            Some(true)
        );
        // A report that does not say which of the CVEs the flag is about.
        let text = draft(advisory(json!([])), json!([])).expect("draft");
        assert!(text.contains("- CISA KEV: the report flags an advisory"));
        assert!(!text.contains("2026-01-02"));
    }

    #[test]
    fn a_cve_that_vex_rules_out_is_shown_with_the_decision_only() {
        let open = json!([{"purl": "pkg:deb/debian/x@1", "osv_id": "DSA-1", "cve_id": "CVE-2024-0002",
            "upstream": [CVE, "CVE-2024-0002"], "cves": [{"cve_id": "CVE-2024-0002"}]}]);
        let triaged = json!([{"purl": "pkg:deb/debian/x@1", "osv_id": "DSA-1", "cve_id": CVE,
            "in_kev": true, "advisory_cves": 2, "vex_status": "not_affected",
            "triage": {"impact_statement": "Not called."}}]);
        let text = draft(open, triaged).expect("draft");
        assert!(text.contains("| `not_affected: Not called.` |"), "{text}");
        assert!(!text.contains("no VEX statement"), "{text}");
        assert!(text.contains("covers several CVEs"));
    }

    #[test]
    fn a_failed_lookup_is_stated() {
        let warning = "ENISA EUVD lookup failed for 1 CVE(s) at https://u:SECRET@h/`x`.";
        let mut single = report(json!([{"purl": "pkg:npm/a@1", "cve_id": CVE}]), json!([]));
        let text = |report: &Report| {
            render_draft(report, "now.json", CVE, &Sightings::default()).expect("draft")
        };
        assert!(!text(&single).contains("Warnings of the scan"));
        if let Report::Single(scan) = &mut single {
            scan.warnings = vec![warning.to_string(), warning.to_string()];
        }
        let scan = serde_json::to_value(&single).expect("scan");
        let workspace: Report = serde_json::from_value(json!({
            "root": ".", "scanned_at": "2026-02-03T04:05:06Z", "warnings": ["Not this one."],
            "projects": [{"name": "a", "relative_path": "a", "ecosystems": [], "result": scan}],
            "summary": {"project_count": 1, "ecosystems": [], "total_components": 1,
                "total_matches": 1, "total_kev_hits": 0, "total_unverified": 0},
        }))
        .expect("workspace");
        for report in [&single, &workspace] {
            let text = text(report);
            let shown = "> - `ENISA EUVD lookup failed for 1 CVE(s) at https://h/_x_.`";
            assert_eq!(text.matches(shown).count(), 1, "{text}");
            assert!(text.contains("ENISA EUVD: not marked as exploited, not looked up"));
            assert!(text.contains("or the lookup failed"));
            assert!(!text.contains("SECRET"));
        }
        assert!(text(&workspace).contains("> - `Not this one.`"));
    }

    #[test]
    fn unread_checks_and_an_incomplete_scan_are_stated() {
        let mut report = report(json!([{"purl": "pkg:npm/a@1", "cve_id": CVE}]), json!([]));
        if let Report::Single(scan) = &mut report {
            scan.unverified_components = serde_json::from_value(json!([{"name": "b"}])).expect("b");
        }
        let seen = Sightings {
            read: 3,
            problems: vec!["history/x.json: damaged".into()],
            ..Sightings::default()
        };
        let text = render_draft(&report, "now.json", CVE, &seen).expect("draft");
        assert!(text.contains("**The scan is incomplete:** 1 component(s) not verified"));
        assert!(text.contains("none of the 3 saved checks"));
        assert!(text.contains("**Not read:** `history/x.json: damaged`"));
    }
}
