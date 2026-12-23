//! Offline comparison of Ward JSON scans. Keep project identity in monorepos.
use crate::models::{Component, CveStatus, ScanResult, VulnMatch};
use crate::providers::match_cves;
use crate::sbom::native::python::normalize_pypi_name;
use crate::sbom::purl::comparable_purl;
use crate::workspace::WorkspaceScanResult;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// A JSON report from either scan mode.
#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Report {
    /// One target.
    Single(Box<ScanResult>),
    /// Multiple projects.
    Workspace(WorkspaceScanResult),
}

impl Report {
    /// The scanned target: the target string of a single scan, or the workspace root.
    pub fn target(&self) -> &str {
        match self {
            Self::Single(scan) => &scan.target,
            Self::Workspace(ws) => &ws.root,
        }
    }

    /// When the scan completed.
    pub fn scanned_at(&self) -> jiff::Timestamp {
        match self {
            Self::Single(scan) => scan.scanned_at,
            Self::Workspace(ws) => ws.scanned_at,
        }
    }
}

type Key<'a> = (&'a str, &'a str, &'a str);
/// Project, package and what is compared, such as an advisory. The package is spelled as
/// [`comparable_purl`] does, because older versions of Ward spelled some differently.
type Identity<'a> = (&'a str, String, &'a str);

/// Identity of a component, which has no PURL when it is not looked up.
fn package(component: &Component) -> String {
    if let Some(purl) = &component.purl {
        return comparable_purl(purl);
    }
    // A requirements file can also name another file or a URL here.
    let is_name = |name: &str| !name.contains([' ', '/', '\\', ':']);
    let is_pypi = component
        .bom_ref
        .as_deref()
        .is_some_and(|id| id.starts_with("pypi:"));
    match is_pypi && is_name(&component.name) {
        true => normalize_pypi_name(&component.name),
        false => component.name.clone(),
    }
}

/// The findings of each package, by project and package.
#[derive(Default)]
struct ById<'a>(BTreeMap<(&'a str, String), OfPackage<'a>>);

/// The findings of one package, with their CVEs, and their positions by what they are found by. An
/// advisory such as a USN can be merged into hundreds of them, so findings that name a CVE are only
/// found by its name where the other one has no CVE.
#[derive(Default)]
struct OfPackage<'a> {
    findings: Vec<(&'a VulnMatch, Vec<String>)>,
    /// By their own ID and their CVEs.
    by_problem: BTreeMap<String, Vec<usize>>,
    /// By every name.
    by_name: BTreeMap<String, Vec<usize>>,
    /// The same for those without a CVE.
    bare_by_name: BTreeMap<String, Vec<usize>>,
}

fn own_id(m: &VulnMatch) -> &str {
    let id = m.osv_id.as_deref().or(m.cve_id.as_deref());
    id.unwrap_or("unknown")
}

fn all_ids(m: &VulnMatch) -> BTreeSet<String> {
    let merged = m.merged_advisories.iter().map(|other| other.id.clone());
    let mut ids: BTreeSet<String> = match_cves(m).into_iter().collect();
    ids.extend(merged.chain(m.aliases.iter().cloned()));
    ids.insert(own_id(m).to_string());
    ids
}

/// Whether two findings with different IDs, of which one names no CVE, stand for the same advisory.
/// An advisory of a distribution that both only include does not count: it can cover many problems.
fn share_a_name(a: &VulnMatch, b: &VulnMatch) -> bool {
    let includes = |a: &VulnMatch, b: &VulnMatch| {
        a.aliases
            .iter()
            .any(|id| id == own_id(b) || b.aliases.contains(id))
            || a.merged_advisories
                .iter()
                .any(|other| other.id == own_id(b))
    };
    includes(a, b) || includes(b, a)
}

impl<'a> ById<'a> {
    fn add(&mut self, project: &'a str, m: &'a VulnMatch) {
        let package = (project, comparable_purl(&m.purl));
        let known = self.0.entry(package).or_default();
        let at = known.findings.len();
        let cves = match_cves(m);
        let problems: BTreeSet<&str> = cves.iter().map(String::as_str).chain([own_id(m)]).collect();
        for id in problems {
            let same = known.by_problem.entry(id.to_string()).or_default();
            same.push(at);
        }
        for id in all_ids(m) {
            if cves.is_empty() {
                known.bare_by_name.entry(id.clone()).or_default().push(at);
            }
            known.by_name.entry(id).or_default().push(at);
        }
        known.findings.push((m, cves));
    }

    /// The findings here about the same problem as `m`, with their CVEs: those with its ID, or else
    /// those that name one of its CVEs or, when one side names none, the same advisory.
    fn related(&self, key: &Identity<'a>, m: &VulnMatch) -> Vec<&(&'a VulnMatch, Vec<String>)> {
        let Some(known) = self.0.get(&(key.0, key.1.clone())) else {
            return Vec::new();
        };
        let cves = match_cves(m);
        let problems = cves.iter().map(String::as_str).chain([own_id(m)]);
        let mut found: BTreeSet<usize> = problems
            .filter_map(|id| known.by_problem.get(id))
            .flatten()
            .copied()
            .collect();
        let by_name = match cves.is_empty() {
            true => &known.by_name,
            false => &known.bare_by_name,
        };
        let names = all_ids(m);
        let named: BTreeSet<usize> = names
            .iter()
            .filter_map(|id| by_name.get(id))
            .flatten()
            .copied()
            .collect();
        found.extend(
            named
                .into_iter()
                .filter(|at| share_a_name(m, known.findings[*at].0)),
        );
        found.into_iter().map(|at| &known.findings[at]).collect()
    }

    /// Whether the findings here already say what `m` does, maybe under another ID. Each of its CVEs
    /// has to be named.
    fn covers(&self, key: &Identity<'a>, m: &VulnMatch) -> bool {
        let related = self.related(key, m);
        if related.iter().any(|(other, _)| own_id(other) == own_id(m)) {
            return true;
        }
        if related.is_empty()
            || m.is_malicious() && !related.iter().any(|(other, _)| other.is_malicious())
        {
            return false;
        }
        let named: BTreeSet<&String> = related.iter().flat_map(|(_, cves)| cves).collect();
        related.iter().any(|(_, cves)| cves.is_empty())
            || match_cves(m).iter().all(|cve| named.contains(cve))
    }
}

#[derive(Default)]
struct Index<'a> {
    components: BTreeSet<Identity<'a>>,
    /// With the package as the report spells it.
    licenses: BTreeMap<Identity<'a>, Key<'a>>,
    matches: BTreeMap<Identity<'a>, &'a VulnMatch>,
    open: ById<'a>,
    /// Open and triaged ones.
    found: ById<'a>,
    triaged: Vec<(Identity<'a>, &'a VulnMatch)>,
    skipped: usize,
    unverified: usize,
    warnings: usize,
}
impl<'a> Index<'a> {
    fn add(&mut self, project: &'a str, scan: &'a ScanResult) {
        self.skipped += scan.skipped_components.len();
        self.unverified += scan.unverified_components.len() + scan.sbom.unread_inputs.len();
        self.warnings += scan.warnings.len();
        for c in &scan.sbom.components {
            let id = c.purl.as_deref().unwrap_or(&c.name);
            let package = package(c);
            for license in &c.licenses {
                let identity = (project, package.clone(), license.as_str());
                self.licenses.insert(identity, (project, id, license));
            }
            let version = c.version.as_deref().unwrap_or_default();
            self.components.insert((project, package, version));
        }
        let key = |m: &'a VulnMatch| (project, comparable_purl(&m.purl), own_id(m));
        for m in &scan.matches {
            self.open.add(project, m);
        }
        for m in scan.all_findings() {
            self.found.add(project, m);
        }
        self.matches
            .extend(scan.matches.iter().map(|m| (key(m), m)));
        self.triaged
            .extend(scan.triaged.iter().map(|m| (key(m), m)));
    }
    fn from_report(report: &'a Report) -> Self {
        let mut index = Self::default();
        match report {
            Report::Single(scan) => index.add(".", scan),
            Report::Workspace(ws) => {
                index.unverified += ws.unread_inputs.len();
                index.warnings += ws.warnings.len();
                for p in &ws.projects {
                    index.add(&p.relative_path, &p.result);
                }
            }
        }
        index
    }
}

/// A finding with its project scope.
#[derive(Serialize)]
pub struct Finding<'a> {
    /// Relative project path.
    pub project: &'a str,
    /// Full advisory metadata.
    pub finding: &'a VulnMatch,
    /// In [`Review::newly_exploited`], the CVEs that are new there when the advisory covers
    /// several. Empty for a single CVE, whose status is that of the finding.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub newly_exploited_cves: Vec<&'a CveStatus>,
}

impl<'a> Finding<'a> {
    fn new(key: &Identity<'a>, finding: &'a VulnMatch) -> Self {
        Self {
            project: key.0,
            finding,
            newly_exploited_cves: Vec::new(),
        }
    }
}

fn is_exploited(cve: &CveStatus) -> bool {
    cve.in_kev || cve.in_euvd_kev
}

/// Whether the baseline finding `before` already reported `cve` as exploited.
fn was_exploited(before: &VulnMatch, cve: &str) -> bool {
    if before.cves.is_empty() {
        // Without a status per CVE, that of the finding counts for every CVE it names.
        let named = match_cves(before);
        return before.is_exploited()
            && (named.is_empty() || named.iter().any(|id| id.eq_ignore_ascii_case(cve)));
    }
    before
        .cves
        .iter()
        .any(|c| c.cve_id.eq_ignore_ascii_case(cve) && is_exploited(c))
}

/// Whether `now` is exploited in a way the baseline findings `before` about the same problem were not,
/// and by which of its CVEs. One advisory may cover several, and each can become exploited on its own.
fn newly_exploited<'a>(
    now: &'a VulnMatch,
    before: &[&(&VulnMatch, Vec<String>)],
) -> Option<Vec<&'a CveStatus>> {
    // An old report may not say which CVE of another advisory was the exploited one.
    let before: Vec<_> = before
        .iter()
        .filter(|(b, cves)| own_id(b) == own_id(now) || !b.cves.is_empty() || cves.len() < 2)
        .map(|(before, _)| *before)
        .collect();
    let exploited: Vec<_> = now.cves.iter().filter(|c| is_exploited(c)).collect();
    if exploited.is_empty() {
        // A single CVE, or a flag that does not say which CVE it is about.
        let known = before.iter().any(|before| match &now.cve_id {
            Some(cve) if now.cves.is_empty() => was_exploited(before, cve),
            _ => before.is_exploited(),
        });
        return (now.is_exploited() && !known).then(Vec::new);
    }
    let new: Vec<_> = exploited
        .into_iter()
        .filter(|c| !before.iter().any(|before| was_exploited(before, &c.cve_id)))
        .collect();
    (!new.is_empty()).then_some(new)
}

/// Summary of the current inventory, optionally relative to a baseline.
#[derive(Serialize)]
pub struct Review<'a> {
    /// Unique project/component/version combinations.
    pub components: usize,
    /// Current open findings.
    pub findings: usize,
    /// Current open findings that are exploited.
    pub exploited: usize,
    /// Components without a usable package identity.
    pub skipped: usize,
    /// Components whose verification failed.
    pub unverified: usize,
    /// Non-fatal warnings in current scan.
    pub warnings: usize,
    /// Unverified baseline components.
    pub baseline_unverified: usize,
    /// Skipped baseline components.
    pub baseline_skipped: usize,
    /// Whether a baseline was supplied.
    pub compared: bool,
    /// Components absent from baseline, when comparing.
    pub added_components: Option<usize>,
    /// Components absent from current, when comparing.
    pub removed_components: Option<usize>,
    /// New project, package and license associations.
    pub added_licenses: Vec<Key<'a>>,
    /// Exploited now (CISA KEV or ENISA EUVD), but absent from the baseline or not exploited
    /// there, judged for each CVE of an advisory that covers several. Empty without a baseline. A trigger for triage, not proof of exploitation in the
    /// scanned product.
    pub newly_exploited: Vec<Finding<'a>>,
    /// Current matches, limited to additions if comparing.
    pub changes: Vec<Finding<'a>>,
    /// No longer observed. This alone does not establish remediation.
    pub removed: Vec<Finding<'a>>,
    /// Current findings an applied VEX statement rules out, one for each CVE. They count neither as
    /// findings nor as removed.
    pub triaged: Vec<Finding<'a>>,
}

/// Compare by project, versioned PURL in its normalized spelling and OSV identifier (falling back to
/// CVE). A finding whose CVEs the other report names under another identifier counts as the same one.
pub fn review<'a>(current: &'a Report, base: Option<&'a Report>) -> Review<'a> {
    let now = Index::from_report(current);
    let old = base.map(Index::from_report).unwrap_or_default();
    let mut changes: Vec<_> = now
        .matches
        .iter()
        .filter(|(key, m)| !old.open.covers(key, m))
        .map(|(key, m)| Finding::new(key, m))
        .collect();
    changes.sort_by_key(|row| !row.finding.is_exploited());
    let newly_exploited = now
        .matches
        .iter()
        .filter(|_| base.is_some())
        .filter_map(|(key, m)| {
            let cves = newly_exploited(m, &old.open.related(key, m))?;
            Some(Finding {
                newly_exploited_cves: cves,
                ..Finding::new(key, m)
            })
        })
        .collect();
    let removed = old
        .matches
        .iter()
        .filter(|(key, m)| !now.found.covers(key, m))
        .map(|(key, m)| Finding::new(key, m))
        .collect();
    let triaged = now
        .triaged
        .iter()
        .map(|(key, m)| Finding::new(key, m))
        .collect();
    Review {
        components: now.components.len(),
        findings: now.matches.len(),
        exploited: now.matches.values().filter(|m| m.is_exploited()).count(),
        skipped: now.skipped,
        unverified: now.unverified,
        warnings: now.warnings,
        baseline_unverified: old.unverified,
        baseline_skipped: old.skipped,
        compared: base.is_some(),
        added_components: base.map(|_| now.components.difference(&old.components).count()),
        removed_components: base.map(|_| old.components.difference(&now.components).count()),
        added_licenses: if base.is_some() {
            let added = now.licenses.iter();
            added
                .filter(|(identity, _)| !old.licenses.contains_key(*identity))
                .map(|(_, key)| *key)
                .collect()
        } else {
            vec![]
        },
        newly_exploited,
        changes,
        removed,
        triaged,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn report(matches: Value) -> Report {
        serde_json::from_value(json!({
            "target": ".", "scanned_at": "2026-01-01T00:00:00Z", "sbom": {}, "matches": matches,
        }))
        .expect("report")
    }

    fn newly(current: &Report, base: Option<&Report>) -> Vec<String> {
        review(current, base)
            .newly_exploited
            .iter()
            .filter_map(|row| row.finding.osv_id.clone())
            .collect()
    }

    #[test]
    fn a_known_finding_that_becomes_exploited_is_a_change() {
        let base = report(json!([
            {"purl": "pkg:npm/a@1.0.0", "osv_id": "KEV-FLIP"},
            {"purl": "pkg:npm/a@1.0.0", "osv_id": "EUVD-FLIP"},
            {"purl": "pkg:npm/a@1.0.0", "osv_id": "KNOWN", "in_kev": true},
            {"purl": "pkg:npm/a@1.0.0", "osv_id": "QUIET"},
        ]));
        let current = report(json!([
            {"purl": "pkg:npm/a@1.0.0", "osv_id": "KEV-FLIP", "in_kev": true},
            {"purl": "pkg:npm/a@1.0.0", "osv_id": "EUVD-FLIP", "in_euvd_kev": true},
            // Exploited before; a second source does not make it new.
            {"purl": "pkg:npm/a@1.0.0", "osv_id": "KNOWN", "in_kev": true, "in_euvd_kev": true},
            {"purl": "pkg:npm/a@1.0.0", "osv_id": "QUIET"},
            {"purl": "pkg:npm/a@1.0.0", "osv_id": "NEW", "in_kev": true},
        ]));
        assert_eq!(
            newly(&current, Some(&base)),
            ["EUVD-FLIP", "KEV-FLIP", "NEW"]
        );
        // Only the new finding is absent from the baseline.
        assert_eq!(review(&current, Some(&base)).changes.len(), 1);
        assert!(newly(&current, Some(&current)).is_empty());
        assert!(newly(&current, None).is_empty());
    }

    #[test]
    fn a_finding_vex_rules_out_is_neither_new_nor_removed() {
        let row = json!({"purl": "pkg:npm/a@1.0.0", "osv_id": "OSV-1", "in_kev": true});
        let open = report(json!([row]));
        let empty = report(json!([]));
        let triaged: Report = serde_json::from_value(json!({
            "target": ".", "scanned_at": "2026-01-01T00:00:00Z", "sbom": {}, "triaged": [row],
        }))
        .expect("report");
        for base in [&open, &empty, &triaged] {
            let review = review(&triaged, Some(base));
            assert_eq!((review.findings, review.exploited), (0, 0));
            assert!(review.changes.is_empty() && review.newly_exploited.is_empty());
            assert!(review.removed.is_empty());
            assert_eq!(review.triaged.len(), 1);
        }
        // Without the statement the finding is open again.
        assert_eq!(review(&open, Some(&triaged)).changes.len(), 1);
    }

    #[test]
    fn each_cve_of_an_advisory_can_become_exploited() {
        let dsa = |cves: &[(&str, bool)]| {
            let status: Vec<_> = cves
                .iter()
                .map(|(id, kev)| json!({"cve_id": id, "in_kev": kev}))
                .collect();
            json!({
                "purl": "pkg:deb/debian/x@1", "osv_id": "DSA-1", "cve_id": cves[0].0,
                "upstream": cves.iter().map(|(id, _)| id).collect::<Vec<_>>(),
                "in_kev": cves.iter().any(|(_, kev)| *kev),
                "cves": if cves.len() > 1 { status } else { vec![] },
            })
        };
        let new = |now: &Value, before: &Value| -> Option<Vec<String>> {
            let (now, before) = (report(json!([now])), report(json!([before])));
            let review = review(&now, Some(&before));
            let row = review.newly_exploited.first()?;
            Some(
                row.newly_exploited_cves
                    .iter()
                    .map(|c| c.cve_id.clone())
                    .collect(),
            )
        };
        let (one, two) = ("CVE-2024-0001", "CVE-2024-0002");
        let first = dsa(&[(one, true), (two, false)]);
        let both = dsa(&[(one, true), (two, true)]);
        assert_eq!(new(&both, &first), Some(vec![two.to_string()]));
        assert_eq!(new(&both, &both), None);
        assert_eq!(new(&first, &both), None);
        // The advisory covered one CVE at the time of one of the scans.
        assert_eq!(
            new(&both, &dsa(&[(one, true)])),
            Some(vec![two.to_string()])
        );
        assert_eq!(new(&dsa(&[(two, true)]), &first), Some(vec![]));
        assert_eq!(new(&dsa(&[(one, true)]), &first), None);
        // A baseline that names both CVEs without a status for each.
        let mut old = both.clone();
        old["cves"] = json!([]);
        assert_eq!(new(&both, &old), None);
        // An exploitation flag that names no CVE.
        let quiet = dsa(&[(one, false), (two, false)]);
        let mut flagged = quiet.clone();
        flagged["in_euvd_kev"] = json!(true);
        assert_eq!(new(&flagged, &quiet), Some(vec![]));
        assert_eq!(new(&flagged, &flagged), None);
    }

    #[test]
    fn another_spelling_of_a_package_is_no_change() {
        let scan = |name: &str, scoped: &str, flagged: bool| -> Report {
            let purl = format!("pkg:pypi/{name}@5.0");
            serde_json::from_value(json!({
                "target": ".", "scanned_at": "2026-01-01T00:00:00Z",
                "sbom": {"components": [
                    {"name": name, "version": "5.0", "purl": purl, "licenses": ["ZPL-2.1"]},
                    {"name": scoped, "version": "1.0", "purl": format!("pkg:npm/{scoped}@1.0")},
                    // Not pinned, so without a PURL.
                    {"name": name, "bom_ref": format!("pypi:{name}")},
                ]},
                "matches": [{"purl": purl, "osv_id": "OSV-1", "in_kev": flagged}],
            }))
            .expect("report")
        };
        let old = scan("Zope.interface", "%40s/a", true);
        let new = scan("zope-interface", "@s/a", true);
        for (now, before) in [(&new, &old), (&old, &new)] {
            let review = review(now, Some(before));
            assert_eq!(review.components, 3);
            assert_eq!(review.added_components, Some(0));
            assert_eq!(review.removed_components, Some(0));
            assert!(review.changes.is_empty() && review.removed.is_empty());
            assert!(review.newly_exploited.is_empty() && review.added_licenses.is_empty());
        }
        // What did change is still found, and shown as the report spells it.
        let quiet = scan("Zope.interface", "@s/a", false);
        assert_eq!(review(&new, Some(&quiet)).newly_exploited.len(), 1);
        let other = scan("zope", "@s/a", true);
        let review = review(&old, Some(&other));
        assert_eq!((review.changes.len(), review.removed.len()), (1, 1));
        assert_eq!(
            review.added_licenses,
            [(".", "pkg:pypi/Zope.interface@5.0", "ZPL-2.1")]
        );
    }

    /// How many findings are new, newly exploited and removed.
    fn counts(now: Value, before: Value) -> (usize, usize, usize) {
        let (now, before) = (report(now), report(before));
        let review = review(&now, Some(&before));
        (
            review.changes.len(),
            review.newly_exploited.len(),
            review.removed.len(),
        )
    }

    fn row(id: &str, cves: &[&str], merged: &[&str]) -> Value {
        let merged: Vec<Value> = merged.iter().map(|id| json!({"id": id})).collect();
        json!({
            "purl": "pkg:deb/debian/x@1", "osv_id": id, "cve_id": cves.first(), "upstream": cves,
            "merged_advisories": merged,
        })
    }

    #[test]
    fn a_known_finding_under_another_id_is_not_new() {
        // An older report has a row for each advisory.
        let separate = json!([
            row("PYSEC-1", &["CVE-2024-1"], &[]),
            row("GHSA-1", &["CVE-2024-1"], &[])
        ]);
        let merged = json!([row("GHSA-1", &["CVE-2024-1"], &["PYSEC-1"])]);
        assert_eq!(counts(merged.clone(), separate.clone()), (0, 0, 0));
        assert_eq!(counts(separate, merged.clone()), (0, 0, 0));
        assert_eq!(
            counts(merged, json!([row("PYSEC-1", &["CVE-2024-1"], &[])])),
            (0, 0, 0)
        );

        // The old report had only the advisory for both CVEs.
        let dsa = json!([row("DSA-1", &["CVE-2024-1", "CVE-2024-2"], &[])]);
        let one = row("DEBIAN-CVE-2024-1", &["CVE-2024-1"], &["DSA-1"]);
        let two = row("DEBIAN-CVE-2024-2", &["CVE-2024-2"], &["DSA-1"]);
        assert_eq!(counts(json!([one, two]), dsa.clone()), (0, 0, 0));
        // Half of it is gone, or half of it is new.
        assert_eq!(counts(json!([one]), dsa.clone()), (0, 0, 1));
        assert_eq!(counts(dsa, json!([one])), (1, 0, 0));
        // An advisory they share does not make a different CVE known.
        assert_eq!(counts(json!([two]), json!([one])), (1, 0, 1));

        // Without a CVE, the names count.
        let bare = |id: &str, aliases: &[&str]| json!({"purl": "pkg:cargo/x@1", "osv_id": id, "aliases": aliases});
        let known = json!([bare("RUSTSEC-1", &["GHSA-1"])]);
        assert_eq!(
            counts(json!([bare("GHSA-1", &[])]), known.clone()),
            (0, 0, 0)
        );
        assert_eq!(counts(json!([bare("GHSA-2", &[])]), known), (1, 0, 1));
    }

    #[test]
    fn many_findings_that_share_advisories_are_compared_quickly() {
        let notices: Vec<String> = (0..60).map(|n| format!("USN-{n}")).collect();
        let notices: Vec<&str> = notices.iter().map(String::as_str).collect();
        let rows: Vec<Value> = (0..2000)
            .map(|n| {
                let cve = format!("CVE-2024-{n}");
                row(&format!("UBUNTU-{cve}"), &[&cve], &notices)
            })
            .collect();
        let report = report(json!(rows));
        let index = Index::from_report(&report);
        // Every finding of the package shares its notices, but only one is about the same CVE.
        let compared: usize = index
            .matches
            .iter()
            .map(|(key, m)| index.open.related(key, m).len())
            .sum();
        assert_eq!(compared, 2000);
        let start = std::time::Instant::now();
        assert!(review(&report, Some(&report)).changes.is_empty());
        assert!(start.elapsed().as_secs() < 30, "{:?}", start.elapsed());
    }

    #[test]
    fn malware_and_exploitation_are_new_under_another_id() {
        let known = json!([row("GHSA-1", &["CVE-2024-1"], &[])]);
        let mut malware = row("MAL-1", &["CVE-2024-1"], &["GHSA-1"]);
        assert_eq!(counts(json!([malware]), known.clone()).0, 1);
        malware["in_kev"] = json!(true);
        assert_eq!(counts(json!([malware]), known).1, 1);
        // The old report says that one of two CVEs is exploited, but not which.
        let mut dsa = row("DSA-1", &["CVE-2024-1", "CVE-2024-2"], &[]);
        dsa["in_kev"] = json!(true);
        let mut two = row("DEBIAN-CVE-2024-2", &["CVE-2024-2"], &["DSA-1"]);
        two["in_kev"] = json!(true);
        assert_eq!(counts(json!([two]), json!([dsa])), (0, 1, 1));
    }
}
