//! Offline comparison of Ward JSON scans. Keep project identity in monorepos.
use crate::models::{Component, Coverage, CveStatus, ScanResult, VulnMatch};
use crate::providers::match_cves;
use crate::sbom::native::python::normalize_pypi_name;
use crate::sbom::purl::comparable_purl;
use crate::workspace::WorkspaceScanResult;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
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

    /// Whether the scan only took the inventory (`--sbom-only`).
    pub fn not_looked_up(&self) -> bool {
        match self {
            Self::Single(scan) => scan.sbom.not_looked_up,
            Self::Workspace(ws) => ws.not_looked_up(),
        }
    }

    /// What the scan checked, and what not.
    pub fn coverage(&self) -> Coverage {
        match self {
            Self::Single(scan) => scan.coverage(),
            Self::Workspace(ws) => ws.coverage(),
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

/// The packages of a project that have no answer. A finding of theirs that is missing now says nothing.
#[derive(Default)]
struct Unchecked<'a> {
    /// Project and package without a version, for components that were looked up and answered.
    answered: BTreeSet<(&'a str, String)>,
    /// The same with the version.
    versions: BTreeSet<(&'a str, String)>,
    /// The same for components without an answer.
    packages: BTreeSet<(&'a str, String)>,
    /// Project and lowercase name of components without a PURL.
    names: BTreeSet<(&'a str, String)>,
}

/// The normalized PURL without version and qualifiers, which names every version of a package.
fn any_version(purl: &str) -> String {
    let purl = comparable_purl(purl);
    let path = purl.split(['?', '#']).next().unwrap_or_default();
    crate::vexfile::without_version(path).to_string()
}

impl<'a> Unchecked<'a> {
    fn add(&mut self, project: &'a str, scan: &'a ScanResult) {
        let skipped = scan.skipped_components.iter();
        let skipped = skipped.filter(|c| !c.is_looked_up_in_part());
        let mut purls = BTreeSet::new();
        for c in scan.unverified_components.iter().chain(skipped) {
            if let Some(purl) = &c.purl {
                purls.insert(purl.as_str());
                self.packages.insert((project, any_version(purl)));
            } else {
                self.names.insert((project, c.name.to_lowercase()));
            }
        }
        for purl in scan
            .sbom
            .components
            .iter()
            .filter_map(|c| c.purl.as_deref())
        {
            if !purls.contains(purl) {
                self.answered.insert((project, any_version(purl)));
                self.versions.insert((project, comparable_purl(purl)));
            }
        }
    }

    /// Whether `m`, a finding of the baseline, was not looked for again. `coverage` is that of the
    /// current scan.
    fn has(&self, project: &'a str, m: &VulnMatch, coverage: &Coverage, unread_rpm: bool) -> bool {
        if coverage.not_looked_up || coverage.nothing_to_check() {
            return true;
        }
        if self.versions.contains(&(project, comparable_purl(&m.purl))) {
            return false;
        }
        let package = (project, any_version(&m.purl));
        if self.packages.contains(&package) {
            return true;
        }
        // Another version says that the package was updated only when no file is missing.
        let unread = coverage.unread > 0 || unread_rpm && m.purl.starts_with("pkg:rpm/");
        if !unread && self.answered.contains(&package) {
            return false;
        }
        // The package is gone, or in something that could not be read.
        let name = m.component_name.as_deref();
        let name = name.or(package.1.rsplit('/').next()).unwrap_or_default();
        unread || self.names.contains(&(project, name.to_lowercase()))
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
    warnings: usize,
    coverage: Coverage,
    unchecked: Unchecked<'a>,
    unread_rpm: bool,
}
impl<'a> Index<'a> {
    fn add(&mut self, project: &'a str, scan: &'a ScanResult) {
        self.skipped += scan.skipped_components.len();
        self.warnings += scan.warnings.len();
        self.unread_rpm |= !scan.sbom.unread_rpm_databases.is_empty();
        self.unchecked.add(project, scan);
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
        let mut index = Self {
            coverage: report.coverage(),
            ..Self::default()
        };
        match report {
            Report::Single(scan) => index.add(".", scan),
            Report::Workspace(ws) => {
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
    /// Whether the current scan only took the inventory (`--sbom-only`).
    pub not_looked_up: bool,
    /// Whether the baseline scan only took the inventory. Every current finding counts as new then.
    pub baseline_not_looked_up: bool,
    /// Whether the current scan had no CISA KEV catalog, so that exploited findings can be missing.
    pub kev_unavailable: bool,
    /// Whether the baseline scan had none. A finding can be listed as newly exploited then, although
    /// it was exploited before.
    pub baseline_kev_unavailable: bool,
    /// Whether the catalog of the current scan was too old to rely on, with the same effect as none.
    pub kev_outdated: bool,
    /// Whether that of the baseline scan was.
    pub baseline_kev_outdated: bool,
    /// When the catalog of the current scan was downloaded.
    pub kev_fetched_at: Option<jiff::Timestamp>,
    /// When that of the baseline scan was.
    pub baseline_kev_fetched_at: Option<jiff::Timestamp>,
    /// Whether the current scan asked for its components, but got an answer for none.
    pub nothing_answered: bool,
    /// Whether the current scan had no component that could be looked up.
    pub nothing_to_check: bool,
    /// Which RPM packages the current scan did not check.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unchecked_rpm: Option<String>,
    /// Current open findings. `None` when there is none, but not everything was looked up.
    pub findings: Option<usize>,
    /// Current open findings that are exploited. `None` when there is none, but not everything was
    /// looked up or there was no current CISA KEV catalog to compare with.
    pub exploited: Option<usize>,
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
    /// Components absent from current, when comparing. `None` also when some are, but the current scan
    /// could not read everything.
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
    /// Findings of the baseline that the current scan does not have because it did not check their
    /// packages. They are not in [`Self::removed`].
    pub not_checked_again: usize,
    /// Current findings an applied VEX statement rules out, one for each CVE. They count neither as
    /// findings nor as removed.
    pub triaged: Vec<Finding<'a>>,
    #[serde(skip)]
    coverage: Coverage,
    /// Of the baseline, if there is one.
    #[serde(skip)]
    baseline: Option<Coverage>,
}

/// A list of findings in a [`Review`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    /// All open findings of the current scan.
    Current,
    /// [`Review::changes`].
    Changes,
    /// [`Review::newly_exploited`].
    NewlyExploited,
    /// [`Review::removed`].
    Removed,
    /// [`Review::triaged`].
    Triaged,
}

/// How many entries the lists of a [`Review`] have. `None` for an empty list that only is empty
/// because nobody looked or there is no baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Totals {
    /// Of [`Review::newly_exploited`].
    pub newly_exploited: Option<usize>,
    /// Of [`Review::changes`].
    pub changes: Option<usize>,
    /// Of [`Review::removed`].
    pub removed: Option<usize>,
    /// Of [`Review::triaged`].
    pub triaged: Option<usize>,
    /// Of [`Review::added_licenses`]. `None` without a baseline.
    pub added_licenses: Option<usize>,
}

impl Review<'_> {
    /// The numbers of entries, without calling an unknown one zero.
    pub fn totals(&self) -> Totals {
        let total = |view, rows: &[Finding<'_>]| self.total(view, rows.len(), false);
        Totals {
            newly_exploited: total(View::NewlyExploited, &self.newly_exploited),
            changes: total(View::Changes, &self.changes),
            removed: total(View::Removed, &self.removed),
            triaged: total(View::Triaged, &self.triaged),
            added_licenses: self.compared.then_some(self.added_licenses.len()),
        }
    }

    /// The number of entries of `view`, of which `count` are left after filtering, or `None` when a zero
    /// would only mean that something was not checked or not compared.
    pub fn total(&self, view: View, count: usize, exploited_only: bool) -> Option<usize> {
        let coverage = &self.coverage;
        match (view, &self.baseline) {
            (View::NewlyExploited | View::Removed, None) => None,
            (View::NewlyExploited, Some(_)) => coverage.exploited(count),
            (View::Removed, Some(baseline)) => {
                let known = coverage.is_complete()
                    && baseline.is_complete()
                    && self.not_checked_again == 0
                    && (!exploited_only || baseline.has_current_kev());
                (known || count > 0).then_some(count)
            }
            _ if exploited_only => coverage.exploited(count),
            _ => coverage.findings(count),
        }
    }

    /// Whether a finding of `view` is in the CISA KEV catalog, or `None` when it is not marked and the
    /// scan that found it had no current catalog.
    pub fn in_kev(&self, view: View, m: &VulnMatch) -> Option<bool> {
        match (view, &self.baseline) {
            (View::Removed, Some(baseline)) => baseline.in_kev(m),
            _ => self.coverage.in_kev(m),
        }
    }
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
    // The most urgent ones first: a review shows only some of many.
    changes.sort_by_key(|row| {
        let severity = Reverse(row.finding.severity_rank());
        (!row.finding.is_exploited(), severity)
    });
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
    let (not_checked_again, removed): (Vec<_>, Vec<_>) = old
        .matches
        .iter()
        .filter(|(key, m)| !now.found.covers(key, m))
        .map(|(key, m)| Finding::new(key, m))
        .partition(|row| {
            let (coverage, unread_rpm) = (&now.coverage, now.unread_rpm);
            now.unchecked
                .has(row.project, row.finding, coverage, unread_rpm)
        });
    let triaged = now
        .triaged
        .iter()
        .map(|(key, m)| Finding::new(key, m))
        .collect();
    let exploited = now.matches.values().filter(|m| m.is_exploited()).count();
    let removed_components = old.components.difference(&now.components).count();
    Review {
        components: now.components.len(),
        not_looked_up: now.coverage.not_looked_up,
        baseline_not_looked_up: old.coverage.not_looked_up,
        kev_unavailable: now.coverage.kev_unavailable,
        baseline_kev_unavailable: old.coverage.kev_unavailable,
        kev_outdated: now.coverage.kev_outdated,
        baseline_kev_outdated: old.coverage.kev_outdated,
        kev_fetched_at: now.coverage.kev_fetched_at,
        baseline_kev_fetched_at: old.coverage.kev_fetched_at,
        nothing_answered: now.coverage.nothing_answered(),
        nothing_to_check: now.coverage.nothing_to_check(),
        unchecked_rpm: now.coverage.rpm.clone(),
        findings: now.coverage.findings(now.matches.len()),
        exploited: now.coverage.exploited(exploited),
        skipped: now.skipped,
        unverified: now.coverage.unverified + now.coverage.unread,
        warnings: now.warnings,
        baseline_unverified: old.coverage.unverified + old.coverage.unread,
        baseline_skipped: old.skipped,
        compared: base.is_some(),
        added_components: base.map(|_| now.components.difference(&old.components).count()),
        removed_components: (base.is_some()
            && (removed_components == 0 || now.coverage.unread == 0))
            .then_some(removed_components),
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
        not_checked_again: not_checked_again.len(),
        triaged,
        baseline: base.map(|_| old.coverage),
        coverage: now.coverage,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn report(matches: Value) -> Report {
        serde_json::from_value(json!({
            "target": ".", "scanned_at": "2026-01-01T00:00:00Z", "matches": matches,
            "sbom": {"components": [{"name": "x", "version": "1", "purl": "pkg:deb/debian/x@1"}]},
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
            "target": ".", "scanned_at": "2026-01-01T00:00:00Z", "triaged": [row],
            "sbom": {"components": [{"name": "a", "version": "1.0.0", "purl": "pkg:npm/a@1.0.0"}]},
        }))
        .expect("report");
        for base in [&open, &empty, &triaged] {
            let review = review(&triaged, Some(base));
            assert_eq!((review.findings, review.exploited), (Some(0), Some(0)));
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

    #[test]
    fn the_most_urgent_findings_come_first() {
        let found = |id: &str, severity: &str| json!({"purl": "pkg:npm/a@1.0.0", "osv_id": id, "severity": severity});
        let mut exploited = found("D", "LOW");
        exploited["in_kev"] = json!(true);
        let all = json!([
            found("A", "MEDIUM"),
            found("B", "LOW"),
            found("C", "CRITICAL"),
            exploited
        ]);
        let ids = |r: &Review| -> Vec<String> {
            let ids = r
                .changes
                .iter()
                .filter_map(|row| row.finding.osv_id.clone());
            ids.collect()
        };
        assert_eq!(ids(&review(&report(all), None)), ["D", "C", "A", "B"]);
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

    /// A scan of `pkg:npm/a@1.0.0` that has the finding or not, with more fields.
    fn scan(found: bool, more: Value) -> Report {
        let purl = "pkg:npm/a@1.0.0";
        let mut scan = json!({
            "target": ".", "scanned_at": "2026-01-01T00:00:00Z",
            "sbom": {"components": [{"name": "a", "version": "1.0.0", "purl": purl}]},
            "matches": if found { json!([{"purl": purl, "osv_id": "OSV-1"}]) } else { json!([]) },
        });
        for (key, value) in more.as_object().expect("object") {
            scan[key] = value.clone();
        }
        serde_json::from_value(scan).expect("scan")
    }

    #[test]
    fn what_was_not_checked_is_neither_clean_nor_removed() {
        let base = scan(true, json!({}));
        let gone = scan(false, json!({}));
        let row = |version: &str| {
            let purl = format!("pkg:npm/a@{version}");
            json!([{"name": "a", "version": version, "purl": purl}])
        };
        let checked = review(&gone, Some(&base));
        assert_eq!(checked.totals().removed, Some(1));
        assert_eq!(checked.not_checked_again, 0);
        assert!(!checked.nothing_to_check);
        // A wrong target says nothing about the findings of the baseline.
        let nothing = scan(false, json!({"sbom": {}}));
        let wrong = review(&nothing, Some(&base));
        assert!(wrong.nothing_to_check && wrong.removed.is_empty());
        assert_eq!((wrong.findings, wrong.not_checked_again), (None, 1));
        // The version of the finding has an answer, another one has none.
        let two = json!([row("1.0.0")[0], row("2.0.0")[0]]);
        let partly = json!({"sbom": {"components": two}, "unverified_components": row("2.0.0")});
        assert_eq!(review(&scan(false, partly), Some(&base)).removed.len(), 1);
        assert!(review(&scan(false, json!({"sbom": {}})), None).nothing_to_check);

        // Also when the package has another version now, or cannot be read.
        for gaps in [
            json!({"unverified_components": row("1.0.0")}),
            json!({"unverified_components": row("2.0.0"), "sbom": {"components": row("2.0.0")}}),
            json!({"skipped_components": [{"name": "A"}], "sbom": {}}),
            json!({"sbom": {"unread_inputs": [{"path": "x", "reason": "y"}]}}),
            json!({"sbom": {"unread_inputs": [{"path": "x", "reason": "y"}], "components": row("2.0.0")}}),
        ] {
            let now = scan(false, gaps.clone());
            let review = review(&now, Some(&base));
            assert!(review.removed.is_empty(), "{gaps}");
            assert_eq!(review.not_checked_again, 1, "{gaps}");
            assert_eq!(review.totals().removed, None, "{gaps}");
            if gaps["skipped_components"].is_null() {
                assert_eq!((review.findings, review.exploited), (None, None), "{gaps}");
                let totals = review.totals();
                assert_eq!((totals.changes, totals.newly_exploited), (None, None));
            }
        }
        let silent = scan(false, json!({"unverified_components": row("1.0.0")}));
        assert!(review(&silent, None).nothing_answered);

        // What was found still counts.
        let partly = json!({"sbom": {"unread_inputs": [{"path": "x", "reason": "y"}]}});
        assert_eq!(review(&scan(true, partly), None).findings, Some(1));
    }

    #[test]
    fn nothing_is_compared_without_a_baseline() {
        let now = scan(true, json!({}));
        let totals = review(&now, None).totals();
        assert_eq!((totals.newly_exploited, totals.removed), (None, None));
        assert_eq!(totals.added_licenses, None);
        assert_eq!(totals.changes, Some(1));
    }

    #[test]
    fn an_outdated_kev_catalog_leaves_the_exploited_findings_unknown() {
        let old = json!({"kev_catalog": {"fetched_at": "2023-01-01T00:00:00Z", "outdated": true}});
        let (now, known) = (scan(true, old), scan(true, json!({})));
        let of_now = review(&now, Some(&known));
        assert!(of_now.kev_outdated && !of_now.baseline_kev_outdated);
        assert!(of_now.kev_fetched_at.is_some());
        assert_eq!((of_now.findings, of_now.exploited), (Some(1), None));
        assert_eq!(of_now.totals().newly_exploited, None);
        let all = review(&now, None);
        assert_eq!(all.in_kev(View::Current, all.changes[0].finding), None);
        let of_known = review(&known, Some(&now));
        assert!(of_known.baseline_kev_outdated && of_known.baseline_kev_fetched_at.is_some());
        assert_eq!(of_known.totals().newly_exploited, Some(0));
    }
}
