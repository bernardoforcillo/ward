//! Offline comparison of Ward JSON scans. Keep project identity in monorepos.
use crate::models::{ScanResult, VulnMatch};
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
#[derive(Default)]
struct Index<'a> {
    components: BTreeSet<Key<'a>>,
    licenses: BTreeSet<Key<'a>>,
    matches: BTreeMap<Key<'a>, &'a VulnMatch>,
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
            self.components
                .insert((project, id, c.version.as_deref().unwrap_or_default()));
            for license in &c.licenses {
                self.licenses.insert((project, id, license));
            }
        }
        for m in &scan.matches {
            let id = m
                .osv_id
                .as_deref()
                .or(m.cve_id.as_deref())
                .unwrap_or("unknown");
            self.matches.insert((project, &m.purl, id), m);
        }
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
}

/// Summary of the current inventory, optionally relative to a baseline.
#[derive(Serialize)]
pub struct Review<'a> {
    /// Unique project/component/version combinations.
    pub components: usize,
    /// Current findings.
    pub findings: usize,
    /// Current exploited findings.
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
    /// Current matches, limited to additions if comparing.
    pub changes: Vec<Finding<'a>>,
    /// No longer observed. This alone does not establish remediation.
    pub removed: Vec<Finding<'a>>,
}

/// Compare by project, versioned PURL and OSV identifier (falling back to CVE).
pub fn review<'a>(current: &'a Report, base: Option<&'a Report>) -> Review<'a> {
    let now = Index::from_report(current);
    let old = base.map(Index::from_report).unwrap_or_default();
    let mut changes: Vec<_> = now
        .matches
        .iter()
        .filter(|(k, _)| !old.matches.contains_key(*k))
        .map(|(key, m)| Finding {
            project: key.0,
            finding: m,
        })
        .collect();
    changes.sort_by_key(|row| !row.finding.is_exploited());
    let removed = old
        .matches
        .iter()
        .filter(|(k, _)| !now.matches.contains_key(*k))
        .map(|(key, m)| Finding {
            project: key.0,
            finding: m,
        })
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
            now.licenses.difference(&old.licenses).copied().collect()
        } else {
            vec![]
        },
        changes,
        removed,
    }
}
