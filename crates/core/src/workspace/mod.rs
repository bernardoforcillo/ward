//! Multi-language monorepo workspace discovery, models, and aggregated scanning.

pub mod discover;
pub mod runner;

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::models::{
    Completeness, Component, FailOn, SbomDocument, SbomMetadata, SbomTool, ScanResult, UnreadInput,
    VulnMatch,
};
use crate::sbom::native::dotnet::DEVELOPMENT_PROP;
use crate::sbom::native::util::{Known, merge_lifecycle};
use crate::sbom::native::{detect_root_project_metadata, mark_roots_incomplete};

pub use discover::{detect_ecosystems, discover_workspace, discover_workspace_scoped};
pub use runner::{run_workspace_scan, scan_projects};

/// A single project or package discovered inside a monorepo workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceProject {
    /// Display name of the project (typically directory name).
    pub name: String,
    /// Filesystem path to the project directory.
    pub path: PathBuf,
    /// Slash-normalized path relative to the workspace root (`"."` for root).
    pub relative_path: String,
    /// Detected package ecosystems (e.g., `"cargo"`, `"npm"`, `"pypi"`, `"golang"`).
    pub ecosystems: Vec<String>,
}

/// Scan result for a single project inside a workspace.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProjectScanResult {
    /// Project display name.
    pub name: String,
    /// Slash-normalized path relative to the workspace root.
    pub relative_path: String,
    /// Detected package ecosystems for this project.
    pub ecosystems: Vec<String>,
    /// Full scan result for this project.
    pub result: ScanResult,
}

/// Aggregated statistics across all projects in a workspace scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSummary {
    /// Number of projects scanned.
    pub project_count: usize,
    /// Distinct ecosystems detected across the workspace.
    pub ecosystems: Vec<String>,
    /// Total components across all projects.
    pub total_components: usize,
    /// Total vulnerability matches across all projects.
    pub total_matches: usize,
    /// Total CISA KEV matches across all projects.
    pub total_kev_hits: usize,
    /// Total components that could not be verified across all projects.
    pub total_unverified: usize,
}

/// Aggregated result of a monorepo workspace scan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceScanResult {
    /// Workspace root target passed to `ward scan`.
    pub root: String,
    /// Timestamp when the workspace scan completed.
    pub scanned_at: Timestamp,
    /// Aggregated counts and ecosystems across all projects.
    pub summary: WorkspaceSummary,
    /// Per-project scan results.
    pub projects: Vec<ProjectScanResult>,
    /// Notes on dependencies in scope that no project covers, such as a manifest without lockfile.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// Unreadable inputs outside every project; see [`Self::all_unread_inputs`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unread_inputs: Vec<UnreadInput>,
}

impl WorkspaceScanResult {
    /// Return `true` if any project has unverified components, or an input could not be read.
    pub fn has_unverified(&self) -> bool {
        self.summary.total_unverified > 0 || !self.all_unread_inputs().is_empty()
    }

    /// How many components of all projects were looked up, see [`ScanResult::looked_up`].
    pub fn looked_up(&self) -> usize {
        self.projects.iter().map(|p| p.result.looked_up()).sum()
    }

    /// Every input that could not be read, inside or outside a project, relative to the root. A
    /// file that several projects share is listed once.
    pub fn all_unread_inputs(&self) -> Vec<UnreadInput> {
        let mut all = self.unread_inputs.clone();
        for project in &self.projects {
            all.extend(
                project
                    .result
                    .sbom
                    .unread_inputs
                    .iter()
                    .map(|input| UnreadInput {
                        path: from_workspace_root(&project.relative_path, &input.path),
                        reason: input.reason.clone(),
                    }),
            );
        }
        let mut seen = HashSet::new();
        all.retain(|input| seen.insert((input.path.clone(), input.reason.clone())));
        all
    }

    /// RPM databases of images in any project that were not read, relative to the root.
    fn all_unread_rpm_databases(&self) -> Vec<String> {
        self.projects
            .iter()
            .flat_map(|project| {
                let databases = project.result.sbom.unread_rpm_databases.iter();
                databases.map(|path| match project.relative_path.as_str() {
                    "." => path.clone(),
                    project => format!("{project}/{path}"),
                })
            })
            .collect()
    }

    /// Which RPM packages of any project were not checked, or `None`.
    pub fn unchecked_rpm(&self) -> Option<String> {
        crate::models::unchecked_rpm(self.projects.iter().map(|p| &p.result))
    }

    /// Return `true` if the KEV catalog was too old to rely on for any project.
    pub fn kev_outdated(&self) -> bool {
        self.projects.iter().any(|p| p.result.kev_outdated())
    }
    /// Return `true` if any project in the workspace meets the `--fail-on` threshold.
    pub fn fails(&self, threshold: FailOn) -> bool {
        self.projects.iter().any(|p| p.result.fails(threshold))
    }

    /// The open matches of every project and those that a VEX statement rules out.
    pub fn all_findings(&self) -> impl Iterator<Item = &VulnMatch> {
        self.projects.iter().flat_map(|p| p.result.all_findings())
    }

    /// Count total CRITICAL vulnerability matches across all projects.
    pub fn total_critical(&self) -> usize {
        self.projects
            .iter()
            .flat_map(|p| p.result.matches.iter())
            .filter(|m| {
                m.severity
                    .as_deref()
                    .map(|s| s.eq_ignore_ascii_case("CRITICAL"))
                    .unwrap_or(false)
            })
            .count()
    }

    /// Packages of all projects that are known to be malicious; see [`ScanResult::malicious_packages`].
    pub fn malicious_packages(&self) -> Vec<&VulnMatch> {
        let mut seen = std::collections::HashSet::new();
        let projects = self.projects.iter();
        let all = projects.flat_map(|p| p.result.malicious_packages());
        all.filter(|m| seen.insert(&m.purl)).collect()
    }

    /// Merge all unique components across all projects into a unified workspace [`SbomDocument`].
    pub fn merged_sbom(&self) -> SbomDocument {
        let mut seen: HashMap<String, usize> = HashMap::new();
        let mut components: Vec<Component> = Vec::new();
        let mut known: HashMap<usize, Known> = HashMap::new();
        let mut root_dependencies = Vec::new();
        let mut known_roots = Known::default();
        let mut dependency_completeness: BTreeMap<String, Completeness> = BTreeMap::new();

        for project in &self.projects {
            for comp in &project.result.sbom.components {
                let key = comp.purl.clone().or_else(|| comp.bom_ref.clone());
                let key = key.unwrap_or_else(|| {
                    format!(
                        "{}@{}",
                        comp.name,
                        comp.version.as_deref().unwrap_or_default()
                    )
                });
                match seen.entry(key) {
                    Entry::Vacant(slot) => {
                        slot.insert(components.len());
                        components.push(comp.clone());
                    }
                    Entry::Occupied(slot) => {
                        let at = *slot.get();
                        merge_lifecycle(&mut components[at], comp);
                        if !comp.properties.contains_key(DEVELOPMENT_PROP) {
                            components[at].properties.remove(DEVELOPMENT_PROP);
                        }
                        let known = known.entry(at).or_default();
                        for dep in &comp.dependencies {
                            known.push(&mut components[at].dependencies, dep.clone());
                        }
                    }
                }
            }
            for dep in &project.result.sbom.root_dependencies {
                known_roots.push(&mut root_dependencies, dep.clone());
            }
            for (id, own) in &project.result.sbom.dependency_completeness {
                let known = dependency_completeness.entry(id.clone()).or_default();
                *known = known.merge(*own);
            }
        }
        let is_complete = |p: &ProjectScanResult| {
            let sbom = &p.result.sbom;
            // An image says nothing about roots, also when no package could be read from it.
            sbom.root_completeness == Some(Completeness::Complete)
                || sbom.components.is_empty() && sbom.root_completeness.is_some()
        };
        let root_completeness = if self.projects.iter().all(is_complete) && !components.is_empty() {
            Completeness::Complete
        } else if root_dependencies.is_empty() {
            Completeness::Unknown
        } else {
            Completeness::Incomplete
        };

        let author = self
            .projects
            .iter()
            .find_map(|p| p.result.sbom.metadata.author.clone());
        let supplier = self
            .projects
            .iter()
            .find_map(|p| p.result.sbom.metadata.supplier.clone());

        let (manifest_name, manifest_version) =
            detect_root_project_metadata(&crate::paths::expand_tilde(&self.root));

        let mut document = SbomDocument {
            metadata: SbomMetadata {
                timestamp: Some(self.scanned_at),
                name: manifest_name.or_else(|| Some(folder_name(&self.root))),
                version: manifest_version,
                component_type: "application".to_string(),
                author,
                supplier,
                tools: vec![SbomTool {
                    name: "ward-native".to_string(),
                    version: Some(env!("CARGO_PKG_VERSION").to_string()),
                }],
                lifecycle: Some("pre-build".to_string()),
            },
            components,
            root_dependencies,
            root_completeness: Some(root_completeness),
            dependency_completeness,
            unread_inputs: self.all_unread_inputs(),
            unread_rpm_databases: self.all_unread_rpm_databases(),
            // Deterministic so a separately rendered VEX can reference this exact SBOM.
            serial_number: format!(
                "urn:uuid:{}",
                uuid::Uuid::new_v5(
                    &uuid::Uuid::NAMESPACE_URL,
                    format!("{}@{}", self.root, self.scanned_at).as_bytes(),
                )
            ),
            ..SbomDocument::default()
        };
        if !self.warnings.is_empty()
            || !document.unread_inputs.is_empty()
            || !document.unread_rpm_databases.is_empty()
        {
            mark_roots_incomplete(&mut document);
        }
        document
    }
}

/// `path`, relative to the project at `project`, relative to the workspace root instead. Files that
/// projects share start with `../`.
fn from_workspace_root(project: &str, path: &str) -> String {
    let mut dir = if project == "." { "" } else { project };
    let mut rest = path;
    while let Some(above) = rest.strip_prefix("../").filter(|_| !dir.is_empty()) {
        dir = dir.rsplit_once('/').map_or("", |(parent, _)| parent);
        rest = above;
    }
    match (dir, rest) {
        ("", rest) => rest.to_string(),
        (dir, ".") => dir.to_string(),
        (dir, rest) => format!("{dir}/{rest}"),
    }
}

/// Name of the folder `root` points at. SBOM and VEX documents are shared with third parties, so
/// they must not carry the local path.
pub fn folder_name(root: &str) -> String {
    let path = crate::paths::expand_tilde(root);
    std::fs::canonicalize(&path)
        .unwrap_or(path)
        .file_name()
        .map_or_else(
            || "workspace".to_string(),
            |name| name.to_string_lossy().into_owned(),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project(path: &str, sbom: SbomDocument) -> ProjectScanResult {
        ProjectScanResult {
            name: path.to_string(),
            relative_path: path.to_string(),
            ecosystems: Vec::new(),
            result: ScanResult {
                target: path.to_string(),
                scanned_at: Timestamp::UNIX_EPOCH,
                sbom,
                matches: Vec::new(),
                triaged: Vec::new(),
                skipped_components: Vec::new(),
                unverified_components: Vec::new(),
                warnings: Vec::new(),
                kev_catalog: None,
            },
        }
    }

    fn merge(projects: Vec<ProjectScanResult>) -> SbomDocument {
        let result = WorkspaceScanResult {
            root: ".".to_string(),
            scanned_at: Timestamp::UNIX_EPOCH,
            summary: WorkspaceSummary {
                project_count: 2,
                ecosystems: Vec::new(),
                total_components: 1,
                total_matches: 0,
                total_kev_hits: 0,
                total_unverified: 0,
            },
            projects,
            warnings: Vec::new(),
            unread_inputs: Vec::new(),
        };
        result.merged_sbom()
    }

    #[test]
    fn merged_sbom_joins_only_the_same_package() {
        let file = |components: serde_json::Value| SbomDocument {
            components: serde_json::from_value(components).expect("components"),
            ..SbomDocument::default()
        };
        let merged = merge(vec![
            project(
                "ios",
                file(serde_json::json!([
                    {"name": "share", "version": "1.0", "bom_ref": "cocoapods:share@1.0"},
                    {"name": "x", "version": "1", "purl": "pkg:nuget/x@1",
                     "properties": {DEVELOPMENT_PROP: "true"}}
                ])),
            ),
            project(
                "app",
                file(serde_json::json!([
                    {"name": "share", "version": "1.0", "bom_ref": "pub:share@1.0"},
                    {"name": "x", "version": "1", "purl": "pkg:nuget/x@1"}
                ])),
            ),
        ]);
        let names: Vec<&str> = merged.components.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["share", "x", "share"]);
        // One project needs it at runtime.
        assert!(merged.components[1].properties.is_empty());
    }

    #[test]
    fn merged_sbom_keeps_unread_rpm_databases_and_calls_no_list_complete() {
        let component: Component = serde_json::from_value(serde_json::json!({
            "name": "a", "version": "1.0.0", "purl": "pkg:npm/a@1.0.0"
        }))
        .expect("component");
        let app = SbomDocument {
            root_dependencies: vec!["pkg:npm/a@1.0.0".to_string()],
            root_completeness: Some(Completeness::Complete),
            components: vec![component],
            ..SbomDocument::default()
        };
        let image = |databases: &[&str]| SbomDocument {
            unread_rpm_databases: databases.iter().map(ToString::to_string).collect(),
            ..SbomDocument::default()
        };
        let nothing = SbomDocument {
            root_completeness: Some(Completeness::Unknown),
            ..SbomDocument::default()
        };
        let database = "var/lib/rpm/rpmdb.sqlite";
        for (other, databases, expected) in [
            (nothing, vec![], Completeness::Complete),
            (image(&[]), vec![], Completeness::Incomplete),
            (
                image(&[database]),
                vec![format!("images/{database}")],
                Completeness::Incomplete,
            ),
        ] {
            let merged = merge(vec![project(".", app.clone()), project("images", other)]);
            assert_eq!(merged.unread_rpm_databases, databases);
            assert_eq!(merged.root_completeness, Some(expected));
        }
    }
}
