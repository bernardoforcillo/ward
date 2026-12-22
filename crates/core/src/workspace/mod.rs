//! Multi-language monorepo workspace discovery, models, and aggregated scanning.

pub mod discover;
pub mod runner;

use std::collections::HashSet;
use std::path::PathBuf;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::models::{FailOn, SbomDocument, SbomMetadata, SbomTool, ScanResult, UnreadInput};
use crate::sbom::native::detect_root_project_metadata;

pub use discover::{detect_ecosystems, discover_workspace, discover_workspace_scoped};
pub use runner::run_workspace_scan;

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

    /// Every input that could not be read, inside or outside a project, relative to the root.
    pub fn all_unread_inputs(&self) -> Vec<UnreadInput> {
        let mut all = self.unread_inputs.clone();
        for project in &self.projects {
            all.extend(project.result.sbom.unread_inputs.iter().map(|input| {
                let path = match (project.relative_path.as_str(), input.path.as_str()) {
                    (".", path) => path.to_string(),
                    (project, ".") => project.to_string(),
                    (project, path) => format!("{project}/{path}"),
                };
                UnreadInput {
                    path,
                    reason: input.reason.clone(),
                }
            }));
        }
        all
    }

    /// Return `true` if an image in any project has RPM packages that were not checked.
    pub fn has_unread_rpm(&self) -> bool {
        self.projects
            .iter()
            .any(|p| !p.result.sbom.unread_rpm_databases.is_empty())
    }

    /// Return `true` if the KEV catalog was too old to rely on for any project.
    pub fn kev_outdated(&self) -> bool {
        self.projects.iter().any(|p| p.result.kev_outdated())
    }
    /// Return `true` if any project in the workspace meets the `--fail-on` threshold.
    pub fn fails(&self, threshold: FailOn) -> bool {
        self.projects.iter().any(|p| p.result.fails(threshold))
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

    /// Merge all unique components across all projects into a unified workspace [`SbomDocument`].
    pub fn merged_sbom(&self) -> SbomDocument {
        let mut seen = HashSet::new();
        let mut components = Vec::new();

        for project in &self.projects {
            for comp in &project.result.sbom.components {
                let key = comp.purl.clone().unwrap_or_else(|| {
                    format!(
                        "{}@{}",
                        comp.name,
                        comp.version.as_deref().unwrap_or_default()
                    )
                });
                if seen.insert(key) {
                    components.push(comp.clone());
                }
            }
        }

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

        SbomDocument {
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
            unread_inputs: self.all_unread_inputs(),
            // Deterministic so a separately rendered VEX can reference this exact SBOM.
            serial_number: format!(
                "urn:uuid:{}",
                uuid::Uuid::new_v5(
                    &uuid::Uuid::NAMESPACE_URL,
                    format!("{}@{}", self.root, self.scanned_at).as_bytes(),
                )
            ),
            ..SbomDocument::default()
        }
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
