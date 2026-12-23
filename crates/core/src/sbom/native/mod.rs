//! Pure-Rust native SBOM generator with one atomic module per language/ecosystem,
//! plus OS package databases, compiled binaries (Go/Rust), and OCI/Docker container scanning.

pub mod arduino;
pub mod binaries;
mod bitnami;
pub mod cargo_lock;
pub mod cocoapods;
pub mod composer;
pub mod conan;
pub mod container;
pub(crate) mod coverage;
pub mod crystal;
pub mod dart;
pub(crate) mod debian_copyright;
pub mod deno;
pub mod dotnet;
pub mod elixir;
pub mod erlang;
pub mod espidf;
pub(crate) mod github_actions;
pub mod go_mod;
pub mod haskell;
pub(crate) mod inputs;
pub mod installed;
mod installed_edges;
pub(crate) mod jar;
pub mod java;
pub mod javascript;
pub mod julia;
mod license_names;
mod locked;
pub(crate) mod msbuild;
pub mod opkg;
pub mod os_packages;
pub(crate) mod owners;
pub mod perl;
pub mod platformio;
pub(crate) mod pom;
pub mod python;
pub mod python_locks;
pub mod r;
pub mod rpm;
pub mod ruby;
mod runtimes;
pub mod swift;
pub mod terraform;
mod toml;
pub(crate) mod util;
pub mod vcpkg;
pub mod zephyr;
pub mod zig;
pub(crate) mod zip;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use jiff::Timestamp;

use crate::error::{Result, WardError};
use crate::models::{Completeness, Component, SbomDocument, SbomMetadata, SbomTool, UnreadInput};
use crate::sbom::cyclonedx::component_ref;
use crate::sbom::native::arduino::{ArduinoLibraryParser, ArduinoSketchParser};
use crate::sbom::native::binaries::{
    AuditBudget, Inspected, MAIN_MODULE_TYPE, inspect_file, is_executable_magic,
};
use crate::sbom::native::cargo_lock::CargoLockParser;
use crate::sbom::native::cocoapods::CocoaPodsLockParser;
use crate::sbom::native::composer::ComposerLockParser;
use crate::sbom::native::conan::ConanLockParser;
use crate::sbom::native::container::{
    is_oci_layout_dir, is_tar_archive_path, scan_docker_tar, scan_oci_layout_within,
    scan_remote_oci_image,
};
use crate::sbom::native::coverage::leaves_out_dependencies;
use crate::sbom::native::crystal::CrystalShardLockParser;
use crate::sbom::native::dart::PubspecLockParser;
use crate::sbom::native::deno::DenoLockParser;
use crate::sbom::native::dotnet::{
    DotnetDepsParser, NugetConfigParser, NugetLockParser, is_nuget_folder, is_packages_config,
};
use crate::sbom::native::elixir::MixLockParser;
use crate::sbom::native::erlang::RebarLockParser;
use crate::sbom::native::espidf::EspIdfLockParser;
use crate::sbom::native::github_actions::{Uses, is_actions_file, passed_over_files};
use crate::sbom::native::go_mod::GoModParser;
use crate::sbom::native::haskell::CabalFreezeParser;
use crate::sbom::native::jar::{
    ArchiveBudget, is_build_wrapper, is_java_archive, is_left_out, read_archive_file,
};
use crate::sbom::native::java::{
    GradleBuildLockParser, GradleLockParser, MavenPomParser, locked_configurations, parse_pom_file,
    single_gradle_lock,
};
use crate::sbom::native::javascript::{
    BunLockParser, NpmLockParser, PnpmLockParser, YarnLockParser,
};
use crate::sbom::native::julia::JuliaManifestParser;
use crate::sbom::native::opkg::OpkgStatusParser;
use crate::sbom::native::os_packages::{ApkInstalledParser, DpkgStatusParser};
use crate::sbom::native::perl::CpanSnapshotParser;
use crate::sbom::native::platformio::{PlatformIoLibraryJsonParser, PlatformIoParser};
use crate::sbom::native::pom::{PomFiles, text_in_project};
use crate::sbom::native::python::{
    PythonTomlLockParser, RequirementsTxtParser, UvScriptLockParser, is_script_lock,
};
use crate::sbom::native::python_locks::{PdmLockParser, PipfileLockParser, PylockParser};
use crate::sbom::native::r::RenvLockParser;
use crate::sbom::native::rpm::RpmDatabaseParser;
use crate::sbom::native::ruby::GemfileLockParser;
use crate::sbom::native::swift::SwiftResolvedParser;
use crate::sbom::native::terraform::TerraformLockParser;
use crate::sbom::native::util::EdgeBudget;
use crate::sbom::native::vcpkg::VcpkgManifestParser;
use crate::sbom::native::zephyr::{ZephyrModuleParser, ZephyrWestParser};
use crate::sbom::native::zig::ZigZonParser;
use crate::sbom::native::zip::ScanTime;
use crate::sbom::occurrences::Recorder;

const IGNORED_DIRS: [&str; 10] = [
    ".git",
    ".hg",
    ".svn",
    "target",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
];

const MAX_BINARY_INSPECT_BYTES: u64 = 32 * 1024 * 1024;
/// Upper bound for streaming Go `BuildInfo` extraction from large binaries.
const MAX_BINARY_STREAM_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Summary list of ecosystems and artifacts supported natively without external binaries.
pub const SUPPORTED_LOCKFILES: &str = "\
Cargo.lock, package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml, bun.lock, deno.lock, requirements.txt, poetry.lock, uv.lock, *.py.lock (uv scripts), \
pdm.lock, Pipfile.lock, pylock.toml, go.mod, composer.lock, pom.xml, gradle.lockfile, buildscript-gradle.lockfile, settings-gradle.lockfile, gradle/dependency-locks/*.lockfile, Gemfile.lock, gems.locked, packages.lock.json, packages.config, packages.<project>.config, .csproj/.fsproj/.vbproj (direct packages), pubspec.lock, \
Package.resolved, mix.lock, conan.lock, vcpkg.json, sketch.yaml, library.properties, \
platformio.ini, dependencies.lock (ESP-IDF), west.yml (Zephyr), Podfile.lock, renv.lock, \
Manifest.toml (Julia), build.zig.zon, rebar.lock, shard.lock, cabal.project.freeze, \
cpanfile.snapshot, .terraform.lock.hcl, *.deps.json (.NET), JAR/WAR/EAR archives, dpkg/apk/opkg/rpm OS DBs, Go/Rust binaries, Docker/OCI images";

/// Atomic parser trait for adding new language ecosystems or package databases.
pub trait LockfileParser: Send + Sync {
    /// Ecosystem identifier (e.g. `"cargo"`, `"npm"`, `"pypi"`).
    fn ecosystem(&self) -> &'static str;

    /// Return `true` when this parser handles the given file path.
    fn matches(&self, path: &Path) -> bool;

    /// Parse raw file contents into normalized [`Component`] records.
    fn parse(&self, content: &str) -> Vec<Component>;

    /// Name of the manifest next to the lockfile that tells which packages are direct
    /// dependencies, when the lockfile itself does not.
    fn manifest(&self) -> Option<&'static str> {
        None
    }

    /// Like [`Self::parse`], and say what the file proves about the dependency graph. `manifest`
    /// is the content of the file named by [`Self::manifest`], if it exists.
    fn parse_graph(&self, content: &str, manifest: Option<&str>) -> ParsedLockfile {
        let _ = manifest;
        ParsedLockfile {
            components: self.parse(content),
            ..ParsedLockfile::default()
        }
    }
}

/// Components of one file and what the file proves about their dependency graph.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedLockfile {
    /// Components the file lists.
    pub components: Vec<Component>,
    /// Refs of the packages the project itself depends on directly.
    pub root_dependencies: Vec<String>,
    /// Whether `root_dependencies` lists all of them.
    pub root_completeness: Completeness,
    /// Whether the file records every direct dependency of each component.
    pub completeness: Completeness,
    /// Refs of components with a recorded dependency that is not among the components.
    pub incomplete: BTreeSet<String>,
    /// Project name and version, when the file states them.
    pub project: Option<(String, Option<String>)>,
}

/// Direct dependencies of a project, collected while resolving names to components.
#[derive(Debug, Default)]
pub(crate) struct Roots {
    refs: Vec<String>,
    seen: HashSet<String>,
    /// A declared dependency is not among the components.
    missing: bool,
}

impl Roots {
    pub(crate) fn add(&mut self, target: Option<&str>) {
        match target {
            Some(id) if self.seen.insert(id.to_string()) => self.refs.push(id.to_string()),
            Some(_) => {}
            None => self.missing = true,
        }
    }
}

impl ParsedLockfile {
    /// Result for a file with declared `roots`. Without them, a component nothing depends on must
    /// be a direct dependency if the file records all edges, but there may be more: a direct
    /// dependency can also be a transitive one.
    pub(crate) fn new(
        components: Vec<Component>,
        completeness: Completeness,
        incomplete: BTreeSet<String>,
        roots: Option<Roots>,
    ) -> Self {
        let (root_dependencies, root_completeness) = match roots {
            Some(roots) if roots.missing && roots.refs.is_empty() => {
                (Vec::new(), Completeness::Unknown)
            }
            Some(roots) if roots.missing => (roots.refs, Completeness::Incomplete),
            Some(roots) => (roots.refs, Completeness::Complete),
            None if completeness == Completeness::Unknown => (Vec::new(), Completeness::Unknown),
            None => {
                let used: HashSet<&str> = components
                    .iter()
                    .flat_map(|c| c.dependencies.iter().map(String::as_str))
                    .collect();
                let mut roots = Roots::default();
                for id in components.iter().map(component_ref) {
                    if !used.contains(id.as_str()) {
                        roots.add(Some(&id));
                    }
                }
                match roots.refs.is_empty() {
                    true => (Vec::new(), Completeness::Unknown),
                    false => (roots.refs, Completeness::Incomplete),
                }
            }
        };
        Self {
            components,
            root_dependencies,
            root_completeness,
            completeness,
            incomplete,
            project: None,
        }
    }
}

/// Pure-Rust SBOM scanner aggregating lockfiles, OS packages, compiled binaries, and OCI/Docker images.
pub struct NativeSbomScanner {
    parsers: Vec<Box<dyn LockfileParser>>,
    github_actions: bool,
}

impl Default for NativeSbomScanner {
    fn default() -> Self {
        Self::with_default_parsers()
    }
}

/// Remember which file declares each component. A lockfile wins over a manifest, then the
/// shortest path, so the answer does not depend on the order the directory is read in.
fn record_sources(sources: &mut BTreeMap<String, String>, found: &[Component], file: &str) {
    let rank = |path: &str| {
        let name = path.rsplit('/').next().unwrap_or(path);
        let is_lockfile = name.contains("lock") || name.contains("shrinkwrap") || name == "go.sum";
        (!is_lockfile, path.len(), path.to_string())
    };
    let file = file.replace('\\', "/");
    for purl in found.iter().filter_map(|c| c.purl.as_ref()) {
        match sources.get_mut(purl) {
            Some(current) if rank(&file) < rank(current) => current.clone_from(&file),
            Some(_) => {}
            None => {
                sources.insert(purl.clone(), file.clone());
            }
        }
    }
}

/// Parsers that claim `path`. `npm-shrinkwrap.json` is a published `package-lock.json`: same
/// format, other name.
pub(crate) fn matching_parsers<'a>(
    parsers: &'a [Box<dyn LockfileParser>],
    path: &Path,
) -> Vec<&'a dyn LockfileParser> {
    let alias = (path.file_name().and_then(|n| n.to_str()) == Some("npm-shrinkwrap.json"))
        .then(|| path.with_file_name("package-lock.json"));
    parsers
        .iter()
        .filter(|p| p.matches(path) || alias.as_deref().is_some_and(|a| p.matches(a)))
        .map(Box::as_ref)
        .collect()
}

/// `path` relative to the scan root, `/`-separated; a file target is its own name.
pub(crate) fn input_label(root: &Path, path: &Path) -> String {
    match path.strip_prefix(root) {
        Ok(relative) if !relative.as_os_str().is_empty() => {
            relative.to_string_lossy().replace('\\', "/")
        }
        _ if path.is_file() => path.file_name().map_or_else(
            || path.to_string_lossy().into_owned(),
            |name| name.to_string_lossy().into_owned(),
        ),
        _ => ".".to_string(),
    }
}

/// `file` relative to the scanned directory `root`, with `..` when it is a shared file above it.
/// Both are canonical.
fn shared_label(root: &Path, file: &Path) -> String {
    let above = root.ancestors().zip(0..);
    for (dir, ups) in above {
        if let Ok(relative) = file.strip_prefix(dir) {
            let relative = relative.to_string_lossy().replace('\\', "/");
            return format!("{}{relative}", "../".repeat(ups));
        }
    }
    input_label(root, file)
}

/// What the projects of one scan share, so that a limit holds for all of them together and a file
/// they have in common is read once.
#[derive(Default)]
pub(crate) struct ScanContext {
    /// Canonical paths of the requirements files read through `-r`, and of the Java archives.
    included: Mutex<HashSet<PathBuf>>,
    msbuild: Arc<msbuild::ProjectFiles>,
    poms: Arc<PomFiles>,
    archive_time: ScanTime,
    audit: AuditBudget,
    edges: EdgeBudget,
    /// Directories that are out of scope for all projects.
    excluded: Arc<HashSet<PathBuf>>,
}

impl ScanContext {
    /// `excluded` are the directories that are out of scope for all projects.
    pub(crate) fn new(excluded: &HashSet<PathBuf>) -> Self {
        Self {
            excluded: Arc::new(excluded.clone()),
            ..Self::default()
        }
    }

    fn included(&self) -> MutexGuard<'_, HashSet<PathBuf>> {
        self.included.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What reading the files of one target produced.
#[derive(Default)]
struct Collected {
    /// The scanned directory, which in a workspace is not that of the project. The files of the
    /// target may refer into it.
    base: PathBuf,
    components: Vec<Component>,
    sources: BTreeMap<String, String>,
    occurrences: Recorder,
    unread: Vec<UnreadInput>,
    /// Dependency files and executables seen, whether or not they listed any component.
    recognized: usize,
    /// Canonical paths of requirements files read through `-r`, and of Java archives.
    included: HashSet<PathBuf>,
    archives: ArchiveBudget,
    audit: AuditBudget,
    edges: EdgeBudget,
    completeness: BTreeMap<String, Completeness>,
    roots: Vec<String>,
    /// What each file that lists components, or proves that there are none, says about the roots.
    root_statements: Vec<Completeness>,
    /// Project name and version from a lockfile in the scanned directory itself.
    project: Option<(String, Option<String>)>,
    msbuild: msbuild::ProjectReader,
    poms: Arc<PomFiles>,
    /// Refs of the packages project files named so far.
    msbuild_refs: HashSet<String>,
    /// Whether the target itself is an executable.
    is_executable: bool,
    /// Directories that are out of scope for all projects.
    excluded: Arc<HashSet<PathBuf>>,
    /// Files of local actions that the walk passes over, still to be read, and all found so far.
    local_actions: Vec<PathBuf>,
    known_local_actions: HashSet<PathBuf>,
    /// Configurations in the single lockfiles of Gradle, by the path of the lockfile.
    gradle_locks: HashMap<PathBuf, HashSet<String>>,
}

impl Collected {
    /// Record that `file` lists the components from `start` on, except those in `included`, which
    /// names the requirements file of each by its position. Paths are relative to `root`.
    fn record_occurrences(
        &mut self,
        start: usize,
        file: &str,
        root: &Path,
        included: &HashMap<PathBuf, HashSet<usize>>,
    ) {
        let elsewhere: HashSet<usize> = included.values().flatten().copied().collect();
        let own = self.components.iter().enumerate().skip(start);
        let own = own.filter(|(at, _)| !elsewhere.contains(at));
        self.occurrences
            .add(own.map(|(_, component)| component), file);
        if included.is_empty() {
            return;
        }
        let root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        for (path, positions) in included {
            let listed = positions.iter().filter_map(|at| self.components.get(*at));
            self.occurrences.add(listed, &shared_label(&root, path));
        }
    }

    fn add_parsed(&mut self, parsed: ParsedLockfile, in_project_dir: bool) {
        if !parsed.components.is_empty() || parsed.root_completeness == Completeness::Complete {
            self.root_statements.push(parsed.root_completeness);
        }
        if parsed.completeness != Completeness::Unknown {
            for id in parsed.components.iter().map(component_ref) {
                let own = match parsed.incomplete.contains(&id) {
                    true => Completeness::Incomplete,
                    false => parsed.completeness,
                };
                let known = self.completeness.entry(id).or_default();
                *known = known.merge(own);
            }
        }
        self.roots.extend(parsed.root_dependencies);
        self.components.extend(parsed.components);
        if in_project_dir && self.project.is_none() {
            self.project = parsed.project;
        }
    }

    /// Direct dependencies of the whole target: complete only if every file says so.
    fn root_graph(&self) -> (Vec<String>, Completeness) {
        let mut roots = Roots::default();
        for id in &self.roots {
            roots.add(Some(id));
        }
        let all_complete = self.unread.is_empty()
            && !self.root_statements.is_empty()
            && self
                .root_statements
                .iter()
                .all(|c| *c == Completeness::Complete);
        let completeness = match (all_complete, roots.refs.is_empty()) {
            (true, _) => Completeness::Complete,
            (false, true) => Completeness::Unknown,
            (false, false) => Completeness::Incomplete,
        };
        (roots.refs, completeness)
    }
}

/// Record that dependencies may be missing which no component stands for.
pub(crate) fn mark_roots_incomplete(document: &mut SbomDocument) {
    if document.root_completeness == Some(Completeness::Complete) {
        document.root_completeness = Some(match document.root_dependencies.is_empty() {
            true => Completeness::Unknown,
            false => Completeness::Incomplete,
        });
    }
}

fn parse_cargo_toml_root_metadata(content: &str) -> (Option<String>, Option<String>) {
    let mut section = "";
    let mut pkg_name: Option<String> = None;
    let mut pkg_version: Option<String> = None;
    let mut version_from_workspace = false;
    let mut ws_version: Option<String> = None;

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line;
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.split('#').next().unwrap_or(v).trim();
        let unquoted = val
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        match section {
            "[package]" => {
                if key == "name" {
                    pkg_name = unquoted;
                } else if key == "version" {
                    if let Some(ver) = unquoted {
                        pkg_version = Some(ver);
                    }
                } else if key == "version.workspace" && val == "true" {
                    version_from_workspace = true;
                }
            }
            "[workspace.package]" if key == "version" => {
                ws_version = unquoted;
            }
            _ => {}
        }
    }

    let resolved_version = if version_from_workspace || pkg_version.is_none() {
        pkg_version.or(ws_version)
    } else {
        pkg_version
    };
    (pkg_name, resolved_version)
}

fn parse_pyproject_toml_root(content: &str) -> (Option<String>, Option<String>) {
    let mut section = "";
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line;
            continue;
        }
        if section != "[project]" && section != "[tool.poetry]" {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.split('#').next().unwrap_or(v).trim();
        let unquoted = val
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        if key == "name" && name.is_none() {
            name = unquoted;
        } else if key == "version" && version.is_none() {
            version = unquoted;
        }
    }
    (name, version)
}

fn parse_simple_yaml_name_version(content: &str) -> (Option<String>, Option<String>) {
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    for raw in content.lines() {
        if raw.starts_with(' ') || raw.starts_with('\t') {
            continue;
        }
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("name:") {
            let v = rest
                .split('#')
                .next()
                .unwrap_or(rest)
                .trim()
                .trim_matches(['"', '\'']);
            if !v.is_empty() && name.is_none() {
                name = Some(v.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("version:") {
            let v = rest
                .split('#')
                .next()
                .unwrap_or(rest)
                .trim()
                .trim_matches(['"', '\'']);
            if !v.is_empty() && version.is_none() {
                version = Some(v.to_string());
            }
        }
    }
    (name, version)
}

fn extract_xml_tag_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    let val = xml[start..start + end].trim();
    if val.is_empty() || val.starts_with("${") {
        None
    } else {
        Some(val.to_string())
    }
}

fn parse_pom_xml_root(content: &str) -> (Option<String>, Option<String>) {
    let own = |tag| text_in_project(content, &[tag]).filter(|text| !text.starts_with("${"));
    (own("artifactId"), own("version"))
}

fn parse_zig_zon_root(content: &str) -> (Option<String>, Option<String>) {
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    for raw in content.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix(".name") {
            if let Some((_, rhs)) = rest.split_once('=') {
                let cleaned = rhs
                    .trim()
                    .trim_end_matches(',')
                    .trim()
                    .trim_start_matches('.')
                    .trim_matches('"');
                if !cleaned.is_empty() && name.is_none() {
                    name = Some(cleaned.to_string());
                }
            }
        } else if let Some(rest) = line.strip_prefix(".version")
            && let Some((_, rhs)) = rest.split_once('=')
        {
            let cleaned = rhs.trim().trim_end_matches(',').trim().trim_matches('"');
            if !cleaned.is_empty() && version.is_none() {
                version = Some(cleaned.to_string());
            }
        }
    }
    (name, version)
}

/// Directory holding the manifests of a scan target: the target itself, or a file's folder.
fn project_dir(root: &Path) -> &Path {
    if !root.is_file() {
        return root;
    }
    match root.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Product name and version declared by the manifest next to (or inside) `root`.
pub(crate) fn detect_root_project_metadata(root: &Path) -> (Option<String>, Option<String>) {
    let base = project_dir(root);

    if let Ok(content) = inputs::read_text(&base.join("Cargo.toml")) {
        let (name, ver) = parse_cargo_toml_root_metadata(&content);
        if name.is_some() || ver.is_some() {
            return (name, ver);
        }
    }

    for json_manifest in ["package.json", "composer.json", "vcpkg.json"] {
        if let Ok(content) = inputs::read_text(&base.join(json_manifest))
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&content)
        {
            let name = val
                .get("name")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let ver = val
                .get("version")
                .or_else(|| val.get("version-semver"))
                .or_else(|| val.get("version-string"))
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            if name.is_some() || ver.is_some() {
                return (name, ver);
            }
        }
    }

    if let Ok(content) = inputs::read_text(&base.join("pyproject.toml")) {
        let (name, ver) = parse_pyproject_toml_root(&content);
        if name.is_some() || ver.is_some() {
            return (name, ver);
        }
    }

    if let Ok(content) = inputs::read_text(&base.join("pom.xml")) {
        let (name, ver) = parse_pom_xml_root(&content);
        if name.is_some() || ver.is_some() {
            return (name, ver);
        }
    }

    for yaml_manifest in ["pubspec.yaml", "shard.yml"] {
        if let Ok(content) = inputs::read_text(&base.join(yaml_manifest)) {
            let (name, ver) = parse_simple_yaml_name_version(&content);
            if name.is_some() || ver.is_some() {
                return (name, ver);
            }
        }
    }

    if let Ok(content) = inputs::read_text(&base.join("build.zig.zon")) {
        let (name, ver) = parse_zig_zon_root(&content);
        if name.is_some() || ver.is_some() {
            return (name, ver);
        }
    }

    if let Ok(entries) = fs::read_dir(base) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("csproj")
                && let Ok(content) = inputs::read_text(&path)
            {
                let name = extract_xml_tag_value(&content, "PackageId")
                    .or_else(|| extract_xml_tag_value(&content, "AssemblyName"));
                let ver = extract_xml_tag_value(&content, "Version");
                if name.is_some() || ver.is_some() {
                    return (name, ver);
                }
            }
        }
    }

    (None, None)
}

/// Whether the file at `path` only has a name that a lockfile can also have. Tools that lock a script
/// while they use it create an empty `x.py.lock`, and anything can be called `packages.x.config`.
fn is_file_of_another_tool(path: &Path, text: &str) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if is_script_lock(name) {
        let is_version = |line: &str| {
            let rest = line.trim_start().strip_prefix("version");
            rest.is_some_and(|rest| rest.trim_start().starts_with('='))
        };
        return !text.contains("[[package]]") && !text.lines().any(is_version);
    }
    name != "packages.config" && is_packages_config(name) && !text.contains("<packages")
}

/// Whether Gradle ignores the lockfile at `path`, which is that of one configuration: it reads those
/// in `gradle/dependency-locks` only for configurations that the single lockfile does not have. That
/// one must be part of the scan of `root`. `known` holds what the single lockfiles say.
fn is_replaced_gradle_lock(
    root: &Path,
    path: &Path,
    known: &mut HashMap<PathBuf, HashSet<String>>,
) -> bool {
    let Some((lockfile, configuration)) = single_gradle_lock(path) else {
        return false;
    };
    if !lockfile.starts_with(root) {
        return false;
    }
    let configurations = known.entry(lockfile).or_insert_with_key(|lockfile| {
        // The walk does not follow links.
        let is_read = fs::symlink_metadata(lockfile).is_ok_and(|meta| meta.is_file());
        let text = is_read.then(|| inputs::read_text(lockfile).ok()).flatten();
        locked_configurations(&text.unwrap_or_default())
    });
    configurations.contains(configuration)
}

/// Add the actions that the workflow or action at `path` uses. They are not what the product depends
/// on, so they say nothing about its direct dependencies.
fn scan_actions(root: &Path, path: &Path, found: &mut Collected) {
    let uses = match inputs::read_input(path) {
        Ok(input) => {
            let uses = github_actions::read(&input.text);
            Uses {
                problem: input.problem.or(uses.problem),
                ..uses
            }
        }
        Err(reason) => Uses {
            problem: Some(reason),
            ..Uses::default()
        },
    };
    let is_input = path == root || !uses.components.is_empty() || uses.problem.is_some();
    found.recognized += usize::from(is_input);
    if let Some(reason) = uses.problem {
        let label = match path.starts_with(root) {
            true => input_label(root, path),
            false => shared_label(root, path),
        };
        found.unread.push(UnreadInput::new(&label, &reason));
    }
    found.components.extend(uses.components);
    let (files, _) = passed_over_files(&found.base, path, &uses.local, &found.excluded);
    for file in files {
        if found.known_local_actions.insert(file.clone()) {
            found.local_actions.push(file);
        }
    }
}

impl NativeSbomScanner {
    /// Construct a scanner with all built-in pure-Rust ecosystem and OS package parsers.
    pub fn with_default_parsers() -> Self {
        Self {
            parsers: vec![
                Box::new(CargoLockParser),
                Box::new(NpmLockParser),
                Box::new(YarnLockParser),
                Box::new(PnpmLockParser),
                Box::new(BunLockParser),
                Box::new(DenoLockParser),
                Box::new(RequirementsTxtParser),
                Box::new(PythonTomlLockParser),
                Box::new(UvScriptLockParser),
                Box::new(PdmLockParser),
                Box::new(PipfileLockParser),
                Box::new(PylockParser),
                Box::new(GoModParser),
                Box::new(ComposerLockParser),
                Box::new(MavenPomParser),
                Box::new(GradleLockParser),
                Box::new(GradleBuildLockParser),
                Box::new(GemfileLockParser),
                Box::new(NugetLockParser),
                Box::new(NugetConfigParser),
                Box::new(DotnetDepsParser),
                Box::new(PubspecLockParser),
                Box::new(SwiftResolvedParser),
                Box::new(MixLockParser),
                Box::new(ConanLockParser),
                Box::new(VcpkgManifestParser),
                Box::new(ArduinoSketchParser),
                Box::new(ArduinoLibraryParser),
                Box::new(PlatformIoParser),
                Box::new(PlatformIoLibraryJsonParser),
                Box::new(EspIdfLockParser),
                Box::new(ZephyrWestParser),
                Box::new(ZephyrModuleParser),
                Box::new(OpkgStatusParser),
                Box::new(CocoaPodsLockParser),
                Box::new(RenvLockParser),
                Box::new(JuliaManifestParser),
                Box::new(ZigZonParser),
                Box::new(RebarLockParser),
                Box::new(CrystalShardLockParser),
                Box::new(CabalFreezeParser),
                Box::new(CpanSnapshotParser),
                Box::new(TerraformLockParser),
                Box::new(DpkgStatusParser),
                Box::new(ApkInstalledParser),
                Box::new(RpmDatabaseParser),
            ],
            github_actions: false,
        }
    }

    /// Whether to list the GitHub Actions that workflows use, which a scan leaves out by default.
    pub fn with_github_actions(mut self, wanted: bool) -> Self {
        self.github_actions = wanted;
        self
    }

    /// Register an additional custom [`LockfileParser`].
    /// Registered lockfile parsers (used by conformance and robustness tests).
    pub fn parsers(&self) -> &[Box<dyn LockfileParser>] {
        &self.parsers
    }

    pub fn with_parser(mut self, parser: impl LockfileParser + 'static) -> Self {
        self.parsers.push(Box::new(parser));
        self
    }

    /// Pull and scan a remote OCI/Docker container image directly via the OCI v2 HTTP API.
    pub fn scan_remote_image(&self, image_ref: &str) -> Result<SbomDocument> {
        scan_remote_oci_image(image_ref, &self.parsers)
    }

    /// Scan a local directory, lockfile, binary, Docker tarball, or OCI Image Layout directory.
    pub fn scan_path(&self, root: &Path) -> Result<SbomDocument> {
        self.scan_path_excluding(root, &HashSet::new())
    }

    /// Whether Ward reads the file at `path` (by name, without opening it).
    pub fn recognizes(&self, path: &Path) -> bool {
        is_java_archive(&path.to_string_lossy())
            || msbuild::is_project_file(path)
            || (self.github_actions && is_actions_file(path))
            || !matching_parsers(&self.parsers, path).is_empty()
    }

    /// Scan a path while skipping any subdirectories listed in `excluded_dirs`.
    ///
    /// Files and directories that could not be read end up in [`SbomDocument::unread_inputs`], and
    /// dependencies no parser covers in [`SbomDocument::warnings`]. A file target nothing
    /// recognizes is an error.
    pub fn scan_path_excluding(
        &self,
        root: &Path,
        excluded_dirs: &HashSet<PathBuf>,
    ) -> Result<SbomDocument> {
        let context = ScanContext::new(excluded_dirs);
        let (mut document, recognized) = self.scan_project(root, root, excluded_dirs, &context)?;
        if root.is_dir() {
            // An image in this directory may already have warnings of its own.
            let gaps = self.find_gaps(root, &[root], excluded_dirs, &context);
            document.warnings.extend(gaps.warnings);
            if recognized == 0 && document.unread_inputs.is_empty() {
                document
                    .warnings
                    .push("No supported dependency files were found.".to_string());
            }
            if document.warnings.iter().any(|w| leaves_out_dependencies(w)) {
                mark_roots_incomplete(&mut document);
            }
        } else if msbuild::is_project_file(root) {
            let unread_import = context.msbuild.direct_only(root, root).unwrap_or(false);
            let files = [(input_label(root, root), unread_import)];
            document
                .warnings
                .extend(coverage::direct_only_warnings(&files));
        }
        Ok(document)
    }

    /// Manifests without lockfile, unsupported lockfiles and unreadable directories in `dirs`.
    /// `context` is that of the project scans.
    pub(crate) fn find_gaps(
        &self,
        base: &Path,
        dirs: &[&Path],
        excluded_dirs: &HashSet<PathBuf>,
        context: &ScanContext,
    ) -> coverage::Gaps {
        coverage::find_gaps(
            base,
            dirs,
            excluded_dirs,
            context,
            &self.parsers,
            self.github_actions,
        )
    }

    /// Scan one project of the scanned directory `base` without looking for gaps, which in a
    /// workspace need the whole tree.
    /// Also returns how many dependency files and executables were recognized. `context` is the
    /// same for all projects of the scan. Files outside `root` that the project includes are read
    /// when they are in `base`.
    pub(crate) fn scan_project(
        &self,
        base: &Path,
        root: &Path,
        excluded_dirs: &HashSet<PathBuf>,
        context: &ScanContext,
    ) -> Result<(SbomDocument, usize)> {
        if !root.exists() {
            return Err(WardError::Config(format!(
                "Scan path does not exist: {}",
                root.display()
            )));
        }

        let image = is_oci_layout_dir(root)
            .then(|| {
                let time = context.archive_time.clone();
                scan_oci_layout_within(root, &self.parsers, time, &context.edges)
            })
            .transpose()?;
        if is_tar_archive_path(root) {
            return Ok((scan_docker_tar(root, &self.parsers)?, 1));
        }

        let mut found = Collected {
            base: base.to_path_buf(),
            archives: ArchiveBudget::new(context.archive_time.clone()),
            audit: context.audit.clone(),
            edges: context.edges.clone(),
            msbuild: msbuild::ProjectReader::new(&context.msbuild),
            poms: Arc::clone(&context.poms),
            excluded: Arc::clone(&context.excluded),
            ..Collected::default()
        };
        if root.is_file() {
            self.scan_file(root, root, &mut found);
            if found.recognized == 0 {
                let reason = coverage::describe_unsupported(root).unwrap_or_else(|| {
                    "it is not a supported lockfile, SBOM, image archive or executable".to_string()
                });
                return Err(WardError::Config(format!(
                    "Cannot scan '{}': {reason}.",
                    root.display()
                )));
            }
            let included = python::follow_requirement_includes(
                project_dir(root),
                root,
                0,
                &mut found.components,
                &mut found.included,
            );
            if !msbuild::is_project_file(root) {
                found.record_occurrences(0, &input_label(root, root), project_dir(root), &included);
            }
        } else {
            self.walk_dir(root, root, excluded_dirs, &mut found);
            while let Some(path) = found.local_actions.pop() {
                let start = found.components.len();
                scan_actions(root, &path, &mut found);
                let label = shared_label(root, &path);
                let listed = &found.components[start..];
                record_sources(&mut found.sources, listed, &label);
                found.occurrences.add(listed, &label);
            }
        }
        let (root_dependencies, mut root_completeness) = found.root_graph();
        let Collected {
            components: raw_components,
            sources,
            occurrences,
            unread: mut unread_inputs,
            recognized,
            included: read,
            completeness: dependency_completeness,
            project: locked_project,
            is_executable,
            ..
        } = found;
        context.included().extend(read);

        let mut warnings = Vec::new();
        let mut unread_rpm_databases = Vec::new();
        let (mut components, unread_stubs) =
            util::resolve_components(raw_components, &context.edges);
        unread_inputs.extend(unread_stubs);
        unread_inputs.sort_by(|a, b| a.path.cmp(&b.path));
        if root.is_dir() {
            let problem = debian_copyright::add_licenses(&mut components, |package| {
                debian_copyright::read_from_root(root, package)
            });
            unread_inputs.extend(problem);
        }
        cargo_lock::enrich_cargo_components_from_manifests(root, &mut components);
        javascript::enrich_npm_components_from_node_modules(root, &mut components);
        python::enrich_python_components_from_venv(root, &mut components);

        // Layout files must not hide the lockfiles next to them, so such a directory is a project
        // that also contains an image.
        if let Some(mut image) = image {
            if components.is_empty() {
                image.unread_inputs.extend(unread_inputs);
                return Ok((image, recognized + 1));
            }
            let image_is_empty = image.components.is_empty()
                && image.unread_inputs.is_empty()
                && image.warnings.is_empty();
            if !image_is_empty && root_completeness == Completeness::Complete {
                // The image's packages are not attributed to a direct dependency.
                root_completeness = match root_dependencies.is_empty() {
                    true => Completeness::Unknown,
                    false => Completeness::Incomplete,
                };
            }
            components.extend(image.components);
            components = util::resolve_and_deduplicate_components(components);
            unread_inputs.extend(image.unread_inputs);
            unread_rpm_databases = image.unread_rpm_databases;
            warnings = image.warnings;
        }

        let dir_name = root
            .file_name()
            .and_then(|n| n.to_str())
            .map(ToString::to_string)
            .or_else(|| {
                fs::canonicalize(root).ok().and_then(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .map(ToString::to_string)
                })
            });
        // What lies next to an archive or executable does not describe it.
        let is_archive = root.is_file() && is_java_archive(&root.to_string_lossy());
        let (manifest_name, manifest_version) = match is_archive || is_executable {
            true => (None, None),
            false => detect_root_project_metadata(root),
        };
        // A lockfile that belongs to a project takes that project's name, not its own file name.
        let project_name = (root.is_file() && manifest_version.is_some())
            .then(|| crate::workspace::folder_name(&project_dir(root).to_string_lossy()));

        let (locked_name, locked_version) = locked_project
            .filter(|_| manifest_version.is_none())
            .map_or((None, None), |(name, version)| (Some(name), version));

        let document = SbomDocument {
            metadata: SbomMetadata {
                timestamp: Some(Timestamp::now()),
                name: manifest_name.or(locked_name).or(project_name).or(dir_name),
                version: manifest_version.or(locked_version),
                component_type: "application".to_string(),
                author: None,
                supplier: None,
                tools: vec![SbomTool {
                    name: "ward-native".to_string(),
                    version: Some(env!("CARGO_PKG_VERSION").to_string()),
                }],
                // Lockfiles/manifests describe dependencies before the build, an archive is its result.
                lifecycle: Some(
                    if is_archive || is_executable {
                        "post-build"
                    } else {
                        "pre-build"
                    }
                    .to_string(),
                ),
                image: None,
            },
            occurrences: occurrences.finish(&components),
            components,
            root_dependencies,
            root_completeness: Some(root_completeness),
            dependency_completeness,
            sources,
            unread_inputs,
            unread_rpm_databases,
            scanned_by_ward: true,
            warnings,
            ..SbomDocument::default()
        };
        Ok((document, recognized))
    }

    fn walk_dir(
        &self,
        root: &Path,
        dir: &Path,
        excluded_dirs: &HashSet<PathBuf>,
        found: &mut Collected,
    ) {
        let mut unread = |path: &Path, error: std::io::Error| {
            found.unread.push(UnreadInput::new(
                &input_label(root, path),
                &error.to_string(),
            ));
        };
        let entries = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) => return unread(dir, e),
        };
        let mut listed = Vec::new();
        for entry in entries {
            match entry.and_then(|e| Ok((e.path(), e.file_type()?))) {
                Ok(item) => listed.push(item),
                Err(e) => unread(dir, e),
            }
        }
        for (path, ft) in listed {
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                if excluded_dirs.contains(&path) {
                    continue;
                }
                let skip = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|name| IGNORED_DIRS.contains(&name))
                    .unwrap_or(false);
                if !skip {
                    self.walk_dir(root, &path, excluded_dirs, found);
                }
            } else if ft.is_file() {
                let start = found.components.len();
                self.scan_file(root, &path, found);
                let included = python::follow_requirement_includes(
                    &found.base,
                    &path,
                    start,
                    &mut found.components,
                    &mut found.included,
                );
                if let Ok(relative) = path.strip_prefix(root) {
                    record_sources(
                        &mut found.sources,
                        &found.components[start..],
                        &relative.to_string_lossy(),
                    );
                    if !msbuild::is_project_file(&path) {
                        let label = input_label(root, &path);
                        found.record_occurrences(start, &label, root, &included);
                    }
                }
            }
        }
    }

    /// Add the packages a project file asks for, unless a lockfile next to it says more.
    fn scan_dotnet_project(&self, root: &Path, path: &Path, found: &mut Collected) {
        if msbuild::has_lockfile(path) {
            return;
        }
        let label = input_label(root, path);
        let project = found.msbuild.read(&found.base, path);
        let mut parsed = project.parsed;
        let shared = found.msbuild.take_problems();
        found.recognized += usize::from(
            !parsed.components.is_empty() || project.problem.is_some() || !shared.is_empty(),
        );
        if let Some(reason) = project.problem {
            found.unread.push(UnreadInput::new(&label, &reason));
        }
        let base = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        for (file, reason) in shared {
            let label = shared_label(project_dir(&base), &file);
            found.unread.push(UnreadInput::new(&label, &reason));
        }
        // Shared files can add the same packages to thousands of projects: keep each once.
        record_sources(&mut found.sources, &parsed.components, &label);
        found.occurrences.add(&parsed.components, &label);
        let known = &mut found.msbuild_refs;
        parsed.root_dependencies.retain(|id| !known.contains(id));
        parsed
            .components
            .retain(|comp| known.insert(component_ref(comp)));
        found.add_parsed(parsed, false);
    }

    fn scan_file(&self, root: &Path, path: &Path, found: &mut Collected) {
        if is_java_archive(&path.to_string_lossy()) {
            let label = input_label(root, path);
            // [`coverage::find_gaps`] names the ones left out, which depend on the same path.
            let place = input_label(&found.base, path);
            if path != root && is_left_out(&place) {
                return;
            }
            found.recognized += usize::from(path == root || !is_build_wrapper(&place));
            found.included.extend(fs::canonicalize(path));
            let archive = read_archive_file(path, &label, &found.archives);
            found.unread.extend(archive.unread);
            // An archive holds libraries, but does not say which of them it uses directly.
            let parsed = ParsedLockfile {
                components: archive.components,
                project: archive.identity,
                ..ParsedLockfile::default()
            };
            return found.add_parsed(parsed, path == root);
        }
        if msbuild::is_project_file(path) {
            return self.scan_dotnet_project(root, path, found);
        }
        if self.github_actions && is_actions_file(path) {
            return scan_actions(root, path, found);
        }
        if path != root && is_replaced_gradle_lock(root, path, &mut found.gradle_locks) {
            return;
        }
        let matching = matching_parsers(&self.parsers, path);
        if !matching.is_empty() {
            found.recognized += 1;
            let label = input_label(root, path);
            if RpmDatabaseParser.matches(path) {
                let (components, problem) = rpm::read_database_file(path);
                if let Some(reason) = problem.or_else(|| inputs::find_undecodable(&components)) {
                    found.unread.push(UnreadInput::new(&label, &reason));
                }
                let parsed = ParsedLockfile {
                    components,
                    ..ParsedLockfile::default()
                };
                return found.add_parsed(parsed, false);
            }
            let input = match inputs::read_input(path) {
                Ok(input) => input,
                Err(reason) => {
                    found.unread.push(UnreadInput::new(&label, &reason));
                    return;
                }
            };
            if input.problem.is_none() && is_file_of_another_tool(path, &input.text) {
                found.recognized -= 1;
                return;
            }
            let start_len = found.components.len();
            let in_project_dir = path == root || path.parent() == Some(root);
            let mut left_out = None;
            for parser in matching {
                if parser.ecosystem() == "maven" && path.ends_with("pom.xml") {
                    let parsed = parse_pom_file(&input.text, &found.base, path, &found.poms);
                    found.add_parsed(parsed, in_project_dir);
                    left_out = found.poms.problem().filter(|_| {
                        ["<parent>", "<module>"]
                            .iter()
                            .any(|t| input.text.contains(t))
                    });
                    continue;
                }
                if parser.ecosystem() == "nuget" && NugetConfigParser.matches(path) {
                    let components = NugetConfigParser::read(&input.text, is_nuget_folder(path));
                    let parsed = ParsedLockfile {
                        components,
                        ..ParsedLockfile::default()
                    };
                    found.add_parsed(parsed, in_project_dir);
                    continue;
                }
                let manifest = parser
                    .manifest()
                    .and_then(|name| inputs::read_text(&path.with_file_name(name)).ok());
                let parsed = parser.parse_graph(&input.text, manifest.as_deref());
                found.add_parsed(parsed, in_project_dir);
            }
            let parsed = &mut found.components[start_len..];
            util::label_stubs(parsed, &label);
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let left_out = left_out.or(found.edges.keep(name, parsed));
            let problem = input.problem.or(left_out);
            if let Some(reason) = problem.or_else(|| inputs::find_undecodable(parsed)) {
                found.unread.push(UnreadInput::new(&label, &reason));
            }
            // Enrich Go modules with the hashes of a sibling `go.sum` when present.
            if path.file_name().and_then(|n| n.to_str()) == Some("go.mod")
                && let Ok(sum_content) = inputs::read_text(&path.with_file_name("go.sum"))
            {
                let sum_map = go_mod::parse_go_sum(&sum_content);
                for comp in parsed {
                    if let Some(ver) = &comp.version
                        && let Some(hash) = sum_map.get(&(comp.name.clone(), ver.clone()))
                    {
                        comp.properties
                            .insert(go_mod::MODULE_HASH_PROP.to_string(), hash.clone());
                    }
                }
            }
            return;
        }

        // Fast check for compiled binaries (ELF / PE / Mach-O) without reading large non-binaries.
        let Ok(meta) = fs::metadata(path) else {
            return;
        };
        if meta.len() < 64 {
            return;
        }
        let Ok(mut file) = fs::File::open(path) else {
            return;
        };
        let mut head = [0u8; 4];
        if file.read_exact(&mut head).is_err() || !is_executable_magic(&head) {
            return;
        }
        found.recognized += 1;
        let inspected = match meta.len() <= MAX_BINARY_STREAM_BYTES {
            true => inspect_file(path, meta.len(), MAX_BINARY_INSPECT_BYTES, &found.audit)
                .map_err(|e| e.to_string()),
            false => Err(format!(
                "the executable is larger than {MAX_BINARY_STREAM_BYTES} bytes"
            )),
        };
        let (
            Inspected {
                components,
                problem,
            },
            error,
        ) = match inspected {
            Ok(inspected) => (inspected, None),
            Err(error) => (Inspected::default(), Some(error)),
        };
        if let Some(reason) = error.or_else(|| problem.map(ToString::to_string)) {
            let label = input_label(root, path);
            found.unread.push(UnreadInput::new(&label, &reason));
        }
        found.is_executable = path == root;
        let main = components
            .first()
            .filter(|c| c.component_type == MAIN_MODULE_TYPE);
        let parsed = ParsedLockfile {
            project: main.map(|main| (main.name.clone(), main.version.clone())),
            components,
            ..ParsedLockfile::default()
        };
        found.add_parsed(parsed, path == root);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_directory_that_cannot_be_listed_is_reported() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut found = Collected::default();
        // Permission bits do not stop a root user, a missing directory fails for everyone.
        NativeSbomScanner::with_default_parsers().walk_dir(
            dir.path(),
            &dir.path().join("gone"),
            &HashSet::new(),
            &mut found,
        );
        assert_eq!(found.unread.len(), 1);
        assert_eq!(found.unread[0].path, "gone");
    }

    #[test]
    fn an_executable_that_is_not_read_in_full_is_reported() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut binary = b"\x7fELF".to_vec();
        binary.extend(b"\x78\x9c0123456789ab".repeat(100));
        fs::write(dir.path().join("a"), &binary).expect("write");
        let scanner = NativeSbomScanner::with_default_parsers();
        let unread = |context: &ScanContext| {
            let scanned = scanner.scan_project(dir.path(), dir.path(), &HashSet::new(), context);
            scanned.expect("scan").0.unread_inputs
        };
        assert!(unread(&ScanContext::default()).is_empty());
        let context = ScanContext {
            audit: AuditBudget::new(99, 0),
            ..ScanContext::default()
        };
        let found = unread(&context);
        assert_eq!(found.len(), 1);
        assert!(found[0].reason.contains("scan limit"));

        // A sparse file, which takes no space.
        #[cfg(target_os = "linux")]
        {
            let file = fs::File::options().write(true).open(dir.path().join("a"));
            let large = file.and_then(|f| f.set_len(MAX_BINARY_STREAM_BYTES + 1));
            large.expect("resize");
            let found = unread(&ScanContext::default());
            assert!(found[0].reason.contains("larger than"), "{found:?}");
        }
    }

    #[test]
    fn implied_edges_of_all_files_count_against_one_budget() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sketch = "profiles:\n  a:\n    platforms:\n      - platform: p:q (1.0.0)\n    libraries:\n      - L (2.0.0)\n";
        let projects = ["one", "two", "three"].map(|name| dir.path().join(name));
        for project in &projects {
            fs::create_dir(project).expect("dir");
            fs::write(project.join("sketch.yaml"), sketch).expect("write");
        }
        let scanner = NativeSbomScanner::with_default_parsers();
        let edges = |document: &SbomDocument| -> usize {
            document
                .components
                .iter()
                .map(|c| c.dependencies.len())
                .sum()
        };
        let scan = |context: &ScanContext, project: &Path| {
            let scanned = scanner.scan_project(dir.path(), project, &HashSet::new(), context);
            scanned.expect("scan").0
        };
        let whole = scan(&ScanContext::default(), &projects[0]);
        assert_eq!(edges(&whole), 1);
        let target = whole.components.iter().find_map(|c| c.dependencies.first());
        let edge = target.expect("edge").len() + 2 * size_of::<String>();
        // Room for the edges of two files, which are in three projects.
        let context = ScanContext {
            edges: EdgeBudget::new(2 * edge),
            ..ScanContext::default()
        };
        let scanned = projects.each_ref().map(|project| scan(&context, project));
        assert_eq!(scanned.each_ref().map(edges), [1, 1, 0]);
        assert_eq!(scanned.each_ref().map(|d| d.unread_inputs.len()), [0, 0, 1]);
        assert_eq!(scanned[2].unread_inputs[0].path, "sketch.yaml");
        assert_eq!(scanned[2].components.len(), 2);
        // The files of one project share it as well.
        let context = ScanContext {
            edges: EdgeBudget::new(2 * edge),
            ..ScanContext::default()
        };
        assert_eq!(scan(&context, dir.path()).unread_inputs.len(), 1);
    }
}
