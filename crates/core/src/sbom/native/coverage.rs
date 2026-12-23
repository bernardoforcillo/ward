//! Dependencies in scope that a scan cannot check: manifests without a supported lockfile, and
//! lockfiles in formats Ward does not read. They are warnings, because projects without a lockfile
//! are legitimate, but a scan must say that it left them out.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::dotnet::{is_deps_json, is_packages_config};
use super::github_actions::{self, is_actions_file, passed_over_files};
use super::jar::{is_java_archive, is_left_out};
use super::java::{is_gradle_build_lock, is_in_gradle_lock_folder};
use super::javascript::strip_jsonc;
use super::python::is_script_lock;
use super::{IGNORED_DIRS, LockfileParser, ScanContext, inputs, matching_parsers, msbuild};
use crate::scope::Scope;

/// Files named in one warning before the rest is summarized as a count.
const MAX_LISTED: usize = 5;

/// Start of the warning about workflows whose actions are not listed.
const ACTIONS_LEFT_OUT: &str = "GitHub Actions not listed or checked";

/// Whether `warning` can mean that dependencies of the product are missing from the SBOM.
pub(crate) fn leaves_out_dependencies(warning: &str) -> bool {
    !warning.starts_with(ACTIONS_LEFT_OUT)
}

/// A manifest that declares dependencies without pinning the whole tree.
struct Manifest {
    /// File name, or an extension when it starts with `*`.
    name: &'static str,
    ecosystem: &'static str,
    /// Supported lockfiles the user can add. Empty when Ward reads none of this ecosystem.
    lockfiles: &'static str,
    declares: fn(&str) -> bool,
}

const NPM: &str = "package-lock.json, yarn.lock or pnpm-lock.yaml";
const PYPI: &str = "poetry.lock, uv.lock or a pinned requirements.txt";
const NUGET: &str = "packages.lock.json";
const GRADLE: &str = "gradle.lockfile";

const MANIFESTS: [Manifest; 34] = [
    manifest("package.json", "npm", NPM, package_json_declares),
    manifest("pyproject.toml", "pypi", PYPI, pyproject_declares),
    manifest("Pipfile", "pypi", PYPI, |t| {
        toml_section_has_keys(t, |s| s.ends_with("packages"))
    }),
    manifest("setup.py", "pypi", PYPI, |t| t.contains("install_requires")),
    manifest("setup.cfg", "pypi", PYPI, |t| {
        t.contains("install_requires")
    }),
    manifest("Cargo.toml", "cargo", "Cargo.lock", |t| {
        toml_section_has_keys(t, |s| s.contains("dependencies"))
    }),
    manifest("*.csproj", "nuget", NUGET, has_package_reference),
    manifest("*.fsproj", "nuget", NUGET, has_package_reference),
    manifest("*.vbproj", "nuget", NUGET, has_package_reference),
    manifest(
        "composer.json",
        "composer",
        "composer.lock",
        composer_declares,
    ),
    manifest("Gemfile", "gem", "Gemfile.lock", |t| {
        has_line_starting(t, "gem ")
    }),
    manifest("pubspec.yaml", "pub", "pubspec.lock", |t| {
        has_line_starting(t, "dependencies:")
    }),
    manifest("build.gradle", "maven", GRADLE, gradle_declares),
    manifest("build.gradle.kts", "maven", GRADLE, gradle_declares),
    manifest("Podfile", "cocoapods", "Podfile.lock", |t| {
        has_line_starting(t, "pod ")
    }),
    manifest("mix.exs", "hex", "mix.lock", |t| t.contains("{:")),
    manifest("conanfile.txt", "conan", "conan.lock", |t| {
        t.contains("[requires]")
    }),
    manifest("Package.swift", "swift", "Package.resolved", |t| {
        t.contains(".package(")
    }),
    manifest("requirements.in", "pypi", PYPI, |t| {
        let mut lines = t.lines().map(str::trim);
        lines.any(|l| l.starts_with(|c: char| c.is_ascii_alphanumeric()))
    }),
    manifest("deno.json", "npm", "deno.lock", deno_declares),
    manifest("deno.jsonc", "npm", "deno.lock", deno_declares),
    manifest("gems.rb", "gem", "gems.locked", |t| {
        has_line_starting(t, "gem ")
    }),
    manifest("conanfile.py", "conan", "conan.lock", |t| {
        t.contains("requires")
    }),
    manifest("rebar.config", "hex", "rebar.lock", |t| {
        t.replace(char::is_whitespace, "").contains("{deps,[{")
    }),
    manifest("shard.yml", "shards", "shard.lock", |t| {
        has_line_starting(t, "dependencies:")
    }),
    manifest("cpanfile", "cpan", "cpanfile.snapshot", |t| {
        let mut lines = t.lines().map(str::trim_start);
        lines.any(|l| l.starts_with("requires") && !l.contains("'perl'") && !l.contains("\"perl\""))
    }),
    manifest("Project.toml", "julia", "Manifest.toml", |t| {
        toml_section_has_keys(t, |s| s == "deps")
    }),
    manifest("*.cabal", "hackage", "cabal.project.freeze", |t| {
        t.to_ascii_lowercase().contains("build-depends:")
    }),
    manifest("build.sbt", "sbt", "", |t| {
        t.contains("libraryDependencies")
    }),
    manifest("ivy.xml", "ivy", "", |t| t.contains("<dependency ")),
    manifest("environment.yml", "conda", "", is_conda_environment),
    manifest("environment.yaml", "conda", "", is_conda_environment),
    manifest("Cartfile", "carthage", "", |t| {
        ["github ", "git ", "binary "]
            .iter()
            .any(|kind| has_line_starting(t, kind))
    }),
    manifest("MODULE.bazel", "bazel", "", |t| {
        has_line_starting(t, "bazel_dep(")
    }),
];

/// Lockfiles Ward knows but does not read. A registered parser that claims the file wins.
pub(crate) const UNSUPPORTED_LOCKFILES: [(&str, &str); 6] = [
    ("bun.lockb", "npm"),
    ("pixi.lock", "pypi"),
    ("conda-lock.yml", "pypi"),
    ("stack.yaml.lock", "hackage"),
    ("Cartfile.resolved", "carthage"),
    ("paket.lock", "nuget"),
];

const fn manifest(
    name: &'static str,
    ecosystem: &'static str,
    lockfiles: &'static str,
    declares: fn(&str) -> bool,
) -> Manifest {
    Manifest {
        name,
        ecosystem,
        lockfiles,
        declares,
    }
}

fn has_package_reference(text: &str) -> bool {
    text.contains("<PackageReference")
}

fn has_line_starting(text: &str, prefix: &str) -> bool {
    text.lines().any(|l| l.trim_start().starts_with(prefix))
}

fn gradle_declares(text: &str) -> bool {
    // Also `testImplementation` and the like.
    let kinds = [
        "implementation",
        "api",
        "compile",
        "compileonly",
        "runtimeonly",
        "annotationprocessor",
        "kapt",
        "ksp",
    ];
    text.lines().map(str::trim_start).any(|line| {
        let end = line.find(|c: char| !c.is_ascii_alphanumeric());
        let (config, rest) = line.split_at(end.unwrap_or(line.len()));
        let config = config.to_ascii_lowercase();
        rest.starts_with([' ', '(']) && kinds.iter().any(|kind| config.ends_with(kind))
    })
}

/// Whether the import map names packages of a registry.
fn deno_declares(text: &str) -> bool {
    ["\"npm:", "\"jsr:"].iter().any(|kind| text.contains(kind))
}

/// `environment.yml` is also a name for other files; an environment of Conda has its list at the start
/// of a line.
fn is_conda_environment(text: &str) -> bool {
    text.lines().any(|l| l.trim_end() == "dependencies:")
}

/// A manifest that is not valid JSON may declare anything, so it counts as declaring.
fn package_json_declares(text: &str) -> bool {
    serde_json::from_str::<Value>(text).map_or(true, |root| {
        ["dependencies", "devDependencies", "optionalDependencies"]
            .iter()
            .filter_map(|key| root.get(key).and_then(Value::as_object))
            .any(|deps| !deps.is_empty())
    })
}

fn composer_declares(text: &str) -> bool {
    serde_json::from_str::<Value>(text).map_or(true, |root| {
        ["require", "require-dev"]
            .iter()
            .filter_map(|key| root.get(key).and_then(Value::as_object))
            .flat_map(|deps| deps.keys())
            // Platform requirements (`php`, `ext-json`) have no vendor and are not packages.
            .any(|name| name.contains('/'))
    })
}

fn pyproject_declares(text: &str) -> bool {
    toml_section_has_keys(text, |s| {
        s == "project.optional-dependencies"
            || s == "dependency-groups"
            // `[tool.poetry.dependencies]`, or a table per dependency below it.
            || (s.starts_with("tool.")
                && (s.ends_with("dependencies")
                    || s.contains("dependencies.") && !s.ends_with("dependencies.python")))
    }) || toml_entries(text)
        .any(|(section, key, value)| section == "project" && key == "dependencies" && value != "[]")
}

fn toml_section_has_keys(text: &str, wanted: impl Fn(&str) -> bool) -> bool {
    toml_entries(text).any(|(section, key, _)| wanted(section) && key != "python")
}

/// `(section, key, value)` of every single-line TOML assignment.
fn toml_entries(text: &str) -> impl Iterator<Item = (&str, &str, &str)> {
    let mut section = "";
    text.lines().filter_map(move |raw| {
        let line = raw.trim();
        if line.starts_with('[') && line.ends_with(']') {
            section = line.trim_matches(['[', ']']);
            return None;
        }
        let (key, value) = line.split_once('=')?;
        (!line.starts_with('#')).then(|| (section, key.trim(), value.trim()))
    })
}

/// `dev-requirements.txt`, `requirements/base.txt`: requirement files under other names.
fn is_requirements_variant(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let folder = path
        .parent()
        .and_then(Path::file_name)
        .and_then(|n| n.to_str());
    name.ends_with(".txt") && (name.contains("requirements") || folder == Some("requirements"))
}

/// Why the file at `path` cannot be scanned on its own, when Ward knows what it is.
pub(crate) fn describe_unsupported(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    if is_actions_file(path) {
        return Some("add --github-actions to list the GitHub Actions it uses".to_string());
    }
    if UNSUPPORTED_LOCKFILES
        .iter()
        .any(|(known, _)| *known == name)
        || is_requirements_variant(path)
    {
        return Some("this lockfile format is not supported yet".to_string());
    }
    find_manifest(name).map(|m| {
        if m.lockfiles.is_empty() {
            return "it is a manifest of an ecosystem Ward does not read".to_string();
        }
        format!(
            "it is a manifest without resolved versions; scan {} instead",
            m.lockfiles
        )
    })
}

fn find_manifest(name: &str) -> Option<&'static Manifest> {
    MANIFESTS.iter().find(|m| match m.name.strip_prefix('*') {
        Some(extension) => name.ends_with(extension),
        None => m.name == name,
    })
}

/// What a scan of some directories left out.
#[derive(Default)]
pub(crate) struct Gaps {
    /// Manifests without lockfile and unsupported lockfiles, one message per kind.
    pub warnings: Vec<String>,
    /// Directories that could not be listed.
    pub unreadable_dirs: Vec<(PathBuf, String)>,
}

#[derive(Default)]
struct Walk {
    /// Ecosystems locked by a file directly inside each directory.
    locked: HashMap<PathBuf, BTreeSet<&'static str>>,
    manifests: Vec<(PathBuf, &'static Manifest)>,
    unsupported: BTreeSet<PathBuf>,
    archives: BTreeSet<PathBuf>,
    unreadable: Vec<(PathBuf, String)>,
    seen: HashSet<PathBuf>,
    /// Workflows and composite actions, unless a scan lists what they use.
    workflows: Vec<PathBuf>,
    /// Folders of Rush projects with the directory that holds their lockfile.
    rush_projects: HashMap<PathBuf, PathBuf>,
}

impl Walk {
    fn visit(
        &mut self,
        dir: &Path,
        excluded: &HashSet<PathBuf>,
        parsers: &[Box<dyn LockfileParser>],
    ) {
        if excluded.contains(dir) || !self.seen.insert(dir.to_path_buf()) {
            return;
        }
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) => {
                self.unreadable.push((dir.to_path_buf(), e.to_string()));
                return;
            }
        };
        let mut locked = BTreeSet::new();
        let mut unsupported = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(ft) = entry.file_type() else { continue };
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if ft.is_dir() {
                if !IGNORED_DIRS.contains(&name.as_ref()) {
                    self.visit(&path, excluded, parsers);
                }
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            if name == "rush.json" {
                self.rush_projects.extend(rush_projects(dir, &path));
            }
            if is_actions_file(&path) {
                self.workflows.push(path);
                continue;
            }
            if is_java_archive(&name) {
                self.archives.insert(path);
                continue;
            }
            let mut supported = false;
            for parser in matching_parsers(parsers, &path) {
                supported = true;
                // A built application does not show all its project asks for, and may be outdated.
                // `packages.config` says nothing about the packages a project file refers to, nor do
                // the lockfiles of a script or of a build script about the project next to them.
                if is_deps_json(&name)
                    || is_packages_config(&name)
                    || is_script_lock(&name)
                    || is_gradle_build_lock(&path)
                {
                    continue;
                }
                if is_in_gradle_lock_folder(&path) {
                    let project = dir.ancestors().nth(2).unwrap_or(dir);
                    let locked = self.locked.entry(project.to_path_buf()).or_default();
                    locked.insert(parser.ecosystem());
                } else {
                    locked.insert(parser.ecosystem());
                }
            }
            if supported {
                continue;
            }
            if let Some((_, ecosystem)) = UNSUPPORTED_LOCKFILES.iter().find(|(n, _)| *n == name) {
                unsupported.push((path, *ecosystem));
            } else if is_requirements_variant(&path) {
                // Pins of its own, whatever else locks this directory.
                self.unsupported.insert(path);
            } else if let Some(manifest) = find_manifest(&name) {
                self.manifests.push((path, manifest));
            }
        }
        for (path, ecosystem) in unsupported {
            // Next to a supported lockfile it is only a second copy of the same tree.
            if !locked.contains(ecosystem) {
                self.unsupported.insert(path);
            }
        }
        // An unsupported lockfile already has its own warning; its manifests need no second one.
        for path in &self.unsupported {
            if path.parent() == Some(dir) {
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                let known = UNSUPPORTED_LOCKFILES.iter().find(|(n, _)| *n == name);
                locked.insert(known.map_or("pypi", |(_, ecosystem)| ecosystem));
            }
        }
        if !locked.is_empty() {
            let known = self.locked.entry(dir.to_path_buf()).or_default();
            known.extend(locked);
        }
    }

    /// Whether a lockfile in scope covers this manifest: next to it, or in the root of the
    /// workspace it is a member of.
    fn is_covered(&self, path: &Path, manifest: &Manifest, text: &str) -> bool {
        let Some(dir) = path.parent() else {
            return false;
        };
        let is_locked = |at: &Path| {
            self.locked
                .get(at)
                .is_some_and(|locked| locked.contains(manifest.ecosystem))
        };
        let in_rush = manifest.ecosystem == "npm"
            && self.rush_projects.get(dir).is_some_and(|at| is_locked(at));
        in_rush
            || dir.ancestors().any(|ancestor| {
                is_locked(ancestor)
                    && (ancestor == dir || is_member(ancestor, path, dir, manifest, text))
            })
    }
}

/// Projects registered in the `rush.json` of `root`. Rush keeps one lockfile for all of them, or
/// one per subspace, below `common/config`.
fn rush_projects(root: &Path, file: &Path) -> Vec<(PathBuf, PathBuf)> {
    let config = root.join("common").join("config");
    let subspaces = config.join("subspaces");
    let parsed = inputs::read_text(file)
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&strip_jsonc(&text)).ok());
    let projects = parsed.as_ref().and_then(|v| v.get("projects")?.as_array());
    projects
        .into_iter()
        .flatten()
        .filter_map(|project| {
            let folder = project.get("projectFolder")?.as_str()?;
            let subspace = project.get("subspaceName").and_then(Value::as_str);
            let lock_dir = if subspaces.is_dir() {
                subspaces.join(subspace.unwrap_or("default"))
            } else {
                config.join("rush")
            };
            Some((root.join(folder), lock_dir))
        })
        .collect()
}

/// Whether `mix.exs` in `dir` shares the lockfile in `root`, as the apps of an umbrella do with
/// `lockfile: "../../mix.lock"`.
fn is_umbrella_app(root: &Path, dir: &Path, manifest_text: &str) -> bool {
    manifest_text
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            line.split_once("lockfile:")?
                .1
                .trim_start()
                .split('"')
                .nth(1)
        })
        .filter_map(|lockfile| lockfile.strip_suffix("mix.lock"))
        .any(|up| {
            up.replace("../", "").is_empty() && dir.ancestors().nth(up.len() / 3) == Some(root)
        })
}

/// Whether one of `patterns`, which are relative to `root` and can have wildcards, stands for `path`.
/// One that starts with `!` takes back what those before it say.
fn matches_any(patterns: &[String], root: &Path, path: &Path) -> bool {
    let Ok(rel) = path.strip_prefix(root) else {
        return false;
    };
    let exclude = patterns
        .iter()
        .map(|p| {
            let (negated, p) = match p.strip_prefix('!') {
                Some(p) => ("!", p),
                None => ("", p.as_str()),
            };
            let p = p.trim_start_matches("./").trim_start_matches('/');
            format!("{negated}/{p}")
        })
        .collect();
    let scope = Scope {
        exclude,
        ..Scope::default()
    };
    scope.is_excluded(&rel.to_string_lossy().replace('\\', "/"))
}

/// Members of the Deno workspace in `root`, which keeps one `deno.lock` for all.
fn deno_members(root: &Path) -> Vec<String> {
    if !root.join("deno.lock").is_file() {
        return Vec::new();
    }
    let config = ["deno.json", "deno.jsonc"]
        .iter()
        .find_map(|name| inputs::read_text(&root.join(name)).ok())
        .and_then(|text| serde_json::from_str::<Value>(&strip_jsonc(&text)).ok());
    let workspace = config.as_ref().and_then(|config| config.get("workspace"));
    let members = workspace.and_then(|w| w.as_array().or_else(|| w.get("members")?.as_array()));
    let members = members.into_iter().flatten().filter_map(Value::as_str);
    members.map(ToString::to_string).collect()
}

/// The entries of `packages` and `optional-packages` in the text of a `cabal.project`: folders and
/// `.cabal` files.
fn cabal_packages(project: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut is_list = false;
    for line in project.lines() {
        if line.trim().is_empty() || line.trim_start().starts_with("--") {
            continue;
        }
        let mut entries = line;
        if !line.starts_with([' ', '\t']) {
            let (field, value) = line.split_once(':').unwrap_or((line, ""));
            let field = field.trim().to_ascii_lowercase();
            is_list = matches!(field.as_str(), "packages" | "optional-packages");
            entries = value;
        }
        if is_list {
            let entries = entries.split(|c: char| c == ',' || c.is_whitespace());
            found.extend(entries.filter(|e| !e.is_empty()).map(ToString::to_string));
        }
    }
    found
}

/// Where the project in `root` has its applications, which share its `rebar.lock`.
fn rebar_app_dirs(root: &Path) -> Vec<String> {
    let config = inputs::read_text(&root.join("rebar.config")).unwrap_or_default();
    let lines = config.lines().map(|l| l.split('%').next().unwrap_or(l));
    let config: String = lines.collect::<Vec<_>>().join("\n");
    let own = config.split_once("project_app_dirs").and_then(|(_, rest)| {
        let list = rest.split_once('[')?.1.split_once(']')?.0;
        let entries = list.split('"').skip(1).step_by(2);
        Some(entries.map(ToString::to_string).collect())
    });
    own.unwrap_or_else(|| ["apps/*", "lib/*"].map(ToString::to_string).to_vec())
}

/// Whether the project in `dir`, with the manifest at `path`, shares the lockfile of the workspace
/// rooted at `root`.
fn is_member(
    root: &Path,
    path: &Path,
    dir: &Path,
    manifest: &Manifest,
    manifest_text: &str,
) -> bool {
    match manifest.ecosystem {
        "npm" => {
            let mut patterns = crate::workspace::discover::npm_workspace_patterns(root);
            patterns.extend(deno_members(root));
            matches_any(&patterns, root, dir)
        }
        "hackage" => {
            let project = inputs::read_text(&root.join("cabal.project")).unwrap_or_default();
            // Packages that depend on conditions, imported files or patterns with braces.
            let is_undecided = project.lines().any(|line| {
                let line = line.trim_start().to_ascii_lowercase();
                !line.starts_with("--")
                    && (line.starts_with("import:")
                        || line.starts_with("if ")
                        || line.contains('{'))
            });
            if is_undecided {
                return true;
            }
            let (files, folders): (Vec<_>, Vec<_>) = cabal_packages(&project)
                .into_iter()
                .partition(|package| package.ends_with(".cabal"));
            matches_any(&files, root, path) || matches_any(&folders, root, dir)
        }
        "hex" if manifest.name == "rebar.config" => {
            root.join("rebar.lock").is_file() && matches_any(&rebar_app_dirs(root), root, dir)
        }
        // Cargo resolves path dependencies below a root into its Cargo.lock unless they are a
        // workspace of their own.
        "cargo" => !manifest_text.lines().any(|l| l.trim() == "[workspace]"),
        "pypi" => inputs::read_text(&root.join("pyproject.toml"))
            .is_ok_and(|t| t.contains("[tool.uv.workspace]")),
        "pub" => has_line_starting(manifest_text, "resolution: workspace"),
        "hex" => is_umbrella_app(root, dir, manifest_text),
        _ => false,
    }
}

/// The first few of `files`, or other names, and how many more there are.
pub(crate) fn list_files(files: &[String]) -> String {
    let shown = files[..files.len().min(MAX_LISTED)].join(", ");
    match files.len().saturating_sub(MAX_LISTED) {
        0 => shown,
        more => format!("{shown} and {more} more"),
    }
}

/// Warnings for project files whose direct packages are all a scan can read. The flag of a file
/// says that something it imports was not read.
pub(crate) fn direct_only_warnings(files: &[(String, bool)]) -> Vec<String> {
    let names = |all: bool| -> Vec<String> {
        let named = files
            .iter()
            .filter(|(_, unread_import)| all || *unread_import);
        named.map(|(file, _)| file.clone()).collect()
    };
    let mut warnings = Vec::new();
    if !files.is_empty() {
        warnings.push(format!(
            "Only direct packages checked, as declared in the project file; the packages they \
             depend on are unknown: {}. Add {NUGET} (set RestorePackagesWithLockFile to true).",
            list_files(&names(true))
        ));
    }
    let incomplete = names(false);
    if !incomplete.is_empty() {
        warnings.push(format!(
            "Direct packages may be missing, because an imported MSBuild file was not found or its \
             path is not certain: {}.",
            list_files(&incomplete)
        ));
    }
    warnings
}

/// Look for dependencies nobody reads in `dirs` and below. Paths in messages are relative to
/// `base`; `excluded` directories are out of scope and stay silent. `context` is that of the
/// scans of these directories, whose files are not read again.
pub(crate) fn find_gaps(
    base: &Path,
    dirs: &[&Path],
    excluded: &HashSet<PathBuf>,
    context: &ScanContext,
    parsers: &[Box<dyn LockfileParser>],
    lists_actions: bool,
) -> Gaps {
    let mut walk = Walk::default();
    for dir in dirs {
        walk.visit(dir, excluded, parsers);
    }
    let included = context.included();
    let is_included =
        |path: &Path| fs::canonicalize(path).is_ok_and(|path| included.contains(&path));
    if !included.is_empty() {
        walk.unsupported.retain(|path| !is_included(path));
    }

    let label = |path: &Path| super::input_label(base, path);
    let left_out: Vec<String> = walk
        .archives
        .iter()
        .filter(|path| is_left_out(&label(path)) && !is_included(path))
        .map(|path| label(path))
        .collect();
    let mut unlocked: BTreeMap<&str, (&Manifest, Vec<String>)> = BTreeMap::new();
    let mut direct_only = Vec::new();
    for (path, manifest) in &walk.manifests {
        if msbuild::is_project_file(path) {
            // Shared files can add packages the project itself does not name.
            if walk.is_covered(path, manifest, "") {
                continue;
            }
            if let Some(unread_import) = context.msbuild.direct_only(base, path) {
                direct_only.push((label(path), unread_import));
            }
            continue;
        }
        // An unreadable manifest may declare anything.
        let text = inputs::read_text(path);
        let declares = text.as_deref().map_or(true, manifest.declares);
        if declares && !walk.is_covered(path, manifest, text.as_deref().unwrap_or("")) {
            unlocked
                .entry(manifest.name)
                .or_insert((manifest, Vec::new()))
                .1
                .push(label(path));
        }
    }

    let mut warnings = Vec::new();
    if !left_out.is_empty() {
        warnings.push(format!(
            "Java archives in build caches and test data not read: {}. Scan them on their own to check them.",
            list_files(&left_out)
        ));
    }
    if !walk.unsupported.is_empty() {
        let files: Vec<String> = walk.unsupported.iter().map(|p| label(p)).collect();
        warnings.push(format!(
            "Dependencies not checked, lockfile format not supported: {}.",
            list_files(&files)
        ));
    }
    direct_only.sort();
    warnings.extend(direct_only_warnings(&direct_only));
    for (manifest, mut files) in unlocked.into_values() {
        files.sort();
        let files = list_files(&files);
        warnings.push(match manifest.lockfiles {
            "" => format!("Dependencies not checked, Ward does not read this format: {files}."),
            lockfiles => format!(
                "Dependencies not checked, no supported lockfile for: {files}. Add {lockfiles}."
            ),
        });
    }
    let (with_actions, missing) = action_files(base, walk.workflows, excluded);
    if !lists_actions && !with_actions.is_empty() {
        let files: Vec<String> = with_actions.iter().map(|path| label(path)).collect();
        warnings.push(format!(
            "{ACTIONS_LEFT_OUT}, which build the product and are not part of it: {}. \
             Scan with --github-actions to list them.",
            list_files(&files)
        ));
    }
    if lists_actions && !missing.is_empty() {
        let missing: Vec<String> = missing.into_iter().collect();
        warnings.push(format!(
            "{ACTIONS_LEFT_OUT}, because these local actions are not in the scanned directory: {}.",
            list_files(&missing)
        ));
    }
    Gaps {
        warnings,
        unreadable_dirs: walk.unreadable,
    }
}

/// Which of `workflows`, and of the local actions they use that a walk through `base` passes over, use
/// other actions, and the references to local actions that are not there.
fn action_files(
    base: &Path,
    workflows: Vec<PathBuf>,
    excluded: &HashSet<PathBuf>,
) -> (BTreeSet<PathBuf>, BTreeSet<String>) {
    let mut known: HashSet<PathBuf> = workflows.iter().cloned().collect();
    let mut open = workflows;
    let (mut with_actions, mut all_missing) = (BTreeSet::new(), BTreeSet::new());
    while let Some(path) = open.pop() {
        // The scan itself reports a file that cannot be read.
        let Ok(text) = inputs::read_text(&path) else {
            continue;
        };
        let uses = github_actions::read(&text);
        let (files, missing) = passed_over_files(base, &path, &uses.local, excluded);
        all_missing.extend(missing);
        open.extend(files.into_iter().filter(|file| known.insert(file.clone())));
        if !uses.components.is_empty() || uses.problem.is_some() {
            with_actions.insert(path);
        }
    }
    (with_actions, all_missing)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sbom::native::NativeSbomScanner;

    fn gaps(files: &[(&str, &str)], excluded: &[&str]) -> Vec<String> {
        let dir = tempfile::tempdir().expect("tempdir");
        for (path, content) in files {
            let path = dir.path().join(path);
            fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            fs::write(path, content).expect("write");
        }
        let excluded = excluded.iter().map(|e| dir.path().join(e)).collect();
        let scanner = NativeSbomScanner::with_default_parsers();
        let mut warnings = scanner
            .scan_path_excluding(dir.path(), &excluded)
            .expect("scan")
            .warnings;
        warnings.retain(|w| w.starts_with("Dependencies not checked"));
        warnings
    }

    const DEPS: &str = r#"{"dependencies":{"lodash":"^4"}}"#;

    #[test]
    fn manifests_without_a_lockfile_are_named_and_scope_is_respected() {
        let found = gaps(
            &[
                ("a/package.json", DEPS),
                ("b/package.json", r#"{"type":"module"}"#),
                ("c/package.json", DEPS),
                ("c/yarn.lock", ""),
                ("skip/package.json", DEPS),
                ("node_modules/x/package.json", DEPS),
                (
                    "poetry/pyproject.toml",
                    "[tool.poetry.dependencies.requests]\nversion = \"^2\"\n",
                ),
                (
                    "py/pyproject.toml",
                    "[project]\nname = \"x\"\ndependencies = [\n  \"django\",\n]\n",
                ),
                ("empty/pyproject.toml", "[project]\ndependencies = []\n"),
            ],
            &["skip"],
        );
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found.iter().any(|w| w.contains("for: a/package.json. Add")));
        assert!(found.iter().any(|w| w.contains("py/pyproject.toml")));
        assert!(found.iter().any(|w| w.contains("poetry/pyproject.toml")));
    }

    #[test]
    fn workspace_members_share_the_root_lockfile_and_strangers_do_not() {
        let found = gaps(
            &[
                (
                    "package.json",
                    r#"{"workspaces":["packages/**","!packages/old"]}"#,
                ),
                ("package-lock.json", "{}"),
                ("packages/ui/core/package.json", DEPS),
                ("packages/old/package.json", DEPS),
                ("example/package.json", DEPS),
                ("rust/Cargo.lock", ""),
                ("rust/member/Cargo.toml", "[dependencies]\nserde = \"1\"\n"),
                (
                    "rust/fuzz/Cargo.toml",
                    "[dependencies]\nserde = \"1\"\n[workspace]\n",
                ),
            ],
            &[],
        );
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found[0].contains("for: rust/fuzz/Cargo.toml."));
        assert!(found[1].contains("for: example/package.json, packages/old/package.json."));
    }

    #[test]
    fn unsupported_lockfiles_are_named_once() {
        let found = gaps(
            &[
                ("web/package.json", DEPS),
                ("web/bun.lockb", ""),
                ("both/bun.lockb", ""),
                ("both/package-lock.json", "{}"),
            ],
            &[],
        );
        assert_eq!(
            found,
            ["Dependencies not checked, lockfile format not supported: web/bun.lockb."]
        );
    }

    #[test]
    fn project_files_without_a_lockfile_say_that_only_direct_packages_are_known() {
        let project = r#"<Project><ItemGroup><PackageReference Include="X" Version="1.0.0"/></ItemGroup></Project>"#;
        let dir = tempfile::tempdir().expect("tempdir");
        for (path, content) in [
            ("locked/App.csproj", project),
            ("locked/packages.lock.json", r#"{"dependencies":{}}"#),
            ("empty/Empty.csproj", "<Project></Project>"),
            ("net/App.csproj", project),
        ] {
            let path = dir.path().join(path);
            fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            fs::write(path, content).expect("write");
        }
        let scanner = NativeSbomScanner::with_default_parsers();
        for (target, named) in [
            ("", ": net/App.csproj."),
            ("net/App.csproj", ": App.csproj."),
        ] {
            let document = scanner.scan_path(&dir.path().join(target)).expect("scan");
            assert_eq!(document.components.len(), 1, "{target}");
            assert_eq!(document.warnings.len(), 1, "{:?}", document.warnings);
            assert!(document.warnings[0].starts_with("Only direct packages checked"));
            assert!(
                document.warnings[0].contains(named),
                "{:?}",
                document.warnings
            );
            assert_eq!(
                document.root_completeness,
                Some(crate::models::Completeness::Incomplete)
            );
        }
        let importing =
            project.replace("<ItemGroup>", "<Import Project=\"gone.props\"/><ItemGroup>");
        fs::write(dir.path().join("net/App.csproj"), importing).expect("write");
        for target in ["", "net/App.csproj"] {
            let document = scanner.scan_path(&dir.path().join(target)).expect("scan");
            assert_eq!(document.warnings.len(), 2, "{:?}", document.warnings);
            assert!(document.warnings[1].starts_with("Direct packages may be missing"));
        }
        // Neither file says anything about packages that could be checked.
        assert!(
            scanner
                .scan_path(&dir.path().join("empty/Empty.csproj"))
                .is_err()
        );
        assert!(
            scanner
                .scan_path(&dir.path().join("locked/App.csproj"))
                .is_err()
        );
    }

    #[test]
    fn packages_config_is_read_and_does_not_stand_for_a_project_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let list = r#"<packages><package id="Newtonsoft.Json" version="13.0.1" targetFramework="net48" /></packages>"#;
        fs::write(dir.path().join("packages.config"), list).expect("write");
        let scan = || {
            let scanner = NativeSbomScanner::with_default_parsers();
            scanner.scan_path(dir.path()).expect("scan")
        };
        let document = scan();
        let purl = document.components[0].purl.as_deref();
        assert_eq!(purl, Some("pkg:nuget/Newtonsoft.Json@13.0.1"));
        assert!(document.warnings.is_empty(), "{:?}", document.warnings);
        let project = r#"<Project><ItemGroup><PackageReference Include="X" Version="1.0.0"/></ItemGroup></Project>"#;
        fs::write(dir.path().join("App.csproj"), project).expect("write");
        let document = scan();
        assert_eq!(document.components.len(), 2);
        assert!(document.warnings[0].starts_with("Only direct packages checked"));
    }

    #[test]
    fn a_built_application_does_not_stand_for_its_project_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let project = r#"<Project><ItemGroup><PackageReference Include="X" Version="1.0.0"/><PackageReference Include="Build.Only" Version="2.0.0"/></ItemGroup></Project>"#;
        let deps = r#"{"targets":{"net8.0":{"App/1.0.0":{"dependencies":{"X":"1.0.0"}},
            "X/1.0.0":{"dependencies":{"Y":"3.0.0"}},"Y/3.0.0":{}}},
            "libraries":{"App/1.0.0":{"type":"project"},"X/1.0.0":{"type":"package"},
            "Y/3.0.0":{"type":"package"}}}"#;
        for (path, content) in [
            ("App.csproj", project),
            ("App.deps.json", deps),
            ("paket.lock", ""),
        ] {
            fs::write(dir.path().join(path), content).expect("write");
        }
        let document = NativeSbomScanner::with_default_parsers()
            .scan_path(dir.path())
            .expect("scan");
        let mut purls: Vec<&str> = document
            .components
            .iter()
            .filter_map(|c| c.purl.as_deref())
            .collect();
        purls.sort_unstable();
        assert_eq!(
            purls,
            [
                "pkg:nuget/Build.Only@2.0.0",
                "pkg:nuget/X@1.0.0",
                "pkg:nuget/Y@3.0.0"
            ]
        );
        let x = document.components.iter().find(|c| c.name == "X");
        assert_eq!(x.expect("X").dependencies, ["pkg:nuget/Y@3.0.0"]);
        assert_eq!(
            document.root_completeness,
            Some(crate::models::Completeness::Incomplete)
        );
        // An unsupported lockfile speaks for the project file next to it, a build result does not.
        let warned = |document: &crate::models::SbomDocument, start: &str| {
            document.warnings.len() == 1 && document.warnings[0].starts_with(start)
        };
        let unsupported = "Dependencies not checked, lockfile format not supported: paket.lock";
        assert!(warned(&document, unsupported), "{:?}", document.warnings);
        fs::remove_file(dir.path().join("paket.lock")).expect("remove");
        let document = NativeSbomScanner::with_default_parsers()
            .scan_path(dir.path())
            .expect("scan");
        let direct = "Only direct packages checked";
        assert!(warned(&document, direct), "{:?}", document.warnings);
    }

    #[test]
    fn requirements_read_through_an_include_are_not_reported() {
        let found = gaps(
            &[
                (
                    "requirements.txt",
                    "-r requirements/base.txt\nflask==3.0.0\n",
                ),
                ("requirements/base.txt", "-r nested.txt\ndjango==3.2.0\n"),
                ("requirements/nested.txt", "six==1.16.0\n"),
                ("requirements/dev.txt", "pytest==8.0.0\n"),
            ],
            &[],
        );
        assert_eq!(
            found,
            ["Dependencies not checked, lockfile format not supported: requirements/dev.txt."]
        );
    }

    #[test]
    fn rush_projects_share_the_lockfile_in_common_config() {
        let rush = r#"{ // comment
            "projects": [
                {"packageName": "a", "projectFolder": "apps/a"},
                {"packageName": "b", "projectFolder": "apps/b", "subspaceName": "other"},
            ]
        }"#;
        let gaps_with = |lockfile| {
            gaps(
                &[
                    ("rush.json", rush),
                    (lockfile, ""),
                    ("apps/a/package.json", DEPS),
                    ("apps/b/package.json", DEPS),
                    ("apps/unregistered/package.json", DEPS),
                ],
                &[],
            )
        };
        let found = gaps_with("common/config/rush/pnpm-lock.yaml");
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("for: apps/unregistered/package.json."));
        // The lockfile of one subspace does not cover the projects of another.
        let found = gaps_with("common/config/subspaces/default/pnpm-lock.yaml");
        assert!(found[0].contains("for: apps/b/package.json, apps/unregistered/package.json."));
        let found = gaps_with("elsewhere/pnpm-lock.yaml");
        assert!(found[0].contains("for: apps/a/package.json, apps/b/package.json,"));
    }

    #[test]
    fn elixir_umbrella_apps_share_the_root_lockfile() {
        let app =
            |lockfile: &str| format!("[\n  {lockfile}\n  deps: [{{:phoenix, \"~> 1.7\"}}]\n]\n");
        let found = gaps(
            &[
                ("mix.lock", "%{}"),
                ("apps/web/mix.exs", &app(r#"lockfile: "../../mix.lock","#)),
                ("apps/own/mix.exs", &app("")),
                (
                    "apps/off/mix.exs",
                    &app(r##"# lockfile: "../../mix.lock","##),
                ),
                ("apps/x/y/mix.exs", &app(r#"lockfile: "../../mix.lock","#)),
            ],
            &[],
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].contains("for: apps/off/mix.exs, apps/own/mix.exs, apps/x/y/mix.exs."),
            "{found:?}"
        );
    }

    #[test]
    fn members_of_cabal_deno_and_rebar_projects_share_the_root_lockfile() {
        let cabal = "library\n  build-depends: base\n";
        let deno = r#"{"imports":{"x":"npm:x@1"}}"#;
        let rebar = "{deps, [{cowboy, \"2.9.0\"}]}.";
        let found = gaps(
            &[
                (
                    "hs/cabal.project",
                    "-- packages: off\nPackages: lib/, exe/*/*.cabal\n  -- comment\n  tool\ntests: True\n  off\n",
                ),
                ("hs/cabal.project.freeze", ""),
                ("hs/lib/lib.cabal", cabal),
                ("hs/exe/a/a.cabal", cabal),
                ("hs/tool/tool.cabal", cabal),
                ("hs/off/off.cabal", cabal),
                // Ward does not evaluate these, so it cannot say who is no member.
                ("if/cabal.project", "if impl(ghc >= 9)\n  packages: a\n"),
                ("if/cabal.project.freeze", ""),
                ("if/a/a.cabal", cabal),
                ("import/cabal.project", "import: base.project\n"),
                ("import/cabal.project.freeze", ""),
                ("import/a/a.cabal", cabal),
                ("brace/cabal.project", "packages: {a,b}/*.cabal\n"),
                ("brace/cabal.project.freeze", ""),
                ("brace/a/a.cabal", cabal),
                (
                    "ts/deno.jsonc",
                    "{\"workspace\": [\"./pk/*\"], // members\n}",
                ),
                ("ts/deno.lock", r#"{"version":"5"}"#),
                ("ts/pk/a/deno.json", deno),
                ("ts/other/deno.json", deno),
                // Its lockfile is not one that Deno shares.
                ("js/deno.json", r#"{"workspace":{"members":["a"]}}"#),
                ("js/package-lock.json", "{}"),
                ("js/a/deno.json", deno),
                ("erl/rebar.lock", "[]."),
                ("erl/apps/x/rebar.config", rebar),
                ("erl/lib/y/rebar.config", rebar),
                ("erl/z/rebar.config", rebar),
                // Not the default folders.
                (
                    "own/rebar.config",
                    "% {project_app_dirs, [\"apps/*\"]}.\n{project_app_dirs, [\"src/*\"]}.\n",
                ),
                ("own/rebar.lock", "[]."),
                ("own/src/x/rebar.config", rebar),
                ("own/apps/x/rebar.config", rebar),
            ],
            &[],
        );
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(found[0].contains("for: hs/off/off.cabal. Add"), "{found:?}");
        assert!(
            found[1].contains("for: js/a/deno.json, ts/other/deno.json. Add"),
            "{found:?}"
        );
        assert!(
            found[2].contains("for: erl/z/rebar.config, own/apps/x/rebar.config. Add"),
            "{found:?}"
        );
    }

    #[test]
    fn files_that_only_have_the_name_of_a_lockfile_are_no_dependency_files() {
        for (name, foreign, own) in [
            ("foo.py.lock", "", "version = 1\n"),
            ("packages.x.config", "a = 1\n", "<packages></packages>"),
        ] {
            let dir = tempfile::tempdir().expect("tempdir");
            let scan = |text: &str| {
                fs::write(dir.path().join(name), text).expect("write");
                let scanner = NativeSbomScanner::with_default_parsers();
                scanner.scan_path(dir.path()).expect("scan").warnings
            };
            assert_eq!(scan(foreign), ["No supported dependency files were found."]);
            assert!(scan(own).is_empty(), "{name}");
        }
    }

    #[test]
    fn local_actions_belong_to_their_repository_in_a_scan_of_several() {
        let dir = tempfile::tempdir().expect("tempdir");
        let files = [
            (
                ".github/workflows/ci.yml",
                "jobs:\n  a:\n    steps:\n    - uses: ./dist/x\n",
            ),
            (
                "dist/x/action.yml",
                "runs:\n  steps:\n    - uses: ./dist/y\n",
            ),
            (
                "dist/y/action.yml",
                "runs:\n  steps:\n    - uses: o/y@v1.0.0\n",
            ),
        ];
        for (path, text) in files {
            let path = dir.path().join("one").join(path);
            fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            fs::write(path, text).expect("write");
        }
        let scanner = NativeSbomScanner::with_default_parsers().with_github_actions(true);
        let document = scanner.scan_path(dir.path()).expect("scan");
        assert_eq!(document.components.len(), 1);
        assert_eq!(document.components[0].name, "o/y");
        assert!(document.warnings.is_empty(), "{:?}", document.warnings);
    }

    #[test]
    fn local_actions_in_folders_that_the_walk_passes_over_are_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        let write = |path: &str, text: &str| {
            let path = dir.path().join(path);
            fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            fs::write(path, text).expect("write");
        };
        let uses = |names: &[&str]| -> String {
            names.iter().map(|n| format!("    - uses: {n}\n")).collect()
        };
        let action = |names: &[&str]| format!("runs:\n  steps:\n{}", uses(names));
        write(
            ".github/workflows/ci.yml",
            &format!(
                "jobs:\n  a:\n    steps:\n{}",
                uses(&["./.github/actions/build"])
            ),
        );
        // Each leads to the next, and the last one back to the first.
        write(
            ".github/actions/build/action.yml",
            &action(&["o/one@v1.0.0", "$/dist"]),
        );
        write(
            "dist/action.yaml",
            &action(&["o/two@v1.0.0", "./.github/actions/build", "./own"]),
        );
        write("own/Dockerfile", "");
        // Not used, so a result of the build.
        write("target/x/action.yml", &action(&["o/unused@v1.0.0"]));
        let scan = |listed: bool, excluded: &[&str]| {
            let excluded = excluded.iter().map(|e| dir.path().join(e)).collect();
            let scanner = NativeSbomScanner::with_default_parsers().with_github_actions(listed);
            scanner
                .scan_path_excluding(dir.path(), &excluded)
                .expect("scan")
        };
        let document = scan(true, &[]);
        let names: Vec<&str> = document
            .components
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(names, ["o/one", "o/two"]);
        assert!(document.warnings.is_empty(), "{:?}", document.warnings);
        assert_eq!(
            document.sources["pkg:github/o/two@v1.0.0"],
            "dist/action.yaml"
        );
        assert_eq!(scan(true, &["dist"]).components.len(), 1);
        let warnings = scan(false, &[]).warnings;
        assert!(
            warnings[0]
                .contains("part of it: .github/actions/build/action.yml, dist/action.yaml. "),
            "{warnings:?}"
        );

        fs::remove_dir_all(dir.path().join("own")).expect("remove");
        write(
            "dist/action.yaml",
            &action(&["./own", "./../outside", "$/own"]),
        );
        let warnings = scan(true, &[]).warnings;
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("not in the scanned directory: $/own, ./../outside, ./own."),
            "{warnings:?}"
        );
    }

    #[test]
    fn long_lists_are_summarized() {
        let files: Vec<String> = (0..8).map(|i| format!("p{i}/package.json")).collect();
        let files: Vec<(&str, &str)> = files.iter().map(|f| (f.as_str(), DEPS)).collect();
        assert!(gaps(&files, &[])[0].contains("p4/package.json and 3 more."));
    }

    #[test]
    fn workflows_are_named_unless_their_actions_are_listed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let write = |path: &str, text: &str| {
            let path = dir.path().join(path);
            fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            fs::write(path, text).expect("write");
        };
        let lock = r#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"a":"1"}},
            "node_modules/a":{"version":"1.0.0","resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz"}}}"#;
        write("package-lock.json", lock);
        write(
            ".github/workflows/ci.yml",
            "jobs:\n  a:\n    steps:\n    - uses: a/b@v1\n",
        );
        write("x/action.yml", "runs:\n  using: node20\n");
        write(
            ".github/workflows/own.yml",
            "jobs:\n  a:\n    steps:\n    - uses: ./x\n",
        );
        let scan = |listed: bool| {
            let scanner = NativeSbomScanner::with_default_parsers().with_github_actions(listed);
            scanner.scan_path(dir.path()).expect("scan")
        };
        let without = scan(false);
        assert_eq!(without.components.len(), 1);
        assert_eq!(without.warnings.len(), 1);
        assert!(without.warnings[0].contains("part of it: .github/workflows/ci.yml. "));
        let with = scan(true);
        assert_eq!(with.components.len(), 2);
        assert!(with.warnings.is_empty(), "{:?}", with.warnings);
        // Actions are no dependencies of the product, listed or not.
        for document in [&without, &with] {
            assert_eq!(document.root_dependencies, ["pkg:npm/a@1.0.0"]);
            assert_eq!(
                document.root_completeness,
                Some(crate::models::Completeness::Complete)
            );
        }
    }

    #[test]
    fn lockfiles_of_scripts_and_builds_do_not_cover_the_project_next_to_them() {
        let gradle = "dependencies {\n    testImplementation(\"g:a:1\")\n}\n";
        let found = gaps(
            &[
                ("app/build.gradle.kts", gradle),
                ("app/buildscript-gradle.lockfile", "g:a:1=classpath\n"),
                ("old/build.gradle", gradle),
                (
                    "old/gradle/dependency-locks/runtimeClasspath.lockfile",
                    "g:a:1\n",
                ),
                ("build/x", ""),
                ("half/build.gradle", gradle),
                (
                    "half/gradle/dependency-locks/buildscript-classpath.lockfile",
                    "g:a:1\n",
                ),
                ("py/pyproject.toml", "[project]\ndependencies = [\"x\"]\n"),
                ("py/tool.py.lock", "version = 1\n"),
                ("rb/gems.rb", "gem \"x\"\n"),
                ("rb/gems.locked", ""),
            ],
            &[],
        );
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(found[0].contains("for: half/build.gradle. Add gradle.lockfile"));
        assert!(found[1].contains("for: app/build.gradle.kts. Add"));
        assert!(found[2].contains("for: py/pyproject.toml. Add"));
    }

    #[test]
    fn manifests_of_every_known_ecosystem_are_named() {
        for (file, text, add) in [
            ("requirements.in", "# x\ndjango\n", "poetry.lock"),
            ("deno.json", r#"{"imports":{"x":"npm:x@1"}}"#, "deno.lock"),
            ("conanfile.py", "requires = \"zlib/1.3\"", "conan.lock"),
            (
                "rebar.config",
                "{deps, [\n  {cowboy, \"2.9.0\"}]}.",
                "rebar.lock",
            ),
            ("shard.yml", "dependencies:\n  kemal:\n", "shard.lock"),
            ("cpanfile", "requires 'Plack';", "cpanfile.snapshot"),
            ("Project.toml", "[deps]\nJSON = \"6\"\n", "Manifest.toml"),
            (
                "x.cabal",
                "library\n  build-depends: base\n",
                "cabal.project.freeze",
            ),
            (
                "build.sbt",
                "libraryDependencies += \"a\" % \"b\" % \"1\"",
                "",
            ),
            ("ivy.xml", "<dependency org=\"a\"/>", ""),
            ("environment.yml", "dependencies:\n  - numpy\n", ""),
            ("Cartfile", "github \"a/b\"\n", ""),
            ("MODULE.bazel", "bazel_dep(name = \"a\")\n", ""),
        ] {
            let expected = match add {
                "" => format!("Dependencies not checked, Ward does not read this format: {file}."),
                add => format!("no supported lockfile for: {file}. Add {add}"),
            };
            let found = gaps(&[(file, text)], &[]);
            assert_eq!(found.len(), 1, "{file}: {found:?}");
            assert!(found[0].contains(&expected), "{found:?}");
        }
        // The same names without dependencies.
        for (file, text) in [
            ("deno.json", r#"{"tasks":{}}"#),
            ("rebar.config", "{deps, []}."),
            ("cpanfile", "requires 'perl', '5.10';\n"),
            ("Project.toml", "[compat]\njulia = \"1\"\n"),
            ("environment.yml", "spec:\n  dependencies:\n"),
            ("build.gradle", "android {\n  compileSdk 34\n}\n"),
        ] {
            assert!(gaps(&[(file, text)], &[]).is_empty(), "{file}");
        }
    }
}
