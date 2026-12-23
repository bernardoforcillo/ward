//! Multi-language monorepo workspace project discovery.
//!
//! Discovers projects declared in `Cargo.toml` (`[workspace]`), `package.json` (`workspaces`),
//! `pnpm-workspace.yaml`, `go.work`, and any nested directories containing supported lockfiles
//! or ecosystem manifests.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::error::{Result, WardError};
use crate::sbom::NativeSbomScanner;
use crate::sbom::native::dotnet::NugetConfigParser;
use crate::sbom::native::github_actions::is_actions_file;
use crate::sbom::native::jar::{is_java_archive, is_left_out};
use crate::sbom::native::java::{GradleBuildLockParser, GradleLockParser};
use crate::sbom::native::python::UvScriptLockParser;
use crate::sbom::native::python_locks::PylockParser;
use crate::sbom::native::{LockfileParser, inputs, msbuild};
use crate::scope::Scope;
use crate::workspace::WorkspaceProject;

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

/// Whether a file directly inside `dir` has a name that `wanted` accepts.
fn has_file(dir: &Path, wanted: impl Fn(&Path) -> bool) -> bool {
    fs::read_dir(dir).is_ok_and(|entries| {
        entries
            .flatten()
            .map(|e| e.path())
            .any(|p| wanted(&p) && p.is_file())
    })
}

/// Detect ecosystems present directly inside `dir` (non-recursive).
pub fn detect_ecosystems(dir: &Path) -> Vec<String> {
    let mut set = BTreeSet::new();
    if dir.join("Cargo.lock").is_file() || dir.join("Cargo.toml").is_file() {
        set.insert("cargo".to_string());
    }
    if dir.join("package-lock.json").is_file()
        || dir.join("npm-shrinkwrap.json").is_file()
        || dir.join("yarn.lock").is_file()
        || dir.join("pnpm-lock.yaml").is_file()
        || dir.join("bun.lock").is_file()
        || dir.join("deno.lock").is_file()
        || dir.join("package.json").is_file()
    {
        set.insert("npm".to_string());
    }
    if dir.join("requirements.txt").is_file()
        || dir.join("poetry.lock").is_file()
        || dir.join("uv.lock").is_file()
        || dir.join("pdm.lock").is_file()
        || dir.join("Pipfile.lock").is_file()
        || has_file(dir, |path| {
            PylockParser.matches(path) || UvScriptLockParser.matches(path)
        })
        || dir.join("pyproject.toml").is_file()
    {
        set.insert("pypi".to_string());
    }
    if dir.join("go.mod").is_file() || dir.join("go.work").is_file() {
        set.insert("golang".to_string());
    }
    if dir.join("composer.lock").is_file() || dir.join("composer.json").is_file() {
        set.insert("composer".to_string());
    }
    if dir.join("pom.xml").is_file()
        || has_file(dir, |path| {
            GradleLockParser.matches(path) || GradleBuildLockParser.matches(path)
        })
    {
        set.insert("maven".to_string());
    }
    if dir.join("Gemfile.lock").is_file() || dir.join("gems.locked").is_file() {
        set.insert("gem".to_string());
    }
    if dir.join("packages.lock.json").is_file()
        || has_file(dir, |path| NugetConfigParser.matches(path))
        || has_file(dir, msbuild::is_project_file)
    {
        set.insert("nuget".to_string());
    }
    if dir.join("pubspec.lock").is_file() {
        set.insert("pub".to_string());
    }
    if dir.join("Package.resolved").is_file() {
        set.insert("swift".to_string());
    }
    if dir.join("mix.lock").is_file() || dir.join("rebar.lock").is_file() {
        set.insert("hex".to_string());
    }
    if dir.join("conan.lock").is_file() {
        set.insert("conan".to_string());
    }
    if dir.join("vcpkg.json").is_file() {
        set.insert("vcpkg".to_string());
    }
    if dir.join("sketch.yaml").is_file() || dir.join("library.properties").is_file() {
        set.insert("arduino".to_string());
    }
    if dir.join("platformio.ini").is_file() {
        set.insert("platformio".to_string());
    }
    if dir.join("dependencies.lock").is_file() {
        set.insert("espidf".to_string());
    }
    if dir.join("west.yml").is_file() {
        set.insert("zephyr".to_string());
    }
    if dir.join("Podfile.lock").is_file() {
        set.insert("cocoapods".to_string());
    }
    if dir.join("renv.lock").is_file() {
        set.insert("cran".to_string());
    }
    if dir.join("Manifest.toml").is_file() {
        set.insert("julia".to_string());
    }
    if dir.join("build.zig.zon").is_file() {
        set.insert("zig".to_string());
    }
    if dir.join("shard.lock").is_file() {
        set.insert("shards".to_string());
    }
    if dir.join("cabal.project.freeze").is_file() {
        set.insert("hackage".to_string());
    }
    if dir.join("cpanfile.snapshot").is_file() {
        set.insert("cpan".to_string());
    }
    if dir.join(".terraform.lock.hcl").is_file() {
        set.insert("terraform".to_string());
    }
    set.into_iter().collect()
}

/// Whether a file of this name makes its directory a project.
fn is_lockfile_name(name: &str) -> bool {
    matches!(
        name,
        "Cargo.lock"
            | "package-lock.json"
            | "npm-shrinkwrap.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "bun.lock"
            | "deno.lock"
            | "requirements.txt"
            | "poetry.lock"
            | "uv.lock"
            | "pdm.lock"
            | "Pipfile.lock"
            | "go.mod"
            | "composer.lock"
            | "pom.xml"
            | "gradle.lockfile"
            | "Gemfile.lock"
            | "gems.locked"
            | "packages.lock.json"
            | "pubspec.lock"
            | "Package.resolved"
            | "mix.lock"
            | "conan.lock"
            | "vcpkg.json"
            | "sketch.yaml"
            | "library.properties"
            | "platformio.ini"
            | "dependencies.lock"
            | "west.yml"
            | "Podfile.lock"
            | "renv.lock"
            | "Manifest.toml"
            | "build.zig.zon"
            | "rebar.lock"
            | "shard.lock"
            | "cabal.project.freeze"
            | "cpanfile.snapshot"
            | ".terraform.lock.hcl"
    ) || (name.starts_with("requirements") && name.ends_with(".txt"))
        || PylockParser.matches(Path::new(name))
        || NugetConfigParser.matches(Path::new(name))
        || msbuild::is_project_file(Path::new(name))
}

/// Expand a simple workspace glob pattern (such as `crates/*` or `services/api`) relative to `root`.
fn expand_member_pattern(root: &Path, pattern: &str) -> Vec<PathBuf> {
    let clean = pattern
        .trim()
        .trim_matches(['"', '\''])
        .trim_start_matches("./")
        .trim_end_matches('/');
    if clean.is_empty() || clean.starts_with('!') {
        return Vec::new();
    }
    if let Some(prefix) = clean.strip_suffix("/*") {
        let base = if prefix.is_empty() {
            root.to_path_buf()
        } else {
            root.join(prefix)
        };
        let Ok(entries) = fs::read_dir(&base) else {
            return Vec::new();
        };
        return entries
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                if p.is_dir() { Some(p) } else { None }
            })
            .collect();
    }
    if clean.contains('*') {
        return Vec::new();
    }
    let candidate = root.join(clean);
    if candidate.is_dir() {
        vec![candidate]
    } else {
        Vec::new()
    }
}

fn parse_cargo_workspace_members(root: &Path) -> Vec<PathBuf> {
    let Ok(content) = inputs::read_text(&root.join("Cargo.toml")) else {
        return Vec::new();
    };
    let mut in_workspace = false;
    let mut collecting_members = false;
    let mut raw_list = String::new();

    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            in_workspace = line == "[workspace]";
            collecting_members = false;
            continue;
        }
        if !in_workspace {
            continue;
        }
        if let Some(rest) = line.strip_prefix("members") {
            if let Some((_, after_eq)) = rest.split_once('=') {
                collecting_members = true;
                raw_list.push_str(after_eq);
                if after_eq.contains(']') {
                    break;
                }
            }
        } else if collecting_members {
            raw_list.push(' ');
            raw_list.push_str(line);
            if line.contains(']') {
                break;
            }
        }
    }

    let Some(start) = raw_list.find('[') else {
        return Vec::new();
    };
    let list = &raw_list[start + 1..];
    let list = &list[..list.rfind(']').unwrap_or(list.len())];
    let mut out = Vec::new();
    for item in list.split(',') {
        out.extend(expand_member_pattern(root, item));
    }
    out
}

/// Workspace member patterns declared by `package.json` and `pnpm-workspace.yaml` in `root`.
pub(crate) fn npm_workspace_patterns(root: &Path) -> Vec<String> {
    let mut patterns = package_json_workspaces(root);
    patterns.extend(pnpm_workspace_packages(root));
    patterns
}

fn package_json_workspaces(root: &Path) -> Vec<String> {
    let Ok(content) = inputs::read_text(&root.join("package.json")) else {
        return Vec::new();
    };
    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&content) else {
        return Vec::new();
    };
    obj.get("workspaces")
        .and_then(|ws| ws.as_array().or_else(|| ws.get("packages")?.as_array()))
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(ToString::to_string)
        .collect()
}

fn pnpm_workspace_packages(root: &Path) -> Vec<String> {
    let Ok(content) = inputs::read_text(&root.join("pnpm-workspace.yaml")) else {
        return Vec::new();
    };
    let mut in_packages = false;
    let mut out = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line == "packages:" {
            in_packages = true;
            continue;
        }
        if in_packages {
            if let Some(item) = line.strip_prefix('-') {
                out.push(item.trim().trim_matches(['"', '\'']).to_string());
            } else if line.ends_with(':') {
                break;
            }
        }
    }
    out
}

fn parse_go_work(root: &Path) -> Vec<PathBuf> {
    let Ok(content) = inputs::read_text(&root.join("go.work")) else {
        return Vec::new();
    };
    let mut in_use_block = false;
    let mut out = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("use (") || line == "use(" {
            in_use_block = true;
            continue;
        }
        if in_use_block {
            if line == ")" {
                in_use_block = false;
                continue;
            }
            out.extend(expand_member_pattern(root, line));
            continue;
        }
        if let Some(rest) = line.strip_prefix("use ") {
            out.extend(expand_member_pattern(root, rest));
        }
    }
    out
}

/// Add the directories below `dir` that directly contain a supported lockfile to `found`.
/// Returns whether `dir` itself does.
fn walk_for_lockfile_projects(dir: &Path, found: &mut Vec<PathBuf>) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    let mut has_lockfile = false;
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let name = entry.file_name();
        let name = name.to_str();
        if ft.is_file() {
            has_lockfile |= name.is_some_and(is_lockfile_name);
        } else if ft.is_dir() && !name.is_some_and(|name| IGNORED_DIRS.contains(&name)) {
            let path = entry.path();
            if walk_for_lockfile_projects(&path, found) {
                found.push(path);
            }
        }
    }
    has_lockfile
}

/// Whether a scan does not read the Java archive at `path`.
fn is_archive_left_out(root: &Path, path: &Path) -> bool {
    let label = relative_label(root, path);
    is_java_archive(&label) && is_left_out(&label)
}

/// Topmost directories outside every project in `owned` that hold a file some parser reads.
fn walk_for_stray_inputs(
    root: &Path,
    dir: &Path,
    scanner: &NativeSbomScanner,
    owned: &HashSet<PathBuf>,
    excluded: &HashSet<PathBuf>,
    found: &mut Vec<PathBuf>,
) {
    if owned.contains(dir) || excluded.contains(dir) {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut children = Vec::new();
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        if ft.is_file() && scanner.recognizes(&path) && !is_archive_left_out(root, &path) {
            found.push(dir.to_path_buf());
            return;
        }
        let ignored = |name: &str| IGNORED_DIRS.contains(&name);
        if ft.is_dir() && !entry.file_name().to_str().is_some_and(ignored) {
            children.push(path);
        }
    }
    for child in children {
        walk_for_stray_inputs(root, &child, scanner, owned, excluded, found);
    }
}

fn relative_label(root: &Path, dir: &Path) -> String {
    if dir == root {
        return ".".to_string();
    }
    dir.strip_prefix(root)
        .unwrap_or(dir)
        .to_string_lossy()
        .replace('\\', "/")
}

fn project_name(root: &Path, dir: &Path, rel: &str) -> String {
    if rel == "." {
        return root
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("root")
            .to_string();
    }
    dir.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(rel)
        .to_string()
}

/// Discover all projects in a (potentially multi-language) monorepo rooted at `root`.
pub fn discover_workspace(root: &Path) -> Result<Vec<WorkspaceProject>> {
    discover_workspace_scoped(root, &Scope::default())
}

/// Like [`discover_workspace`], honoring the scope's exclusions and project selection.
/// A selection that matches nothing is an error listing the available projects.
pub fn discover_workspace_scoped(root: &Path, scope: &Scope) -> Result<Vec<WorkspaceProject>> {
    if !root.exists() {
        return Err(WardError::Config(format!(
            "Workspace path does not exist: {}",
            root.display()
        )));
    }
    if !root.is_dir() {
        return Err(WardError::Config(format!(
            "Workspace target must be a directory: {}",
            root.display()
        )));
    }

    let mut candidates: Vec<PathBuf> = Vec::new();
    candidates.extend(parse_cargo_workspace_members(root));
    for pattern in npm_workspace_patterns(root) {
        candidates.extend(expand_member_pattern(root, &pattern));
    }
    candidates.extend(parse_go_work(root));
    let root_has_lockfile = walk_for_lockfile_projects(root, &mut candidates);

    // Include root when it directly contains lockfiles or when no sub-projects were found.
    if root_has_lockfile || candidates.is_empty() {
        candidates.push(root.to_path_buf());
    }

    let excluded = scope.excluded_dirs(root);
    let mut by_rel: BTreeMap<String, WorkspaceProject> = BTreeMap::new();
    for dir in candidates {
        if !dir.is_dir() || dir.ancestors().any(|a| excluded.contains(a)) {
            continue;
        }
        let rel = relative_label(root, &dir);
        if by_rel.contains_key(&rel) {
            continue;
        }
        let ecosystems = detect_ecosystems(&dir);
        let name = project_name(root, &dir, &rel);
        by_rel.insert(
            rel.clone(),
            WorkspaceProject {
                name,
                path: dir,
                relative_path: rel,
                ecosystems,
            },
        );
    }

    // In a workspace without a root project, files that only a parser recognizes (such as an
    // `app/lib/x/library.json`) would belong to nobody and be lost: give them a project.
    if by_rel.len() > 1 && !by_rel.contains_key(".") {
        let owned: HashSet<PathBuf> = by_rel.values().map(|p| p.path.clone()).collect();
        let mut stray = Vec::new();
        let scanner =
            NativeSbomScanner::with_default_parsers().with_github_actions(scope.github_actions);
        walk_for_stray_inputs(root, root, &scanner, &owned, &excluded, &mut stray);
        for dir in stray {
            let rel = relative_label(root, &dir);
            let mut ecosystems = detect_ecosystems(&dir);
            if ecosystems.is_empty() && has_file(&dir, is_actions_file) {
                ecosystems.push("github-actions".to_string());
            }
            by_rel.insert(
                rel.clone(),
                WorkspaceProject {
                    name: project_name(root, &dir, &rel),
                    ecosystems,
                    path: dir,
                    relative_path: rel,
                },
            );
        }
    }

    // Ensure `.` (root) appears first when present, followed by sorted relative paths.
    let mut projects: Vec<WorkspaceProject> = by_rel.into_values().collect();
    projects.sort_by(|a, b| {
        let a_root = a.relative_path == ".";
        let b_root = b.relative_path == ".";
        b_root
            .cmp(&a_root)
            .then_with(|| a.relative_path.cmp(&b.relative_path))
    });

    if !scope.projects.is_empty() {
        let available: Vec<String> = projects.iter().map(|p| p.relative_path.clone()).collect();
        projects.retain(|p| scope.selects(&p.name, &p.relative_path));
        if projects.is_empty() {
            return Err(WardError::Config(format!(
                "No project matches --project {}. Available: {}",
                scope.projects.join(", "),
                available.join(", ")
            )));
        }
    }

    Ok(projects)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, files: &[(&str, &str)]) {
        for (path, content) in files {
            let path = root.join(path);
            fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            fs::write(path, content).expect("write");
        }
    }

    #[test]
    fn malformed_cargo_members_do_not_panic() {
        let dir = tempfile::tempdir().expect("tempdir");
        for members in ["] [", "[", "]", "[ ] [", "[\"a\""] {
            let toml = format!("[workspace]\nmembers = {members}\n");
            write(dir.path(), &[("Cargo.toml", &toml)]);
            assert_eq!(discover_workspace(dir.path()).expect("discover").len(), 1);
        }
    }

    #[test]
    fn files_only_a_parser_knows_get_a_project_in_a_rootless_workspace() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(
            dir.path(),
            &[
                ("a/Cargo.lock", ""),
                ("b/npm-shrinkwrap.json", "{}"),
                ("lib/x/library.json", "{}"),
                ("skip/library.json", "{}"),
            ],
        );
        let scope = Scope {
            exclude: vec!["skip".to_string()],
            ..Scope::default()
        };
        let found = discover_workspace_scoped(dir.path(), &scope).expect("discover");
        let paths: Vec<&str> = found.iter().map(|p| p.relative_path.as_str()).collect();
        assert_eq!(paths, ["a", "b", "lib/x"]);
    }

    #[test]
    fn a_project_file_owns_what_its_build_wrote() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(
            dir.path(),
            &[
                ("app/App.csproj", "<Project/>"),
                ("app/bin/Release/App.deps.json", "{}"),
                ("deployed/Tool.deps.json", "{}"),
                ("deployed/lib/x.jar", ""),
                ("js/deno.lock", "{}"),
                ("py/a/pdm.lock", ""),
                ("py/b/Pipfile.lock", "{}"),
                ("py/c/pylock.dev.toml", ""),
            ],
        );
        let found = discover_workspace(dir.path()).expect("discover");
        let paths: Vec<&str> = found.iter().map(|p| p.relative_path.as_str()).collect();
        let expected = ["app", "deployed", "js", "py/a", "py/b", "py/c"];
        assert_eq!(paths, expected);
        assert_eq!(found[0].ecosystems, ["nuget"]);
    }
}
