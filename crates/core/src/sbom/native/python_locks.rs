//! Pure-Rust parsers for `Pipfile.lock`, `pdm.lock` and `pylock.toml` (PEP 751).

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use serde_json::{Map, Value};

use super::python::{
    LockedFile, LockedPackages, extract_sha256_token, group_scope, locked_python_component,
    normalize_pypi_name, parse_requirement, pinned_version, pyproject_direct_names, release_file,
};
use super::toml;
use super::util::{Known, make_skipped_component};
use super::{LockfileParser, ParsedLockfile, Roots};
use crate::models::{Completeness, Component, DependencyScope};
use crate::sbom::cyclonedx::component_ref;

type Table = Map<String, Value>;

fn text<'a>(table: &'a Table, key: &str) -> Option<&'a str> {
    table.get(key)?.as_str().filter(|value| !value.is_empty())
}

fn tables<'a>(table: &'a Table, key: &str) -> impl Iterator<Item = &'a Table> {
    let list = table.get(key).and_then(Value::as_array);
    list.into_iter().flatten().filter_map(Value::as_object)
}

fn is_public_index(url: &str) -> bool {
    url.starts_with("https://pypi.org/")
}

/// Kind of a source on disk: a packed release, or a folder with code of the project.
fn path_kind(path: &str) -> &'static str {
    let packed = [".whl", ".zip", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz"];
    match packed.iter().any(|end| path.ends_with(end)) {
        true => "path",
        false => "directory",
    }
}

/// Where an entry says it was installed from, if that is no package index.
fn direct_source(entry: &Table) -> Option<(String, String)> {
    let source = |kind: &str, location: &str| Some((kind.to_string(), location.to_string()));
    if let Some(url) = text(entry, "git") {
        return source("git", url);
    }
    if ["hg", "svn", "bzr", "url"]
        .iter()
        .any(|kind| entry.contains_key(*kind))
    {
        return source("url", "");
    }
    // Pipenv writes a URL or a path below `file`.
    match text(entry, "path").or_else(|| text(entry, "file")) {
        Some(location) if location.contains("://") && !location.starts_with("file:") => {
            source("url", "")
        }
        Some(location) => source(path_kind(location), ""),
        None => None,
    }
}

/// Like [`locked_python_component`], but an index release without version stays visible.
fn component(
    name: &str,
    version: Option<&str>,
    files: &[LockedFile],
    source: Option<(String, String)>,
) -> Component {
    let from_index = source.as_ref().is_none_or(|(kind, _)| kind == "registry");
    match version {
        None if from_index => {
            let name = normalize_pypi_name(name);
            make_skipped_component("pypi", &name, None, "no version in the lockfile")
        }
        _ => locked_python_component(name, version, files, source),
    }
}

/// Source of a release from an index that is not known to be public.
fn unknown_index() -> Option<(String, String)> {
    Some(("registry".to_string(), "unknown".to_string()))
}

/// Why a file called `name` cannot be read completely although its syntax is valid.
pub(super) fn lockfile_problem(name: &str, content: &str) -> Option<String> {
    if name == "Pipfile.lock" {
        let root: Value = serde_json::from_str(content).ok()?;
        let mut sections = pipfile_sections(root.as_object()?).peekable();
        if sections.peek().is_none() {
            return Some("no package section".to_string());
        }
        let is_table = |entry: &Value| entry.is_object();
        return (!sections.all(|(_, packages)| packages.values().all(is_table)))
            .then(|| "a package entry is not an object".to_string());
    }
    let root = match toml::parse(content) {
        Ok(root) => root,
        Err(reason) => return Some(format!("invalid TOML: {reason}")),
    };
    let (version, list, supported) = if name == "pdm.lock" {
        let metadata = root.get("metadata").and_then(Value::as_object);
        let version = metadata.and_then(|m| text(m, "lock_version"));
        (version, "package", ["2", "3", "4"].as_slice())
    } else {
        (text(&root, "lock-version"), "packages", ["1"].as_slice())
    };
    let Some(version) = version else {
        return Some("no lockfile version".to_string());
    };
    if !supported.contains(&version.split('.').next().unwrap_or("")) {
        let version: String = version.chars().take(20).collect();
        return Some(format!("lockfile version {version} is not supported"));
    }
    let entries = match root.get(list) {
        Some(Value::Array(entries)) => entries.as_slice(),
        Some(_) => return Some(format!("`{list}` is not a list")),
        None => &[],
    };
    let named = |entry: &Value| entry.as_object().is_some_and(|e| text(e, "name").is_some());
    (!entries.iter().all(named)).then(|| "a package has no name".to_string())
}

/// Package maps of a `Pipfile.lock`: `default`, `develop` and any category of the project's own.
fn pipfile_sections(root: &Table) -> impl Iterator<Item = (&str, &Table)> {
    root.iter()
        .filter(|(name, _)| *name != "_meta")
        .filter_map(|(name, value)| Some((name.as_str(), value.as_object()?)))
}

/// Parses Pipenv's `Pipfile.lock`. The file is a flat list: it records no dependencies between
/// packages, and only the `Pipfile` next to it names the direct ones.
#[derive(Debug, Default, Clone, Copy)]
pub struct PipfileLockParser;

impl LockfileParser for PipfileLockParser {
    fn ecosystem(&self) -> &'static str {
        "pypi"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("Pipfile.lock")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        self.parse_graph(content, None).components
    }

    fn manifest(&self) -> Option<&'static str> {
        Some("Pipfile")
    }

    fn parse_graph(&self, content: &str, manifest: Option<&str>) -> ParsedLockfile {
        let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
            return ParsedLockfile::default();
        };
        let meta = root.get("_meta").and_then(Value::as_object);
        let mut is_public: HashMap<&str, bool> = HashMap::new();
        let mut only_public = true;
        for index in meta.into_iter().flat_map(|m| tables(m, "sources")) {
            let public = text(index, "url").is_some_and(is_public_index);
            only_public &= public;
            if let Some(name) = text(index, "name") {
                is_public.entry(name).or_insert(public);
            }
        }

        let mut components = Vec::new();
        let mut refs: HashMap<(&str, String), String> = HashMap::new();
        for (section, packages) in pipfile_sections(&root) {
            for (name, entry) in packages {
                let Some(entry) = entry.as_object() else {
                    continue;
                };
                // Every file of the release, without saying which hash belongs to which.
                let hashes = entry.get("hashes").and_then(Value::as_array);
                let files: Vec<LockedFile> = hashes
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(|hash| LockedFile {
                        archive: None,
                        sha256: extract_sha256_token(hash),
                    })
                    .collect();
                // An entry without `index` may come from any of them.
                let from_public = match text(entry, "index") {
                    Some(name) => is_public.get(name).copied().unwrap_or(false),
                    None => only_public,
                };
                let source =
                    direct_source(entry).or_else(|| unknown_index().filter(|_| !from_public));
                let version = text(entry, "version").and_then(pinned_version);
                let mut comp = component(name, version, &files, source);
                comp.set_dependency_scope(match section {
                    "default" => Some(DependencyScope::Runtime),
                    "develop" => Some(DependencyScope::Development),
                    _ => None,
                });
                refs.insert((section, normalize_pypi_name(name)), component_ref(&comp));
                components.push(comp);
            }
        }

        let pipfile = manifest.and_then(|m| toml::parse(m).ok());
        let roots = pipfile.map(|pipfile| {
            let mut roots = Roots::default();
            for (section, packages) in &pipfile {
                let locked = match section.as_str() {
                    "requires" | "scripts" | "pipenv" => continue,
                    "packages" => "default",
                    "dev-packages" => "develop",
                    other => other,
                };
                for name in packages.as_object().into_iter().flat_map(Map::keys) {
                    let target = refs.get(&(locked, normalize_pypi_name(name)));
                    roots.add(target.map(String::as_str));
                }
            }
            roots
        });
        ParsedLockfile::new(components, Completeness::Unknown, BTreeSet::new(), roots)
    }
}

/// The use of a package of a `pdm.lock`, which names the groups that need it. Only the
/// `pyproject.toml` says which groups are extras of the project, and which are for development.
fn pdm_scope(entry: &Table, project: Option<&Table>) -> Option<DependencyScope> {
    let groups = entry.get("groups")?.as_array()?.iter();
    let groups: Vec<String> = groups
        .map(|group| group.as_str().map(normalize_pypi_name))
        .collect::<Option<_>>()?;
    let lists = |path: &[&str], group: &str| {
        let mut table = project;
        for key in path {
            table = table.and_then(|t| t.get(*key)?.as_object());
        }
        let mut names = table.into_iter().flat_map(Map::keys);
        names.any(|name| normalize_pypi_name(name) == group)
    };
    let scopes = groups.iter().map(|group| {
        if group == "default" || lists(&["project", "optional-dependencies"], group) {
            Some(DependencyScope::Runtime)
        } else if lists(&["tool", "pdm", "dev-dependencies"], group) {
            // The older table is only for development, whatever its groups are called.
            group_scope(group).or(Some(DependencyScope::Development))
        } else if lists(&["dependency-groups"], group) {
            group_scope(group)
        } else {
            None
        }
    });
    scopes.reduce(DependencyScope::merge)?
}

/// Parses PDM's `pdm.lock`. The direct dependencies are in the `pyproject.toml` next to it.
#[derive(Debug, Default, Clone, Copy)]
pub struct PdmLockParser;

impl LockfileParser for PdmLockParser {
    fn ecosystem(&self) -> &'static str {
        "pypi"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("pdm.lock")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        self.parse_graph(content, None).components
    }

    fn manifest(&self) -> Option<&'static str> {
        Some("pyproject.toml")
    }

    fn parse_graph(&self, content: &str, manifest: Option<&str>) -> ParsedLockfile {
        let Ok(root) = toml::parse(content) else {
            return ParsedLockfile::default();
        };
        // The lockfile never says which index a package is from.
        let project = manifest.and_then(|m| toml::parse(m).ok());
        let settings = project
            .as_ref()
            .and_then(|p| p.get("tool")?.get("pdm")?.as_object());
        let only_public = settings.into_iter().all(|settings| {
            tables(settings, "source").all(|s| text(s, "url").is_some_and(is_public_index))
        });
        // Up to lock version 4.2 the files are listed apart from the packages.
        let listed = root
            .get("metadata")
            .and_then(|m| m.get("files")?.as_object());

        let mut packages = LockedPackages::default();
        let mut parsed = Vec::new();
        for entry in tables(&root, "package") {
            let Some(name) = text(entry, "name") else {
                continue;
            };
            let version = text(entry, "version");
            let old = || listed?.get(&format!("{name} {}", version?));
            let files: Vec<LockedFile> = entry
                .get("files")
                .or_else(old)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_object)
                .map(|file| LockedFile {
                    archive: text(file, "url")
                        .or_else(|| text(file, "file"))
                        .map(ToString::to_string),
                    sha256: text(file, "hash").and_then(extract_sha256_token),
                })
                .collect();
            let source = direct_source(entry).or_else(|| unknown_index().filter(|_| !only_public));
            let mut comp = component(name, version, &files, source);
            comp.set_dependency_scope(pdm_scope(entry, project.as_ref()));
            packages.add(name, version.unwrap_or(""), component_ref(&comp));
            let needs = entry.get("dependencies").and_then(Value::as_array);
            let needs: Vec<&str> = needs
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            parsed.push((comp, needs));
        }

        let mut incomplete = BTreeSet::new();
        let mut components = Vec::with_capacity(parsed.len());
        for (mut comp, needs) in parsed {
            let id = component_ref(&comp);
            let mut known = Known::default();
            for need in needs {
                let target = parse_requirement(need).and_then(|need| {
                    let pinned = need.version.map(|v| format!("{} {v}", need.name));
                    pinned
                        .and_then(|pinned| packages.resolve(&pinned))
                        .or_else(|| packages.resolve(&need.name))
                });
                match target {
                    // An entry with an extra names the package itself.
                    Some(target) if target == id => {}
                    Some(target) => known.push(&mut comp.dependencies, target.to_string()),
                    None => {
                        incomplete.insert(id.clone());
                    }
                }
            }
            components.push(comp);
        }
        let roots = manifest.and_then(pyproject_direct_names).map(|names| {
            let mut roots = Roots::default();
            for name in names.iter().filter(|n| !n.is_empty()) {
                roots.add(packages.resolve(name));
            }
            roots
        });
        ParsedLockfile::new(components, Completeness::Complete, incomplete, roots)
    }
}

/// Parses `pylock.toml` and `pylock.<name>.toml` (PEP 751), whichever tool wrote them.
#[derive(Debug, Default, Clone, Copy)]
pub struct PylockParser;

/// Whether PEP 751 defines `name` as the name of a lockfile.
pub(crate) fn is_pylock_name(name: &str) -> bool {
    let middle = name
        .strip_prefix("pylock.")
        .and_then(|n| n.strip_suffix("toml"));
    middle.is_some_and(|m| {
        m.is_empty() || m.find('.').is_some_and(|dot| dot > 0 && dot + 1 == m.len())
    })
}

/// Where a `pylock.toml` package comes from; the kinds are those of uv.
fn pylock_source(entry: &Table) -> Option<(String, String)> {
    let source = |kind: &str, location: &str| Some((kind.to_string(), location.to_string()));
    let table = |key: &str| entry.get(key).and_then(Value::as_object);
    if let Some(vcs) = table("vcs") {
        return match text(vcs, "type") {
            Some("git") => source("git", text(vcs, "url").unwrap_or("")),
            _ => source("url", ""),
        };
    }
    if table("directory").is_some() {
        return source("directory", "");
    }
    if let Some(archive) = table("archive") {
        return source(
            if archive.contains_key("url") {
                "url"
            } else {
                "path"
            },
            "",
        );
    }
    if let Some(index) = text(entry, "index") {
        return source("registry", index);
    }
    // Files on disk without an index: nothing says where the release was published.
    let files = tables(entry, "wheels").chain(table("sdist"));
    let mut files = files.peekable();
    let only_paths = files.peek().is_some() && files.all(|f| !f.contains_key("url"));
    unknown_index().filter(|_| only_paths)
}

impl LockfileParser for PylockParser {
    fn ecosystem(&self) -> &'static str {
        "pypi"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(is_pylock_name)
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        self.parse_graph(content, None).components
    }

    fn manifest(&self) -> Option<&'static str> {
        Some("pyproject.toml")
    }

    fn parse_graph(&self, content: &str, manifest: Option<&str>) -> ParsedLockfile {
        let Ok(root) = toml::parse(content) else {
            return ParsedLockfile::default();
        };
        let mut packages = LockedPackages::default();
        let mut parsed = Vec::new();
        for entry in tables(&root, "packages") {
            let Some(name) = text(entry, "name") else {
                continue;
            };
            let version = text(entry, "version");
            let single = |key: &str| entry.get(key).and_then(Value::as_object);
            let listed: Vec<&Table> = tables(entry, "wheels")
                .chain(single("sdist"))
                .chain(single("archive"))
                .collect();
            let hash = |file: &Table, algorithm: &str, len: usize| {
                let hash = file.get("hashes")?.get(algorithm)?.as_str()?;
                let valid = hash.len() == len && hash.bytes().all(|b| b.is_ascii_hexdigit());
                valid.then(|| hash.to_ascii_lowercase())
            };
            let files: Vec<LockedFile> = listed
                .iter()
                .map(|file| LockedFile {
                    archive: ["url", "name", "path"]
                        .iter()
                        .find_map(|key| text(file, key))
                        // Of a path only the file name: the rest describes somebody's disk.
                        .map(|at| match at.contains("://") {
                            true => at,
                            false => at.rsplit(['/', '\\']).next().unwrap_or(at),
                        })
                        .map(ToString::to_string),
                    sha256: hash(file, "sha256", 64),
                })
                .collect();
            let mut comp = component(name, version, &files, pylock_source(entry));
            let release = release_file(&files)
                .and_then(|release| files.iter().position(|f| std::ptr::eq(f, release)));
            if let Some(release) = release {
                for (algorithm, key, len) in [("SHA-384", "sha384", 96), ("SHA-512", "sha512", 128)]
                {
                    if let Some(value) = hash(listed[release], key, len) {
                        comp.hashes.insert(algorithm.to_string(), value);
                    }
                }
            }
            packages.add(name, version.unwrap_or(""), component_ref(&comp));
            // Optional in the format: without it, nothing is said about dependencies.
            let needs = entry.get("dependencies").and_then(Value::as_array);
            parsed.push((comp, needs));
        }

        let completeness = match parsed.iter().any(|(_, needs)| needs.is_some()) {
            true => Completeness::Complete,
            false => Completeness::Unknown,
        };
        let mut incomplete = BTreeSet::new();
        let mut components = Vec::with_capacity(parsed.len());
        for (mut comp, needs) in parsed {
            let id = component_ref(&comp);
            if needs.is_none() {
                incomplete.insert(id.clone());
            }
            let mut known = Known::default();
            for need in needs.into_iter().flatten() {
                let need = need.as_object();
                let target = need.and_then(|need| {
                    let name = normalize_pypi_name(text(need, "name")?);
                    match text(need, "version") {
                        Some(version) => packages.resolve(&format!("{name} {version}")),
                        None => packages.resolve(&name),
                    }
                });
                match target {
                    Some(target) if target == id => {}
                    Some(target) => known.push(&mut comp.dependencies, target.to_string()),
                    None => {
                        incomplete.insert(id.clone());
                    }
                }
            }
            components.push(comp);
        }

        // The format does not record what was asked for, nor which file it was locked from, so a
        // `pyproject.toml` can name direct dependencies but not prove that these are all.
        let mut roots = Roots::default();
        roots.add(None);
        for name in manifest
            .and_then(pyproject_direct_names)
            .into_iter()
            .flatten()
        {
            roots.add(packages.resolve(&name));
        }
        ParsedLockfile::new(components, completeness, incomplete, Some(roots))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sbom::native::NativeSbomScanner;
    use crate::sbom::native::util::{DOWNLOAD_URL_PROP, PLATFORM_FILES_PROP};

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn is_private(comp: &Component) -> bool {
        comp.properties
            .get(DOWNLOAD_URL_PROP)
            .is_some_and(String::is_empty)
    }

    #[test]
    fn pipfile_locks_state_versions_and_sources_but_no_edges() {
        let lock = format!(
            r#"{{"_meta": {{"sources": [
                {{"name": "pypi", "url": "https://pypi.org/simple"}},
                {{"name": "own", "url": "https://user:SECRET@pypi.example/simple"}}]}},
              "default": {{
                "One_File": {{"hashes": ["sha256:{A}"], "version": "==1.0", "index": "pypi"}},
                "two.files": {{"hashes": ["sha256:{A}", "sha256:{B}"], "version": "==2.0", "index": "own"}},
                "transitive": {{"version": "==3.0"}},
                "from-git": {{"git": "https://user:SECRET@git.example/a.git", "ref": "abc"}},
                "self": {{"editable": true, "path": "."}},
                "wheel": {{"file": "https://x.example/w-1-py3-none-any.whl?token=SECRET"}},
                "packed": {{"path": "vendor/p-1.tar.gz"}},
                "loose": {{"version": "*"}}}},
              "develop": {{"one-file": {{"hashes": ["sha256:{A}"], "version": "==1.0", "index": "pypi"}}}}}}"#
        );
        let pipfile = "[[source]]\nname = \"pypi\"\n[packages]\none-file = \"*\"\nfrom-git = {git = \"x\"}\n[requires]\npython_version = \"3\"\n";
        let parsed = PipfileLockParser.parse_graph(&lock, Some(pipfile));
        let get = |name: &str| {
            let mut all = parsed.components.iter();
            all.find(|c| c.name == name).expect(name)
        };
        assert_eq!(
            get("one-file").purl.as_deref(),
            Some("pkg:pypi/one-file@1.0")
        );
        assert_eq!(get("one-file").hashes["SHA-256"], A);
        assert!(!is_private(get("one-file")));
        // Which of two files is installed is not stated.
        assert!(get("two-files").hashes.is_empty());
        assert!(is_private(get("two-files")) && is_private(get("transitive")));
        for (name, reason) in [
            ("from-git", "installed from Git"),
            ("self", "local package,"),
            ("wheel", "installed from a URL"),
            ("packed", "local archive,"),
            ("loose", "no version in the lockfile"),
        ] {
            let comp = get(name);
            assert!(comp.purl.is_none(), "{name}");
            let given = comp.skipped_reason.as_deref().unwrap_or("");
            assert!(given.starts_with(reason), "{name}: {given}");
        }
        assert!(!format!("{parsed:?}").contains("SECRET"));
        assert_eq!(parsed.completeness, Completeness::Unknown);
        assert_eq!(parsed.root_completeness, Completeness::Complete);
        assert_eq!(
            parsed.root_dependencies,
            ["pypi:from-git", "pkg:pypi/one-file@1.0"]
        );
        let alone = PipfileLockParser.parse_graph(&lock, None);
        assert_eq!(alone.root_completeness, Completeness::Unknown);
        let stale = PipfileLockParser.parse_graph(&lock, Some("[packages]\nnew = \"*\"\n"));
        assert_ne!(stale.root_completeness, Completeness::Complete);
    }

    #[test]
    fn pdm_locks_have_edges_and_the_project_file_names_the_direct_ones() {
        let lock = format!(
            r#"[metadata]
lock_version = "4.5.0"
[[package]]
name = "app-dep"
version = "1.0"
dependencies = [
    "Ruamel.Yaml[jinja2]>=1; python_version < \"4\"",
    "gone; sys_platform == \"win32\"",
]
files = [
    {{file = "app_dep-1.0-py3-none-any.whl", hash = "sha256:{B}"}},
    {{file = "app-dep-1.0.tar.gz", hash = "sha256:{A}"}},
]
[[package]]
name = "ruamel-yaml"
version = "2.0"
files = [
    {{file = "r-2.0-cp313-win_amd64.whl", hash = "sha256:{A}"}},
    {{file = "r-2.0-cp313-manylinux.whl", hash = "sha256:{B}"}},
]
[[package]]
name = "ruamel-yaml"
version = "2.0"
extras = ["jinja2"]
dependencies = ["ruamel-yaml==2.0", "from-git"]
[[package]]
name = "from-git"
version = "3.0"
git = "https://user:SECRET@git.example/a.git"
[[package]]
name = "member"
version = "0.1"
path = "./member"
"#
        );
        let project = "[project]\ndependencies = [\"app.dep\"]\n[tool.pdm.dev-dependencies]\ntest = [\"from-git\"]\n";
        let parsed = PdmLockParser.parse_graph(&lock, Some(project));
        let comps = &parsed.components;
        assert_eq!(comps[0].hashes["SHA-256"], A, "the source archive");
        assert_eq!(comps[0].dependencies, ["pkg:pypi/ruamel-yaml@2.0"]);
        assert!(comps[1].hashes.is_empty());
        assert!(comps[1].properties[PLATFORM_FILES_PROP].contains("win_amd64.whl sha256:a"));
        assert_eq!(comps[2].dependencies, ["pypi:from-git@3.0"]);
        assert!(comps[3].purl.is_none() && comps[4].purl.is_none());
        assert!(!comps.iter().any(is_private));
        assert_eq!(parsed.completeness, Completeness::Complete);
        assert_eq!(
            Vec::from_iter(&parsed.incomplete),
            ["pkg:pypi/app-dep@1.0"],
            "`gone` is not locked"
        );
        assert_eq!(
            parsed.root_dependencies,
            ["pkg:pypi/app-dep@1.0", "pypi:from-git@3.0"]
        );
        assert_eq!(parsed.root_completeness, Completeness::Complete);
        assert!(!format!("{parsed:?}").contains("SECRET"));

        let own_index =
            "[[tool.pdm.source]]\nname = \"x\"\nurl = \"https://u:SECRET@x.example/\"\n";
        let parsed = PdmLockParser.parse_graph(&lock, Some(own_index));
        assert!(is_private(&parsed.components[0]) && is_private(&parsed.components[1]));
    }

    #[test]
    fn older_pdm_locks_list_the_files_apart() {
        let lock = format!(
            "[[package]]\nname = \"a\"\nversion = \"1\"\n[metadata]\nlock_version = \"4.1\"\n\
             [metadata.files]\n\"a 1\" = [{{url = \"https://files.pythonhosted.org/x/a-1.zip\", hash = \"sha256:{A}\"}}]\n"
        );
        assert_eq!(PdmLockParser.parse(&lock)[0].hashes["SHA-256"], A);
        assert_eq!(lockfile_problem("pdm.lock", &lock), None);
    }

    #[test]
    fn pylock_files_state_only_what_their_author_wrote() {
        let lock = format!(
            r#"lock-version = '1.0'
created-by = 'x'
[[packages]]
name = 'a'
version = '1.0'
index = 'https://user:SECRET@pypi.example/simple'
dependencies = [{{name = 'b'}}, {{name = 'c', version = '9'}}]
[[packages.wheels]]
url = 'https://pypi.example/a-1.0-py3-none-any.whl?t=SECRET'
hashes = {{sha256 = '{A}', sha512 = '{B}{B}'}}
[[packages]]
name = 'b'
version = '2.0'
[[packages.wheels]]
url = 'https://files.pythonhosted.org/x/b-2.0-cp313-win.whl'
hashes = {{sha256 = '{A}'}}
[[packages.wheels]]
path = '/home/someone/b-2.0-cp313-linux.whl'
hashes = {{sha256 = '{B}'}}
[[packages]]
name = 'c'
vcs = {{type = 'git', url = 'https://SECRET@git.example/c.git', commit-id = 'f'}}
[[packages]]
name = 'd'
directory = {{path = '.', editable = true}}
[[packages]]
name = 'e'
archive = {{path = 'e.zip', hashes = {{sha256 = '{A}'}}}}
"#
        );
        assert_eq!(lockfile_problem("pylock.toml", &lock), None);
        let project = "[project]\ndependencies = [\"a\"]\n";
        let parsed = PylockParser.parse_graph(&lock, Some(project));
        let comps = &parsed.components;
        assert_eq!(comps[0].purl.as_deref(), Some("pkg:pypi/a@1.0"));
        assert_eq!(comps[0].hashes["SHA-256"], A);
        assert_eq!(comps[0].hashes["SHA-512"], format!("{B}{B}"));
        assert!(is_private(&comps[0]));
        assert_eq!(comps[0].dependencies, ["pkg:pypi/b@2.0"]);
        assert!(comps[1].properties[PLATFORM_FILES_PROP].contains("; b-2.0-cp313-linux.whl"));
        assert_eq!(comps[4].hashes["SHA-256"], A);
        for (comp, reason) in
            comps[2..]
                .iter()
                .zip(["installed from Git", "local package,", "local archive,"])
        {
            assert!(comp.purl.is_none());
            assert!(
                comp.skipped_reason
                    .as_deref()
                    .is_some_and(|r| r.starts_with(reason))
            );
        }
        let text = format!("{parsed:?}");
        assert!(
            !text.contains("SECRET") && !text.contains("someone"),
            "{text}"
        );
        // `c` is locked in another version, and the others say nothing about dependencies.
        assert_eq!(parsed.incomplete.len(), 5);
        assert_eq!(parsed.root_dependencies, ["pkg:pypi/a@1.0"]);
        assert_eq!(parsed.root_completeness, Completeness::Incomplete);

        let flat = "lock-version = \"1.0\"\n[[packages]]\nname = \"a\"\nversion = \"1\"\n";
        let parsed = PylockParser.parse_graph(flat, None);
        assert_eq!(parsed.completeness, Completeness::Unknown);
        assert_eq!(parsed.root_completeness, Completeness::Unknown);
    }

    #[test]
    fn pylock_names_follow_the_specification() {
        for name in ["pylock.toml", "pylock.dev.toml"] {
            assert!(is_pylock_name(name), "{name}");
        }
        for name in [
            "pylock",
            "pylock..toml",
            "pylock.a.b.toml",
            "xpylock.toml",
            "pylocktoml",
        ] {
            assert!(!is_pylock_name(name), "{name}");
        }
    }

    #[test]
    fn several_lockfiles_of_a_project_list_each_package_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        for (name, content) in [
            (
                "Pipfile.lock",
                r#"{"default": {"ruamel.yaml": {"version": "==1.0"}, "typing_extensions": {"version": "==4.0"}}}"#,
            ),
            (
                "pdm.lock",
                "[metadata]\nlock_version = \"4.5\"\n[[package]]\nname = \"ruamel-yaml\"\nversion = \"1.0\"\ndependencies = [\"typing_extensions\"]\n[[package]]\nname = \"typing-extensions\"\nversion = \"4.0\"\n",
            ),
            (
                "pylock.toml",
                "lock-version = \"1.0\"\n[[packages]]\nname = \"ruamel-yaml\"\nversion = \"1.0\"\n",
            ),
            (
                "poetry.lock",
                "[[package]]\nname = \"ruamel.yaml\"\nversion = \"1.0\"\n",
            ),
            ("requirements.txt", "ruamel.yaml==1.0\n"),
        ] {
            std::fs::write(dir.path().join(name), content).expect("write");
        }
        let document = NativeSbomScanner::with_default_parsers()
            .scan_path(dir.path())
            .expect("scan");
        let mut purls: Vec<_> = document.components.iter().flat_map(|c| &c.purl).collect();
        purls.sort();
        assert_eq!(
            purls,
            ["pkg:pypi/ruamel-yaml@1.0", "pkg:pypi/typing-extensions@4.0"]
        );
        assert!(document.unread_inputs.is_empty() && document.warnings.is_empty());
    }

    #[test]
    fn many_packages_and_sources_are_read_in_linear_time() {
        let n = 20_000;
        let list = |entry: &str| -> String {
            let entries: Vec<String> = (0..n).map(|i| entry.replace('#', &i.to_string())).collect();
            entries.join(",")
        };
        let started = std::time::Instant::now();
        let text = format!(
            r#"{{"_meta": {{"sources": [{}, {{"name": "s0", "url": "https://own.example/"}},
                {{"name": "own", "url": "https://own.example/"}}]}},
              "default": {{{}, "private": {{"version": "==1", "index": "own"}},
                "unknown": {{"version": "==1", "index": "nowhere"}}, "any": {{"version": "==1"}}}},
              "develop": {{"first": {{"version": "==1", "index": "s0"}}}}}}"#,
            list(r##"{"name": "s#", "url": "https://pypi.org/simple"}"##),
            list(&format!(
                r##""p#": {{"version": "==1", "index": "s{}"}}"##,
                n - 1
            )),
        );
        let private: Vec<String> = PipfileLockParser
            .parse(&text)
            .iter()
            .filter(|c| is_private(c))
            .map(|c| c.name.clone())
            .collect();
        // Of two sources with one name the first counts.
        assert_eq!(private, ["any", "private", "unknown"]);

        // One package in many versions, each needed by another one.
        let n = 40_000;
        let packages: String = (0..n)
            .map(|i| {
                format!(
                    "[[packages]]\nname = \"a\"\nversion = \"{i}\"\n\
                     dependencies = [{{name = \"a\", version = \"{}\"}}]\n",
                    n - 1 - i
                )
            })
            .collect();
        let parsed = PylockParser.parse(&format!("lock-version = \"1.0\"\n{packages}"));
        assert_eq!(
            parsed[0].dependencies,
            [format!("pkg:pypi/a@{}", n - 1)],
            "{:?}",
            parsed[0]
        );
        assert!(started.elapsed().as_secs() < 10, "{:?}", started.elapsed());
    }
}
