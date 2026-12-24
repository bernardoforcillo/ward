//! Pure-Rust parsers for Python `requirements.txt`, `poetry.lock`, and `uv.lock`
//! with SHA-256 hash extraction and dependency graph resolution.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use crate::models::{Completeness, Component, DependencyScope, SbomEntity};
use crate::sbom::cyclonedx::component_ref;
use crate::sbom::native::license_names;
use crate::sbom::native::util::{
    Known, VCS_URL_PROP, derive_scopes, make_skipped_component, mark_private_registry,
    normalize_vcs_url, parse_author_entity, public_vcs_url, record_archive, record_filename,
    record_platform_files, toml_array_depth, without_userinfo,
};
use crate::sbom::native::{LockfileParser, ParsedLockfile, Roots};
use crate::sbom::purl::normalize_purl;

/// The normalized spelling of a package name (PEP 503, also the rule for `pkg:pypi` PURLs): lower
/// case, with a single `-` for each run of `.`, `-` and `_`. Tools spell the same name differently,
/// so without it several lockfiles of one project would list a package twice.
pub(crate) fn normalize_pypi_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.trim().chars() {
        match c {
            '.' | '-' | '_' if out.ends_with('-') => {}
            '.' | '-' | '_' => out.push('-'),
            c => out.push(c.to_ascii_lowercase()),
        }
    }
    out
}

pub(crate) fn make_pypi_component(name: &str, version: &str, sha256: Option<String>) -> Component {
    let normalized_name = normalize_pypi_name(name);
    let purl = normalize_purl(Some(&format!("pkg:pypi/{normalized_name}@{version}")));
    let mut hashes = BTreeMap::new();
    if let Some(h) = sha256 {
        hashes.insert("SHA-256".to_string(), h);
    }
    let skipped_reason = if purl.is_some() {
        None
    } else {
        Some("invalid or missing PURL".to_string())
    };
    Component {
        component_type: "library".to_string(),
        bom_ref: purl.clone(),
        name: normalized_name,
        version: Some(version.to_string()),
        purl,
        supplier: None,
        licenses: Vec::new(),
        hashes,
        dependencies: Vec::new(),
        properties: BTreeMap::new(),
        skipped_reason,
    }
}

/// Marks the placeholder component of a `-r` include with the path as written in the file.
const INCLUDE_PROP: &str = "pip:requirement-file";
/// Largest requirements file read through an `-r` include.
const MAX_INCLUDE_BYTES: u64 = 16 * 1024 * 1024;

/// Join `\`-continued lines and drop comments, as pip does (`#` inside a URL is not a comment).
fn logical_requirement_lines(content: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    for raw in content.trim_start_matches('\u{feff}').lines() {
        if raw.trim_start().starts_with('#') {
            continue;
        }
        if let Some(head) = raw.trim_end().strip_suffix('\\') {
            current.push_str(head);
            continue;
        }
        current.push_str(raw);
        lines.push(std::mem::take(&mut current));
    }
    lines.push(current);
    for line in &mut lines {
        let comment = line
            .char_indices()
            .zip(std::iter::once(' ').chain(line.chars()))
            .find(|((_, c), previous)| *c == '#' && previous.is_whitespace())
            .map(|((at, _), _)| at);
        *line = line[..comment.unwrap_or(line.len())].trim().to_string();
    }
    lines.retain(|l| !l.is_empty());
    lines
}

/// Value of a pip option written as `-r x`, `-rx`, `--requirement x` or `--requirement=x`.
fn pip_option<'a>(line: &'a str, short: &str, long: &str) -> Option<&'a str> {
    let rest = line
        .strip_prefix(long)
        .or_else(|| line.strip_prefix(short))?;
    let value = rest.trim_start_matches([' ', '\t', '=']);
    Some(value.trim().trim_matches(['"', '\'']))
}

/// A requirement given as a URL or path, named by its `#egg=` fragment or last path segment.
fn direct_requirement(source: &str, name: Option<&str>) -> Component {
    let source = without_userinfo(source);
    let egg = source.split_once("#egg=").map(|(_, egg)| egg);
    let path = source.split(['#', '?']).next().unwrap_or(&source);
    let name = name
        .or_else(|| egg.and_then(|e| e.split(['&', '[']).next()))
        .filter(|n| !n.is_empty())
        .map(normalize_pypi_name);
    // A file or folder name is no package name: keep its dots.
    let last = path.trim_end_matches('/').rsplit('/').next();
    let last = last.filter(|n| !n.is_empty());
    let last = last.unwrap_or("unnamed requirement").to_ascii_lowercase();
    let mut comp = make_skipped_component(
        "pypi",
        &name.unwrap_or(last),
        None,
        "installed from a path or URL, not from PyPI",
    );
    if source.starts_with("git+")
        && let Some(url) = public_vcs_url(&source)
    {
        comp.properties.insert(VCS_URL_PROP.to_string(), url);
    }
    comp
}

/// Exact version of a PEP 440 specifier list: the operand of `==` or `===`, unless it is a prefix
/// match (`==1.4.*`) or not a version at all (`==${VERSION}`).
pub(super) fn pinned_version(specifiers: &str) -> Option<&str> {
    specifiers.split(',').find_map(|clause| {
        let version = clause.trim().strip_prefix("==")?;
        let version = version.strip_prefix('=').unwrap_or(version).trim();
        let valid = version.starts_with(|c: char| c.is_ascii_alphanumeric())
            && version.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'!' | b'-' | b'_')
            });
        valid.then_some(version)
    })
}

pub(super) fn parse_requirement(line: &str) -> Option<Component> {
    if let Some(target) = pip_option(line, "-r", "--requirement") {
        // The target is shown in the SBOM: leave out credentials of a remote file, also in a query.
        let target = match target.contains("://") {
            true => without_userinfo(target.split('?').next().unwrap_or(target)),
            false => target.to_string(),
        };
        let mut comp = make_skipped_component(
            "pypi",
            &format!("-r {target}"),
            None,
            "included requirements file was not read",
        );
        comp.properties.insert(INCLUDE_PROP.to_string(), target);
        return Some(comp);
    }
    if let Some(source) = pip_option(line, "-e", "--editable") {
        // `-e .` installs the scanned project itself.
        let own_project = source
            .split('[')
            .next()
            .is_some_and(|p| matches!(p, "." | "./"));
        return (!own_project).then(|| direct_requirement(source, None));
    }
    if line.starts_with('-') {
        return None;
    }

    // Per-requirement options such as `--hash=sha256:...` follow the specifier.
    let line = line.split(" --").next().unwrap_or(line).trim();
    let name_len = line
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
        .unwrap_or(line.len());
    let (name, mut rest) = line.split_at(name_len);
    rest = rest.trim_start();
    if name.is_empty() || rest.starts_with([':', '/', '+']) || name.ends_with(".whl") {
        let is_source = line.contains(['/', ':']) || name.ends_with(".whl");
        return is_source.then(|| direct_requirement(line, None));
    }
    if let Some(extras) = rest.strip_prefix('[') {
        rest = extras.split_once(']')?.1.trim_start();
    }
    if let Some(source) = rest.strip_prefix('@') {
        return Some(direct_requirement(source.trim(), Some(name)));
    }
    let specifiers = rest.split(';').next().unwrap_or("").trim();
    let specifiers = specifiers.trim_start_matches('(').trim_end_matches(')');
    if let Some(version) = pinned_version(specifiers) {
        return Some(make_pypi_component(name, version, None));
    }
    let reason = if specifiers.is_empty() {
        "no version pinned in the requirements file".to_string()
    } else if specifiers.starts_with(['=', '<', '>', '~', '!']) {
        format!("version not pinned (`{specifiers}`)")
    } else {
        return None; // Prose, not a requirement.
    };
    Some(make_skipped_component(
        "pypi",
        &normalize_pypi_name(name),
        None,
        &reason,
    ))
}

/// Read the target of an `-r` include, refusing anything outside `root`.
fn read_requirement_include(
    root: &Path,
    dir: &Path,
    target: &str,
) -> Result<(PathBuf, String), &'static str> {
    if target.contains("://") {
        return Err("is remote and was not fetched");
    }
    let path = fs::canonicalize(dir.join(target)).map_err(|_| "was not found")?;
    if !path.starts_with(root) {
        return Err("is outside the scanned directory");
    }
    let readable = fs::metadata(&path).is_ok_and(|m| m.is_file() && m.len() <= MAX_INCLUDE_BYTES);
    let text = readable.then(|| fs::read_to_string(&path).ok()).flatten();
    text.map(|t| (path, t)).ok_or("could not be read")
}

/// Replace the `-r` placeholders that parsing `file` appended to `out` (from index `start`) with
/// the requirements of the included files. Includes that cannot be read, or that lie outside
/// `root`, stay in `out` as skipped components. The canonical paths of the files that were read
/// are added to `read`. Returns the positions in `out` of what comes from each included file.
pub(crate) fn follow_requirement_includes(
    root: &Path,
    file: &Path,
    start: usize,
    out: &mut Vec<Component>,
    read: &mut HashSet<PathBuf>,
) -> HashMap<PathBuf, HashSet<usize>> {
    let mut origins: HashMap<PathBuf, HashSet<usize>> = HashMap::new();
    if !out[start..]
        .iter()
        .any(|c| c.properties.contains_key(INCLUDE_PROP))
    {
        return origins;
    }
    let (Ok(root), Ok(file)) = (fs::canonicalize(root), fs::canonicalize(file)) else {
        return origins;
    };
    let mut queue: VecDeque<(PathBuf, Component)> =
        out.drain(start..).map(|c| (file.clone(), c)).collect();
    let mut visited = HashSet::from([file.clone()]);
    while let Some((from, mut comp)) = queue.pop_front() {
        let dir = from.parent().unwrap_or(&root);
        let Some(target) = comp.properties.get(INCLUDE_PROP) else {
            if from != file {
                origins.entry(from).or_default().insert(out.len());
            }
            out.push(comp);
            continue;
        };
        match read_requirement_include(&root, dir, target) {
            Ok((path, text)) => {
                if visited.insert(path.clone()) {
                    let included = RequirementsTxtParser.parse(&text);
                    queue.extend(included.into_iter().map(|c| (path.clone(), c)));
                }
            }
            Err(why) => {
                comp.skipped_reason = Some(format!("included requirements file {why}"));
                out.push(comp);
            }
        }
    }
    read.extend(visited);
    origins
}

/// Whether `content` is running text, such as a help page called `requirements.txt`, and no
/// requirements file.
///
/// pip refuses a file with a single line of words, so ten of them, and as many as there are other
/// lines, prove that nothing installs from it. The words must be those of sentences, because
/// `pip install $(cat requirements.txt)` accepts several names on a line. Anything that could be a
/// version, an option, an archive or a URL speaks for a requirements file.
pub(super) fn is_prose(content: &str) -> bool {
    const SENTENCE_WORDS: [&str; 10] = [
        "the", "this", "is", "are", "was", "of", "in", "to", "and", "when",
    ];
    let lines = logical_requirement_lines(content);
    let mut sentences = 0;
    for line in &lines {
        let words: Vec<&str> = line.split_whitespace().collect();
        let name_len = line
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
            .unwrap_or(line.len());
        let after_name = line[name_len..].trim_start_matches([' ', '\t', '(']);
        let has_specifier = name_len > 0
            && (after_name.starts_with(['<', '>', '~', '!', '@', '[', ';'])
                || after_name.starts_with("=="));
        let is_path = words.len() == 1 && line.contains(['/', '\\']);
        let is_archive = [".whl", ".zip", ".gz", ".tgz"];
        let is_archive = is_archive.iter().any(|end| words[0].ends_with(end));
        if line.starts_with('-') || line.contains("://") || has_specifier || is_path || is_archive {
            return false;
        }
        let has_two_words = after_name.starts_with(|c: char| c.is_ascii_alphanumeric());
        sentences += usize::from(
            name_len > 0
                && has_two_words
                && words
                    .iter()
                    .any(|w| SENTENCE_WORDS.iter().any(|s| s.eq_ignore_ascii_case(w))),
        );
    }
    sentences >= 10 && sentences * 2 >= lines.len()
}

/// Parses `requirements*.txt`. Requirements without an exact version, and those installed from a
/// path or URL, become components with a `skipped_reason` instead of disappearing.
#[derive(Debug, Default, Clone, Copy)]
pub struct RequirementsTxtParser;

impl LockfileParser for RequirementsTxtParser {
    fn ecosystem(&self) -> &'static str {
        "pypi"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name()
            .and_then(|n| n.to_str())
            .map(|n| {
                n == "requirements.txt" || (n.starts_with("requirements") && n.ends_with(".txt"))
            })
            .unwrap_or(false)
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        logical_requirement_lines(content)
            .iter()
            .filter_map(|line| parse_requirement(line))
            .collect()
    }
}

/// Parses `[[package]]` tables from `poetry.lock` and `uv.lock`, extracting SHA-256 hashes
/// and dependency edges (`[package.dependencies]` in Poetry, `dependencies = [...]` in uv).
#[derive(Debug, Default, Clone, Copy)]
pub struct PythonTomlLockParser;

fn parse_quoted_value(line: &str) -> Option<String> {
    let (_, rhs) = line.split_once('=')?;
    let trimmed = rhs.trim();
    if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2 {
        Some(trimmed[1..trimmed.len() - 1].to_string())
    } else {
        None
    }
}

pub(super) fn extract_sha256_token(line: &str) -> Option<String> {
    let idx = line.find("sha256:")?;
    let rest = &line[idx + "sha256:".len()..];
    let hex: String = rest.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() == 64 {
        Some(hex.to_ascii_lowercase())
    } else {
        None
    }
}

/// Dependencies in a line of a uv array: `name`, or `name version` where uv names the version
/// because the lockfile holds several.
fn extract_uv_inline_dep_names(line: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut rest = line;
    while let Some(idx) = rest.find("name") {
        let after = &rest[idx + 4..];
        let trimmed = after.trim_start();
        if let Some(after_eq) = trimmed.strip_prefix('=') {
            let after_eq = after_eq.trim_start();
            if let Some(after_quote) = after_eq.strip_prefix('"')
                && let Some(end) = after_quote.find('"')
            {
                let dep = &after_quote[..end];
                rest = &after_quote[end + 1..];
                let version = rest
                    .split('}')
                    .next()
                    .and_then(|entry| entry.split_once("version = \""))
                    .and_then(|(_, version)| version.split('"').next());
                if !dep.is_empty() {
                    let name = normalize_pypi_name(dep);
                    names.push(match version {
                        Some(version) => format!("{name} {version}"),
                        None => name,
                    });
                }
                continue;
            }
        }
        rest = after;
    }
    names
}

/// `(kind, location)` of a uv `source = { git = "https://..." }` line.
fn parse_uv_source(line: &str) -> Option<(String, String)> {
    let (_, table) = line.split_once('{')?;
    let (kind, rest) = table.split_once('=')?;
    let location = rest.split('"').nth(1).unwrap_or("");
    Some((kind.trim().to_string(), location.to_string()))
}

/// Archive a `sha256:` line of a lockfile belongs to: a file name in Poetry, a URL in uv.
fn locked_archive(line: &str) -> Option<String> {
    ["file = \"", "url = \""].iter().find_map(|key| {
        let (_, rest) = line.split_once(key)?;
        let (value, _) = rest.split_once('"')?;
        (!value.is_empty()).then(|| value.to_string())
    })
}

/// A file a lockfile lists for a package.
pub(super) struct LockedFile {
    /// File name in Poetry, URL in uv.
    pub(super) archive: Option<String>,
    pub(super) sha256: Option<String>,
}

impl LockedFile {
    fn name(&self) -> &str {
        let archive = self.archive.as_deref().unwrap_or("");
        let path = archive.split(['?', '#']).next().unwrap_or(archive);
        path.rsplit('/').next().unwrap_or(path)
    }

    fn is_source(&self) -> bool {
        let name = self.name();
        [".tar.gz", ".zip", ".tar.bz2", ".tar.xz", ".tgz"]
            .iter()
            .any(|end| name.ends_with(end))
            // Old binary archives: `name-1.0.linux-x86_64.tar.gz`, `name-1.0.win32.zip`.
            && ![".linux-", ".macosx-", ".win32", ".win-"]
                .iter()
                .any(|platform| name.contains(platform))
    }

    /// Whether this is a wheel for Python 3 on every platform.
    fn is_universal(&self) -> bool {
        let tags = self.name().strip_suffix("-none-any.whl");
        tags.and_then(|n| n.rsplit('-').next())
            .is_some_and(|python| python.split('.').any(|tag| tag == "py3"))
    }
}

/// The file that is the release as such: the only one, the source archive or the wheel for every
/// platform. `None` when the lockfile lists only builds for several platforms, of which it does
/// not say which one is installed.
pub(super) fn release_file(files: &[LockedFile]) -> Option<&LockedFile> {
    if let [only] = files {
        return Some(only);
    }
    files
        .iter()
        .find(|f| f.is_source())
        .or_else(|| files.iter().find(|f| f.is_universal()))
}

/// The parts of a dotted TOML key or table name: `tool.poetry."a.b"`.
fn toml_key_parts(key: &str) -> Vec<String> {
    let mut parts = vec![String::new()];
    let mut quote = None;
    for c in key.chars() {
        match quote {
            Some(open) if c == open => quote = None,
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == '.' => parts.push(String::new()),
            None if c.is_whitespace() => {}
            _ => {
                if let Some(part) = parts.last_mut() {
                    part.push(c);
                }
            }
        }
    }
    parts
}

/// Whether the key `path` is, or contains, a list of dependencies of a `pyproject.toml`.
fn holds_dependencies(path: &[&str]) -> bool {
    matches!(
        path,
        ["project"]
            | ["project", "dependencies" | "optional-dependencies", ..]
            | ["dependency-groups", ..]
            | ["tool"]
            | ["tool", "poetry"]
            | ["tool", "poetry", "dependencies" | "dev-dependencies", ..]
            | ["tool", "poetry", "group"]
            | ["tool", "poetry", "group", _]
            | ["tool", "poetry", "group", _, "dependencies", ..]
            | ["tool", "pdm"]
            | ["tool", "pdm", "dev-dependencies", ..]
    )
}

/// Names a `pyproject.toml` declares as direct dependencies, or `None` when it uses a form this
/// line-based reader does not know.
pub(super) fn pyproject_direct_names(content: &str) -> Option<Vec<String>> {
    let requirement_name = |raw: &str| {
        let raw = raw.trim();
        let end = raw
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
            .unwrap_or(raw.len());
        normalize_pypi_name(&raw[..end])
    };
    let mut names = Vec::new();
    let mut section: Vec<String> = Vec::new();
    let mut in_array = false;
    let mut found = false;
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !in_array && line.starts_with('[') {
            // `[[...]]` holds several constraints for one name.
            let header = line.split(']').next().unwrap_or(line);
            section = toml_key_parts(header.trim_start_matches('['));
            let path: Vec<&str> = section.iter().map(String::as_str).collect();
            found |= matches!(
                path[..],
                ["project"] | ["tool", "poetry", "dependencies", ..]
            );
            // `[tool.poetry.dependencies.requests]` describes one dependency.
            if let [
                "tool",
                "poetry",
                "dependencies" | "dev-dependencies",
                name,
                ..,
            ]
            | ["tool", "poetry", "group", _, "dependencies", name, ..] = path[..]
                && name != "python"
            {
                names.push(normalize_pypi_name(name));
            }
            continue;
        }
        let path: Vec<&str> = section.iter().map(String::as_str).collect();
        match path[..] {
            ["tool", "poetry", "dependencies" | "dev-dependencies"]
            | ["tool", "poetry", "group", _, "dependencies"] => {
                let (key, _) = line.split_once('=')?;
                // `requests.version = "^2"` is about `requests`.
                let name = normalize_pypi_name(toml_key_parts(key).first()?);
                if name != "python" {
                    names.push(name);
                }
                continue;
            }
            ["tool", "poetry", "dependencies" | "dev-dependencies", ..]
            | ["tool", "poetry", "group", _, "dependencies", ..] => continue,
            _ => {}
        }
        // PEP 621 and PEP 735 arrays of requirement strings.
        let mut items = line;
        if !in_array {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let is_list = match path[..] {
                ["project"] => key.trim() == "dependencies",
                ["project", "optional-dependencies"]
                | ["dependency-groups"]
                | ["tool", "pdm", "dev-dependencies"] => true,
                _ => false,
            };
            if !is_list {
                // The same lists as inline tables or dotted keys.
                let key = toml_key_parts(key);
                let mut full = path;
                full.extend(key.iter().map(String::as_str));
                if holds_dependencies(&full) {
                    return None;
                }
                continue;
            }
            items = value.trim().strip_prefix('[')?;
            in_array = true;
        }
        if items.contains('{') {
            return None;
        }
        let quote = match items.contains('"') {
            true => '"',
            false => '\'',
        };
        let mut parts = items.split(quote);
        while let Some(outside) = parts.next() {
            if outside.contains(']') {
                in_array = false;
                break;
            }
            if outside.contains('#') {
                break;
            }
            if let Some(requirement) = parts.next() {
                names.push(requirement_name(requirement));
            }
        }
    }
    (found && !in_array).then_some(names)
}

/// The packages of a lockfile by [`normalize_pypi_name`], each with its version and ref.
#[derive(Default)]
pub(super) struct LockedPackages(HashMap<String, LockedVersions>);

/// The versions of one package in a lockfile.
struct LockedVersions {
    /// Version and ref of the first entry.
    first: (String, String),
    /// Whether another entry differs from it.
    is_ambiguous: bool,
    /// The first ref of each version.
    refs: HashMap<String, String>,
}

impl LockedPackages {
    pub(super) fn add(&mut self, name: &str, version: &str, id: String) {
        let known = self.0.entry(normalize_pypi_name(name));
        let known = known.or_insert_with(|| LockedVersions {
            first: (version.to_string(), id.clone()),
            is_ambiguous: false,
            refs: HashMap::new(),
        });
        known.is_ambiguous |= known.first.0 != version || known.first.1 != id;
        known.refs.entry(version.to_string()).or_insert(id);
    }

    /// The package `dep` (`name` or `name version`) stands for. `None` when it is not locked, or
    /// when several versions are and `dep` does not say which.
    pub(super) fn resolve(&self, dep: &str) -> Option<&str> {
        let (name, version) = match dep.split_once(' ') {
            Some((name, version)) => (name, Some(version)),
            None => (dep, None),
        };
        let known = self.0.get(&normalize_pypi_name(name))?;
        match version {
            Some(version) => known.refs.get(version).map(String::as_str),
            None => (!known.is_ambiguous).then_some(known.first.1.as_str()),
        }
    }
}

/// Component for a locked package; `source` is where uv or Poetry says it was installed from.
pub(super) fn locked_python_component(
    name: &str,
    version: Option<&str>,
    files: &[LockedFile],
    source: Option<(String, String)>,
) -> Component {
    let release = release_file(files);
    let sha256 = release.and_then(|f| f.sha256.clone());
    let (kind, location) = source.unwrap_or_default();
    let reason = match kind.as_str() {
        "git" => "installed from Git, not from PyPI",
        "url" => "installed from a URL, not from PyPI",
        "editable" | "virtual" | "directory" => "local package, not a PyPI release",
        // A wheel or source archive on disk, not the scanned project itself.
        "path" | "file" => "local archive, not a PyPI release",
        // `registry` (uv), `legacy` (Poetry's private index) or no source at all.
        _ => {
            let mut comp = make_pypi_component(name, version.unwrap_or(""), sha256);
            if !location.is_empty() && !location.starts_with("https://pypi.org/") {
                mark_private_registry(&mut comp);
            }
            match release {
                Some(LockedFile { archive, .. }) => match archive.as_deref() {
                    Some(url) if url.contains("://") => record_archive(&mut comp, url),
                    Some(file) => record_filename(&mut comp, file),
                    None => {}
                },
                None => record_platform_files(
                    &mut comp,
                    files
                        .iter()
                        .filter_map(|f| Some((f.archive.as_deref()?, f.sha256.as_deref()))),
                ),
            }
            return comp;
        }
    };
    let name = normalize_pypi_name(name);
    let mut comp = make_skipped_component("pypi", &name, version, reason);
    if let Some(hash) = sha256 {
        comp.hashes.insert("SHA-256".to_string(), hash);
    }
    if kind == "git"
        && let Some(url) = public_vcs_url(&location)
    {
        comp.properties.insert(VCS_URL_PROP.to_string(), url);
    }
    comp
}

/// The name of a needed package, and what the list that names it is for, if that is known.
type Need = (String, Option<DependencyScope>);

/// A table of a `uv.lock` with lists of dependencies.
#[derive(Clone, Copy)]
enum UvGroups {
    /// The extras of a project.
    Extras,
    /// Dependency groups, of a project or of the workspace.
    Groups,
    /// The table about the whole workspace.
    Manifest,
}

/// The use of what a dependency group of a Python project lists, if the name of the group says it. A
/// lockfile states nothing else about it, and any other group, such as `prod`, can be deployed.
pub(super) fn group_scope(name: &str) -> Option<DependencyScope> {
    match normalize_pypi_name(name).as_str() {
        "test" | "tests" | "testing" => Some(DependencyScope::Test),
        "dev" | "devel" | "develop" | "development" | "lint" | "linting" | "format"
        | "formatting" | "doc" | "docs" | "documentation" | "typing" | "types" | "type-check"
        | "typecheck" | "mypy" | "coverage" | "pre-commit" => Some(DependencyScope::Development),
        _ => None,
    }
}

/// The use of a package that a line of its entry in a `poetry.lock` states: its groups, or its
/// category up to Poetry 1.4.
fn poetry_scope(line: &str) -> Option<DependencyScope> {
    let (key, value) = line.split_once('=')?;
    let value = value.trim();
    let names: Vec<&str> = match key.trim() {
        "category" => vec![value],
        "groups" => {
            let list = value.strip_prefix('[')?.strip_suffix(']')?;
            list.split(',').map(str::trim).collect()
        }
        _ => return None,
    };
    let names: Option<Vec<&str>> = names
        .into_iter()
        .filter(|name| !name.is_empty())
        .map(|name| name.strip_prefix('"')?.strip_suffix('"'))
        .collect();
    let scopes = names?.into_iter().map(|name| match name {
        "main" => Some(DependencyScope::Runtime),
        name => group_scope(name),
    });
    scopes.reduce(DependencyScope::merge)?
}

impl LockfileParser for PythonTomlLockParser {
    fn ecosystem(&self) -> &'static str {
        "pypi"
    }

    fn matches(&self, path: &Path) -> bool {
        matches!(
            path.file_name().and_then(|n| n.to_str()),
            Some("poetry.lock" | "uv.lock")
        )
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        self.parse_graph(content, None).components
    }

    fn manifest(&self) -> Option<&'static str> {
        Some("pyproject.toml")
    }

    fn parse_graph(&self, content: &str, manifest: Option<&str>) -> ParsedLockfile {
        // uv lists the project itself, with a source on this disk.
        let mut members: Vec<String> = Vec::new();
        let mut parsed: Vec<(Component, Vec<Need>)> = Vec::new();
        let mut packages = LockedPackages::default();
        let mut in_package = false;
        let mut in_poetry_deps = false;
        // Open brackets of a uv `dependencies` array.
        let mut uv_deps_depth = 0;
        let mut name: Option<String> = None;
        let mut version: Option<String> = None;
        let mut files: Vec<LockedFile> = Vec::new();
        // Each with what the list of a uv project that names it is for.
        let mut deps: Vec<Need> = Vec::new();
        // What Poetry says the package is used for, before the first table of its entry.
        let mut stated: Option<DependencyScope> = None;
        let mut in_header = false;
        let mut in_poetry_source = false;
        let mut source: Option<(String, String)> = None;

        let mut uv_groups: Option<UvGroups> = None;
        // Open brackets of the list of a group, and what the group is for, unless it lists no dependencies.
        let mut uv_group_depth = 0;
        let mut uv_group: Option<Option<DependencyScope>> = None;
        // What uv names for the workspace instead of a project, such as the groups of its root.
        let mut workspace_deps: Vec<Need> = Vec::new();
        // Names some package needs only for an extra.
        let mut optional: HashSet<String> = HashSet::new();

        let mut flush = |parsed: &mut Vec<(Component, Vec<Need>)>,
                         packages: &mut LockedPackages,
                         name: &mut Option<String>,
                         version: &mut Option<String>,
                         files: &mut Vec<LockedFile>,
                         deps: &mut Vec<Need>,
                         stated: &mut Option<DependencyScope>,
                         source: &mut Option<(String, String)>| {
            let source = source.take();
            let stated = stated.take();
            let files = std::mem::take(files);
            let is_member = source
                .as_ref()
                .is_some_and(|(kind, _)| matches!(kind.as_str(), "editable" | "virtual"));
            let version = version.take();
            // uv leaves out the version of a project that computes it when it is built.
            if let Some(n) = name.take().filter(|_| version.is_some() || is_member) {
                let mut comp = locked_python_component(&n, version.as_deref(), &files, source);
                comp.set_dependency_scope(stated);
                if is_member {
                    members.push(component_ref(&comp));
                }
                packages.add(&n, &version.unwrap_or_default(), component_ref(&comp));
                parsed.push((comp, std::mem::take(deps)));
            } else {
                deps.clear();
            }
        };

        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line == "[[package]]" {
                flush(
                    &mut parsed,
                    &mut packages,
                    &mut name,
                    &mut version,
                    &mut files,
                    &mut deps,
                    &mut stated,
                    &mut source,
                );
                in_package = true;
                in_header = true;
                in_poetry_source = false;
                uv_groups = None;
                in_poetry_deps = false;
                uv_deps_depth = 0;
                continue;
            }
            in_poetry_source &= !line.starts_with('[');
            in_header &= !line.starts_with('[');
            if line == "[package.source]" {
                in_poetry_source = in_package;
            }
            if line == "[package.dependencies]" {
                uv_groups = None;
                in_poetry_deps = in_package;
                uv_deps_depth = 0;
                continue;
            }
            if line.starts_with('[') && line != "[[package]]" {
                if !line.starts_with("[package.") {
                    flush(
                        &mut parsed,
                        &mut packages,
                        &mut name,
                        &mut version,
                        &mut files,
                        &mut deps,
                        &mut stated,
                        &mut source,
                    );
                    in_package = false;
                }
                in_poetry_deps = false;
                uv_deps_depth = 0;
                // uv keeps extras and development groups apart from `dependencies`.
                uv_groups = match line {
                    "[package.optional-dependencies]" if in_package => Some(UvGroups::Extras),
                    "[package.dev-dependencies]" if in_package => Some(UvGroups::Groups),
                    "[manifest.dependency-groups]" => Some(UvGroups::Groups),
                    "[manifest]" => Some(UvGroups::Manifest),
                    _ => None,
                };
                uv_group_depth = 0;
                continue;
            }
            if let Some(kind) = uv_groups {
                if uv_group_depth == 0 {
                    let key = line.split_once('=').map_or("", |(key, _)| key);
                    let key = key.trim().trim_matches(['"', '\'']);
                    uv_group = match kind {
                        UvGroups::Extras => Some(Some(DependencyScope::Runtime)),
                        UvGroups::Groups => Some(group_scope(key)),
                        // The other lists of the table are constraints and the like.
                        UvGroups::Manifest => (key == "requirements").then_some(None),
                    };
                }
                uv_group_depth = toml_array_depth(line, uv_group_depth);
                if let Some(scope) = uv_group {
                    let list = if in_package {
                        &mut deps
                    } else {
                        &mut workspace_deps
                    };
                    let names = extract_uv_inline_dep_names(line).into_iter();
                    list.extend(names.map(|name| (name, scope)));
                }
                continue;
            }
            if !in_package || line.is_empty() || line.starts_with('#') {
                continue;
            }
            if in_poetry_source {
                if let Some(value) = parse_quoted_value(line) {
                    let (kind, location) = source.get_or_insert_default();
                    if line.starts_with("type") {
                        *kind = value;
                    } else if line.starts_with("url") {
                        *location = value;
                    }
                }
                continue;
            }
            if in_poetry_deps {
                if let Some((dep_key, value)) = line.split_once('=') {
                    let dep_name = normalize_pypi_name(dep_key.trim().trim_matches('"'));
                    // An optional dependency belongs to an extra, and is locked only if used.
                    if value.contains("optional = true") {
                        optional.insert(dep_name.clone());
                    }
                    // Several constraints for one name continue on lines that start with `{`.
                    let is_name = dep_name.starts_with(|c: char| c.is_ascii_alphanumeric());
                    if is_name && dep_name != "python" {
                        deps.push((dep_name, Some(DependencyScope::Runtime)));
                    }
                }
                continue;
            }
            if uv_deps_depth > 0 {
                for dep_name in extract_uv_inline_dep_names(line) {
                    deps.push((dep_name, Some(DependencyScope::Runtime)));
                }
                uv_deps_depth = toml_array_depth(line, uv_deps_depth);
                continue;
            }
            if line.starts_with("dependencies") && line.contains('[') {
                for dep_name in extract_uv_inline_dep_names(line) {
                    deps.push((dep_name, Some(DependencyScope::Runtime)));
                }
                uv_deps_depth = toml_array_depth(line, 0);
            } else if line.starts_with("source = {") && source.is_none() {
                source = parse_uv_source(line);
            } else if line.starts_with("name") && name.is_none() {
                name = parse_quoted_value(line);
            } else if line.starts_with("version") && version.is_none() {
                version = parse_quoted_value(line);
            } else if in_header && stated.is_none() && line.starts_with(['g', 'c']) {
                stated = poetry_scope(line);
            } else if line.contains("hash = \"") || line.contains("sha256:") {
                files.push(LockedFile {
                    archive: locked_archive(line),
                    sha256: extract_sha256_token(line),
                });
            }
        }
        flush(
            &mut parsed,
            &mut packages,
            &mut name,
            &mut version,
            &mut files,
            &mut deps,
            &mut stated,
            &mut source,
        );

        let mut incomplete = BTreeSet::new();
        let mut out = Vec::with_capacity(parsed.len());
        let mut seeds = Vec::new();
        let is_limited = |scope: Option<DependencyScope>| {
            scope.is_some_and(|scope| scope != DependencyScope::Runtime)
        };
        // Whether something that is not only for development could not be found.
        let mut is_missing = false;
        for (dep, scope) in workspace_deps {
            match packages.resolve(&dep) {
                Some(target) => seeds.push((target.to_string(), scope)),
                None => is_missing |= !is_limited(scope),
            }
        }
        for (mut comp, dep_names) in parsed {
            let self_ref = component_ref(&comp);
            let is_member = members.contains(&self_ref);
            let mut known = Known::default();
            for (dep, scope) in dep_names {
                match packages.resolve(&dep) {
                    Some(target) if target != self_ref => {
                        if is_member {
                            seeds.push((target.to_string(), scope));
                        }
                        known.push(&mut comp.dependencies, target.to_string());
                    }
                    Some(_) => {}
                    None if optional.contains(&dep)
                        && !packages.0.contains_key(&normalize_pypi_name(&dep)) => {}
                    None => {
                        is_missing |= is_member && !is_limited(scope);
                        incomplete.insert(self_ref.clone());
                    }
                }
            }
            out.push(comp);
        }

        if !members.is_empty() && !is_missing {
            derive_scopes(
                &mut out,
                &seeds,
                &members.iter().cloned().collect(),
                &incomplete,
            );
        }
        let roots = if members.is_empty() {
            manifest.and_then(pyproject_direct_names).map(|names| {
                let mut roots = Roots::default();
                for name in names.iter().filter(|n| !n.is_empty()) {
                    roots.add(packages.resolve(name));
                }
                roots
            })
        } else {
            let mut roots = Roots::default();
            for comp in &out {
                let id = component_ref(comp);
                if members.contains(&id) {
                    roots.add(Some(&id));
                    for dep in &comp.dependencies {
                        roots.add(Some(dep));
                    }
                    if incomplete.contains(&id) {
                        roots.add(None);
                    }
                }
            }
            Some(roots)
        };
        ParsedLockfile::new(out, Completeness::Complete, incomplete, roots)
    }
}

/// Parses the lockfile that uv writes next to a script with dependencies of its own, such as
/// `sync.py.lock`. It has the format of `uv.lock`; a `pyproject.toml` in the folder does not concern it.
#[derive(Debug, Default, Clone, Copy)]
pub struct UvScriptLockParser;

/// Whether `name` can be the name of such a file. Tools that lock a file while they use it also
/// create one, without packages.
pub(crate) fn is_script_lock(name: &str) -> bool {
    name.len() > ".py.lock".len() && name.ends_with(".py.lock")
}

impl LockfileParser for UvScriptLockParser {
    fn ecosystem(&self) -> &'static str {
        "pypi"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(is_script_lock)
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        PythonTomlLockParser.parse(content)
    }

    fn parse_graph(&self, content: &str, _manifest: Option<&str>) -> ParsedLockfile {
        PythonTomlLockParser.parse_graph(content, None)
    }
}

/// Public and local part of a version in the spelling of PEP 440, under which `2023.07.22` equals
/// `2023.7.22` and `1.0` equals `v1.0.0`. What is no PEP 440 version stays as it is.
fn pep440_key(version: &str) -> (String, Option<String>) {
    let version = version.trim().to_ascii_lowercase();
    let (public, local) = match version.split_once('+') {
        Some((public, local)) => (public, Some(local)),
        None => (version.as_str(), None),
    };
    let local = local.map(|local| {
        let parts = local.split(['.', '-', '_']).map(|part| match part {
            "" => "",
            digits if digits.bytes().all(|b| b.is_ascii_digit()) => without_zeros(digits),
            text => text,
        });
        parts.collect::<Vec<_>>().join(".")
    });
    let public = pep440_public(public).unwrap_or_else(|| public.to_string());
    (public, local)
}

fn without_zeros(digits: &str) -> &str {
    match digits.trim_start_matches('0') {
        "" => "0",
        number => number,
    }
}

/// Split the digits `text` starts with from the rest, without leading zeros.
fn leading_number(text: &str) -> Option<(&str, &str)> {
    let end = text.find(|c: char| !c.is_ascii_digit());
    let (digits, rest) = text.split_at(end.unwrap_or(text.len()));
    (!digits.is_empty()).then(|| (without_zeros(digits), rest))
}

fn pep440_public(version: &str) -> Option<String> {
    let version = version.strip_prefix('v').unwrap_or(version);
    let (epoch, version) = match version.split_once('!') {
        Some((epoch, rest)) => match leading_number(epoch)? {
            (epoch, "") => (epoch, rest),
            _ => return None,
        },
        None => ("0", version),
    };
    let (first, mut rest) = leading_number(version)?;
    let mut release = vec![first];
    while let Some((number, after)) = rest.strip_prefix('.').and_then(leading_number) {
        release.push(number);
        rest = after;
    }
    while release.len() > 1 && release.last() == Some(&"0") {
        release.pop();
    }
    let mut out = format!("{epoch}!{}", release.join("."));

    let without_separator = |text| str::strip_prefix(text, ['.', '-', '_']).unwrap_or(text);
    let groups: [&[(&str, &str)]; 3] = [
        &[
            ("alpha", "a"),
            ("a", "a"),
            ("beta", "b"),
            ("b", "b"),
            ("preview", "rc"),
            ("pre", "rc"),
            ("rc", "rc"),
            ("c", "rc"),
        ],
        &[("post", ".post"), ("rev", ".post"), ("r", ".post")],
        &[("dev", ".dev")],
    ];
    for (index, group) in groups.iter().enumerate() {
        // `1.0-1` is a post release, too.
        if index == 1
            && let Some((number, after)) = rest.strip_prefix('-').and_then(leading_number)
        {
            out.push_str(&format!(".post{number}"));
            rest = after;
            continue;
        }
        let text = without_separator(rest);
        let found = group
            .iter()
            .find_map(|(word, name)| Some((*name, text.strip_prefix(word)?)));
        if let Some((name, after)) = found {
            let (number, after) = leading_number(without_separator(after)).unwrap_or(("0", after));
            out.push_str(name);
            out.push_str(number);
            rest = after;
        }
    }
    rest.is_empty().then_some(out)
}

#[derive(Debug, Default)]
struct DistInfoMeta {
    version: Option<String>,
    licenses: Vec<String>,
    supplier: Option<SbomEntity>,
    vcs_url: Option<String>,
    requires: Vec<String>,
}

/// Name and version that the metadata of an installed package states, the requirements in it, and
/// a component with the license, creator and repository.
pub(super) fn parse_installed_metadata(content: &str) -> Option<(Component, Vec<String>)> {
    let (name, meta) = parse_dist_info_metadata(content)?;
    let mut comp = make_pypi_component(&name, meta.version.as_deref()?, None);
    comp.licenses = meta.licenses;
    comp.supplier = meta.supplier;
    if let Some(vcs) = meta.vcs_url {
        comp.properties.insert(VCS_URL_PROP.to_string(), vcs);
    }
    Some((comp, meta.requires))
}

/// Who `Author-email` or `Maintainer-email` names first, and with an address alone the `name` from
/// the field beside it.
fn first_contact(emails: &str, name: Option<&str>, url: Option<String>) -> Option<SbomEntity> {
    let mut is_quoted = false;
    let first = emails.split(|c: char| {
        is_quoted ^= c == '"';
        c == ',' && !is_quoted
    });
    let first = first.into_iter().next()?.replace('"', "");
    let mut entity = parse_author_entity(&first, url)?;
    if entity.email.is_none() && entity.name.contains('@') {
        let email = std::mem::take(&mut entity.name);
        entity.name = name.unwrap_or(&email).to_string();
        entity.email = Some(email);
    }
    Some(entity)
}

fn parse_dist_info_metadata(content: &str) -> Option<(String, DistInfoMeta)> {
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut license_expr: Option<String> = None;
    let mut license: Option<String> = None;
    let mut classifiers: Vec<&str> = Vec::new();
    let mut requires: Vec<String> = Vec::new();
    let mut author: Option<String> = None;
    let mut author_email: Option<String> = None;
    let mut maintainer: Option<String> = None;
    let mut maintainer_email: Option<String> = None;
    let mut homepage: Option<String> = None;
    let mut vcs_url: Option<String> = None;

    let mut lines = content.lines().peekable();
    while let Some(raw_line) = lines.next() {
        // RFC 822 headers end at the first empty line. One of spaces belongs to a license text.
        if raw_line.is_empty() {
            break;
        }
        if raw_line.starts_with(' ') || raw_line.starts_with('\t') {
            continue;
        }
        let Some((k, v)) = raw_line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if val.is_empty() || val.eq_ignore_ascii_case("UNKNOWN") {
            continue;
        }
        match key {
            "Name" => name = Some(normalize_pypi_name(val)),
            "Version" => version = Some(val.to_string()),
            "License-Expression" => license_expr = Some(val.to_string()),
            "License" if val.len() <= 80 && !val.eq_ignore_ascii_case("NONE") => {
                // The first line of a whole text is no name.
                let has_more = lines.peek().is_some_and(|l| l.starts_with([' ', '\t']));
                license =
                    license_names::to_spdx(val).or_else(|| (!has_more).then(|| val.to_string()));
            }
            "Classifier" if val.starts_with("License ::") => classifiers.push(val),
            "Requires-Dist" => requires.push(val.to_string()),
            "Author" => author = Some(val.to_string()),
            "Author-email" => author_email = Some(val.to_string()),
            "Maintainer" => maintainer = Some(val.to_string()),
            "Maintainer-email" => maintainer_email = Some(val.to_string()),
            "Home-page" => homepage = Some(val.to_string()),
            "Project-URL" => {
                if let Some((label, url)) = val.split_once(',') {
                    let lbl = label.trim().to_ascii_lowercase();
                    let url_str = url.trim();
                    if matches!(
                        lbl.as_str(),
                        "repository" | "source" | "source code" | "code" | "github"
                    ) {
                        if let Some(norm) = normalize_vcs_url(url_str) {
                            vcs_url = Some(norm);
                        }
                    } else if homepage.is_none()
                        && matches!(lbl.as_str(), "homepage" | "home")
                        && !url_str.is_empty()
                    {
                        homepage = Some(url_str.to_string());
                    }
                }
            }
            _ => {}
        }
    }

    let pkg_name = name?;
    let fallback_url = vcs_url.clone().or(homepage);
    let supplier = author_email
        .as_deref()
        .and_then(|s| first_contact(s, author.as_deref(), fallback_url.clone()))
        .or_else(|| {
            author
                .as_deref()
                .and_then(|s| parse_author_entity(s, fallback_url.clone()))
        })
        .or_else(|| {
            maintainer_email
                .as_deref()
                .and_then(|s| first_contact(s, maintainer.as_deref(), fallback_url.clone()))
        })
        .or_else(|| {
            maintainer
                .as_deref()
                .and_then(|s| parse_author_entity(s, fallback_url.clone()))
        });
    let licenses = match (license_expr, license) {
        (Some(expression), _) => vec![expression],
        (None, Some(stated)) if license_names::to_spdx(&stated).is_some() => vec![stated],
        // A classifier says more than a text such as `BSD` or none. Where they contradict each other,
        // nothing tells which one is right.
        (None, stated) => {
            let classified = license_names::of_classifiers(&classifiers);
            let stated = stated.filter(|stated| {
                let id = classified.as_deref();
                !id.is_some_and(|id| license_names::refines(id, stated))
            });
            stated.into_iter().chain(classified).collect()
        }
    };

    Some((
        pkg_name,
        DistInfoMeta {
            version,
            licenses,
            supplier,
            vcs_url,
            requires,
        },
    ))
}

fn find_site_packages_dirs(base: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for venv_name in [".venv", "venv", "env"] {
        let venv = base.join(venv_name);
        if !venv.is_dir() {
            continue;
        }
        let win_sp = venv.join("Lib").join("site-packages");
        if win_sp.is_dir() {
            dirs.push(win_sp);
        }
        let unix_lib = venv.join("lib");
        if let Ok(entries) = fs::read_dir(&unix_lib) {
            for entry in entries.flatten() {
                let sp = entry.path().join("site-packages");
                if sp.is_dir() {
                    dirs.push(sp);
                }
            }
        }
    }
    dirs
}

/// Enrich `pkg:pypi/*` components with `licenses`, creator `supplier`, and `vcs` URLs
/// from local virtual environment `*.dist-info/METADATA` files when present. Metadata of another
/// version than the locked one says nothing about it.
pub(crate) fn enrich_python_components_from_venv(root: &Path, components: &mut [Component]) {
    let has_pypi = components.iter().any(|c| {
        c.purl
            .as_deref()
            .map(|p| p.starts_with("pkg:pypi/"))
            .unwrap_or(false)
    });
    if !has_pypi {
        return;
    }

    let base_dir = if root.is_file() {
        root.parent().unwrap_or(root)
    } else {
        root
    };
    let sp_dirs = find_site_packages_dirs(base_dir);
    if sp_dirs.is_empty() {
        return;
    }

    // By name and public version, each with its local version.
    type Installed = Vec<(Option<String>, DistInfoMeta)>;
    let mut meta_map: HashMap<(String, Option<String>), Installed> = HashMap::new();
    let split = |version: Option<&str>| match version.map(pep440_key) {
        Some((public, local)) => (Some(public), local),
        None => (None, None),
    };
    for sp in sp_dirs {
        let Ok(entries) = fs::read_dir(&sp) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(dir_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !dir_name.ends_with(".dist-info") {
                continue;
            }
            if let Ok(text) = fs::read_to_string(path.join("METADATA"))
                && let Some((pkg_name, meta)) = parse_dist_info_metadata(&text)
            {
                let (public, local) = split(meta.version.as_deref());
                let key = (normalize_pypi_name(&pkg_name), public);
                meta_map.entry(key).or_default().push((local, meta));
            }
        }
    }

    if meta_map.is_empty() {
        return;
    }

    for comp in components.iter_mut() {
        let is_pypi = comp
            .purl
            .as_deref()
            .map(|p| p.starts_with("pkg:pypi/"))
            .unwrap_or(false);
        if !is_pypi {
            continue;
        }
        let (public, local) = split(comp.version.as_deref());
        let Some(installed) = meta_map.get(&(normalize_pypi_name(&comp.name), public)) else {
            continue;
        };
        // A pin without a local version, as `2.1.0`, also accepts a build of it, as `2.1.0+cpu`.
        let same = installed.iter().find(|(other, _)| *other == local);
        let build = || installed.first().filter(|_| local.is_none());
        let Some((_, meta)) = same.or_else(build) else {
            continue;
        };
        if comp.licenses.is_empty() {
            comp.licenses = meta.licenses.clone();
        }
        if comp.supplier.is_none() {
            comp.supplier = meta.supplier.clone();
        }
        if let Some(vcs) = &meta.vcs_url {
            comp.properties
                .entry(VCS_URL_PROP.to_string())
                .or_insert_with(|| vcs.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_one(line: &str) -> Component {
        let mut comps = RequirementsTxtParser.parse(line);
        assert_eq!(comps.len(), 1, "{line}");
        comps.remove(0)
    }

    #[test]
    fn exact_pins_are_looked_up_with_a_valid_version() {
        for (line, purl) in [
            ("jinja2===2.0", "pkg:pypi/jinja2@2.0"),
            ("numpy==1.19.0,<2", "pkg:pypi/numpy@1.19.0"),
            ("numpy>=1,==1.19.0", "pkg:pypi/numpy@1.19.0"),
            (
                "Foo_Bar[a,b] == 1.0 ; python_version > '3'",
                "pkg:pypi/foo-bar@1.0",
            ),
            ("django==3.0;python_version>\"3\"", "pkg:pypi/django@3.0"),
            ("a (==1.0)", "pkg:pypi/a@1.0"),
            ("\u{feff}a==1.0 # note", "pkg:pypi/a@1.0"),
            ("a==1.0 \\\n  --hash=sha256:00", "pkg:pypi/a@1.0"),
        ] {
            let comp = parse_one(line);
            assert_eq!(comp.purl.as_deref(), Some(purl), "{line}");
        }
    }

    #[test]
    fn requirements_without_an_exact_version_stay_visible() {
        for (line, name) in [
            ("flask", "flask"),
            ("requests>=2.0", "requests"),
            ("pyyaml~=5.1", "pyyaml"),
            ("urllib3==1.26.*", "urllib3"),
            ("a==${VERSION}", "a"),
            ("pkg @ https://example.com/pkg-1.0.zip#sha256=00", "pkg"),
            ("-e git+https://github.com/o/r.git#egg=thing", "thing"),
            ("git+https://tok@github.com/o/r.git@main", "r.git@main"),
            ("./vendor/local-lib", "local-lib"),
        ] {
            let comp = parse_one(line);
            assert_eq!(comp.name, name, "{line}");
            assert_eq!(comp.purl, None, "{line}");
            assert_eq!(comp.version, None, "{line}");
            assert!(comp.skipped_reason.is_some(), "{line}");
        }
        for ignored in [
            "-e .",
            "--index-url https://x/",
            "-c constraints.txt",
            "Some prose",
        ] {
            assert!(RequirementsTxtParser.parse(ignored).is_empty(), "{ignored}");
        }
    }

    #[test]
    fn includes_are_followed_only_inside_the_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("project");
        fs::create_dir_all(root.join("reqs")).expect("mkdir");
        fs::write(dir.path().join("outside.txt"), "secret==1.0\n").expect("write");
        fs::write(
            root.join("reqs/base.in"),
            "django==3.0\n-r ../requirements.txt\n-r more.in\n",
        )
        .expect("write");
        fs::write(root.join("reqs/more.in"), "flask\n").expect("write");
        let main = root.join("requirements.txt");
        let content = "-r reqs/base.in\n--requirement=../outside.txt\n-r missing.txt\n\
                       -r https://user:tok@example.com/r.txt\n";
        fs::write(&main, content).expect("write");

        let mut comps = RequirementsTxtParser.parse(content);
        let mut read = HashSet::new();
        follow_requirement_includes(&root, &main, 0, &mut comps, &mut read);
        let real = |name: &str| fs::canonicalize(root.join(name)).expect("canonicalize");
        assert_eq!(
            read,
            ["requirements.txt", "reqs/base.in", "reqs/more.in"]
                .map(real)
                .into()
        );
        let mut seen: Vec<(&str, &str)> = comps
            .iter()
            .map(|c| (c.name.as_str(), c.skipped_reason.as_deref().unwrap_or("")))
            .collect();
        seen.sort_unstable();
        let include = "included requirements file";
        assert_eq!(
            seen,
            [
                (
                    "-r ../outside.txt",
                    format!("{include} is outside the scanned directory").as_str()
                ),
                (
                    "-r https://example.com/r.txt",
                    format!("{include} is remote and was not fetched").as_str()
                ),
                (
                    "-r missing.txt",
                    format!("{include} was not found").as_str()
                ),
                ("django", ""),
                ("flask", "no version pinned in the requirements file"),
            ]
        );
    }

    #[test]
    fn local_and_git_packages_in_lockfiles_get_no_pypi_purl() {
        let uv = PythonTomlLockParser.parse(
            "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n\
             dependencies = [\n    { name = \"fork\" },\n]\n\n[[package]]\nname = \"fork\"\n\
             version = \"2.0\"\nsource = { git = \"https://github.com/o/fork?rev=x#abc\" }\n\n\
             [[package]]\nname = \"idna\"\nversion = \"3.7\"\n\
             source = { registry = \"https://pypi.org/simple\" }\n",
        );
        let poetry = PythonTomlLockParser.parse(
            "[[package]]\nname = \"fork\"\nversion = \"2.0\"\n\n[package.source]\n\
             type = \"git\"\nurl = \"https://github.com/o/fork.git\"\nreference = \"HEAD\"\n\n\
             [[package]]\nname = \"idna\"\nversion = \"3.7\"\n\n[package.source]\n\
             type = \"legacy\"\nurl = \"https://pypi.example.com/simple\"\n",
        );
        assert_eq!(uv[0].purl, None);
        assert_eq!(uv[0].dependencies, ["pypi:fork@2.0"]);
        for comps in [&uv[1..], &poetry] {
            assert_eq!(comps[0].purl, None);
            assert_eq!(
                comps[0].properties[VCS_URL_PROP],
                "https://github.com/o/fork"
            );
            assert_eq!(comps[1].purl.as_deref(), Some("pkg:pypi/idna@3.7"));
        }
    }

    #[test]
    fn uv_dependencies_after_an_extra_are_kept() {
        let locked = |name: &str| {
            format!(
                "\n[[package]]\nname = \"{name}\"\nversion = \"1\"\nsource = {{ registry = \"https://pypi.org/simple\" }}\n"
            )
        };
        let packages: String = ["fastapi", "httpx", "psycopg"].map(locked).concat();
        let multiline = "[\n    { name = \"fastapi\", extra = [\"standard\"] },\n    \
                         { name = \"httpx\" },\n    { name = \"psycopg\", extra = [\"binary\"] },\n]";
        for list in [multiline.to_string(), multiline.replace('\n', "")] {
            let uv = PythonTomlLockParser.parse_graph(
                &format!(
                    "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = {{ editable = \".\" }}\n\
                     dependencies = {list}\n{packages}"
                ),
                None,
            );
            let direct = ["fastapi", "httpx", "psycopg"].map(|n| format!("pkg:pypi/{n}@1"));
            assert_eq!(uv.components[0].dependencies, direct);
            assert_eq!(uv.root_dependencies[1..], direct);
            assert_eq!(uv.root_completeness, Completeness::Complete);
        }
    }

    #[test]
    fn poetry_dependencies_with_a_table_of_their_own_are_direct() {
        let names = |content: &str| pyproject_direct_names(content);
        let expected = Some(
            ["idna", "requests", "ruamel-yaml", "ms", "b"]
                .map(String::from)
                .into(),
        );
        assert_eq!(
            names(
                "[tool.poetry]\nname = \"x\"\n\n[tool.poetry.dependencies]\npython = \"^3.9\"\n\
                 idna = \"3.7\"\n\n[tool.poetry.dependencies.requests]\nversion = \"^2\"\n\
                 extras = [\n  \"socks\",\n]\n\n[tool.poetry.dependencies.\"ruamel.yaml\"]\n\
                 version = \"*\"\n\n[tool.poetry.dev-dependencies.ms]\nversion = \"1\"\n\n\
                 [[tool.poetry.group.dev.dependencies.b]]\nversion = \"1\"\n\n\
                 [tool.poetry.dependencies.python]\nversion = \"^3.9\"\n"
            ),
            expected
        );
        assert_eq!(
            names("[tool.poetry.dependencies]\na.version = \"1\"\n"),
            Some(vec!["a".to_string()])
        );
        // Forms that are not read are not taken for an empty list.
        for other in [
            "[tool.poetry]\ndependencies = { a = \"1\" }\n[tool.poetry.dependencies]\n",
            "[tool.poetry.dependencies]\n[tool.poetry.group.dev]\ndependencies.a = \"1\"\n",
            "[project]\noptional-dependencies.x = [\"a\"]\n",
            "project.dependencies = [\"a\"]\n[tool.poetry.dependencies]\nb = \"1\"\n",
        ] {
            assert_eq!(names(other), None, "{other}");
        }
        for complete in [
            "[project]\nname = \"x\"\ndynamic = [\"version\"]\n[project.urls]\na = \"b\"\n",
            "[tool.poetry]\npackages = [{ include = \"x\" }]\n[tool.poetry.group.docs]\n\
             optional = true\n[tool.poetry.dependencies]\n",
        ] {
            assert_eq!(names(complete), Some(Vec::new()), "{complete}");
        }
    }

    #[test]
    fn the_file_of_one_platform_is_not_the_file_of_the_release() {
        use crate::sbom::cyclonedx::{archive_url, component_filename};
        use crate::sbom::native::util::PLATFORM_FILES_PROP;
        const MAC: &str = "cffi-1.16.0-cp310-cp310-macosx_10_9_x86_64.whl";
        const LINUX: &str = "cffi-1.16.0-cp310-cp310-linux_armv6l.whl";
        const HOST: &str = "https://files.pythonhosted.org/packages/ab/";
        // Every file has another digest: its position, repeated.
        let locks = |files: &[&str]| {
            let line = |key: &str, base: &str| -> String {
                let entry = |(i, f): (usize, &&str)| {
                    let digest = i.to_string().repeat(64);
                    format!("    {{{key} = \"{base}{f}\", hash = \"sha256:{digest}\"}},\n")
                };
                files.iter().enumerate().map(entry).collect()
            };
            [("file", ""), ("url", HOST)].map(|(key, base)| {
                let lock = format!(
                    "[[package]]\nname = \"cffi\"\nversion = \"1.16.0\"\nfiles = [\n{}]\n",
                    line(key, base)
                );
                PythonTomlLockParser.parse(&lock).remove(0)
            })
        };
        for (files, chosen) in [
            (vec![MAC, LINUX, "cffi-1.16.0.tar.gz"], 2),
            (vec![MAC, "cffi-1.16.0-py2.py3-none-any.whl"], 1),
            (
                vec!["cffi-1.16.0.linux-x86_64.tar.gz", "cffi-1.16.0.zip"],
                1,
            ),
            (vec![MAC], 0),
        ] {
            let [poetry, uv] = locks(&files);
            for comp in [&poetry, &uv] {
                let name = files[chosen].to_string();
                assert_eq!(component_filename(comp), Some((name, false)));
                assert_eq!(comp.hashes["SHA-256"], chosen.to_string().repeat(64));
            }
            assert_eq!(archive_url(&uv), Some(format!("{HOST}{}", files[chosen])));
        }
        for comp in locks(&[MAC, LINUX]) {
            assert_eq!(component_filename(&comp), None);
            assert_eq!(archive_url(&comp), None);
            assert!(comp.hashes.is_empty());
            assert_eq!(
                comp.properties[PLATFORM_FILES_PROP],
                format!(
                    "{MAC} sha256:{}; {LINUX} sha256:{}",
                    "0".repeat(64),
                    "1".repeat(64)
                )
            );
        }
    }

    #[test]
    fn installed_metadata_describes_only_its_own_version() {
        let dir = tempfile::tempdir().expect("tempdir");
        let info = dir.path().join(".venv/Lib/site-packages/a-1.0.dist-info");
        fs::create_dir_all(&info).expect("mkdir");
        fs::write(
            info.join("METADATA"),
            "Name: a\nVersion: 1.0\nLicense: MIT\nAuthor: Old\nHome-page: https://u:SECRET@a.example\n\
             Project-URL: Source, https://u:SECRET@git.example/a\n\n",
        )
        .expect("write");
        let mut comps = ["1.0", "2.0"].map(|v| make_pypi_component("a", v, None));
        enrich_python_components_from_venv(dir.path(), &mut comps);
        assert_eq!(comps[0].licenses, ["MIT"]);
        assert_eq!(comps[0].properties[VCS_URL_PROP], "https://git.example/a");
        assert!(comps[1].licenses.is_empty() && comps[1].supplier.is_none());
        assert!(!format!("{comps:?}").contains("SECRET"));
    }

    #[test]
    fn installed_metadata_is_found_under_every_spelling_of_the_version() {
        let license = |pin: &str, installed: &str| {
            let dir = tempfile::tempdir().expect("tempdir");
            let info = dir.path().join(".venv/Lib/site-packages/a.dist-info");
            fs::create_dir_all(&info).expect("mkdir");
            let text = format!("Name: a\nVersion: {installed}\nLicense: MPL-2.0\n\n");
            fs::write(info.join("METADATA"), text).expect("write");
            let mut comps = [make_pypi_component("a", pin, None)];
            enrich_python_components_from_venv(dir.path(), &mut comps);
            comps[0].licenses.first().cloned()
        };
        for (pin, installed) in [
            ("2023.07.22", "2023.7.22"),
            ("4.2.0", "4.2"),
            ("v1.0", "1"),
            ("2.1.0", "2.1.0+cpu"),
            ("2.1+CPU.01", "2.1.0+cpu-1"),
            ("1.0-Alpha.1", "1.0a1"),
            ("1.0.c", "1.0rc0"),
            ("1.0-1", "1.0.post1"),
            ("1.0a.dev", "1.0a0.dev0"),
            ("1.0rev2-dev3", "1.0.post2.dev3"),
            ("0!1.0", "1.0"),
            ("2004d", "2004D"),
        ] {
            assert_eq!(license(pin, installed).as_deref(), Some("MPL-2.0"), "{pin}");
        }
        for (pin, installed) in [
            ("2.1.0+cu118", "2.1.0+cpu"),
            ("2.1.0+cpu", "2.1.0"),
            ("1.0", "1.0rc1"),
            ("1.0", "1.0.post1"),
            ("1.0", "1!1.0"),
            ("1.10", "1.1"),
            ("1.0", "1.0.é"),
        ] {
            assert_eq!(license(pin, installed), None, "{pin}");
        }
    }

    #[test]
    fn credentials_in_a_requirement_are_written_nowhere() {
        for line in [
            "https://u:SECRET@host",
            "a @ git+https://u:SECRET@host/a.git",
            "-e git+https://SECRET@host/a.git",
            "-r https://u:SECRET@host/r.txt?token=SECRET",
        ] {
            assert!(
                !format!("{:?}", parse_one(line)).contains("SECRET"),
                "{line}"
            );
        }
    }

    #[test]
    fn only_running_text_is_no_requirements_file() {
        let text = "This is the list of what the server needs.\n".repeat(12);
        assert!(is_prose(&text));
        assert!(is_prose(&format!("{text}\nstorage\n=======\n")));
        // Whatever pip or a shell could install something from stays a requirements file.
        for line in [
            "flask==3.0.0",
            "flask >= 3 , < 4",
            "flask (>=3)",
            "uvicorn[standard]",
            "flask @ file:///srv/flask",
            "flask; python_version > '3'",
            "-r base.txt",
            "--index-url x",
            "git+https://example.org/a.git",
            "./vendor/flask",
            "flask-3.0.0-py3-none-any.whl",
        ] {
            assert!(!is_prose(&format!("{text}{line}\n")), "{line}");
        }
        assert!(!is_prose(&"flask requests celery\n".repeat(50)));
        assert!(!is_prose(
            "This is the list of what the server needs.\nflask\n"
        ));
        assert!(!is_prose(&(text + &"flask\n".repeat(13))));
        assert!(!is_prose(""));
    }
}
