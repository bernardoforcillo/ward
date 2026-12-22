//! Pure-Rust parsers for Python `requirements.txt`, `poetry.lock`, and `uv.lock`
//! with SHA-256 hash extraction and dependency graph resolution.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use crate::models::{Component, SbomEntity};
use crate::sbom::native::LockfileParser;
use crate::sbom::native::util::{
    VCS_URL_PROP, make_skipped_component, normalize_vcs_url, parse_author_entity, public_vcs_url,
    push_unique,
};
use crate::sbom::purl::normalize_purl;

fn normalize_pypi_name(name: &str) -> String {
    name.trim().to_ascii_lowercase().replace('_', "-")
}

pub(crate) fn make_pypi_component(name: &str, version: &str, sha256: Option<String>) -> Component {
    // PURL spec: PyPI names are lowercased with underscores replaced by dashes.
    let normalized_name = name.trim().to_ascii_lowercase().replace('_', "-");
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
    let egg = source.split_once("#egg=").map(|(_, egg)| egg);
    let path = source.split(['#', '?']).next().unwrap_or(source);
    let name = name
        .or_else(|| egg.and_then(|e| e.split(['&', '[']).next()))
        .or_else(|| path.trim_end_matches('/').rsplit('/').next())
        .filter(|n| !n.is_empty())
        .unwrap_or("unnamed requirement");
    let mut comp = make_skipped_component(
        "pypi",
        &normalize_pypi_name(name),
        None,
        "installed from a path or URL, not from PyPI",
    );
    if source.starts_with("git+")
        && let Some(url) = public_vcs_url(source)
    {
        comp.properties.insert(VCS_URL_PROP.to_string(), url);
    }
    comp
}

/// Exact version of a PEP 440 specifier list: the operand of `==` or `===`, unless it is a prefix
/// match (`==1.4.*`) or not a version at all (`==${VERSION}`).
fn pinned_version(specifiers: &str) -> Option<&str> {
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

fn parse_requirement(line: &str) -> Option<Component> {
    if let Some(target) = pip_option(line, "-r", "--requirement") {
        // The target is shown in the SBOM: leave out credentials of a remote file.
        let target = match target.split_once("://") {
            Some((scheme, rest)) => {
                let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
                format!(
                    "{scheme}://{}/{path}",
                    host.rsplit('@').next().unwrap_or("")
                )
            }
            None => target.to_string(),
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
/// are added to `read`.
pub(crate) fn follow_requirement_includes(
    root: &Path,
    file: &Path,
    start: usize,
    out: &mut Vec<Component>,
    read: &mut HashSet<PathBuf>,
) {
    if !out[start..]
        .iter()
        .any(|c| c.properties.contains_key(INCLUDE_PROP))
    {
        return;
    }
    let (Ok(root), Ok(file)) = (fs::canonicalize(root), fs::canonicalize(file)) else {
        return;
    };
    let dir = file.parent().unwrap_or(&root).to_path_buf();
    let mut queue: VecDeque<(PathBuf, Component)> =
        out.drain(start..).map(|c| (dir.clone(), c)).collect();
    let mut visited = HashSet::from([file]);
    while let Some((dir, mut comp)) = queue.pop_front() {
        let Some(target) = comp.properties.get(INCLUDE_PROP) else {
            out.push(comp);
            continue;
        };
        match read_requirement_include(&root, &dir, target) {
            Ok((path, text)) => {
                if visited.insert(path.clone()) {
                    let dir = path.parent().unwrap_or(&root);
                    let included = RequirementsTxtParser.parse(&text);
                    queue.extend(included.into_iter().map(|c| (dir.to_path_buf(), c)));
                }
            }
            Err(why) => {
                comp.skipped_reason = Some(format!("included requirements file {why}"));
                out.push(comp);
            }
        }
    }
    read.extend(visited);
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

fn extract_sha256_token(line: &str) -> Option<String> {
    let idx = line.find("sha256:")?;
    let rest = &line[idx + "sha256:".len()..];
    let hex: String = rest.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() == 64 {
        Some(hex.to_ascii_lowercase())
    } else {
        None
    }
}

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
                if !dep.is_empty() {
                    names.push(normalize_pypi_name(dep));
                }
                rest = &after_quote[end + 1..];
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

/// Component for a locked package; `source` is where uv or Poetry says it was installed from.
fn locked_python_component(
    name: &str,
    version: &str,
    sha256: Option<String>,
    source: Option<(String, String)>,
) -> Component {
    let (kind, location) = source.unwrap_or_default();
    let reason = match kind.as_str() {
        "git" => "installed from Git, not from PyPI",
        "url" => "installed from a URL, not from PyPI",
        "editable" | "virtual" | "directory" => "local package, not a PyPI release",
        // A wheel or source archive on disk, not the scanned project itself.
        "path" | "file" => "local archive, not a PyPI release",
        // `registry` (uv), `legacy` (Poetry's private index) or no source at all.
        _ => return make_pypi_component(name, version, sha256),
    };
    let name = normalize_pypi_name(name);
    let mut comp = make_skipped_component("pypi", &name, Some(version), reason);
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
        let mut parsed: Vec<(Component, Vec<String>)> = Vec::new();
        let mut name_to_ref: HashMap<String, String> = HashMap::new();
        let mut in_package = false;
        let mut in_poetry_deps = false;
        let mut in_uv_deps_array = false;
        let mut name: Option<String> = None;
        let mut version: Option<String> = None;
        let mut sha256: Option<String> = None;
        let mut deps: Vec<String> = Vec::new();
        let mut in_poetry_source = false;
        let mut source: Option<(String, String)> = None;

        let flush = |parsed: &mut Vec<(Component, Vec<String>)>,
                     name_to_ref: &mut HashMap<String, String>,
                     name: &mut Option<String>,
                     version: &mut Option<String>,
                     sha256: &mut Option<String>,
                     deps: &mut Vec<String>,
                     source: &mut Option<(String, String)>| {
            let source = source.take();
            if let (Some(n), Some(v)) = (name.take(), version.take()) {
                let comp = locked_python_component(&n, &v, sha256.take(), source);
                if let Some(ref p) = comp.bom_ref {
                    name_to_ref.insert(normalize_pypi_name(&n), p.clone());
                }
                parsed.push((comp, std::mem::take(deps)));
            } else {
                *name = None;
                *version = None;
                *sha256 = None;
                deps.clear();
            }
        };

        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line == "[[package]]" {
                flush(
                    &mut parsed,
                    &mut name_to_ref,
                    &mut name,
                    &mut version,
                    &mut sha256,
                    &mut deps,
                    &mut source,
                );
                in_package = true;
                in_poetry_source = false;
                in_poetry_deps = false;
                in_uv_deps_array = false;
                continue;
            }
            in_poetry_source &= !line.starts_with('[');
            if line == "[package.source]" {
                in_poetry_source = in_package;
            }
            if line == "[package.dependencies]" {
                in_poetry_deps = in_package;
                in_uv_deps_array = false;
                continue;
            }
            if line.starts_with('[') && line != "[[package]]" {
                if !line.starts_with("[package.") {
                    flush(
                        &mut parsed,
                        &mut name_to_ref,
                        &mut name,
                        &mut version,
                        &mut sha256,
                        &mut deps,
                        &mut source,
                    );
                    in_package = false;
                }
                in_poetry_deps = false;
                in_uv_deps_array = false;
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
                if let Some((dep_key, _)) = line.split_once('=') {
                    let dep_name = normalize_pypi_name(dep_key.trim().trim_matches('"'));
                    if !dep_name.is_empty() && dep_name != "python" {
                        push_unique(&mut deps, dep_name);
                    }
                }
                continue;
            }
            if in_uv_deps_array {
                for dep_name in extract_uv_inline_dep_names(line) {
                    push_unique(&mut deps, dep_name);
                }
                if line.contains(']') {
                    in_uv_deps_array = false;
                }
                continue;
            }
            if line.starts_with("dependencies") && line.contains('[') {
                for dep_name in extract_uv_inline_dep_names(line) {
                    push_unique(&mut deps, dep_name);
                }
                if !line.contains(']') {
                    in_uv_deps_array = true;
                }
            } else if line.starts_with("source = {") && source.is_none() {
                source = parse_uv_source(line);
            } else if line.starts_with("name") && name.is_none() {
                name = parse_quoted_value(line);
            } else if line.starts_with("version") && version.is_none() {
                version = parse_quoted_value(line);
            } else if sha256.is_none() && line.contains("sha256:") {
                sha256 = extract_sha256_token(line);
            }
        }
        flush(
            &mut parsed,
            &mut name_to_ref,
            &mut name,
            &mut version,
            &mut sha256,
            &mut deps,
            &mut source,
        );

        let mut out = Vec::with_capacity(parsed.len());
        for (mut comp, dep_names) in parsed {
            let self_ref = comp.bom_ref.clone().or_else(|| comp.purl.clone());
            for dep in dep_names {
                if let Some(target_ref) = name_to_ref.get(&dep)
                    && self_ref.as_deref() != Some(target_ref.as_str())
                {
                    push_unique(&mut comp.dependencies, target_ref.clone());
                }
            }
            out.push(comp);
        }
        out
    }
}

#[derive(Debug, Default)]
struct DistInfoMeta {
    license: Option<String>,
    supplier: Option<SbomEntity>,
    vcs_url: Option<String>,
}

fn parse_dist_info_metadata(content: &str) -> Option<(String, DistInfoMeta)> {
    let mut name: Option<String> = None;
    let mut license_expr: Option<String> = None;
    let mut license: Option<String> = None;
    let mut author: Option<String> = None;
    let mut author_email: Option<String> = None;
    let mut maintainer: Option<String> = None;
    let mut maintainer_email: Option<String> = None;
    let mut homepage: Option<String> = None;
    let mut vcs_url: Option<String> = None;

    for raw_line in content.lines() {
        // RFC 822 headers end at the first blank line.
        if raw_line.trim().is_empty() {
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
            "License-Expression" => license_expr = Some(val.to_string()),
            "License" if val.len() <= 80 && !val.eq_ignore_ascii_case("NONE") => {
                license = Some(val.to_string());
            }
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
        .and_then(|s| parse_author_entity(s.split(',').next().unwrap_or(s), fallback_url.clone()))
        .or_else(|| {
            author
                .as_deref()
                .and_then(|s| parse_author_entity(s, fallback_url.clone()))
        })
        .or_else(|| {
            maintainer_email.as_deref().and_then(|s| {
                parse_author_entity(s.split(',').next().unwrap_or(s), fallback_url.clone())
            })
        })
        .or_else(|| {
            maintainer
                .as_deref()
                .and_then(|s| parse_author_entity(s, fallback_url.clone()))
        });

    Some((
        pkg_name,
        DistInfoMeta {
            license: license_expr.or(license),
            supplier,
            vcs_url,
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
/// from local virtual environment `*.dist-info/METADATA` files when present.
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

    let mut meta_map: HashMap<String, DistInfoMeta> = HashMap::new();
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
                meta_map.entry(pkg_name).or_insert(meta);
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
        let key = normalize_pypi_name(&comp.name);
        let Some(meta) = meta_map.get(&key) else {
            continue;
        };
        if comp.licenses.is_empty()
            && let Some(lic) = &meta.license
        {
            comp.licenses.push(lic.clone());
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
}
