//! Pure-Rust parsers for JavaScript / TypeScript (`package-lock.json`, `yarn.lock`,
//! `pnpm-lock.yaml`, `bun.lock`) with SRI hex hashes and dependency graph extraction.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use serde_json::{Map, Value};

use crate::models::{Component, SbomEntity};
use crate::sbom::native::LockfileParser;
use crate::sbom::native::util::{
    VCS_URL_PROP, decode_sri_to_hex, make_library_component, make_skipped_component,
    normalize_vcs_url, parse_author_entity, public_vcs_url, push_unique,
};

fn extract_name_from_package_key(key: &str) -> Option<&str> {
    if key.is_empty() {
        return None;
    }
    let idx = key.rfind("node_modules/")?;
    let rest = &key[idx + "node_modules/".len()..];
    if rest.is_empty() { None } else { Some(rest) }
}

/// `lodash` or `@scope/name`: at most one `/`, and only after a scope.
fn is_npm_name(name: &str) -> bool {
    let plain = |s: &str| !s.is_empty() && !s.contains(['/', '@', ':', '\\', '"', '\'', ' ', '\t']);
    match name.strip_prefix('@') {
        Some(scoped) => scoped
            .split_once('/')
            .is_some_and(|(scope, name)| plain(scope) && plain(name)),
        None => plain(name),
    }
}

fn is_npm_version(version: &str) -> bool {
    version.starts_with(|c: char| c.is_ascii_digit())
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
}

/// Component for a release on the npm registry. A name or version npm could not have published
/// means this parser misread the lockfile, so it is reported as skipped rather than looked up.
fn build_npm_component_with_hash(name: &str, version: &str, integrity: Option<&str>) -> Component {
    let mut comp = if is_npm_name(name) && is_npm_version(version) {
        make_library_component(name, version, &format!("pkg:npm/{name}@{version}"))
    } else {
        make_skipped_component(
            "npm",
            name,
            Some(version),
            "unrecognized npm package name or version",
        )
    };
    if let Some((alg, hex_val)) = integrity.and_then(decode_sri_to_hex) {
        comp.hashes.insert(alg, hex_val);
    }
    comp
}

/// Split `name@spec` or `@scope/name@spec`.
fn split_npm_spec(raw: &str) -> Option<(&str, &str)> {
    let search_from = usize::from(raw.starts_with('@'));
    let at = raw[search_from..].find('@')? + search_from;
    (at > 0).then(|| (&raw[..at], &raw[at + 1..]))
}

/// Where a lockfile entry installed as `name` really comes from.
enum NpmOrigin<'a> {
    /// The npm registry, under this name (which differs from the installed one for an alias).
    Registry(&'a str),
    /// The npm registry as well, but the entry names the tarball URL of this version.
    RegistryTarball(&'a str),
    /// A workspace member: the scanned project itself, not a dependency.
    Workspace,
    /// Anything else, with the reason it cannot be looked up.
    Other(&'static str),
}

const REMOTE_REASON: &str = "installed from Git or a URL, not the npm registry";

/// Reason for a `file:` or `link:` source. A folder is code of the scanned project; a packed
/// archive is a third-party release nobody looks up.
fn local_reason(source: &str) -> &'static str {
    let path = source.split('#').next().unwrap_or(source);
    let path = path.split("::").next().unwrap_or(path);
    if [".tgz", ".tar.gz", ".tar"]
        .iter()
        .any(|e| path.ends_with(e))
    {
        "local archive, not an npm registry release"
    } else {
        "local package, not an npm registry release"
    }
}

/// Version of `name` published at `url`, when it is a tarball of the public npm registry:
/// `https://registry.npmjs.org/@scope/name/-/name-1.0.0.tgz`, optionally with a `#hash`.
/// Anything else, including another package's tarball, is `None`: advisories for a guessed
/// release could hide the real one.
fn registry_tarball_version<'a>(name: &str, url: &'a str) -> Option<&'a str> {
    let path = [
        "https://registry.npmjs.org/",
        "https://registry.yarnpkg.com/",
    ]
    .iter()
    .find_map(|host| url.strip_prefix(host))?;
    let (published, file) = path.split('#').next()?.split_once("/-/")?;
    let published = published.replace("%2f", "/").replace("%2F", "/");
    if published != name || !is_npm_name(name) {
        return None;
    }
    let version = file
        .strip_prefix(name.rsplit('/').next()?)?
        .strip_prefix('-')?
        .strip_suffix(".tgz")?;
    let release: Vec<&str> = version.split(['-', '+']).next()?.split('.').collect();
    let is_number = |part: &&str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    (is_npm_version(version) && release.len() == 3 && release.iter().all(is_number))
        .then_some(version)
}

/// Classify the part after `name@` in a yarn, pnpm or bun entry, or a lockfile v1 `version`.
fn npm_origin<'a>(name: &'a str, spec: &'a str) -> NpmOrigin<'a> {
    if let Some(target) = spec.strip_prefix("npm:") {
        // `npm:lodash@4` is an alias, while Berry writes `npm:^4` for an ordinary dependency.
        return NpmOrigin::Registry(split_npm_spec(target).map_or(name, |(real, _)| real));
    }
    if let Some(target) = spec.strip_prefix("patch:") {
        return NpmOrigin::Registry(split_npm_spec(target).map_or(name, |(real, _)| real));
    }
    if spec.starts_with("workspace:") || spec.starts_with("root:") {
        NpmOrigin::Workspace
    } else if ["file:", "link:", "portal:", "./", "../"]
        .iter()
        .any(|p| spec.starts_with(p))
    {
        NpmOrigin::Other(local_reason(spec))
    } else if let Some(version) = registry_tarball_version(name, spec) {
        NpmOrigin::RegistryTarball(version)
    } else if spec.contains([':', '/']) {
        NpmOrigin::Other(REMOTE_REASON)
    } else {
        NpmOrigin::Registry(name)
    }
}

/// A dependency that is not an npm registry release; `source` is the lockfile's Git or tarball URL.
fn non_registry_component(
    name: &str,
    version: Option<&str>,
    reason: &str,
    source: &str,
) -> Component {
    let mut comp = make_skipped_component("npm", name, version, reason);
    if source.starts_with("git")
        && let Some(url) = public_vcs_url(source)
    {
        comp.properties.insert(VCS_URL_PROP.to_string(), url);
    }
    comp
}

fn collect_v1_deps(deps: &Map<String, Value>, out: &mut Vec<Component>) {
    for (name, value) in deps {
        let Some(obj) = value.as_object() else {
            continue;
        };
        if let Some(version) = obj.get("version").and_then(Value::as_str) {
            let integrity = obj.get("integrity").and_then(Value::as_str);
            match npm_origin(name, version) {
                NpmOrigin::Registry(real) => {
                    let version = version
                        .strip_prefix("npm:")
                        .and_then(split_npm_spec)
                        .map_or(version, |(_, v)| v);
                    out.push(build_npm_component_with_hash(real, version, integrity));
                }
                NpmOrigin::RegistryTarball(version) => {
                    out.push(build_npm_component_with_hash(name, version, integrity));
                }
                NpmOrigin::Workspace => {}
                // `version` holds the whole URL here, which is not a version.
                NpmOrigin::Other(reason) => {
                    out.push(non_registry_component(name, None, reason, version));
                }
            }
        }
        if let Some(nested) = obj.get("dependencies").and_then(Value::as_object) {
            collect_v1_deps(nested, out);
        }
    }
}

/// Parses npm `package-lock.json` (v1, v2, and v3) with hex hashes and dependency links.
#[derive(Debug, Default, Clone, Copy)]
pub struct NpmLockParser;

impl LockfileParser for NpmLockParser {
    fn ecosystem(&self) -> &'static str {
        "npm"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("package-lock.json")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
            return Vec::new();
        };
        let mut out = Vec::new();

        if let Some(packages) = root.get("packages").and_then(Value::as_object) {
            // First pass: index installed name -> component ref for dependency resolution.
            let mut name_to_ref: HashMap<String, String> = HashMap::new();
            let mut raw_entries: Vec<(Component, Vec<String>)> = Vec::new();

            for (key, value) in packages {
                if key.is_empty() {
                    continue;
                }
                let Some(obj) = value.as_object() else {
                    continue;
                };
                let Some(name) = obj
                    .get("name")
                    .and_then(Value::as_str)
                    .or_else(|| extract_name_from_package_key(key))
                else {
                    continue;
                };
                let Some(version) = obj.get("version").and_then(Value::as_str) else {
                    continue;
                };
                let integrity = obj.get("integrity").and_then(Value::as_str);
                let resolved = obj.get("resolved").and_then(Value::as_str).unwrap_or("");
                let mut comp = if !key.contains("node_modules/") || resolved.starts_with("file:") {
                    non_registry_component(name, Some(version), local_reason(resolved), "")
                } else if resolved.starts_with("git") {
                    non_registry_component(name, Some(version), REMOTE_REASON, resolved)
                } else {
                    build_npm_component_with_hash(name, version, integrity)
                };
                if let Some(lic) = obj.get("license").and_then(Value::as_str)
                    && !lic.is_empty()
                {
                    comp.licenses.push(lic.to_string());
                }
                if let Some(ref id) = comp.bom_ref {
                    // Dependents name an aliased package by the folder it is installed in.
                    let installed = extract_name_from_package_key(key).unwrap_or(name);
                    name_to_ref
                        .entry(installed.to_string())
                        .or_insert_with(|| id.clone());
                }

                let mut dep_names = Vec::new();
                for dep_key in ["dependencies", "optionalDependencies"] {
                    if let Some(d_map) = obj.get(dep_key).and_then(Value::as_object) {
                        for dep_name in d_map.keys() {
                            dep_names.push(dep_name.clone());
                        }
                    }
                }
                raw_entries.push((comp, dep_names));
            }

            for (mut comp, dep_names) in raw_entries {
                for dep_name in dep_names {
                    if let Some(dep_ref) = name_to_ref.get(&dep_name) {
                        push_unique(&mut comp.dependencies, dep_ref.clone());
                    }
                }
                out.push(comp);
            }
            return out;
        }

        if let Some(deps) = root.get("dependencies").and_then(Value::as_object) {
            collect_v1_deps(deps, &mut out);
        }
        out
    }
}

/// First `name@range` descriptor of a yarn entry header.
fn yarn_descriptor(header: &str) -> Option<String> {
    let first = header.split(',').next()?.trim().trim_end_matches(':');
    let unquoted = first.trim_matches(['"', '\'']);
    split_npm_spec(unquoted)?;
    Some(unquoted.to_string())
}

fn yarn_component(
    descriptor: &str,
    version: Option<&str>,
    integrity: Option<&str>,
) -> Option<Component> {
    let (name, spec) = split_npm_spec(descriptor)?;
    match npm_origin(name, spec) {
        NpmOrigin::Registry(real) => Some(build_npm_component_with_hash(real, version?, integrity)),
        NpmOrigin::RegistryTarball(published) if version == Some(published) => {
            Some(build_npm_component_with_hash(name, published, integrity))
        }
        NpmOrigin::RegistryTarball(_) => {
            Some(non_registry_component(name, version, REMOTE_REASON, spec))
        }
        NpmOrigin::Workspace => None,
        NpmOrigin::Other(reason) => {
            let version = version.filter(|v| *v != "0.0.0-use.local");
            Some(non_registry_component(name, version, reason, spec))
        }
    }
}

/// Parses `yarn.lock` (Classic v1 and Berry v2+) including SRI integrity hashes.
#[derive(Debug, Default, Clone, Copy)]
pub struct YarnLockParser;

impl LockfileParser for YarnLockParser {
    fn ecosystem(&self) -> &'static str {
        "npm"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("yarn.lock")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut out = Vec::new();
        let mut descriptor: Option<String> = None;
        let mut version: Option<String> = None;
        let mut integrity: Option<String> = None;

        let mut flush = |descriptor: &mut Option<String>,
                         version: &mut Option<String>,
                         integrity: &mut Option<String>| {
            let (version, integrity) = (version.take(), integrity.take());
            if let Some(d) = descriptor.take() {
                out.extend(yarn_component(&d, version.as_deref(), integrity.as_deref()));
            }
        };

        for raw_line in content.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') && trimmed.ends_with(':') {
                flush(&mut descriptor, &mut version, &mut integrity);
                descriptor = yarn_descriptor(trimmed);
                continue;
            }
            // Deeper lines are the entry's own dependencies, which may be called `version`.
            let indent = raw_line.len() - raw_line.trim_start().len();
            if descriptor.is_none() || indent > 2 {
                continue;
            }
            let field = |key: &str| {
                let rest = trimmed.strip_prefix(key)?;
                let value = rest.strip_prefix(':').or_else(|| rest.strip_prefix(' '))?;
                let value = value.trim().trim_matches(['"', '\'']);
                (!value.is_empty()).then(|| value.to_string())
            };
            if let Some(v) = field("version") {
                version = Some(v);
            } else if let Some(v) = field("integrity") {
                integrity = Some(v);
            } else if let Some(v) = field("resolution") {
                // Berry names the resolved package here; the header may only hold an alias.
                descriptor = Some(v);
            }
        }
        flush(&mut descriptor, &mut version, &mut integrity);
        out
    }
}

/// Split the `name/version` form of lockfile v5 keys, dropping a `_peer@version` or `_hash` suffix.
fn split_pnpm_path(path: &str) -> Option<(&str, &str)> {
    let name_from = match path.starts_with('@') {
        true => path.find('/')? + 1,
        false => 0,
    };
    let slash = path[name_from..].find('/')? + name_from;
    let version = path[slash + 1..].split('_').next()?;
    Some((&path[..slash], version))
}

/// Component for a `packages:` key such as `/next/12.0.0_react@17.0.2` (lockfile v5),
/// `/next@12.0.0(react@17.0.2)` (v6), `next@12.0.0` (v9) or `github.com/owner/repo/<commit>`.
/// `declared` is the `version:` field of the entry, which only packages from a URL have.
fn pnpm_component(
    key: &str,
    lockfile_major: Option<u32>,
    declared: Option<&str>,
) -> Option<Component> {
    let bare = key.strip_prefix('/').unwrap_or(key);
    let without_peers = bare.split('(').next().filter(|k| !k.is_empty())?;

    if lockfile_major.is_none_or(|major| major >= 6)
        && let Some((name, spec)) = split_npm_spec(without_peers)
        && is_npm_name(name)
    {
        return match npm_origin(name, spec) {
            NpmOrigin::Registry(real) => Some(build_npm_component_with_hash(real, spec, None)),
            NpmOrigin::RegistryTarball(version) if declared.is_none_or(|d| d == version) => {
                Some(build_npm_component_with_hash(name, version, None))
            }
            NpmOrigin::RegistryTarball(_) => {
                Some(non_registry_component(name, None, REMOTE_REASON, spec))
            }
            NpmOrigin::Workspace => None,
            NpmOrigin::Other(reason) => Some(non_registry_component(name, None, reason, spec)),
        };
    }
    if key.starts_with('/') {
        return Some(match split_pnpm_path(without_peers) {
            Some((name, version)) => build_npm_component_with_hash(name, version, None),
            None => build_npm_component_with_hash(without_peers, "", None),
        });
    }
    // Packages from another registry are prefixed with its host; Git commits have no version.
    if let Some((host, path)) = without_peers.split_once('/')
        && host.contains('.')
        && let Some((name, version)) = split_pnpm_path(path)
        && is_npm_name(name)
        && is_npm_version(version)
        && version.contains('.')
    {
        return Some(build_npm_component_with_hash(name, version, None));
    }
    let reason = match without_peers.starts_with("file:") {
        true => local_reason(without_peers),
        false => "local, Git or URL package, not an npm registry release",
    };
    Some(non_registry_component(without_peers, None, reason, ""))
}

/// Key of a `packages:` or `snapshots:` entry; YAML writes very long keys as `? key`.
fn pnpm_key(line: &str) -> Option<&str> {
    let key = line.strip_prefix("? ").or_else(|| line.strip_suffix(':'))?;
    Some(key.trim().trim_matches(['"', '\'']))
}

/// The `version:` fields of `pnpm-lock.yaml` entries by key. A `snapshots:` entry has none, so
/// it takes the one of its `packages:` entry.
fn pnpm_declared_versions(content: &str) -> HashMap<&str, &str> {
    let mut declared = HashMap::new();
    let mut key = None;
    for line in content.lines() {
        let trimmed = line.trim();
        match line.len() - line.trim_start().len() {
            0 => key = None,
            2 => key = pnpm_key(trimmed).or(key.filter(|_| trimmed.starts_with(':'))),
            4 => {
                if let (Some(key), Some(version)) = (key, trimmed.strip_prefix("version:")) {
                    declared.insert(key, version.trim().trim_matches(['"', '\'']));
                }
            }
            _ => {}
        }
    }
    declared
}

/// Parses `pnpm-lock.yaml` (`packages:` and `snapshots:` sections).
#[derive(Debug, Default, Clone, Copy)]
pub struct PnpmLockParser;

impl LockfileParser for PnpmLockParser {
    fn ecosystem(&self) -> &'static str {
        "npm"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("pnpm-lock.yaml")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut in_packages = false;
        let mut lockfile_major = None;
        let declared = pnpm_declared_versions(content);

        for raw_line in content.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let indent = raw_line.len() - raw_line.trim_start().len();
            if indent == 0 {
                in_packages = trimmed == "packages:" || trimmed == "snapshots:";
                if let Some(version) = trimmed.strip_prefix("lockfileVersion:") {
                    let version = version.trim().trim_matches(['"', '\'']);
                    lockfile_major = version.split('.').next().and_then(|v| v.parse().ok());
                }
                continue;
            }
            if !in_packages || indent != 2 {
                continue;
            }
            if let Some(comp) = pnpm_key(trimmed)
                .and_then(|k| pnpm_component(k, lockfile_major, declared.get(k).copied()))
                // v9 lists a package under both `packages:` and `snapshots:`.
                && seen.insert(comp.bom_ref.clone())
            {
                out.push(comp);
            }
        }
        out
    }
}

/// Reduce JSONC (comments and trailing commas) to plain JSON.
pub(crate) fn strip_jsonc(content: &str) -> String {
    let mut out = String::with_capacity(content.len());
    let mut chars = content.chars().peekable();
    let mut in_string = false;
    while let Some(c) = chars.next() {
        if in_string {
            out.push(c);
            if c == '\\' {
                out.extend(chars.next());
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        match (c, chars.peek()) {
            ('/', Some('/')) => {
                chars.by_ref().find(|c| *c == '\n');
            }
            ('/', Some('*')) => {
                chars.next();
                let mut previous = ' ';
                for c in chars.by_ref() {
                    if previous == '*' && c == '/' {
                        break;
                    }
                    previous = c;
                }
            }
            ('}' | ']', _) => {
                out.truncate(out.trim_end().len());
                if out.ends_with(',') {
                    out.pop();
                }
                out.push(c);
            }
            _ => {
                in_string = c == '"';
                out.push(c);
            }
        }
    }
    out
}

/// Component a `bun.lock` package at `key` gets for its dependency `name`: the copy nested
/// closest to it, as in `node_modules`.
fn resolve_bun_dependency<'a>(
    refs: &'a HashMap<&str, String>,
    key: &str,
    name: &str,
) -> Option<&'a String> {
    let mut parent = key;
    // Far deeper than real trees nest; bounds the work on a hostile key.
    for _ in 0..64 {
        if let Some(found) = refs.get(format!("{parent}/{name}").as_str()) {
            return Some(found);
        }
        let Some((rest, _)) = parent.rsplit_once('/') else {
            return refs.get(name);
        };
        // `a/@scope/b` is nested in `a`, not in `a/@scope`.
        parent = match rest.rsplit_once('/') {
            Some((outer, last)) if last.starts_with('@') => outer,
            None if rest.starts_with('@') => return refs.get(name),
            _ => rest,
        };
    }
    refs.get(name)
}

/// Parses Bun's text lockfile `bun.lock` (JSONC). The older binary `bun.lockb` is not supported.
///
/// Each `packages` value is an array that starts with `name@version`, `name@workspace:path`,
/// `name@github:owner/repo` or similar, followed (in varying positions) by an object with the
/// dependencies; registry packages have their integrity hash in fourth place.
#[derive(Debug, Default, Clone, Copy)]
pub struct BunLockParser;

impl LockfileParser for BunLockParser {
    fn ecosystem(&self) -> &'static str {
        "npm"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("bun.lock")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let Ok(root) = serde_json::from_str::<Value>(&strip_jsonc(content)) else {
            return Vec::new();
        };
        let Some(packages) = root.get("packages").and_then(Value::as_object) else {
            return Vec::new();
        };

        let mut entries: Vec<(&str, Component, Vec<&String>)> = Vec::new();
        let mut refs: HashMap<&str, String> = HashMap::new();
        for (key, value) in packages {
            let Some(fields) = value.as_array() else {
                continue;
            };
            let Some((name, spec)) = fields
                .first()
                .and_then(Value::as_str)
                .and_then(split_npm_spec)
            else {
                continue;
            };
            let integrity = fields.get(3).and_then(Value::as_str);
            let comp = match npm_origin(name, spec) {
                NpmOrigin::Registry(real) => build_npm_component_with_hash(real, spec, integrity),
                NpmOrigin::RegistryTarball(version) => {
                    build_npm_component_with_hash(name, version, integrity)
                }
                NpmOrigin::Workspace => continue,
                NpmOrigin::Other(reason) => non_registry_component(name, None, reason, spec),
            };
            if let Some(id) = &comp.bom_ref {
                refs.insert(key, id.clone());
            }
            let info = fields.iter().find_map(Value::as_object);
            let deps = ["dependencies", "optionalDependencies"]
                .iter()
                .filter_map(|k| info?.get(*k)?.as_object())
                .flat_map(Map::keys)
                .collect();
            entries.push((key, comp, deps));
        }

        entries
            .into_iter()
            .map(|(key, mut comp, deps)| {
                for dep in deps {
                    if let Some(id) = resolve_bun_dependency(&refs, key, dep) {
                        push_unique(&mut comp.dependencies, id.clone());
                    }
                }
                comp
            })
            .collect()
    }
}

fn parse_npm_author(val: &Value, fallback_url: Option<String>) -> Option<SbomEntity> {
    if let Some(s) = val.as_str() {
        return parse_author_entity(s, fallback_url);
    }
    let obj = val.as_object()?;
    let name = obj.get("name").and_then(Value::as_str)?.trim();
    if name.is_empty() {
        return None;
    }
    let email = obj
        .get("email")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let url = obj
        .get("url")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or(fallback_url);
    Some(SbomEntity {
        name: name.to_string(),
        email,
        url,
    })
}

fn parse_npm_repository(val: &Value) -> Option<String> {
    let raw = val
        .as_str()
        .or_else(|| val.get("url").and_then(Value::as_str))?;
    if let Some(norm) = normalize_vcs_url(raw) {
        return Some(norm);
    }
    if let Some(slug) = raw.strip_prefix("github:") {
        let cleaned = slug.trim().trim_end_matches(".git");
        if !cleaned.is_empty() {
            return Some(format!("https://github.com/{cleaned}"));
        }
    }
    None
}

/// Enrich `pkg:npm/*` components with `licenses`, creator `supplier`, and `vcs` repository URLs
/// from local `node_modules/<pkg>/package.json` manifests when present.
pub(crate) fn enrich_npm_components_from_node_modules(root: &Path, components: &mut [Component]) {
    let base_dir = if root.is_file() {
        root.parent().unwrap_or(root)
    } else {
        root
    };
    let node_modules = base_dir.join("node_modules");
    if !node_modules.is_dir() {
        return;
    }

    for comp in components.iter_mut() {
        let is_npm = comp
            .purl
            .as_deref()
            .map(|p| p.starts_with("pkg:npm/"))
            .unwrap_or(false);
        if !is_npm {
            continue;
        }
        if !comp.licenses.is_empty()
            && comp.supplier.is_some()
            && comp.properties.contains_key(VCS_URL_PROP)
        {
            continue;
        }
        let pkg_json_path = node_modules.join(&comp.name).join("package.json");
        let Ok(text) = fs::read_to_string(&pkg_json_path) else {
            continue;
        };
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&text) else {
            continue;
        };

        if comp.licenses.is_empty() {
            let lic = obj
                .get("license")
                .and_then(|v| v.as_str().or_else(|| v.get("type").and_then(Value::as_str)))
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(l) = lic {
                comp.licenses.push(l.to_string());
            }
        }

        let repo_url = obj.get("repository").and_then(parse_npm_repository);
        let homepage = obj
            .get("homepage")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        if comp.supplier.is_none() {
            let fallback_url = repo_url.clone().or(homepage);
            comp.supplier = obj
                .get("author")
                .and_then(|a| parse_npm_author(a, fallback_url));
        }
        if let Some(vcs) = repo_url {
            comp.properties
                .entry(VCS_URL_PROP.to_string())
                .or_insert(vcs);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn purls(components: &[Component]) -> Vec<&str> {
        components
            .iter()
            .filter_map(|c| c.purl.as_deref())
            .collect()
    }

    #[test]
    fn pnpm_v5_peer_suffixes_are_not_part_of_name_or_version() {
        for (key, purl) in [
            ("/lodash/4.17.20", "pkg:npm/lodash@4.17.20"),
            ("/next/12.0.0_react@17.0.2", "pkg:npm/next@12.0.0"),
            ("/@mui/x/5.0.0_@babel+core@7.0.0", "pkg:npm/@mui/x@5.0.0"),
            ("/foo/1.0.0_sfoxds7t5ydpegc3knd667wn6m", "pkg:npm/foo@1.0.0"),
            ("/lodash_x/1.0.0_a@1.0.0", "pkg:npm/lodash_x@1.0.0"),
            ("npm.example.com/@org/a/1.2.3", "pkg:npm/@org/a@1.2.3"),
        ] {
            let comp = pnpm_component(key, Some(5), None).expect(key);
            assert_eq!(comp.purl.as_deref(), Some(purl), "{key}");
        }
    }

    #[test]
    fn pnpm_git_and_file_packages_are_visible_but_not_looked_up() {
        for (key, major) in [
            ("github.com/owner/repo/0123456789abcdef", 5),
            ("github.com/owner/repo/0123456789abcdef", 6),
            ("file:packages/a", 6),
            ("a@file:packages/a", 9),
            ("a@https://codeload.github.com/o/a/tar.gz/0123", 9),
            ("a@git+ssh://git@github.com/o/a.git#0123", 9),
        ] {
            let comp = pnpm_component(key, Some(major), None).expect(key);
            assert_eq!(comp.purl, None, "{key}");
            assert!(comp.skipped_reason.is_some(), "{key}");
        }
    }

    const LODASH_URL: &str = "https://registry.npmjs.org/lodash/-/lodash-4.17.4.tgz";

    #[test]
    fn registry_tarball_urls_are_parsed_strictly() {
        for (name, url, version) in [
            ("lodash", LODASH_URL.to_string(), "4.17.4"),
            ("lodash", format!("{LODASH_URL}#7820"), "4.17.4"),
            (
                "@s/a-b",
                "https://registry.yarnpkg.com/@s/a-b/-/a-b-1.0.0-rc.1.tgz".to_string(),
                "1.0.0-rc.1",
            ),
            (
                "@s/a",
                "https://registry.npmjs.org/@s%2fa/-/a-1.0.0.tgz".to_string(),
                "1.0.0",
            ),
        ] {
            assert_eq!(registry_tarball_version(name, &url), Some(version), "{url}");
        }
        for (name, url) in [
            (
                "lodash",
                "http://registry.npmjs.org/lodash/-/lodash-1.0.0.tgz",
            ),
            ("a", "https://registry.npmjs.org.evil.com/a/-/a-1.0.0.tgz"),
            ("a", "https://registry.npmjs.org@evil.com/a/-/a-1.0.0.tgz"),
            ("a", "https://npm.example.com/a/-/a-1.0.0.tgz"),
            // Another package than the one installed under this name.
            ("a", "https://registry.npmjs.org/b/-/b-1.0.0.tgz"),
            ("a", "https://registry.npmjs.org/a/-/b-1.0.0.tgz"),
            ("@s/a", "https://registry.npmjs.org/a/-/a-1.0.0.tgz"),
            ("a", "https://registry.npmjs.org/a/-/a-b-1.0.0.tgz"),
            ("a", "https://registry.npmjs.org/a/-/a-1.0.tgz"),
            ("a", "https://registry.npmjs.org/a/-/a-1.0.0.tgz?x=1"),
            ("a", "https://registry.npmjs.org/a/-/a-1.0.0/x.tgz"),
            ("a", "https://registry.npmjs.org/a/-/a-.tgz"),
            ("a", "https://registry.npmjs.org/a"),
        ] {
            assert_eq!(registry_tarball_version(name, url), None, "{url}");
        }
    }

    #[test]
    fn registry_tarballs_are_looked_up_in_every_lockfile() {
        let v1 = |key: &str| {
            let json = serde_json::json!({"dependencies": {key: {"version": LODASH_URL}}});
            NpmLockParser.parse(&json.to_string())
        };
        let yarn = |version: &str| {
            YarnLockParser.parse(&format!(
                "\"lodash@{LODASH_URL}\":\n  version \"{version}\"\n"
            ))
        };
        let pnpm = |version: &str| {
            PnpmLockParser.parse(&format!(
                "lockfileVersion: '9.0'\n\npackages:\n\n  lodash@{LODASH_URL}:\n    \
                 resolution: {{tarball: {LODASH_URL}}}\n    version: {version}\n\n\
                 snapshots:\n\n  lodash@{LODASH_URL}: {{}}\n\n  lodash@{LODASH_URL}:\n    \
                 dependencies:\n      ms: 2.0.0\n"
            ))
        };
        let bun = BunLockParser.parse(&format!(
            r#"{{"packages": {{"lodash": ["lodash@{LODASH_URL}", {{}}]}}}}"#
        ));
        for comps in [v1("lodash"), yarn("4.17.4"), pnpm("4.17.4"), bun] {
            assert_eq!(purls(&comps), ["pkg:npm/lodash@4.17.4"]);
            assert_eq!(comps.len(), 1);
        }
        // The lockfile contradicts the URL: no version is guessed.
        for comps in [v1("other"), yarn("4.17.21"), pnpm("4.17.21")] {
            assert_eq!(comps.len(), 1);
            assert_eq!(comps[0].purl, None);
            assert_eq!(comps[0].skipped_reason.as_deref(), Some(REMOTE_REASON));
        }
    }

    #[test]
    fn implausible_npm_coordinates_are_skipped_not_queried() {
        for (name, version) in [("next/12.0.0_react", "17.0.2"), ("a", "npm:b@1"), ("a", "")] {
            let comp = build_npm_component_with_hash(name, version, None);
            assert_eq!(comp.purl, None);
            assert!(comp.skipped_reason.is_some());
        }
    }

    #[test]
    fn yarn_aliases_resolve_to_the_real_package() {
        let classic = YarnLockParser.parse(
            "\"lodash-old@npm:lodash@4.17.20\":\n  version \"4.17.20\"\n\n\
             \"@a/b@npm:@c/d@^1.0.0\":\n  version \"1.0.1\"\n",
        );
        assert_eq!(
            purls(&classic),
            ["pkg:npm/lodash@4.17.20", "pkg:npm/@c/d@1.0.1"]
        );
        let berry = YarnLockParser.parse(
            "\"lodash-old@npm:lodash@4.17.20\":\n  version: 4.17.20\n  \
             resolution: \"lodash@npm:4.17.20\"\n  dependencies:\n    version: \"npm:^1.0.0\"\n",
        );
        assert_eq!(purls(&berry), ["pkg:npm/lodash@4.17.20"]);
    }

    #[test]
    fn npm_lockfile_v3_local_and_git_packages_are_skipped() {
        let comps = NpmLockParser.parse(
            r#"{"packages": {
                "": {"name": "root", "version": "1.0.0"},
                "packages/a": {"name": "a", "version": "1.0.0", "dependencies": {"old": "1"}},
                "node_modules/a": {"resolved": "packages/a", "link": true},
                "node_modules/old": {"name": "lodash", "version": "4.17.20"},
                "node_modules/g": {
                    "version": "2.0.0",
                    "resolved": "git+https://tok@github.com/o/g.git#abc"
                }
            }}"#,
        );
        assert_eq!(purls(&comps), ["pkg:npm/lodash@4.17.20"]);
        assert_eq!(comps.len(), 3);
        let a = comps.iter().find(|c| c.name == "a").expect("a");
        // The edge follows the alias to the package it installs.
        assert_eq!(a.dependencies, ["pkg:npm/lodash@4.17.20"]);
        let g = comps.iter().find(|c| c.name == "g").expect("g");
        assert_eq!(g.properties[VCS_URL_PROP], "https://github.com/o/g");
    }

    #[test]
    fn jsonc_is_reduced_without_touching_strings() {
        let json = strip_jsonc("{ // c\n \"a\": [\"x // y, ]\\\"\", 1, /* , */ ], }");
        let value: Value = serde_json::from_str(&json).expect("json");
        assert_eq!(value["a"][0], "x // y, ]\"");
    }

    #[test]
    fn bun_dependencies_resolve_to_the_nearest_copy() {
        let comps = BunLockParser.parse(
            r#"{"packages": {
                "@s/a": ["@s/a@1.0.0", "", {"dependencies": {"ms": "^1"}}, ""],
                "@s/a/ms": ["ms@1.0.0", "", {}, ""],
                "b": ["b@1.0.0", "", {"dependencies": {"ms": "^2"}}, ""],
                "ms": ["ms@2.0.0", "", {}, ""],
            }}"#,
        );
        let deps = |name: &str| {
            &comps
                .iter()
                .find(|c| c.name == name)
                .expect(name)
                .dependencies
        };
        assert_eq!(*deps("@s/a"), ["pkg:npm/ms@1.0.0"]);
        assert_eq!(*deps("b"), ["pkg:npm/ms@2.0.0"]);
    }
}
