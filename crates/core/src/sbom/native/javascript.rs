//! Pure-Rust parsers for JavaScript / TypeScript (`package-lock.json`, `yarn.lock`,
//! `pnpm-lock.yaml`, `bun.lock`) with SRI hex hashes and dependency graph extraction.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::Path;

use serde_json::{Map, Value};

use crate::models::{Completeness, Component, DependencyScope, SbomEntity};
use crate::sbom::cyclonedx::{component_ref, spdx_license_expression};
use crate::sbom::native::license_names;
use crate::sbom::native::util::{
    Known, VCS_URL_PROP, decode_sri_to_hex, derive_scopes, make_library_component,
    make_skipped_component, mark_private_registry, merge_lifecycle, normalize_vcs_url,
    parse_author_entity, public_vcs_url, record_archive, record_lifecycle, without_userinfo,
};
use crate::sbom::native::{LockfileParser, ParsedLockfile, Roots};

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
pub(super) fn build_npm_component_with_hash(
    name: &str,
    version: &str,
    integrity: Option<&str>,
) -> Component {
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
pub(super) fn split_npm_spec(raw: &str) -> Option<(&str, &str)> {
    let search_from = usize::from(raw.starts_with('@'));
    let at = raw[search_from..].find('@')? + search_from;
    if raw[..at].contains("://") {
        // A URL without a name: the `@` follows its credentials.
        return Some((raw, raw));
    }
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

/// Use of a package in a `package-lock.json`. npm marks everything that only `devDependencies` lead
/// to, and with `extraneous` what nothing leads to.
fn npm_scope(entry: &Map<String, Value>) -> Option<DependencyScope> {
    let is_set = |key: &str| entry.get(key).and_then(Value::as_bool) == Some(true);
    match (is_set("dev"), is_set("extraneous")) {
        (true, _) => Some(DependencyScope::Development),
        (_, true) => None,
        _ => Some(DependencyScope::Runtime),
    }
}

fn collect_v1_deps(deps: &Map<String, Value>, out: &mut Vec<Component>) {
    for (name, value) in deps {
        let Some(obj) = value.as_object() else {
            continue;
        };
        if let Some(version) = obj.get("version").and_then(Value::as_str) {
            let integrity = obj.get("integrity").and_then(Value::as_str);
            let found = out.len();
            match npm_origin(name, version) {
                NpmOrigin::Registry(real) => {
                    let version = version
                        .strip_prefix("npm:")
                        .and_then(split_npm_spec)
                        .map_or(version, |(_, v)| v);
                    let mut comp = build_npm_component_with_hash(real, version, integrity);
                    if let Some(resolved) = obj.get("resolved").and_then(Value::as_str) {
                        record_archive(&mut comp, resolved);
                    }
                    out.push(comp);
                }
                NpmOrigin::RegistryTarball(published) => {
                    let mut comp = build_npm_component_with_hash(name, published, integrity);
                    record_archive(&mut comp, version);
                    out.push(comp);
                }
                NpmOrigin::Workspace => {}
                // `version` holds the whole URL here, which is not a version.
                NpmOrigin::Other(reason) => {
                    out.push(non_registry_component(name, None, reason, version));
                }
            }
            for comp in &mut out[found..] {
                comp.set_dependency_scope(npm_scope(obj));
            }
        }
        if let Some(nested) = obj.get("dependencies").and_then(Value::as_object) {
            collect_v1_deps(nested, out);
        }
    }
}

/// Names in the dependency maps `keys` of a manifest or lockfile entry.
fn dependency_names<'a>(
    entry: &'a Map<String, Value>,
    keys: &'a [&str],
) -> impl Iterator<Item = (&'a str, &'a Value)> {
    keys.iter()
        .filter_map(|key| entry.get(*key).and_then(Value::as_object))
        .flatten()
        .map(|(name, range)| (name.as_str(), range))
}

/// Dependencies a package needs at run time.
const RUNTIME_DEPS: [&str; 2] = ["dependencies", "optionalDependencies"];
/// Everything installed for a project itself, apart from peer dependencies.
const PROJECT_DEPS: [&str; 3] = ["dependencies", "devDependencies", "optionalDependencies"];
/// npm and Bun install these as well, except those that are optional or that the user overrules,
/// so one that is not locked is not missing.
const PEER_DEPS: [&str; 1] = ["peerDependencies"];

/// Component the package at `key` of a `package-lock.json` loads as `name`: Node looks in its own
/// `node_modules`, then in that of every parent folder.
fn resolve_npm_dependency<'a>(
    refs: &'a HashMap<&str, String>,
    key: &str,
    name: &str,
) -> Option<&'a str> {
    let mut folder = key;
    // Far deeper than real trees nest; bounds the work on a hostile key.
    for _ in 0..64 {
        if folder.is_empty() {
            break;
        }
        if let Some(found) = refs.get(format!("{folder}/node_modules/{name}").as_str()) {
            return Some(found);
        }
        folder = folder.rsplit_once('/').map_or("", |(parent, _)| parent);
    }
    refs.get(format!("node_modules/{name}").as_str())
        .map(String::as_str)
}

/// The message of a `deprecated` field, empty for `true`. `None` when the package is not
/// deprecated: npm takes a deprecation back by setting an empty message.
fn deprecation(field: Option<&Value>) -> Option<String> {
    match field? {
        Value::Bool(true) => Some(String::new()),
        Value::String(message) if !message.trim().is_empty() => Some(message.clone()),
        _ => None,
    }
}

fn parse_npm_packages(packages: &Map<String, Value>) -> ParsedLockfile {
    let mut entries: Vec<(&str, &Map<String, Value>, Component)> = Vec::new();
    // Installed folder -> component ref.
    let mut refs: HashMap<&str, String> = HashMap::new();
    let mut links: Vec<(&str, &str)> = Vec::new();

    for (key, value) in packages {
        if key.is_empty() {
            continue;
        }
        let Some(obj) = value.as_object() else {
            continue;
        };
        let resolved = obj.get("resolved").and_then(Value::as_str).unwrap_or("");
        if obj.get("link").and_then(Value::as_bool) == Some(true) {
            links.push((key, resolved));
        }
        let Some(name) = obj
            .get("name")
            .and_then(Value::as_str)
            .or_else(|| extract_name_from_package_key(key))
            // npm leaves out the name of a workspace member that its folder repeats.
            .or_else(|| key.rsplit('/').next())
        else {
            continue;
        };
        let is_local = !key.contains("node_modules/") || resolved.starts_with("file:");
        let version = obj.get("version").and_then(Value::as_str);
        if version.is_none() && (!is_local || obj.contains_key("link")) {
            continue;
        }
        let version_text = version.unwrap_or("");
        let integrity = obj.get("integrity").and_then(Value::as_str);
        let mut comp = if is_local {
            non_registry_component(name, version, local_reason(resolved), "")
        } else if resolved.starts_with("git") {
            non_registry_component(name, version, REMOTE_REASON, resolved)
        } else {
            let mut comp = build_npm_component_with_hash(name, version_text, integrity);
            record_archive(&mut comp, resolved);
            comp
        };
        if let Some(lic) = obj.get("license").and_then(Value::as_str)
            && !lic.is_empty()
        {
            comp.licenses.push(lic.to_string());
        }
        if let Some(message) = deprecation(obj.get("deprecated")) {
            record_lifecycle(&mut comp, "deprecated", &message);
        }
        // A folder of the project is there whether something depends on it or not.
        let scope = npm_scope(obj);
        comp.set_dependency_scope(scope.filter(|s| !is_local || *s != DependencyScope::Runtime));
        refs.insert(key, component_ref(&comp));
        entries.push((key, obj, comp));
    }
    // `node_modules/a` of a workspace member is a link to its folder.
    for (key, target) in links {
        if let Some(id) = refs.get(target).cloned() {
            refs.insert(key, id);
        }
    }

    let mut roots = Roots::default();
    let project = packages.get("").and_then(Value::as_object);
    if let Some(project) = project {
        for (name, _) in dependency_names(project, &PROJECT_DEPS) {
            roots.add(resolve_npm_dependency(&refs, "", name));
        }
        for (name, _) in dependency_names(project, &PEER_DEPS) {
            if let Some(peer) = resolve_npm_dependency(&refs, "", name) {
                roots.add(Some(peer));
            }
        }
    }
    let mut incomplete = BTreeSet::new();
    let mut components = Vec::with_capacity(entries.len());
    for (key, obj, mut comp) in entries {
        let id = component_ref(&comp);
        let mut known = Known::default();
        for (name, _) in dependency_names(obj, &RUNTIME_DEPS) {
            match resolve_npm_dependency(&refs, key, name) {
                Some(dep) => known.push(&mut comp.dependencies, dep.to_string()),
                None => {
                    incomplete.insert(id.clone());
                }
            }
        }
        // The direct dependencies of a workspace member are direct dependencies of the project.
        let is_member = !key.contains("node_modules/");
        for (name, _) in dependency_names(obj, &PEER_DEPS) {
            if let Some(dep) = resolve_npm_dependency(&refs, key, name) {
                known.push(&mut comp.dependencies, dep.to_string());
                if is_member {
                    roots.add(Some(dep));
                }
            }
        }
        if is_member {
            roots.add(Some(&id));
            for (name, _) in dependency_names(obj, &PROJECT_DEPS) {
                roots.add(resolve_npm_dependency(&refs, key, name));
            }
        }
        components.push(comp);
    }
    ParsedLockfile::new(
        components,
        Completeness::Complete,
        incomplete,
        project.is_some().then_some(roots),
    )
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
        self.parse_graph(content, None).components
    }

    fn parse_graph(&self, content: &str, _manifest: Option<&str>) -> ParsedLockfile {
        let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
            return ParsedLockfile::default();
        };
        let mut parsed = ParsedLockfile::default();
        if let Some(packages) = root.get("packages").and_then(Value::as_object) {
            parsed = parse_npm_packages(packages);
        } else if let Some(deps) = root.get("dependencies").and_then(Value::as_object) {
            // Lockfile v1 does not tell direct from hoisted transitive packages.
            collect_v1_deps(deps, &mut parsed.components);
        }
        let text = |key: &str| {
            let value = root.get(key).and_then(Value::as_str)?.trim();
            (!value.is_empty()).then(|| value.to_string())
        };
        parsed.project = text("name").map(|name| (name, text("version")));
        parsed
    }
}

/// The `name@range` descriptors of a yarn entry header.
fn yarn_descriptors(header: &str) -> Vec<String> {
    header
        .trim_end_matches(':')
        .split(',')
        .map(|d| d.trim().trim_matches(['"', '\'']))
        .filter(|d| split_npm_spec(d).is_some())
        .map(ToString::to_string)
        .collect()
}

/// One entry of a `yarn.lock`.
#[derive(Default)]
struct YarnEntry {
    descriptors: Vec<String>,
    /// Descriptor of the package itself: the first one, or Berry's `resolution`.
    package: Option<String>,
    version: Option<String>,
    integrity: Option<String>,
    resolved: Option<String>,
    checksum: Option<String>,
    dependencies: Vec<(String, String)>,
    has_peers: bool,
}

impl YarnEntry {
    /// The component, or `None` for a member of the project itself.
    fn component(&self) -> Option<Component> {
        let (name, spec) = split_npm_spec(self.package.as_deref()?)?;
        let version = self.version.as_deref();
        let registry_component = |name: &str, version: &str, archive: Option<&str>| {
            let mut comp = build_npm_component_with_hash(name, version, self.integrity.as_deref());
            if let Some(archive) = archive {
                record_archive(&mut comp, archive);
                // Classic appends the SHA-1 of the archive to its URL.
                if comp.hashes.is_empty()
                    && let Some((_, sha1)) = archive.split_once('#')
                    && sha1.len() == 40
                    && sha1.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    comp.hashes
                        .insert("SHA-1".to_string(), sha1.to_ascii_lowercase());
                }
            }
            comp
        };
        let resolved = self.resolved.as_deref();
        let mut comp = match npm_origin(name, spec) {
            NpmOrigin::Registry(real) => registry_component(real, version?, resolved),
            NpmOrigin::RegistryTarball(published) if version == Some(published) => {
                registry_component(name, published, resolved.or(Some(spec)))
            }
            NpmOrigin::RegistryTarball(_) => {
                non_registry_component(name, version, REMOTE_REASON, spec)
            }
            NpmOrigin::Workspace => return None,
            NpmOrigin::Other(reason) => {
                let version = version.filter(|v| *v != "0.0.0-use.local");
                non_registry_component(name, version, reason, spec)
            }
        };
        if let Some(checksum) = &self.checksum {
            // It covers the archive in Yarn's own cache, not the one the registry distributes.
            comp.properties
                .insert("yarn:checksum".to_string(), checksum.clone());
        }
        Some(comp)
    }

    fn is_workspace(&self) -> bool {
        self.package
            .as_deref()
            .and_then(split_npm_spec)
            .is_some_and(|(name, spec)| matches!(npm_origin(name, spec), NpmOrigin::Workspace))
    }
}

fn parse_yarn_entries(content: &str) -> Vec<YarnEntry> {
    let mut entries: Vec<YarnEntry> = Vec::new();
    let mut in_entry = false;
    let mut block = "";
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start().len();
        if indent == 0 && trimmed.ends_with(':') {
            let descriptors = yarn_descriptors(trimmed);
            in_entry = !descriptors.is_empty();
            block = "";
            if in_entry {
                entries.push(YarnEntry {
                    package: descriptors.first().cloned(),
                    descriptors,
                    ..YarnEntry::default()
                });
            }
            continue;
        }
        let Some(entry) = entries.last_mut().filter(|_| in_entry) else {
            continue;
        };
        let unquoted = |v: &str| v.trim().trim_matches(['"', '\'']).to_string();
        if indent > 2 {
            // The entry's own dependencies, which may be called `version`.
            if matches!(block, "dependencies" | "optionalDependencies")
                && let Some((name, range)) = trimmed.split_once(' ')
            {
                let name = unquoted(name.trim_end_matches(':'));
                entry.dependencies.push((name, unquoted(range)));
            }
            continue;
        }
        if let Some(name) = trimmed.strip_suffix(':') {
            block = name;
            entry.has_peers |= name == "peerDependencies";
            continue;
        }
        block = "";
        let Some((key, value)) = trimmed.split_once([' ', ':']) else {
            continue;
        };
        let value = unquoted(value.trim_start_matches(':'));
        if value.is_empty() {
            continue;
        }
        match key {
            "version" => entry.version = Some(value),
            "integrity" => entry.integrity = Some(value),
            "resolved" => entry.resolved = Some(value),
            "checksum" => entry.checksum = Some(value),
            // Berry names the resolved package here; the header may only hold an alias.
            "resolution" => entry.package = Some(value),
            _ => {}
        }
    }
    entries
}

/// Parses `yarn.lock` (Classic v1 and Berry v2+) with integrity hashes and dependency edges.
///
/// Direct dependencies come from Berry's workspace entries, or from the `package.json` next to a
/// Classic lockfile.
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
        self.parse_graph(content, None).components
    }

    fn manifest(&self) -> Option<&'static str> {
        Some("package.json")
    }

    fn parse_graph(&self, content: &str, manifest: Option<&str>) -> ParsedLockfile {
        let entries = parse_yarn_entries(content);
        let parsed: Vec<Option<Component>> = entries.iter().map(YarnEntry::component).collect();
        // Descriptor -> component ref, `None` for a workspace member.
        let mut refs: HashMap<&str, Option<String>> = HashMap::new();
        for (entry, comp) in entries.iter().zip(&parsed) {
            if comp.is_some() || entry.is_workspace() {
                for descriptor in &entry.descriptors {
                    refs.insert(descriptor, comp.as_ref().map(component_ref));
                }
            }
        }
        let resolve = |name: &str, range: &str| {
            refs.get(format!("{name}@{range}").as_str())
                .or_else(|| refs.get(format!("{name}@npm:{range}").as_str()))
        };

        let is_berry = content.contains("__metadata:");
        let mut roots = Roots::default();
        let mut has_roots = false;
        let mut incomplete = BTreeSet::new();
        let mut components = Vec::with_capacity(parsed.len());
        for (entry, comp) in entries.iter().zip(parsed) {
            let Some(mut comp) = comp else {
                if entry.is_workspace() {
                    has_roots = true;
                    for (name, range) in &entry.dependencies {
                        match resolve(name, range) {
                            Some(Some(id)) => roots.add(Some(id)),
                            Some(None) => {}
                            None => roots.add(None),
                        }
                    }
                }
                continue;
            };
            let id = component_ref(&comp);
            // Peer dependencies are named without the package that satisfies them.
            if entry.has_peers {
                incomplete.insert(id.clone());
            }
            let mut known = Known::default();
            for (name, range) in &entry.dependencies {
                match resolve(name, range) {
                    Some(Some(dep)) if *dep != id => {
                        known.push(&mut comp.dependencies, dep.clone());
                    }
                    Some(_) => {}
                    None => {
                        incomplete.insert(id.clone());
                    }
                }
            }
            components.push(comp);
        }
        if !is_berry
            && let Some(Value::Object(manifest)) =
                manifest.and_then(|m| serde_json::from_str(m).ok())
        {
            has_roots = true;
            for (name, range) in dependency_names(&manifest, &PROJECT_DEPS) {
                match resolve(name, range.as_str().unwrap_or("")) {
                    Some(Some(id)) => roots.add(Some(id)),
                    Some(None) => {}
                    None => roots.add(None),
                }
            }
            // The members have direct dependencies of their own.
            if manifest.contains_key("workspaces") {
                roots.add(None);
            }
        }
        // Classic records no peer dependencies at all.
        let completeness = match is_berry {
            true => Completeness::Complete,
            false => Completeness::Incomplete,
        };
        ParsedLockfile::new(
            components,
            completeness,
            incomplete,
            has_roots.then_some(roots),
        )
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
                let mut comp = build_npm_component_with_hash(name, version, None);
                record_archive(&mut comp, spec);
                Some(comp)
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
        let mut comp = build_npm_component_with_hash(name, version, None);
        if !matches!(host, "registry.npmjs.org" | "registry.yarnpkg.com") {
            mark_private_registry(&mut comp);
        }
        return Some(comp);
    }
    let reason = match without_peers.starts_with("file:") {
        true => local_reason(without_peers),
        false => "local, Git or URL package, not an npm registry release",
    };
    Some(non_registry_component(without_peers, None, reason, ""))
}

/// `key: value` of a pnpm lockfile line; the key may be quoted and contain `:`.
fn split_yaml_entry(line: &str) -> Option<(&str, &str)> {
    let quote = line.chars().next().filter(|c| matches!(c, '"' | '\''));
    let (key, rest) = match quote {
        Some(quote) => {
            let end = line[1..].find(quote)? + 1;
            (&line[1..end], &line[end + 1..])
        }
        None => match line.split_once(": ") {
            Some((key, value)) => return Some((key, value.trim())),
            None => return Some((line.strip_suffix(':')?, "")),
        },
    };
    Some((key, rest.trim_start().strip_prefix(':')?.trim()))
}

/// Value of `key` in an inline YAML map such as `{integrity: sha512-..., tarball: https://...}`.
fn inline_yaml_value<'a>(map: &'a str, key: &str) -> Option<&'a str> {
    map.strip_prefix('{')?
        .trim_end_matches('}')
        .split(", ")
        .find_map(|item| item.trim().strip_prefix(key)?.strip_prefix(':'))
        .map(|value| value.trim().trim_matches(['"', '\'']))
}

/// A package key without quotes, leading `/` and peer suffix in parentheses.
fn bare_pnpm_key(key: &str) -> &str {
    let key = key.strip_prefix('/').unwrap_or(key);
    key.split('(').next().unwrap_or(key)
}

/// What the lines of a `pnpm-lock.yaml` state.
#[derive(Default)]
struct PnpmLines {
    major: Option<u32>,
    /// `packages:` and `snapshots:` entries by key, in file order.
    packages: Vec<PnpmPackage>,
    /// Kind, name and version of the direct dependencies of every importer.
    direct: Vec<(String, String, String)>,
    has_importers: bool,
    /// An importer has fields that were not understood.
    unclear_importers: bool,
    has_snapshots: bool,
}

struct PnpmPackage {
    key: String,
    /// The `version:` field, which only packages from a URL have, and only under `packages:`.
    version: Option<String>,
    integrity: Option<String>,
    tarball: Option<String>,
    dependencies: Vec<(String, String)>,
    /// The `dev:` field, which pnpm wrote up to lockfile version 6 unless a package has both uses.
    dev: Option<bool>,
    /// The message of the `deprecated:` field.
    deprecated: Option<String>,
    /// The entry says something about its dependencies that was not understood.
    unclear: bool,
}

/// What pnpm installs for an importer: also itself and the plugins of its configuration, which it
/// locks in a document of their own.
const PNPM_DIRECT_DEPS: [&str; 5] = [
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "configDependencies",
    "packageManagerDependencies",
];

/// The documents of a YAML file, which lines of `---` separate, without empty ones.
fn yaml_documents(content: &str) -> Vec<&str> {
    let mut documents = Vec::new();
    let (mut start, mut at) = (0, 0);
    for line in content.split_inclusive('\n') {
        if line.trim_end() == "---" || line.starts_with("--- ") {
            documents.push(&content[start..at]);
            start = at + 3;
        }
        at += line.len();
    }
    documents.push(&content[start..]);
    documents.retain(|document| {
        let mut lines = document.lines().map(str::trim);
        lines.any(|line| !line.is_empty() && !line.starts_with('#'))
    });
    documents
}

/// Read one document of a `pnpm-lock.yaml`. `Err` says why nothing in it can be used.
fn read_pnpm_document(document: &str) -> Result<PnpmLines, String> {
    if document.trim_start().starts_with('{') {
        return read_pnpm_json(document);
    }
    let lines = read_pnpm_lines(document);
    match lines.major {
        Some(major) if major > 9 => Err(unsupported_pnpm_version(&major.to_string())),
        _ => Ok(lines),
    }
}

fn unsupported_pnpm_version(version: &str) -> String {
    format!("pnpm lockfile version {version} is not supported yet")
}

/// Why a `pnpm-lock.yaml` cannot be trusted to be read completely, if so.
pub(crate) fn pnpm_problem(content: &str) -> Option<String> {
    let documents = yaml_documents(content);
    let unversioned = || Some("no `lockfileVersion`".to_string());
    if documents.is_empty() {
        return unversioned();
    }
    documents
        .into_iter()
        .find_map(|d| match read_pnpm_document(d) {
            Ok(lines) if lines.major.is_none() => unversioned(),
            Ok(_) => None,
            Err(problem) => Some(problem),
        })
}

/// Fields of a `packages` entry of lockfile version 13 that pnpm is known to write.
const PNPM_PACKAGE_FIELDS: [&str; 16] = [
    "bundledDependencies",
    "cpu",
    "dependencies",
    "deprecated",
    "engines",
    "hasBin",
    "integrity",
    "libc",
    "name",
    "optional",
    "optionalDependencies",
    "os",
    "patched",
    "peerDependencies",
    "resolution",
    "version",
];

/// Read lockfile version 13, which is JSON with trailing commas: `projects` hold what was asked
/// for, possibly by reference to a catalog, and `packages` the hashes and resolved edges.
fn read_pnpm_json(document: &str) -> Result<PnpmLines, String> {
    let root: Value = serde_json::from_str(&strip_jsonc(document))
        .map_err(|e| format!("invalid JSON in a pnpm lockfile: {e}"))?;
    let version = match root.get("lockfileVersion") {
        Some(Value::String(version)) => version.clone(),
        Some(Value::Number(version)) => version.to_string(),
        _ => return Err("no `lockfileVersion`".to_string()),
    };
    if version.split('.').next() != Some("13") {
        return Err(unsupported_pnpm_version(&version));
    }
    let section = |name: &str| match root.get(name) {
        None => Ok(None),
        Some(Value::Object(entries)) => Ok(Some(entries)),
        Some(_) => Err(format!("`{name}` of the pnpm lockfile is not a map")),
    };
    let (projects, packages) = (section("projects")?, section("packages")?);
    if projects.is_none() && packages.is_none() {
        return Err("neither `projects` nor `packages` in the pnpm lockfile".to_string());
    }
    let mut out = PnpmLines {
        major: Some(13),
        has_importers: projects.is_some(),
        // The edges are in the package entries themselves.
        has_snapshots: true,
        ..PnpmLines::default()
    };

    let text = |value: Option<&Value>| value.and_then(Value::as_str).map(ToString::to_string);
    // `"1.0.0"`, or `{"specifier": "^1.0.0", "version": "1.0.0"}` when the two differ.
    let locked = |value: &Value| {
        let version = value.as_str().or_else(|| value.get("version")?.as_str())?;
        Some(version.strip_prefix("npm:").unwrap_or(version).to_string())
    };
    for (key, entry) in packages.into_iter().flatten() {
        let Some(entry) = entry.as_object() else {
            return Err("a `packages` entry of the pnpm lockfile is not a map".to_string());
        };
        let mut dependencies = Vec::new();
        let mut unclear = entry
            .keys()
            .any(|field| !PNPM_PACKAGE_FIELDS.contains(&field.as_str()));
        for (name, value) in dependency_names(entry, &RUNTIME_DEPS) {
            match locked(value) {
                Some(version) => dependencies.push((name.to_string(), version)),
                None => unclear = true,
            }
        }
        for (name, value) in dependency_names(entry, &PEER_DEPS) {
            // `below` marks the peer of a package further down the tree.
            let is_own = value.get("below").and_then(Value::as_bool) != Some(true);
            if let Some(version) = value.get("version").and_then(Value::as_str)
                && is_own
            {
                dependencies.push((name.to_string(), version.to_string()));
            }
        }
        out.packages.push(PnpmPackage {
            key: key.clone(),
            version: text(entry.get("version")),
            integrity: text(entry.get("integrity")),
            tarball: text(entry.get("resolution").and_then(|r| r.get("tarball"))),
            dependencies,
            dev: None,
            deprecated: deprecation(entry.get("deprecated")),
            unclear,
        });
    }

    let catalogs = root.get("settings").and_then(|s| s.get("catalogs"));
    for project in projects.into_iter().flat_map(Map::values) {
        let Some(project) = project.as_object() else {
            return Err("a `projects` entry of the pnpm lockfile is not a map".to_string());
        };
        for (kind, (name, value)) in PNPM_DIRECT_DEPS.iter().flat_map(|kind| {
            dependency_names(project, std::slice::from_ref(kind)).map(move |d| (kind, d))
        }) {
            let catalog = value.as_str().and_then(|v| v.strip_prefix("catalog:"));
            let value = match catalog {
                Some("") => catalogs.and_then(|c| c.get("default")?.get(name)),
                Some(catalog) => catalogs.and_then(|c| c.get(catalog)?.get(name)),
                None => Some(value),
            };
            // An empty version matches no package, so the list is not called complete.
            let version = value.and_then(locked).unwrap_or_default();
            out.direct
                .push((kind.to_string(), name.to_string(), version));
        }
        out.unclear_importers |= project
            .keys()
            .any(|field| field != "name" && !PNPM_DIRECT_DEPS.contains(&field.as_str()));
    }
    Ok(out)
}

/// The text of a double-quoted YAML scalar, given from behind its opening quote. An escape that YAML
/// does not know stays as written.
fn double_quoted(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(c) = rest.chars().next() {
        rest = &rest[c.len_utf8()..];
        if c == '"' {
            break;
        }
        let Some(escape) = rest.chars().next().filter(|_| c == '\\') else {
            out.push(c);
            continue;
        };
        let code = |digits: &str| -> Option<u32> {
            let is_hex = digits.bytes().all(|b| b.is_ascii_hexdigit());
            u32::from_str_radix(digits, 16).ok().filter(|_| is_hex)
        };
        let (decoded, length) = match escape {
            '0' => (Some('\0'), 1),
            'a' => (Some('\x07'), 1),
            'b' => (Some('\x08'), 1),
            't' | '\t' => (Some('\t'), 1),
            'n' => (Some('\n'), 1),
            'v' => (Some('\x0b'), 1),
            'f' => (Some('\x0c'), 1),
            'r' => (Some('\r'), 1),
            'e' => (Some('\x1b'), 1),
            ' ' | '"' | '/' | '\\' => (Some(escape), 1),
            'N' => (Some('\u{85}'), 1),
            '_' => (Some('\u{a0}'), 1),
            'L' => (Some('\u{2028}'), 1),
            'P' => (Some('\u{2029}'), 1),
            'x' => (rest.get(1..3).and_then(code).and_then(char::from_u32), 3),
            'U' => (rest.get(1..9).and_then(code).and_then(char::from_u32), 9),
            'u' => match rest.get(1..5).and_then(code) {
                // JSON writes a character beyond U+FFFF as two of these.
                Some(high @ 0xd800..=0xdbff) => {
                    let low = rest.get(5..11).and_then(|next| next.strip_prefix("\\u"));
                    match low.and_then(code) {
                        Some(low @ 0xdc00..=0xdfff) => {
                            let pair = 0x10000 + ((high - 0xd800) << 10) + (low - 0xdc00);
                            (char::from_u32(pair), 11)
                        }
                        _ => (Some(char::REPLACEMENT_CHARACTER), 5),
                    }
                }
                Some(0xdc00..=0xdfff) => (Some(char::REPLACEMENT_CHARACTER), 5),
                single => (single.and_then(char::from_u32), 5),
            },
            _ => (None, 1),
        };
        match decoded {
            Some(decoded) => {
                out.push(decoded);
                rest = &rest[length..];
            }
            None => out.push(c),
        }
    }
    out
}

/// Whether the line break behind `line` of a double-quoted scalar is escaped.
fn escapes_line_break(line: &str) -> bool {
    line.bytes().rev().take_while(|b| *b == b'\\').count() % 2 == 1
}

/// The text of a YAML scalar, given as written with its lines joined by spaces, or `None` when it
/// is empty, null or `false`.
fn yaml_message(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let text = match raw.chars().next()? {
        // A block scalar. The indicator says how the lines are joined.
        '|' | '>' => raw.split_once(' ')?.1.to_string(),
        '\'' => {
            let text = raw[1..].strip_suffix('\'').unwrap_or(&raw[1..]);
            text.replace("''", "'")
        }
        '"' => double_quoted(&raw[1..]),
        _ if matches!(raw, "false" | "null" | "~") => return None,
        _ if raw == "true" => return Some(String::new()),
        _ => raw.to_string(),
    };
    (!text.trim().is_empty()).then_some(text)
}

fn read_pnpm_lines(content: &str) -> PnpmLines {
    let mut out = PnpmLines::default();
    // Indentation of the `deprecated:` field being read, whose message can span lines.
    let mut message: Option<usize> = None;
    let mut continues = false;
    // Enclosing keys of the current line, with their indentation.
    let mut path: Vec<(usize, String)> = Vec::new();
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut indent = raw_line.len() - raw_line.trim_start().len();
        if message.is_some_and(|field| indent > field) {
            if let Some(text) = out.packages.last_mut().and_then(|p| p.deprecated.as_mut()) {
                if continues {
                    text.pop();
                } else {
                    text.push(' ');
                }
                text.push_str(trimmed);
                continues = text.starts_with('"') && escapes_line_break(raw_line);
            }
            continue;
        }
        message = None;
        if trimmed.starts_with('#') {
            continue;
        }
        // YAML writes very long keys as `? key`, and their value after `: ` on the next line.
        let (key, value) = if let Some(key) = trimmed.strip_prefix("? ") {
            (key.trim_matches(['"', '\'']), "")
        } else {
            let line = match trimmed.strip_prefix(": ") {
                Some(rest) => {
                    indent += 2;
                    rest
                }
                None => trimmed,
            };
            let Some(entry) = split_yaml_entry(line) else {
                continue;
            };
            entry
        };
        while path.last().is_some_and(|(at, _)| *at >= indent) {
            path.pop();
        }
        // Nothing below this depth matters.
        if path.len() >= 6 {
            continue;
        }
        path.push((indent, key.to_string()));
        let keys: Vec<&str> = path.iter().map(|(_, k)| k.as_str()).collect();
        let is_direct = |kind: &str| PNPM_DIRECT_DEPS.contains(&kind);
        let written = value;
        let value = value.trim_matches(['"', '\'']);
        match keys.as_slice() {
            ["lockfileVersion"] => {
                out.major = value.split('.').next().and_then(|v| v.parse().ok());
            }
            ["importers"] => out.has_importers = true,
            ["snapshots"] => out.has_snapshots = true,
            [kind] if is_direct(kind) => out.has_importers = true,
            [kind, name]
            | [kind, name, "version"]
            | ["importers", _, kind, name]
            | ["importers", _, kind, name, "version"]
                if is_direct(kind) && !value.is_empty() =>
            {
                out.direct
                    .push((kind.to_string(), name.to_string(), value.to_string()));
            }
            ["packages" | "snapshots", key] => out.packages.push(PnpmPackage {
                key: key.to_string(),
                version: None,
                integrity: None,
                tarball: None,
                dependencies: Vec::new(),
                dev: None,
                deprecated: None,
                unclear: false,
            }),
            ["packages" | "snapshots", _, rest @ ..] => {
                let Some(package) = out.packages.last_mut() else {
                    continue;
                };
                match rest {
                    ["resolution"] => {
                        let field = |key| inline_yaml_value(value, key).map(ToString::to_string);
                        package.integrity = field("integrity");
                        package.tarball = field("tarball");
                    }
                    ["deprecated"] => {
                        package.deprecated = Some(written.to_string());
                        message = Some(indent);
                        continues = written.starts_with('"') && escapes_line_break(raw_line);
                    }
                    ["version"] => package.version = Some(value.to_string()),
                    ["dev"] => package.dev = value.parse().ok(),
                    ["resolution", "integrity"] => package.integrity = Some(value.to_string()),
                    ["resolution", "tarball"] => package.tarball = Some(value.to_string()),
                    [kind, name] if RUNTIME_DEPS.contains(kind) => {
                        package
                            .dependencies
                            .push((name.to_string(), value.to_string()));
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    for package in &mut out.packages {
        package.deprecated = package.deprecated.take().and_then(|raw| yaml_message(&raw));
    }
    out
}

/// Parses `pnpm-lock.yaml`: direct dependencies from `importers:`, hashes from `packages:` and
/// edges from `snapshots:` (lockfile v9) or `packages:` (older ones and v13).
///
/// The file can hold several documents, each with its own version: pnpm locks itself in the first.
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
        self.parse_graph(content, None).components
    }

    fn parse_graph(&self, content: &str, _manifest: Option<&str>) -> ParsedLockfile {
        let mut out = ParsedLockfile::default();
        let mut roots = Roots::default();
        let (mut declared, mut undeclared) = (false, false);
        let mut completeness = Completeness::Complete;
        for document in yaml_documents(content) {
            // `pnpm_problem` reports a document that cannot be used.
            let Ok(lines) = read_pnpm_document(document) else {
                undeclared = true;
                continue;
            };
            declared |= lines.has_importers;
            undeclared |= !lines.has_importers;
            completeness = completeness.min(match lines.major {
                Some(major) if major < 9 || lines.has_snapshots => Completeness::Complete,
                _ => Completeness::Unknown,
            });
            let (components, incomplete) = pnpm_graph(&lines, &mut roots);
            out.components.extend(components);
            out.incomplete.extend(incomplete);
        }
        if undeclared {
            roots.add(None);
        }
        ParsedLockfile::new(
            out.components,
            completeness,
            out.incomplete,
            declared.then_some(roots),
        )
    }
}

/// Components of one document, with the refs of those whose edges are not all known. The direct
/// dependencies are added to `roots`.
fn pnpm_graph(lines: &PnpmLines, roots: &mut Roots) -> (Vec<Component>, BTreeSet<String>) {
    // A `snapshots:` entry has no version, so it takes the one of its `packages:` entry.
    let declared: HashMap<&str, &str> = lines
        .packages
        .iter()
        .filter_map(|p| Some((bare_pnpm_key(&p.key), p.version.as_deref()?)))
        .collect();
    let mut components: Vec<Component> = Vec::new();
    // v9 lists a package under both sections, and once for every set of peers.
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut refs: HashMap<&str, String> = HashMap::new();
    let mut owners: Vec<Option<usize>> = Vec::with_capacity(lines.packages.len());
    for package in &lines.packages {
        let version = declared.get(bare_pnpm_key(&package.key)).copied();
        let Some(mut comp) = pnpm_component(&package.key, lines.major, version) else {
            owners.push(None);
            continue;
        };
        let integrity = package.integrity.as_deref().and_then(decode_sri_to_hex);
        comp.hashes.extend(integrity);
        if comp.purl.is_some()
            && let Some(tarball) = &package.tarball
        {
            record_archive(&mut comp, tarball);
        }
        if let Some(message) = &package.deprecated {
            record_lifecycle(&mut comp, "deprecated", message);
        }
        comp.set_dependency_scope(package.dev.map(|dev| match dev {
            true => DependencyScope::Development,
            false => DependencyScope::Runtime,
        }));
        let id = component_ref(&comp);
        let key = package.key.strip_prefix('/').unwrap_or(&package.key);
        refs.insert(key, id.clone());
        refs.entry(bare_pnpm_key(key)).or_insert_with(|| id.clone());
        let at = *index.entry(id).or_insert(components.len());
        match components.get_mut(at) {
            Some(known) => {
                merge_lifecycle(known, &comp);
                known.merge_dependency_scope(comp.dependency_scope());
                for (alg, value) in comp.hashes {
                    known.hashes.entry(alg).or_insert(value);
                }
            }
            None => components.push(comp),
        }
        owners.push(Some(at));
    }

    // `Some(None)` is a member of the workspace itself.
    let resolve = |name: &str, version: &str| -> Option<Option<&str>> {
        if version.starts_with("link:") || version.starts_with("workspace:") {
            return Some(None);
        }
        let target = version.strip_prefix('/').unwrap_or(version);
        [
            format!("{name}@{version}"),
            format!("{name}/{version}"),
            target.to_string(),
            format!("{name}@{}", bare_pnpm_key(version)),
            bare_pnpm_key(target).to_string(),
        ]
        .iter()
        .find_map(|key| refs.get(key.as_str()))
        .map(|id| Some(id.as_str()))
    };

    let mut incomplete = BTreeSet::new();
    let mut known: HashMap<usize, Known> = HashMap::new();
    for (package, owner) in lines.packages.iter().zip(&owners) {
        let Some(at) = *owner else { continue };
        let id = component_ref(&components[at]);
        if package.unclear {
            incomplete.insert(id.clone());
        }
        let known = known.entry(at).or_default();
        for (name, version) in &package.dependencies {
            match resolve(name, version) {
                Some(Some(dep)) if dep != id => {
                    known.push(&mut components[at].dependencies, dep.to_string());
                }
                Some(_) => {}
                None => {
                    incomplete.insert(id.clone());
                }
            }
        }
    }
    let mut seeds = Vec::new();
    let mut is_missing = lines.unclear_importers;
    for (kind, name, version) in &lines.direct {
        let target = resolve(name, version);
        if target == Some(None) {
            continue;
        }
        roots.add(target.flatten());
        let scope = match kind.as_str() {
            "dependencies" | "optionalDependencies" => Some(DependencyScope::Runtime),
            "devDependencies" => Some(DependencyScope::Development),
            // Plugins of pnpm's configuration, and pnpm itself.
            _ => None,
        };
        match target.flatten() {
            Some(id) => seeds.push((id.to_string(), scope)),
            None => is_missing |= scope != Some(DependencyScope::Development),
        }
    }
    if lines.unclear_importers {
        roots.add(None);
    }
    // Newer releases of pnpm no longer write the use of each package.
    let states_edges = lines.has_snapshots && lines.has_importers && !is_missing;
    if states_edges && lines.major.is_some_and(|major| major >= 9) {
        derive_scopes(&mut components, &seeds, &BTreeSet::new(), &incomplete);
    }
    (components, incomplete)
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
        self.parse_graph(content, None).components
    }

    fn parse_graph(&self, content: &str, _manifest: Option<&str>) -> ParsedLockfile {
        let Ok(root) = serde_json::from_str::<Value>(&strip_jsonc(content)) else {
            return ParsedLockfile::default();
        };
        let Some(packages) = root.get("packages").and_then(Value::as_object) else {
            return ParsedLockfile::default();
        };

        let mut entries = Vec::new();
        let mut refs: HashMap<&str, String> = HashMap::new();
        let mut members: BTreeSet<&str> = BTreeSet::new();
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
                NpmOrigin::RegistryTarball(version) => {
                    let mut comp = build_npm_component_with_hash(name, version, integrity);
                    record_archive(&mut comp, spec);
                    comp
                }
                NpmOrigin::Registry(real) => {
                    let mut comp = build_npm_component_with_hash(real, spec, integrity);
                    // The second field names the registry when it is not the default one.
                    if fields
                        .get(1)
                        .and_then(Value::as_str)
                        .is_some_and(|r| !r.is_empty())
                    {
                        mark_private_registry(&mut comp);
                    }
                    comp
                }
                NpmOrigin::Workspace => {
                    members.insert(key);
                    continue;
                }
                NpmOrigin::Other(reason) => non_registry_component(name, None, reason, spec),
            };
            refs.insert(key, component_ref(&comp));
            entries.push((key, comp, fields.iter().find_map(Value::as_object)));
        }

        let mut roots = Roots::default();
        let workspaces = root.get("workspaces").and_then(Value::as_object);
        for (path, workspace) in workspaces.into_iter().flatten() {
            let Some(workspace) = workspace.as_object() else {
                continue;
            };
            // Copies a member does not share with the root are listed below its name.
            let member = match path.is_empty() {
                true => "",
                false => workspace.get("name").and_then(Value::as_str).unwrap_or(""),
            };
            for (name, _) in dependency_names(workspace, &PROJECT_DEPS) {
                if !members.contains(name) {
                    let target = resolve_bun_dependency(&refs, member, name);
                    roots.add(target.map(String::as_str));
                }
            }
            for (name, _) in dependency_names(workspace, &PEER_DEPS) {
                if let Some(peer) = resolve_bun_dependency(&refs, member, name) {
                    roots.add(Some(peer));
                }
            }
        }

        let mut incomplete = BTreeSet::new();
        let mut components = Vec::with_capacity(entries.len());
        for (key, mut comp, info) in entries {
            let id = component_ref(&comp);
            let mut known = Known::default();
            for (name, _) in info
                .into_iter()
                .flat_map(|info| dependency_names(info, &RUNTIME_DEPS))
            {
                match resolve_bun_dependency(&refs, key, name) {
                    Some(dep) => known.push(&mut comp.dependencies, dep.clone()),
                    None => {
                        incomplete.insert(id.clone());
                    }
                }
            }
            for (name, _) in info
                .into_iter()
                .flat_map(|info| dependency_names(info, &PEER_DEPS))
            {
                if let Some(dep) = resolve_bun_dependency(&refs, key, name) {
                    known.push(&mut comp.dependencies, dep.clone());
                }
            }
            components.push(comp);
        }
        ParsedLockfile::new(
            components,
            Completeness::Complete,
            incomplete,
            workspaces.is_some().then_some(roots),
        )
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
        .or(fallback_url)
        .map(|url| without_userinfo(&url));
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

/// What a `package.json` states as license. npm took a list in `licenses` before SPDX expressions, as
/// a choice.
fn manifest_licenses(obj: &Map<String, Value>) -> Vec<String> {
    let name = |v: &Value| {
        let name = v
            .as_str()
            .or_else(|| v.get("type").and_then(Value::as_str))?;
        let name = name.trim();
        (!name.is_empty()).then(|| license_names::to_spdx(name).unwrap_or_else(|| name.to_string()))
    };
    if let Some(license) = obj.get("license").and_then(name) {
        return vec![license];
    }
    let old = obj.get("licenses");
    let listed = old.and_then(Value::as_array).map_or(&[][..], Vec::as_slice);
    let names: Vec<String> = listed.iter().chain(old).filter_map(name).collect();
    let is_known = names.iter().all(|n| spdx_license_expression(n).is_some());
    match names.len() {
        // A few at most are a choice that somebody can read.
        2..=8 if is_known => vec![names.join(" OR ")],
        _ => names,
    }
}

/// Give `comp` the license, creator and repository that its `package.json` states, where they are
/// not known.
pub(super) fn describe_from_manifest(comp: &mut Component, obj: &Map<String, Value>) {
    if comp.licenses.is_empty() {
        comp.licenses = manifest_licenses(obj);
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

/// Enrich `pkg:npm/*` components with `licenses`, creator `supplier`, and `vcs` repository URLs
/// from local `node_modules/<pkg>/package.json` manifests when present. A manifest of another
/// version than the locked one, or of another package under an alias, says nothing about it.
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
        let field = |key: &str| obj.get(key).and_then(Value::as_str);
        if field("name") != Some(&comp.name) || field("version") != comp.version.as_deref() {
            continue;
        }

        describe_from_manifest(comp, &obj);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sbom::cyclonedx::archive_url;
    use crate::sbom::native::util::DOWNLOAD_URL_PROP;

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
            assert_eq!(archive_url(&comps[0]).as_deref(), Some(LODASH_URL));
        }
        // The lockfile contradicts the URL: no version is guessed.
        for comps in [v1("other"), yarn("4.17.21"), pnpm("4.17.21")] {
            assert_eq!(comps.len(), 1);
            assert_eq!(comps[0].purl, None);
            assert_eq!(comps[0].skipped_reason.as_deref(), Some(REMOTE_REASON));
            assert_eq!(archive_url(&comps[0]), None);
        }
        // The archive that was installed counts, not the URL that was asked for.
        for (resolved, url) in [
            (
                "https://registry.yarnpkg.com/lodash/-/lodash-4.17.4.tgz",
                true,
            ),
            (
                "https://user:secret@npm.corp.example/lodash-4.17.4.tgz",
                false,
            ),
        ] {
            let comps = YarnLockParser.parse(&format!(
                "\"lodash@{LODASH_URL}\":\n  version \"4.17.4\"\n  resolved \"{resolved}#{}\"\n",
                "a".repeat(40)
            ));
            assert_eq!(archive_url(&comps[0]).as_deref(), url.then_some(resolved));
            assert_eq!(comps[0].hashes["SHA-1"], "a".repeat(40));
        }
    }

    #[test]
    fn pnpm_snapshots_with_peers_are_checked_against_the_declared_version() {
        for (version, expected) in [("4.17.4", 1), ("4.17.21", 0)] {
            let parsed = PnpmLockParser.parse_graph(
                &format!(
                    "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      \
                     lodash:\n        specifier: {LODASH_URL}\n        version: \
                     {LODASH_URL}(ms@2.0.0)\n\npackages:\n\n  lodash@{LODASH_URL}:\n    \
                     resolution: {{tarball: {LODASH_URL}}}\n    version: {version}\n\n\
                     snapshots:\n\n  lodash@{LODASH_URL}(ms@2.0.0): {{}}\n"
                ),
                None,
            );
            assert_eq!(parsed.components.len(), 1, "{version}");
            assert_eq!(purls(&parsed.components).len(), expected, "{version}");
            assert_eq!(
                parsed.root_dependencies,
                [component_ref(&parsed.components[0])]
            );
            assert_eq!(parsed.root_completeness, Completeness::Complete);
        }
    }

    #[test]
    fn pnpm_packages_of_another_registry_get_no_public_archive() {
        for (host, private) in [("npm.example.com", true), ("registry.npmjs.org", false)] {
            let comp = pnpm_component(&format!("{host}/a/1.2.3"), Some(5), None).expect("package");
            let marked = comp.properties.get(DOWNLOAD_URL_PROP).map(String::as_str);
            assert_eq!(marked, private.then_some(""), "{host}");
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

    const MS: &str = "sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA==";

    /// The shape of the lockfile of pnpm itself: a v9 document for pnpm, then v13.
    fn two_document_pnpm_lock(second: &str) -> String {
        format!(
            "---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    packageManagerDependencies:\n      \
             pnpm:\n        specifier: 12.30.1\n        version: 12.30.1\n\npackages:\n\n  \
             pnpm@12.30.1:\n    resolution: {{integrity: {MS}}}\n\nsnapshots:\n\n  \
             pnpm@12.30.1: {{}}\n\n---\n{second}"
        )
    }

    const PNPM_V13: &str = r#"{
	"lockfileVersion": "13.0",

	"settings": {
		"catalogs": {
			"default": {
				"lodash": {
					"specifier": "^4.17.0",
					"version": "4.17.20",
				},
			},
			"old": {
				"typescript": "npm:@typescript/typescript6@6.0.2",
			},
		},
	},

	"projects": {
		".": {
			"dependencies": {
				"lodash": "catalog:",
				"mine": "workspace:~",
				"typescript": "catalog:old",
			},
			"devDependencies": {
				"node": "tool:26.15.1",
				"debug": {
					"specifier": "^4.0.0",
					"version": "4.4.3",
				},
			},
		},
		"packages/mine": {
			"name": "mine",
		},
	},

	"packages": {
		"lodash@4.17.20": {
			"integrity": "INTEGRITY",
		},
		"@typescript/typescript6@6.0.2": {
			"integrity": "INTEGRITY",
			"hasBin": true,
		},
		"debug@4.4.3": {
			"integrity": "INTEGRITY",
			"engines": {"node": ">=6.0"},
			"peerDependencies": {
				"supports-color": {
					"specifier": "*",
					"version": "7.2.0",
					"optional": true,
				},
				"absent": {"specifier": "*", "optional": true},
				"lodash": {"version": "4.17.20", "below": true},
			},
			"dependencies": {
				"ms": "ms-fork@2.1.3",
			},
		},
		"ms-fork@2.1.3": {},
		"supports-color@7.2.0": {},
		"node@tool:26.15.1": {
			"version": "26.15.1",
			"resolution": {"type": "variations", "variants": []},
		},
	},
}
"#;

    #[test]
    fn every_document_of_a_pnpm_lockfile_is_read_on_its_own() {
        let v13 = PNPM_V13.replace("INTEGRITY", MS);
        let content = two_document_pnpm_lock(&v13);
        assert_eq!(pnpm_problem(&content), None);
        let parsed = PnpmLockParser.parse_graph(&content, None);
        let refs: Vec<String> = parsed.components.iter().map(component_ref).collect();
        assert_eq!(
            refs,
            [
                "pkg:npm/pnpm@12.30.1",
                "pkg:npm/@typescript/typescript6@6.0.2",
                "pkg:npm/debug@4.4.3",
                "pkg:npm/lodash@4.17.20",
                "pkg:npm/ms-fork@2.1.3",
                "npm:node",
                "pkg:npm/supports-color@7.2.0",
            ]
        );
        assert_eq!(
            parsed.components[2].dependencies,
            ["pkg:npm/ms-fork@2.1.3", "pkg:npm/supports-color@7.2.0"]
        );
        assert_eq!(parsed.components[3].hashes.len(), 1);
        let mut roots = parsed.root_dependencies;
        roots.sort();
        assert_eq!(
            roots,
            [
                "npm:node",
                "pkg:npm/@typescript/typescript6@6.0.2",
                "pkg:npm/debug@4.4.3",
                "pkg:npm/lodash@4.17.20",
                "pkg:npm/pnpm@12.30.1",
            ]
        );
        assert_eq!(parsed.root_completeness, Completeness::Complete);
        assert_eq!(parsed.completeness, Completeness::Complete);
        assert!(parsed.incomplete.is_empty());
    }

    #[test]
    fn pnpm_v13_does_not_call_complete_what_it_does_not_know() {
        for (known, unknown) in [
            // A catalog entry that is gone, a range, and a field nobody has seen yet.
            ("\"catalog:\"", "\"catalog:gone\""),
            ("\"catalog:\"", "\"^4.17.0\""),
            ("\"name\": \"mine\"", "\"futureDependencies\": {}"),
        ] {
            let parsed = PnpmLockParser.parse_graph(&PNPM_V13.replace(known, unknown), None);
            assert_eq!(parsed.components.len(), 6, "{unknown}");
            let expected = Completeness::Incomplete;
            assert_eq!(parsed.root_completeness, expected, "{unknown}");
        }
        for (known, unknown) in [
            ("\"hasBin\": true", "\"futureEdges\": []"),
            ("\"ms-fork@2.1.3\",", "[\"ms-fork@2.1.3\"],"),
        ] {
            let parsed = PnpmLockParser.parse_graph(&PNPM_V13.replace(known, unknown), None);
            assert_eq!(parsed.incomplete.len(), 1, "{unknown}");
        }
    }

    #[test]
    fn unsupported_pnpm_documents_are_reported_and_yield_no_components() {
        for second in [
            PNPM_V13.replace("13.0", "14.0"),
            PNPM_V13.replace("\"projects\": {", "\"projects\": "),
            "{\"lockfileVersion\": \"13.0\"}".to_string(),
            "lockfileVersion: '13.0'\n\npackages:\n\n  lodash@4.17.20: {}\n".to_string(),
        ] {
            let content = two_document_pnpm_lock(&second);
            assert!(pnpm_problem(&content).is_some(), "{second}");
            let parsed = PnpmLockParser.parse_graph(&content, None);
            assert_eq!(purls(&parsed.components), ["pkg:npm/pnpm@12.30.1"]);
            assert_eq!(parsed.root_completeness, Completeness::Incomplete);
        }
        assert!(pnpm_problem("").is_some());
        assert!(pnpm_problem("packages:\n\n  a@1.0.0: {}\n").is_some());
        for version in ["5.4-inlineSpecifiers", "'6.0'", "'9.0'"] {
            assert_eq!(pnpm_problem(&format!("lockfileVersion: {version}\n")), None);
        }
    }

    #[test]
    fn locked_peer_dependencies_of_the_project_are_direct() {
        let npm = NpmLockParser.parse_graph(
            r#"{"lockfileVersion": 3, "packages": {
                "": {
                    "devDependencies": {"ms": "^2"},
                    "peerDependencies": {"react": "^18", "absent": "*"}
                },
                "packages/m": {"peerDependencies": {"vue": "^3"}},
                "node_modules/m": {"resolved": "packages/m", "link": true},
                "node_modules/ms": {"version": "2.1.3"},
                "node_modules/react": {"version": "18.3.1", "peer": true},
                "node_modules/vue": {"version": "3.0.0", "peer": true}
            }}"#,
            None,
        );
        let bun = BunLockParser.parse_graph(
            r#"{"lockfileVersion": 1, "workspaces": {
                "": {
                    "devDependencies": {"ms": "^2"},
                    "peerDependencies": {"react": "^18", "absent": "*"},
                },
                "packages/m": {"name": "m", "peerDependencies": {"vue": "^3"}},
            }, "packages": {
                "m": ["m@workspace:packages/m"],
                "ms": ["ms@2.1.3", "", {}, ""],
                "react": ["react@18.3.1", "", {}, ""],
                "vue": ["vue@3.0.0", "", {}, ""],
            }}"#,
            None,
        );
        for parsed in [npm, bun] {
            let mut roots = parsed.root_dependencies;
            roots.retain(|id| id.starts_with("pkg:"));
            roots.sort();
            assert_eq!(
                roots,
                [
                    "pkg:npm/ms@2.1.3",
                    "pkg:npm/react@18.3.1",
                    "pkg:npm/vue@3.0.0"
                ]
            );
            assert_eq!(parsed.root_completeness, Completeness::Complete);
        }
    }

    #[test]
    fn an_installed_manifest_describes_only_its_own_version() {
        let dir = tempfile::tempdir().expect("tempdir");
        let install = |folder: &str, manifest: &str| {
            let folder = dir.path().join("node_modules").join(folder);
            fs::create_dir_all(&folder).expect("mkdir");
            fs::write(folder.join("package.json"), manifest).expect("write");
        };
        install(
            "a",
            r#"{"name": "a", "version": "1.0.0", "license": "MIT",
                "author": {"name": "Old", "url": "https://u:SECRET@old.example"},
                "repository": "https://u:SECRET@git.example/a.git"}"#,
        );
        install(
            "alias",
            r#"{"name": "b", "version": "1.0.0", "license": "ISC"}"#,
        );
        let mut comps = [("a", "1.0.0"), ("a", "2.0.0"), ("alias", "1.0.0")]
            .map(|(name, version)| build_npm_component_with_hash(name, version, None));
        enrich_npm_components_from_node_modules(dir.path(), &mut comps);
        assert_eq!(comps[0].licenses, ["MIT"]);
        assert_eq!(comps[0].properties[VCS_URL_PROP], "https://git.example/a");
        assert!(comps[0].supplier.is_some());
        for other in &comps[1..] {
            assert!(other.licenses.is_empty() && other.supplier.is_none());
            assert!(other.properties.is_empty());
        }
        assert!(!format!("{comps:?}").contains("SECRET"));
    }

    #[test]
    fn credentials_in_a_source_are_written_nowhere() {
        const URL: &str = "https://u:SECRET@git.corp/a.tgz";
        let v1 = serde_json::json!({"dependencies": {"a": {"version": URL}}});
        let v3 = serde_json::json!({"packages": {
            "node_modules/a": {"version": "1.0.0", "resolved": format!("git+{URL}#abc")},
            "node_modules/b": {"version": "1.0.0", "resolved": URL}
        }});
        let bun = serde_json::json!({"packages": {"a": [format!("a@{URL}"), {}], "b": [URL, {}]}});
        for comps in [
            NpmLockParser.parse(&v1.to_string()),
            NpmLockParser.parse(&v3.to_string()),
            BunLockParser.parse(&bun.to_string()),
            YarnLockParser.parse(&format!(
                "\"{URL}\":\n  version \"1.0.0\"\n\n\"a@{URL}\":\n  version \"1.0.0\"\n"
            )),
            PnpmLockParser.parse(&format!(
                "lockfileVersion: '6.0'\n\npackages:\n\n  '{URL}':\n    resolution: {{tarball: {URL}}}\n"
            )),
        ] {
            assert!(!comps.is_empty());
            assert!(!format!("{comps:?}").contains("SECRET"), "{comps:?}");
        }
    }

    #[test]
    fn deprecated_packages_are_marked() {
        let stated = |parsed: Vec<Component>| -> Vec<(String, Option<String>)> {
            let marked = parsed.iter().filter_map(|c| {
                let (status, note) = c.lifecycle()?;
                assert_eq!(status, "deprecated");
                Some((c.name.clone(), note.map(ToString::to_string)))
            });
            marked.collect()
        };
        let row = |name: &str, note: &str| (name.to_string(), Some(note.to_string()));

        let npm = NpmLockParser.parse(
            r#"{"lockfileVersion": 3, "packages": {
                "node_modules/a": {"version": "1.0.0", "deprecated": "use\n  b https://u:SECRET@h/x"},
                "node_modules/b": {"version": "1.0.0", "deprecated": ""},
                "node_modules/c": {"version": "1.0.0", "deprecated": false},
                "node_modules/d": {"version": "1.0.0", "deprecated": true},
                "node_modules/e": {"version": "1.0.0"}
            }}"#,
        );
        let expected = [row("a", "use b https://h/x"), ("d".to_string(), None)];
        assert_eq!(stated(npm), expected);

        let pnpm = PnpmLockParser.parse(
            "lockfileVersion: '9.0'
packages:
  a@1.0.0:
    resolution: {integrity: sha512-AAAA}
    deprecated: 'it''s old: use b'
  b@1.0.0:
    deprecated: |-
      first line

      # second: line
    engines: {node: '>=8'}
  c@1.0.0:
    deprecated: \"say \\\"no\\\"\"
  d@1.0.0:
    deprecated: plain text that
      goes on: here
  e@1.0.0:
    deprecated: ''
  f@1.0.0:
    engines: {node: '>=8'}
snapshots:
  a@1.0.0: {}
  f@1.0.0:
    dependencies:
      a: 1.0.0
",
        );
        assert_eq!(pnpm.len(), 6);
        assert_eq!(pnpm[5].dependencies, ["pkg:npm/a@1.0.0"]);
        let expected = [
            row("a", "it's old: use b"),
            row("b", "first line # second: line"),
            row("c", "say \"no\""),
            row("d", "plain text that goes on: here"),
        ];
        assert_eq!(stated(pnpm), expected);

        let escaped = PnpmLockParser.parse(
            r#"lockfileVersion: '9.0'
packages:
  a@1.0.0:
    deprecated: "caf\xe9\_au lait\N\L\P\0x \U0001F600 \uD83D\uDE00 \u00fc \e[31mred\/"
  b@1.0.0:
    deprecated: "use pack\
      age c,\
      \ or\ d,

      or \\
      e" # comment
  c@1.0.0:
    deprecated: "\q \xZ1 \x+1 \U00110000 \ud800 \x"
  d@1.0.0:
    deprecated: "https://u:SEC\x01RET\x40h/x"
  e@1.0.0:
    deprecated: "\x"#,
        );
        let expected = [
            row(
                "a",
                "caf\u{e9} au lait x \u{1F600} \u{1F600} \u{fc} [31mred/",
            ),
            row("b", "use package c, or d, or \\ e"),
            // What YAML does not know stays as written, and half a pair is no character.
            row("c", "\\q \\xZ1 \\x+1 \\U00110000 \u{fffd} \\x"),
            row("d", "https://h/x"),
            row("e", "\\x"),
        ];
        assert_eq!(stated(escaped), expected);

        let v13 = PnpmLockParser.parse(
            r#"{"lockfileVersion": 13, "packages": {"a@1.0.0": {"deprecated": "old"}, "b@1.0.0": {}}}"#,
        );
        assert_eq!(stated(v13), [row("a", "old")]);
    }
}
