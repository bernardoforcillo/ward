//! Pure-Rust parser for `Cargo.lock` with SHA-256 checksums and dependency graph extraction.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use crate::models::{Completeness, Component};
use crate::sbom::cyclonedx::component_ref;
use crate::sbom::native::util::{
    Known, VCS_URL_PROP, make_library_component, make_skipped_component, mark_private_registry,
    normalize_vcs_url, parse_author_entity, public_vcs_url, toml_array_depth,
};
use crate::sbom::native::{LockfileParser, ParsedLockfile, Roots};

/// Parses Rust `Cargo.lock` files into normalized Cargo components with dependencies and checksums.
#[derive(Debug, Default, Clone, Copy)]
pub struct CargoLockParser;

struct RawCargoPkg {
    name: String,
    version: String,
    source: Option<String>,
    checksum: Option<String>,
    raw_deps: Vec<String>,
}

fn parse_toml_string_value(line: &str) -> Option<String> {
    let (_, rhs) = line.split_once('=')?;
    let trimmed = rhs.trim();
    if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2 {
        Some(trimmed[1..trimmed.len() - 1].to_string())
    } else {
        None
    }
}

fn parse_dep_strings(line: &str, out: &mut Vec<String>) {
    let mut rest = line;
    while let Some(start) = rest.find('"') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('"') else {
            break;
        };
        let entry = &after[..end];
        if !entry.is_empty() {
            out.push(entry.to_string());
        }
        rest = &after[end + 1..];
    }
}

impl LockfileParser for CargoLockParser {
    fn ecosystem(&self) -> &'static str {
        "cargo"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("Cargo.lock")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        self.parse_graph(content, None).components
    }

    fn parse_graph(&self, content: &str, _manifest: Option<&str>) -> ParsedLockfile {
        let mut raw_pkgs: Vec<RawCargoPkg> = Vec::new();
        let mut in_package = false;
        // Open brackets of the `dependencies` array.
        let mut deps_depth = 0;
        let mut name: Option<String> = None;
        let mut version: Option<String> = None;
        let mut source: Option<String> = None;
        let mut checksum: Option<String> = None;
        let mut raw_deps: Vec<String> = Vec::new();

        let flush = |raw_pkgs: &mut Vec<RawCargoPkg>,
                     name: &mut Option<String>,
                     version: &mut Option<String>,
                     source: &mut Option<String>,
                     checksum: &mut Option<String>,
                     raw_deps: &mut Vec<String>| {
            let source = source.take();
            if let (Some(n), Some(v)) = (name.take(), version.take()) {
                raw_pkgs.push(RawCargoPkg {
                    name: n,
                    version: v,
                    source,
                    checksum: checksum.take(),
                    raw_deps: std::mem::take(raw_deps),
                });
            } else {
                *name = None;
                *version = None;
                *checksum = None;
                raw_deps.clear();
            }
        };

        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line == "[[package]]" {
                flush(
                    &mut raw_pkgs,
                    &mut name,
                    &mut version,
                    &mut source,
                    &mut checksum,
                    &mut raw_deps,
                );
                in_package = true;
                deps_depth = 0;
                continue;
            }
            if line.starts_with('[') && line != "[[package]]" {
                flush(
                    &mut raw_pkgs,
                    &mut name,
                    &mut version,
                    &mut source,
                    &mut checksum,
                    &mut raw_deps,
                );
                in_package = false;
                deps_depth = 0;
                continue;
            }
            if !in_package {
                continue;
            }
            if deps_depth > 0 {
                parse_dep_strings(line, &mut raw_deps);
                deps_depth = toml_array_depth(line, deps_depth);
                continue;
            }
            if line.starts_with("name") {
                name = parse_toml_string_value(line);
            } else if line.starts_with("version") {
                version = parse_toml_string_value(line);
            } else if line.starts_with("source") {
                source = parse_toml_string_value(line);
            } else if line.starts_with("checksum") {
                checksum = parse_toml_string_value(line);
            } else if line.starts_with("dependencies") && line.contains('[') {
                parse_dep_strings(line, &mut raw_deps);
                deps_depth = toml_array_depth(line, 0);
            }
        }
        flush(
            &mut raw_pkgs,
            &mut name,
            &mut version,
            &mut source,
            &mut checksum,
            &mut raw_deps,
        );

        let mut components: Vec<Component> = raw_pkgs.iter().map(cargo_component).collect();
        // The first package for each name, alone and with a version or a version and source.
        let mut first: HashMap<(&str, Option<&str>, Option<&str>), usize> = HashMap::new();
        for (idx, pkg) in raw_pkgs.iter().enumerate() {
            let (version, source) = (Some(pkg.version.as_str()), pkg.source.as_deref());
            for key in [(None, None), (version, None), (version, source)] {
                first.entry((&pkg.name, key.0, key.1)).or_insert(idx);
            }
        }
        let refs: Vec<String> = components.iter().map(component_ref).collect();

        let mut incomplete = BTreeSet::new();
        for ((pkg, comp), id) in raw_pkgs.iter().zip(&mut components).zip(&refs) {
            let mut known = Known::default();
            for dep in &pkg.raw_deps {
                // `name`, `name version` or `name version (source)`: as much as is unambiguous.
                let mut parts = dep.split_whitespace();
                let name = parts.next().unwrap_or("");
                let version = parts.next();
                let source = parts
                    .next()
                    .map(|s| s.trim_start_matches('(').trim_end_matches(')'));
                match first.get(&(name, version, source)) {
                    Some(&idx) => known.push(&mut comp.dependencies, refs[idx].clone()),
                    None => {
                        incomplete.insert(id.clone());
                    }
                }
            }
        }

        // The workspace members and path dependencies are the project itself, so what they depend
        // on is a direct dependency.
        let mut roots = Roots::default();
        let mut has_members = false;
        for ((pkg, comp), id) in raw_pkgs.iter().zip(&components).zip(&refs) {
            if is_local(pkg) {
                has_members = true;
                roots.add(Some(id));
                for dep in &comp.dependencies {
                    roots.add(Some(dep));
                }
                if incomplete.contains(id) {
                    roots.add(None);
                }
            }
        }
        ParsedLockfile::new(
            components,
            Completeness::Complete,
            incomplete,
            has_members.then_some(roots),
        )
    }
}

/// Cargo writes neither a source nor a checksum for workspace members and path dependencies.
fn is_local(pkg: &RawCargoPkg) -> bool {
    pkg.source.is_none() && pkg.checksum.is_none()
}

/// Whether `source` is one of the two ways Cargo writes the crates.io index.
fn is_crates_io(source: &str) -> bool {
    matches!(
        source,
        "registry+https://github.com/rust-lang/crates.io-index" | "sparse+https://index.crates.io/"
    )
}

/// Only packages with a registry `source` are crates.io releases: Cargo writes `git+...` for Git
/// dependencies and no source at all for workspace members and path dependencies.
fn cargo_component(pkg: &RawCargoPkg) -> Component {
    let (name, version) = (pkg.name.as_str(), pkg.version.as_str());
    let mut comp = match pkg.source.as_deref() {
        Some(git) if git.starts_with("git+") => {
            let reason = "installed from Git, not from crates.io";
            let mut comp = make_skipped_component("cargo", name, Some(version), reason);
            if let Some(url) = public_vcs_url(git) {
                comp.properties.insert(VCS_URL_PROP.to_string(), url);
            }
            comp
        }
        _ if is_local(pkg) => {
            let reason = "local package, not a crates.io release";
            make_skipped_component("cargo", name, Some(version), reason)
        }
        source => {
            let mut comp =
                make_library_component(name, version, &format!("pkg:cargo/{name}@{version}"));
            if source.is_some_and(|s| !is_crates_io(s)) {
                mark_private_registry(&mut comp);
            }
            comp
        }
    };
    if let Some(checksum) = &pkg.checksum {
        comp.hashes.insert("SHA-256".to_string(), checksum.clone());
    }
    comp
}

#[derive(Debug, Default, Clone)]
struct CargoManifestMeta {
    name: Option<String>,
    version: Option<String>,
    license: Option<String>,
    license_workspace: bool,
    authors: Vec<String>,
    authors_workspace: bool,
    repository: Option<String>,
    repository_workspace: bool,
    homepage: Option<String>,
    homepage_workspace: bool,
}

fn parse_toml_quoted(raw: &str) -> Option<String> {
    let val = raw.split('#').next().unwrap_or(raw).trim();
    val.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn parse_cargo_manifest_sections(content: &str) -> (CargoManifestMeta, CargoManifestMeta) {
    let mut pkg = CargoManifestMeta::default();
    let mut ws = CargoManifestMeta::default();
    let mut section = "";
    let mut in_authors_array = false;

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line;
            in_authors_array = false;
            continue;
        }
        let target = match section {
            "[package]" => &mut pkg,
            "[workspace.package]" => &mut ws,
            _ => continue,
        };

        if in_authors_array {
            parse_dep_strings(line, &mut target.authors);
            in_authors_array = toml_array_depth(line, 1) > 0;
            continue;
        }

        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.split('#').next().unwrap_or(v).trim();

        match key {
            "name" => target.name = parse_toml_quoted(val),
            "version" => target.version = parse_toml_quoted(val),
            "license" => {
                if let Some(lic) = parse_toml_quoted(val) {
                    target.license = Some(lic);
                }
            }
            "license.workspace" if val == "true" => target.license_workspace = true,
            "repository" => target.repository = parse_toml_quoted(val),
            "repository.workspace" if val == "true" => target.repository_workspace = true,
            "homepage" => target.homepage = parse_toml_quoted(val),
            "homepage.workspace" if val == "true" => target.homepage_workspace = true,
            "authors" if val.contains('[') => {
                parse_dep_strings(val, &mut target.authors);
                in_authors_array = toml_array_depth(val, 0) > 0;
            }
            "authors.workspace" if val == "true" => target.authors_workspace = true,
            _ => {}
        }
    }

    (pkg, ws)
}

fn apply_manifest_meta(comp: &mut Component, meta: &CargoManifestMeta) {
    if comp.licenses.is_empty()
        && let Some(lic) = &meta.license
    {
        comp.licenses.push(lic.clone());
    }
    let url = meta.repository.clone().or_else(|| meta.homepage.clone());
    if comp.supplier.is_none()
        && let Some(first_author) = meta.authors.first()
    {
        comp.supplier = parse_author_entity(first_author, url.clone());
    }
    if let Some(repo) = meta.repository.as_deref().and_then(normalize_vcs_url) {
        comp.properties
            .entry(VCS_URL_PROP.to_string())
            .or_insert(repo);
    }
}

fn collect_local_cargo_manifests(
    dir: &Path,
    ws_defaults: &CargoManifestMeta,
    out: &mut HashMap<String, Vec<CargoManifestMeta>>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && matches!(
                    name,
                    "target" | ".git" | "node_modules" | ".venv" | "venv" | "dist" | "build"
                )
            {
                continue;
            }
            collect_local_cargo_manifests(&path, ws_defaults, out);
        } else if ft.is_file()
            && path.file_name().and_then(|n| n.to_str()) == Some("Cargo.toml")
            && let Ok(text) = fs::read_to_string(&path)
        {
            let (mut pkg, _) = parse_cargo_manifest_sections(&text);
            if pkg.license_workspace && pkg.license.is_none() {
                pkg.license = ws_defaults.license.clone();
            }
            if pkg.authors_workspace && pkg.authors.is_empty() {
                pkg.authors = ws_defaults.authors.clone();
            }
            if pkg.repository_workspace && pkg.repository.is_none() {
                pkg.repository = ws_defaults.repository.clone();
            }
            if pkg.homepage_workspace && pkg.homepage.is_none() {
                pkg.homepage = ws_defaults.homepage.clone();
            }
            if let Some(name) = pkg.name.clone() {
                out.entry(name).or_default().push(pkg);
            }
        }
    }
}

fn cargo_registry_src_dirs() -> Vec<PathBuf> {
    let cargo_home = std::env::var_os("CARGO_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| dirs::home_dir().map(|h| h.join(".cargo")));
    let Some(src_root) = cargo_home.map(|h| h.join("registry").join("src")) else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(&src_root) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect()
}

/// Enrich Cargo components with real `licenses`, creator/author `supplier`, and VCS `repository`
/// metadata from local workspace `Cargo.toml` files and the local Cargo registry source cache.
pub(crate) fn enrich_cargo_components_from_manifests(root: &Path, components: &mut [Component]) {
    // Local and Git packages have a `cargo:` reference instead of a PURL.
    let is_cargo = |c: &Component| {
        c.bom_ref
            .as_deref()
            .is_some_and(|id| id.starts_with("pkg:cargo/") || id.starts_with("cargo:"))
    };
    if !components.iter().any(is_cargo) {
        return;
    }

    let base_dir = if root.is_file() {
        root.parent().unwrap_or(root)
    } else {
        root
    };

    let ws_defaults = fs::read_to_string(base_dir.join("Cargo.toml"))
        .ok()
        .map(|text| parse_cargo_manifest_sections(&text).1)
        .unwrap_or_default();

    let mut local_manifests: HashMap<String, Vec<CargoManifestMeta>> = HashMap::new();
    collect_local_cargo_manifests(base_dir, &ws_defaults, &mut local_manifests);

    let registry_dirs = cargo_registry_src_dirs();

    for comp in components.iter_mut() {
        if !is_cargo(comp) {
            continue;
        }

        // A manifest in the project may be of another version than the locked one, for example of
        // the published release of a workspace member. Without a version of its own, as with
        // `version.workspace`, it can only describe a local package.
        let is_registry = comp.purl.is_some();
        let local_meta = local_manifests.get(&comp.name).and_then(|manifests| {
            manifests.iter().find(|meta| match &meta.version {
                Some(version) => comp.version.as_ref() == Some(version),
                None => !is_registry,
            })
        });
        if let Some(local_meta) = local_meta {
            apply_manifest_meta(comp, local_meta);
        }

        // The registry cache describes the published crate, not a local or Git one.
        if comp.purl.is_none()
            || !comp.licenses.is_empty()
                && comp.supplier.is_some()
                && comp.properties.contains_key(VCS_URL_PROP)
        {
            continue;
        }

        let Some(ver) = comp.version.as_deref() else {
            continue;
        };
        let crate_dir_name = format!("{}-{ver}", comp.name);
        for reg_dir in &registry_dirs {
            let manifest_path = reg_dir.join(&crate_dir_name).join("Cargo.toml");
            if let Ok(text) = fs::read_to_string(&manifest_path) {
                let (pkg_meta, _) = parse_cargo_manifest_sections(&text);
                apply_manifest_meta(comp, &pkg_meta);
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_manifest_describes_only_its_own_version() {
        let dir = tempfile::tempdir().expect("tempdir");
        for (folder, version, license) in [("app", "2.0.0", "MIT"), ("vendor", "1.0.0", "ISC")] {
            fs::create_dir(dir.path().join(folder)).expect("mkdir");
            let manifest = format!(
                "[package]\nname = \"ward-no-such-crate\"\nversion = \"{version}\"\nlicense = \"{license}\"\n"
            );
            fs::write(dir.path().join(folder).join("Cargo.toml"), manifest).expect("write");
        }
        let registry = |version: &str| {
            let purl = format!("pkg:cargo/ward-no-such-crate@{version}");
            make_library_component("ward-no-such-crate", version, &purl)
        };
        let mut comps = vec![registry("1.0.0"), registry("2.0.0"), registry("3.0.0")];
        enrich_cargo_components_from_manifests(dir.path(), &mut comps);
        let licenses: Vec<String> = comps.iter().map(|c| c.licenses.concat()).collect();
        assert_eq!(licenses, ["ISC", "MIT", ""]);
    }

    #[test]
    fn local_and_git_packages_get_no_registry_purl_but_keep_their_edges() {
        let comps = CargoLockParser.parse(
            r#"
[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "rand 0.8.5 (git+https://github.com/o/rand?branch=x#abc)",
 "serde",
]

[[package]]
name = "rand"
version = "0.8.5"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "rand"
version = "0.8.5"
source = "git+https://github.com/o/rand?branch=x#abc"

[[package]]
name = "serde"
version = "1.0.200"
source = "sparse+https://index.crates.io/"
"#,
        );
        let purls: Vec<_> = comps.iter().map(|c| c.purl.as_deref()).collect();
        assert_eq!(
            purls,
            [
                None,
                Some("pkg:cargo/rand@0.8.5"),
                None,
                Some("pkg:cargo/serde@1.0.200")
            ]
        );
        assert!(comps[0].skipped_reason.is_some() && comps[2].skipped_reason.is_some());
        assert_eq!(
            comps[2].properties[VCS_URL_PROP],
            "https://github.com/o/rand"
        );
        assert_eq!(
            comps[0].dependencies,
            ["cargo:rand@0.8.5", "pkg:cargo/serde@1.0.200"]
        );
    }

    #[test]
    fn dependencies_on_one_of_many_versions_are_found_in_linear_time() {
        let n = 30_000;
        let mut lock = String::new();
        for i in 0..n {
            lock.push_str(&format!(
                "[[package]]\nname = \"a\"\nversion = \"{i}.0.0\"\nsource = \"registry+x\"\n\
                 dependencies = [\"a {}.0.0\"]\n",
                n - 1 - i
            ));
        }
        lock.push_str(
            "[[package]]\nname = \"b\"\nversion = \"1.0.0\"\nsource = \"registry+x\"\n\
             dependencies = [\"a 7.0.0 (registry+x)\", \"a 7.0.0 (other)\", \"a\"]\n",
        );
        let started = std::time::Instant::now();
        let parsed = CargoLockParser.parse_graph(&lock, None);
        let id = |i: usize| component_ref(&parsed.components[i]);
        assert_eq!(parsed.components[0].dependencies, [id(n - 1)]);
        assert_eq!(parsed.components[n].dependencies, [id(7), id(0)]);
        assert_eq!(parsed.incomplete, [id(n)].into());
        assert!(started.elapsed().as_secs() < 10, "{:?}", started.elapsed());
    }
}
