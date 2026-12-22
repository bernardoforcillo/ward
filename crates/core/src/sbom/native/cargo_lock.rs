//! Pure-Rust parser for `Cargo.lock` with SHA-256 checksums and dependency graph extraction.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::models::Component;
use crate::sbom::native::LockfileParser;
use crate::sbom::native::util::{
    VCS_URL_PROP, make_library_component, make_skipped_component, normalize_vcs_url,
    parse_author_entity, public_vcs_url, push_unique,
};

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
        let mut raw_pkgs: Vec<RawCargoPkg> = Vec::new();
        let mut in_package = false;
        let mut in_deps = false;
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
                in_deps = false;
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
                in_deps = false;
                continue;
            }
            if !in_package {
                continue;
            }
            if in_deps {
                parse_dep_strings(line, &mut raw_deps);
                if line.contains(']') {
                    in_deps = false;
                }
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
                if !line.contains(']') {
                    in_deps = true;
                }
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
        let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
        for (idx, pkg) in raw_pkgs.iter().enumerate() {
            by_name.entry(pkg.name.as_str()).or_default().push(idx);
        }
        let refs: Vec<Option<String>> = components.iter().map(|c| c.bom_ref.clone()).collect();

        for (pkg, comp) in raw_pkgs.iter().zip(&mut components) {
            for dep in &pkg.raw_deps {
                // `name`, `name version` or `name version (source)`: as much as is unambiguous.
                let mut parts = dep.split_whitespace();
                let Some(candidates) = parts.next().and_then(|n| by_name.get(n)) else {
                    continue;
                };
                let version = parts.next();
                let source = parts
                    .next()
                    .map(|s| s.trim_start_matches('(').trim_end_matches(')'));
                let target = candidates.iter().find(|&&idx| {
                    version.is_none_or(|v| raw_pkgs[idx].version == v)
                        && source.is_none_or(|s| raw_pkgs[idx].source.as_deref() == Some(s))
                });
                if let Some(id) = target.and_then(|&idx| refs[idx].clone()) {
                    push_unique(&mut comp.dependencies, id);
                }
            }
        }
        components
    }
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
        None if pkg.checksum.is_none() => {
            let reason = "local package, not a crates.io release";
            make_skipped_component("cargo", name, Some(version), reason)
        }
        _ => make_library_component(name, version, &format!("pkg:cargo/{name}@{version}")),
    };
    if let Some(checksum) = &pkg.checksum {
        comp.hashes.insert("SHA-256".to_string(), checksum.clone());
    }
    comp
}

#[derive(Debug, Default, Clone)]
struct CargoManifestMeta {
    name: Option<String>,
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
            if line.contains(']') {
                in_authors_array = false;
            }
            continue;
        }

        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.split('#').next().unwrap_or(v).trim();

        match key {
            "name" => target.name = parse_toml_quoted(val),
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
                if !val.contains(']') {
                    in_authors_array = true;
                }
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
    out: &mut HashMap<String, CargoManifestMeta>,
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
                out.insert(name, pkg);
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

    let mut local_manifests: HashMap<String, CargoManifestMeta> = HashMap::new();
    collect_local_cargo_manifests(base_dir, &ws_defaults, &mut local_manifests);

    let registry_dirs = cargo_registry_src_dirs();

    for comp in components.iter_mut() {
        if !is_cargo(comp) {
            continue;
        }

        if let Some(local_meta) = local_manifests.get(&comp.name) {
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
}
