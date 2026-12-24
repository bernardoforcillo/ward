//! Pure-Rust parser for PHP `composer.lock` with SHA-1 hashes, licenses, and `require` graph.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use serde_json::{Map, Value};

use crate::models::{Completeness, Component, DependencyScope, SbomEntity};
use crate::sbom::cyclonedx::component_ref;
use crate::sbom::native::installed::mark_installed;
use crate::sbom::native::util::{
    Known, VCS_URL_PROP, public_vcs_url, record_lifecycle, without_userinfo,
};
use crate::sbom::native::{LockfileParser, ParsedLockfile, Roots};
use crate::sbom::purl::normalize_purl;

/// Whether a `require` key names a package, which always has a vendor. Platform requirements
/// (`php`, `ext-json`, `composer-plugin-api`) have none.
fn is_package(name: &str) -> bool {
    name.contains('/')
}

/// Parses PHP `composer.lock` files into normalized Composer components with dependency edges.
#[derive(Debug, Default, Clone, Copy)]
pub struct ComposerLockParser;

impl LockfileParser for ComposerLockParser {
    fn ecosystem(&self) -> &'static str {
        "composer"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("composer.lock")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        self.parse_graph(content, None).components
    }

    fn manifest(&self) -> Option<&'static str> {
        Some("composer.json")
    }

    fn parse_graph(&self, content: &str, manifest: Option<&str>) -> ParsedLockfile {
        let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
            return ParsedLockfile::default();
        };
        parse_packages(&root, manifest)
    }
}

/// Whether `path` is the list of packages that Composer installed, `<vendor>/composer/installed.json`.
pub(crate) fn is_installed_list(path: &str) -> bool {
    path.ends_with("/composer/installed.json")
}

/// The packages in the list that Composer installed, or `None` when it is not such a list. Composer 1
/// wrote a plain array.
pub(crate) fn parse_installed_list(content: &str) -> Option<Vec<Component>> {
    let packages = match serde_json::from_str(content).ok()? {
        Value::Object(mut root) => root.remove("packages")?,
        packages => packages,
    };
    if !packages.is_array() {
        return None;
    }
    let root = Map::from_iter([("packages".to_string(), packages)]);
    let mut components = parse_packages(&root, None).components;
    for component in &mut components {
        mark_installed(component);
        // All that is installed is in one list.
        component.set_dependency_scope(None);
    }
    Some(components)
}

fn parse_packages(root: &Map<String, Value>, manifest: Option<&str>) -> ParsedLockfile {
    let mut parsed: Vec<(Component, Vec<String>)> = Vec::new();
    let mut name_to_ref: HashMap<String, String> = HashMap::new();

    for (key, scope) in [
        ("packages", DependencyScope::Runtime),
        ("packages-dev", DependencyScope::Development),
    ] {
        let Some(items) = root.get(key).and_then(Value::as_array) else {
            continue;
        };
        for item in items {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let (Some(name), Some(version)) = (
                obj.get("name").and_then(Value::as_str),
                obj.get("version").and_then(Value::as_str),
            ) else {
                continue;
            };
            let clean_ver = version.trim_start_matches(['v', 'V']);
            let purl = normalize_purl(Some(&format!("pkg:composer/{name}@{clean_ver}")));
            let mut hashes = BTreeMap::new();
            if let Some(shasum) = obj
                .get("dist")
                .and_then(|d| d.get("shasum"))
                .and_then(Value::as_str)
                && !shasum.is_empty()
            {
                hashes.insert("SHA-1".to_string(), shasum.to_string());
            }
            let licenses: Vec<String> = obj
                .get("license")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let requires: Vec<String> = obj
                .get("require")
                .and_then(Value::as_object)
                .map(|req| {
                    req.keys()
                        .filter(|k| is_package(k))
                        .map(|k| k.to_ascii_lowercase())
                        .collect()
                })
                .unwrap_or_default();
            let skipped_reason = if purl.is_some() {
                None
            } else {
                Some("invalid or missing PURL".to_string())
            };
            if let Some(ref p) = purl {
                name_to_ref.insert(name.to_ascii_lowercase(), p.clone());
            }
            let supplier = obj
                .get("authors")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_object)
                .and_then(|a| {
                    let a_name = a.get("name").and_then(Value::as_str)?.trim();
                    if a_name.is_empty() {
                        return None;
                    }
                    Some(SbomEntity {
                        name: a_name.to_string(),
                        email: a
                            .get("email")
                            .and_then(Value::as_str)
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty()),
                        url: a
                            .get("homepage")
                            .and_then(Value::as_str)
                            .map(|s| without_userinfo(s.trim()))
                            .filter(|s| !s.is_empty()),
                    })
                });
            let mut properties = BTreeMap::new();
            if let Some(vcs) = obj
                .get("source")
                .and_then(|s| s.get("url"))
                .and_then(Value::as_str)
                .and_then(public_vcs_url)
            {
                properties.insert(VCS_URL_PROP.to_string(), vcs);
            }
            let mut comp = Component {
                component_type: "library".to_string(),
                bom_ref: purl.clone(),
                name: name.to_string(),
                version: Some(clean_ver.to_string()),
                purl,
                supplier,
                licenses,
                hashes,
                dependencies: Vec::new(),
                properties,
                skipped_reason,
            };
            comp.set_dependency_scope(Some(scope));
            // `true`, or the name of the package to use instead.
            match obj.get("abandoned") {
                Some(Value::Bool(true)) => record_lifecycle(&mut comp, "abandoned", ""),
                Some(Value::String(other)) if !other.trim().is_empty() => {
                    let note = format!("suggested replacement: {other}");
                    record_lifecycle(&mut comp, "abandoned", &note);
                }
                _ => {}
            }
            parsed.push((comp, requires));
        }
    }

    let mut incomplete = BTreeSet::new();
    let mut out = Vec::with_capacity(parsed.len());
    for (mut comp, requires) in parsed {
        let self_ref = component_ref(&comp);
        let mut known = Known::default();
        for req in requires {
            match name_to_ref.get(&req) {
                Some(target) if *target != self_ref => {
                    known.push(&mut comp.dependencies, target.clone());
                }
                Some(_) => {}
                // Also a virtual package that another one provides or replaces.
                None => {
                    incomplete.insert(self_ref.clone());
                }
            }
        }
        out.push(comp);
    }
    let manifest = manifest.and_then(|m| serde_json::from_str::<Value>(m).ok());
    let roots = manifest.as_ref().and_then(Value::as_object).map(|m| {
        let mut roots = Roots::default();
        for name in ["require", "require-dev"]
            .iter()
            .filter_map(|key| m.get(*key).and_then(Value::as_object))
            .flat_map(|deps| deps.keys())
            .filter(|name| is_package(name))
        {
            let target = name_to_ref.get(&name.to_ascii_lowercase());
            roots.add(target.map(String::as_str));
        }
        roots
    });
    ParsedLockfile::new(out, Completeness::Complete, incomplete, roots)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_dependencies_come_from_the_manifest() {
        let lock = r#"{"packages": [
            {"name": "a/a", "version": "1.0", "require": {"php": ">=8", "b/b": "*"}},
            {"name": "b/b", "version": "2.0"}
        ]}"#;
        let manifest = r#"{"require": {"php": ">=8", "a/a": "^1", "b/b": "^2"}}"#;
        let known = ComposerLockParser.parse_graph(lock, Some(manifest));
        assert_eq!(known.root_dependencies.len(), 2);
        assert_eq!(known.root_completeness, Completeness::Complete);
        // Without the manifest only `a/a` is proven direct, and there may be more.
        let derived = ComposerLockParser.parse_graph(lock, None);
        assert_eq!(derived.root_dependencies, ["pkg:composer/a/a@1.0"]);
        assert_eq!(derived.root_completeness, Completeness::Incomplete);
    }

    #[test]
    fn vendors_named_like_platform_packages_are_packages() {
        let lock = r#"{"packages": [
            {"name": "composer-unused/symbol-parser", "version": "0.2.1", "require": {
                "php": "^7.4 || ^8.0", "ext-json": "*", "composer-plugin-api": "^2",
                "composer-unused/contracts": "^0.3"
            }},
            {"name": "composer-unused/contracts", "version": "0.3.0"}
        ]}"#;
        let manifest = r#"{"require": {"composer-runtime-api": "^2", "composer-unused/symbol-parser": "^0.2"}}"#;
        let parsed = ComposerLockParser.parse_graph(lock, Some(manifest));
        let parser = "pkg:composer/composer-unused/symbol-parser@0.2.1";
        assert_eq!(parsed.root_dependencies, [parser]);
        assert_eq!(parsed.root_completeness, Completeness::Complete);
        assert_eq!(
            parsed.components[0].dependencies,
            ["pkg:composer/composer-unused/contracts@0.3.0"]
        );
        assert!(parsed.incomplete.is_empty());
    }

    #[test]
    fn credentials_of_a_source_url_are_not_kept() {
        let comps = ComposerLockParser.parse(
            r#"{"packages": [{"name": "x/a", "version": "1.0",
                "source": {"type": "git", "url": "https://u:SECRET@git.corp/x/a.git?token=SECRET"},
                "authors": [{"name": "A", "homepage": "https://u:SECRET@a.example"}]}]}"#,
        );
        assert_eq!(comps[0].properties[VCS_URL_PROP], "https://git.corp/x/a");
        assert!(!format!("{comps:?}").contains("SECRET"));
    }

    #[test]
    fn abandoned_packages_are_marked() {
        let comps = ComposerLockParser.parse(
            r#"{"packages": [
                {"name": "x/a", "version": "1.0", "abandoned": true},
                {"name": "x/b", "version": "1.0", "abandoned": "y/b"},
                {"name": "x/c", "version": "1.0", "abandoned": false},
                {"name": "x/d", "version": "1.0"}
            ]}"#,
        );
        let stated: Vec<_> = comps.iter().map(Component::lifecycle).collect();
        let replacement = Some("suggested replacement: y/b");
        assert_eq!(
            stated,
            [
                Some(("abandoned", None)),
                Some(("abandoned", replacement)),
                None,
                None
            ]
        );
    }
}
