//! Pure-Rust parser for .NET NuGet `packages.lock.json` with content hashes and dependency graph.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use serde_json::Value;

use crate::models::{Completeness, Component};
use crate::sbom::cyclonedx::component_ref;
use crate::sbom::native::util::{decode_base64, push_unique};
use crate::sbom::native::{LockfileParser, ParsedLockfile, Roots};
use crate::sbom::purl::normalize_purl;

/// Property with the `contentHash` of a lockfile: the base64 SHA-512 of the package without its
/// signature. It is not the hash of the `.nupkg` file anyone downloads, so it is not in `hashes`.
const CONTENT_HASH_PROP: &str = "nuget:contentHash";

/// Parses .NET `packages.lock.json` into normalized NuGet components with dependency edges.
#[derive(Debug, Default, Clone, Copy)]
pub struct NugetLockParser;

impl LockfileParser for NugetLockParser {
    fn ecosystem(&self) -> &'static str {
        "nuget"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("packages.lock.json")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        self.parse_graph(content, None).components
    }

    fn parse_graph(&self, content: &str, _manifest: Option<&str>) -> ParsedLockfile {
        let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
            return ParsedLockfile::default();
        };
        let Some(frameworks) = root.get("dependencies").and_then(Value::as_object) else {
            return ParsedLockfile::default();
        };
        let mut roots = Roots::default();

        let mut parsed: Vec<(Component, Vec<String>)> = Vec::new();
        let mut name_to_ref: HashMap<String, String> = HashMap::new();

        for (framework, pkgs_val) in frameworks {
            // `net8.0/win-x64` lists only what differs from `net8.0`. Each framework can resolve
            // a package to another version.
            let framework = framework.split('/').next().unwrap_or(framework);
            let key = |name: &str| format!("{framework}|{}", name.to_ascii_lowercase());
            let Some(pkgs) = pkgs_val.as_object() else {
                continue;
            };
            for (name, meta) in pkgs {
                let kind = meta.get("type").and_then(Value::as_str).unwrap_or("");
                if kind.eq_ignore_ascii_case("Project") {
                    // Another project of the solution, whose own packages count as transitive here.
                    roots.add(None);
                }
                let Some(version) = meta.get("resolved").and_then(Value::as_str) else {
                    continue;
                };
                if name.is_empty() || version.is_empty() {
                    continue;
                }
                let purl = normalize_purl(Some(&format!("pkg:nuget/{name}@{version}")));
                let mut properties = BTreeMap::new();
                if let Some(hash) = meta.get("contentHash").and_then(Value::as_str)
                    && decode_base64(hash).is_some_and(|bytes| !bytes.is_empty())
                {
                    properties.insert(CONTENT_HASH_PROP.to_string(), hash.to_string());
                }
                let dep_names: Vec<String> = meta
                    .get("dependencies")
                    .and_then(Value::as_object)
                    .map(|m| m.keys().map(|k| key(k)).collect())
                    .unwrap_or_default();
                let skipped_reason = if purl.is_some() {
                    None
                } else {
                    Some("invalid or missing PURL".to_string())
                };
                if let Some(ref p) = purl {
                    name_to_ref.insert(key(name), p.clone());
                    if kind.eq_ignore_ascii_case("Direct") {
                        roots.add(Some(p));
                    }
                }
                parsed.push((
                    Component {
                        component_type: "library".to_string(),
                        bom_ref: purl.clone(),
                        name: name.clone(),
                        version: Some(version.to_string()),
                        purl,
                        supplier: None,
                        licenses: Vec::new(),
                        hashes: BTreeMap::new(),
                        dependencies: Vec::new(),
                        properties,
                        skipped_reason,
                    },
                    dep_names,
                ));
            }
        }

        let mut incomplete = BTreeSet::new();
        let mut out = Vec::with_capacity(parsed.len());
        for (mut comp, dep_names) in parsed {
            let self_ref = component_ref(&comp);
            for dep in dep_names {
                match name_to_ref.get(&dep) {
                    Some(target) if *target != self_ref => {
                        push_unique(&mut comp.dependencies, target.clone());
                    }
                    Some(_) => {}
                    None => {
                        incomplete.insert(self_ref.clone());
                    }
                }
            }
            out.push(comp);
        }
        ParsedLockfile::new(out, Completeness::Complete, incomplete, Some(roots))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_content_hash_is_not_the_hash_of_the_package_file() {
        let hash = "HrC5BXdl00IP9zeV+0Z848QWPAoCr9P3bDEZguI+gkLcBKAOxix/tLEAAHC+UvDNPv4a2d18lOReHMOagPa+zQ==";
        let comps = NugetLockParser.parse(&format!(
            r#"{{"version": 1, "dependencies": {{"net8.0": {{"Newtonsoft.Json": {{
                "type": "Direct", "requested": "[13.0.3, )", "resolved": "13.0.3",
                "contentHash": "{hash}"
            }}}}}}}}"#
        ));
        assert!(comps[0].hashes.is_empty());
        assert_eq!(comps[0].properties[CONTENT_HASH_PROP], hash);
    }
}
