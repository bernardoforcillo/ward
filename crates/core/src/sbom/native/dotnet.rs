//! Pure-Rust parsers for .NET: NuGet `packages.lock.json` with content hashes and dependency graph,
//! and the `<app>.deps.json` next to a deployed application.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

use serde_json::Value;

use crate::models::{Completeness, Component};
use crate::sbom::cyclonedx::component_ref;
use crate::sbom::native::util::{
    Known, decode_base64, make_library_component, make_skipped_component,
};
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
            let mut known = Known::default();
            for dep in dep_names {
                match name_to_ref.get(&dep) {
                    Some(target) if *target != self_ref => {
                        known.push(&mut comp.dependencies, target.clone());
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

/// Whether `name` is the name of a `<app>.deps.json`.
pub(crate) fn is_deps_json(name: &str) -> bool {
    name.strip_suffix(".deps.json")
        .is_some_and(|app| !app.is_empty())
}

/// Parses `<app>.deps.json`, which the .NET SDK writes next to a built application or library and
/// the runtime reads to load packages.
///
/// The SDK leaves out packages that are only used for the build, and those without files for the
/// target. So the file shows what is deployed, but does not prove that a list of dependencies is
/// complete.
#[derive(Debug, Default, Clone, Copy)]
pub struct DotnetDepsParser;

impl LockfileParser for DotnetDepsParser {
    fn ecosystem(&self) -> &'static str {
        "nuget"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(is_deps_json)
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        self.parse_graph(content, None).components
    }

    fn parse_graph(&self, content: &str, _manifest: Option<&str>) -> ParsedLockfile {
        let Ok(root) = serde_json::from_str::<Value>(content) else {
            return ParsedLockfile::default();
        };
        let Some(libraries) = root.get("libraries").and_then(Value::as_object) else {
            return ParsedLockfile::default();
        };
        let mut components = Vec::new();
        // Lowercase `name/version` of the library, as package ids are not case-sensitive.
        let mut index_by_key: HashMap<String, usize> = HashMap::new();
        let mut projects: HashSet<String> = HashSet::new();
        for (key, library) in libraries {
            let Some((name, version)) = key.rsplit_once('/') else {
                continue;
            };
            if name.is_empty() || version.is_empty() {
                continue;
            }
            let kind = library.get("type").and_then(Value::as_str).unwrap_or("");
            // A self-contained application brings its runtime, a NuGet package under this prefix.
            let package = match kind {
                "package" => Some(name),
                "runtimepack" => name.strip_prefix("runtimepack."),
                // Code of the application itself.
                "project" | "msbuildproject" => {
                    projects.insert(key.to_ascii_lowercase());
                    continue;
                }
                // Only compiled against; the installed runtime has them.
                "referenceassembly" => continue,
                _ => None,
            };
            let mut component = match package {
                Some(name) => {
                    make_library_component(name, version, &format!("pkg:nuget/{name}@{version}"))
                }
                None => make_skipped_component(
                    "nuget",
                    name,
                    Some(version),
                    "library in a .deps.json that is not a NuGet package",
                ),
            };
            if let Some(hash) = library
                .get("sha512")
                .and_then(Value::as_str)
                .and_then(|hash| hash.strip_prefix("sha512-"))
                && decode_base64(hash).is_some_and(|bytes| bytes.len() == 64)
            {
                component
                    .properties
                    .insert(CONTENT_HASH_PROP.to_string(), hash.to_string());
            }
            index_by_key.insert(key.to_ascii_lowercase(), components.len());
            components.push(component);
        }

        // Dependencies of each library, which name the resolved version.
        let mut roots = Roots::default();
        let mut known: HashMap<usize, Known> = HashMap::new();
        let targets = root.get("targets").and_then(Value::as_object);
        for (key, entry) in targets
            .into_iter()
            .flat_map(|targets| targets.values())
            .filter_map(Value::as_object)
            .flatten()
        {
            let key = key.to_ascii_lowercase();
            let from = index_by_key.get(&key).copied();
            let is_project = from.is_none() && projects.contains(&key);
            if from.is_none() && !is_project {
                continue;
            }
            let dependencies = entry.get("dependencies").and_then(Value::as_object);
            for (name, version) in dependencies.into_iter().flatten() {
                let version = version.as_str().unwrap_or("");
                let key = format!("{name}/{version}").to_ascii_lowercase();
                let Some(target) = index_by_key
                    .get(&key)
                    .map(|to| component_ref(&components[*to]))
                else {
                    continue;
                };
                match from {
                    Some(from) if component_ref(&components[from]) != target => {
                        let known = known.entry(from).or_default();
                        known.push(&mut components[from].dependencies, target);
                    }
                    Some(_) => {}
                    None => roots.add(Some(&target)),
                }
            }
        }
        // Whatever is left out, the direct dependencies found are ones.
        roots.missing = true;
        ParsedLockfile::new(
            components,
            Completeness::Unknown,
            BTreeSet::new(),
            Some(roots),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEPS: &str = r#"{
        "runtimeTarget": {"name": ".NETCoreApp,Version=v8.0/linux-x64"},
        "targets": {
            ".NETCoreApp,Version=v8.0": {},
            ".NETCoreApp,Version=v8.0/linux-x64": {
                "App/1.0.0": {"dependencies": {
                    "Serilog.Sinks.File": "5.0.0", "Shared": "1.0.0", "Vendor.Sdk": "2.0.0.0",
                    "Framework.Part": "10.0.0.0"
                }},
                "Serilog.Sinks.File/5.0.0": {"dependencies": {"serilog": "2.10.0", "Gone": "1.0.0"}},
                "Serilog/2.10.0": {},
                "Shared/1.0.0": {"dependencies": {"Serilog": "2.10.0"}}
            }
        },
        "libraries": {
            "App/1.0.0": {"type": "project", "sha512": ""},
            "runtimepack.Microsoft.NETCore.App.Runtime.linux-x64/8.0.14": {"type": "runtimepack", "sha512": ""},
            "Serilog/2.10.0": {"type": "package", "sha512": "sha512-HrC5BXdl00IP9zeV+0Z848QWPAoCr9P3bDEZguI+gkLcBKAOxix/tLEAAHC+UvDNPv4a2d18lOReHMOagPa+zQ=="},
            "Serilog.Sinks.File/5.0.0": {"type": "package", "sha512": "sha512-broken"},
            "Shared/1.0.0": {"type": "project", "sha512": ""},
            "Framework.Part/10.0.0.0": {"type": "referenceassembly", "sha512": ""},
            "Vendor.Sdk/2.0.0.0": {"type": "reference", "sha512": ""}
        }
    }"#;

    #[test]
    fn deps_json_gives_packages_with_edges_and_never_claims_to_be_complete() {
        let parsed = DotnetDepsParser.parse_graph(DEPS, None);
        let mut purls: Vec<&str> = Vec::new();
        for component in &parsed.components {
            purls.push(component.purl.as_deref().unwrap_or(&component.name));
        }
        purls.sort_unstable();
        assert_eq!(
            purls,
            [
                "Vendor.Sdk",
                "pkg:nuget/Microsoft.NETCore.App.Runtime.linux-x64@8.0.14",
                "pkg:nuget/Serilog.Sinks.File@5.0.0",
                "pkg:nuget/Serilog@2.10.0",
            ]
        );
        let find = |name: &str| {
            let found = parsed.components.iter().find(|c| c.name == name);
            found.expect(name)
        };
        let file = find("Serilog.Sinks.File");
        assert_eq!(file.dependencies, ["pkg:nuget/Serilog@2.10.0"]);
        assert!(file.properties.is_empty(), "{:?}", file.properties);
        let hash = &find("Serilog").properties[CONTENT_HASH_PROP];
        assert!(hash.starts_with("HrC5"), "{hash}");
        assert!(find("Serilog").hashes.is_empty());
        assert!(find("Vendor.Sdk").skipped_reason.is_some());

        assert_eq!(parsed.completeness, Completeness::Unknown);
        assert_eq!(parsed.root_completeness, Completeness::Incomplete);
        let mut roots = parsed.root_dependencies.clone();
        roots.sort_unstable();
        assert_eq!(
            roots,
            [
                "nuget:Vendor.Sdk@2.0.0.0",
                "pkg:nuget/Serilog.Sinks.File@5.0.0",
                "pkg:nuget/Serilog@2.10.0"
            ]
        );
    }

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

    #[test]
    fn a_library_with_very_many_dependencies_is_read_in_linear_time() {
        let n = 40_000;
        let list = |entry: &str| -> String {
            let entries: Vec<String> = (0..n).map(|i| entry.replace('#', &i.to_string())).collect();
            entries.join(",")
        };
        let started = std::time::Instant::now();
        let deps = DotnetDepsParser.parse(&format!(
            r#"{{"targets": {{"net8.0": {{"All/1.0.0": {{"dependencies": {{{}}}}}}}}},
                "libraries": {{"All/1.0.0": {{"type": "package"}}, {}}}}}"#,
            list(r#""P#": "1.0.0""#),
            list(r#""P#/1.0.0": {"type": "package"}"#),
        ));
        let lock = NugetLockParser.parse(&format!(
            r#"{{"dependencies": {{"net8.0": {{
                "All": {{"resolved": "1.0.0", "dependencies": {{{}}}}}, {}}}}}}}"#,
            list(r#""P#": "1.0.0""#),
            list(r#""P#": {"resolved": "1.0.0"}"#),
        ));
        for components in [deps, lock] {
            let all = components.iter().find(|c| c.name == "All").expect("All");
            assert_eq!(all.dependencies.len(), n);
        }
        assert!(started.elapsed().as_secs() < 10, "{:?}", started.elapsed());
    }
}
