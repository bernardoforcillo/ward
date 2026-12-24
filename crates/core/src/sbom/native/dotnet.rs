//! Pure-Rust parsers for .NET: NuGet `packages.lock.json` with content hashes and dependency graph,
//! and the `<app>.deps.json` next to a deployed application.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

use serde_json::Value;

use crate::models::{Completeness, Component, DependencyScope};
use crate::sbom::cyclonedx::component_ref;
use crate::sbom::native::inputs::xml_tag_end;
use crate::sbom::native::msbuild::{attribute, exact_version, is_package_id};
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

/// Parses .NET `packages.config`, the flat list of every package an older project installs.
///
/// It does not say which of them the project asked for and which came with others.
#[derive(Debug, Default, Clone, Copy)]
pub struct NugetConfigParser;

/// Attributes of the `<package>` elements in `content`.
fn config_packages(content: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut rest = content;
    while let Some(start) = rest.find('<') {
        rest = &rest[start..];
        if let Some(comment) = rest.strip_prefix("<!--") {
            let Some(end) = comment.find("-->") else {
                break;
            };
            rest = &comment[end..];
            continue;
        }
        let Some(end) = xml_tag_end(rest) else {
            break;
        };
        let tag = rest[1..end].trim_end_matches('/');
        if let Some(attributes) = tag.strip_prefix("package")
            && attributes.starts_with(char::is_whitespace)
        {
            found.push(attributes);
        }
        rest = &rest[end..];
    }
    found
}

/// Whether NuGet can read packages from a file with this name: `packages.config`, or
/// `packages.<project>.config` for one of several projects in a folder.
pub(crate) fn is_packages_config(name: &str) -> bool {
    let project = name
        .strip_prefix("packages.")
        .and_then(|rest| rest.strip_suffix(".config"));
    name == "packages.config" || project.is_some_and(|project| !project.is_empty())
}

/// Whether NuGet reads the `packages.config` at `path`: it lies next to a project file, or in the
/// folder `.nuget` of a solution. One that is named after a project lies next to that project.
pub(crate) fn is_nuget_folder(path: &Path) -> bool {
    let folder = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    let Ok(folder) = fs::canonicalize(folder.unwrap_or(Path::new("."))) else {
        return false;
    };
    let named = path.file_name().and_then(|n| {
        n.to_str()?
            .strip_prefix("packages.")?
            .strip_suffix(".config")
    });
    // `.csproj`, `.vcxproj` and so on.
    let is_project = |file: fs::DirEntry| {
        let name = file.file_name();
        let extension = Path::new(&name).extension().and_then(|e| e.to_str());
        // NuGet writes `_` for a space in the name of the project.
        let stem = Path::new(&name).file_stem().and_then(|s| s.to_str());
        let is_named = |project| stem.is_some_and(|stem| stem.replace(' ', "_") == project);
        extension.is_some_and(|e| e.to_ascii_lowercase().ends_with("proj"))
            && named.is_none_or(is_named)
    };
    (named.is_none() && folder.ends_with(".nuget"))
        || fs::read_dir(&folder).is_ok_and(|files| files.flatten().any(is_project))
}

impl NugetConfigParser {
    /// Read `content`. Chocolatey uses the same file name and elements for packages of its own, so
    /// one of them, or `is_nuget_folder`, must show that the file is one of NuGet.
    pub(crate) fn read(content: &str, is_nuget_folder: bool) -> Vec<Component> {
        let packages = config_packages(content);
        let any_has = |names: &[&str]| {
            let has = |package| names.iter().any(|name| attribute(package, name).is_some());
            packages.iter().copied().any(has)
        };
        // NuGet refuses a file with a package that has no version.
        let is_chocolatey = any_has(&["source", "installArguments", "packageParameters"])
            || packages.iter().any(|p| attribute(p, "version").is_none());
        let is_nuget = is_nuget_folder
            || any_has(&[
                "targetFramework",
                "developmentDependency",
                "allowedVersions",
                "requireReinstallation",
            ]);
        let other = match (is_chocolatey, is_nuget) {
            (true, _) => Some((
                "chocolatey",
                "listed in a packages.config of Chocolatey, not of NuGet",
            )),
            (false, false) => Some((
                "packages.config",
                "listed in a packages.config that can be one of NuGet or of Chocolatey \
                 (no `targetFramework`)",
            )),
            (false, true) => None,
        };
        packages
            .into_iter()
            .filter_map(|package| {
                let id = attribute(package, "id").filter(|id| !id.is_empty())?;
                let stated = attribute(package, "version");
                if let Some((kind, reason)) = other {
                    return Some(make_skipped_component(kind, id, stated, reason));
                }
                let version = stated.and_then(exact_version);
                let Some(version) = version.filter(|_| is_package_id(id)) else {
                    let reason = "not a valid package name and version";
                    return Some(make_skipped_component("nuget", id, stated, reason));
                };
                let purl = format!("pkg:nuget/{id}@{version}");
                let mut comp = make_library_component(id, &version, &purl);
                if attribute(package, "developmentDependency")
                    .is_some_and(|value| value.eq_ignore_ascii_case("true"))
                {
                    comp.set_dependency_scope(Some(DependencyScope::Development));
                }
                Some(comp)
            })
            .collect()
    }
}

impl LockfileParser for NugetConfigParser {
    fn ecosystem(&self) -> &'static str {
        "nuget"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(is_packages_config)
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        Self::read(content, false)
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

    /// Entries of `dep/nuget/packages.config` of microsoft/terminal.
    #[test]
    fn packages_config_lists_every_installed_package() {
        let nuget = r#"<?xml version="1.0" encoding="utf-8"?>
<packages>
  <!-- <package id="Old" version="1.0.0" /> -->
  <package id="Microsoft.Taef" version="11.0.260925001" targetFramework="native" />
  <package id="Microsoft.VisualStudio.Setup.Configuration.Native" version="2.3.2262" targetFramework="native" developmentDependency="true" />
  <package id="Newtonsoft.Json" version="13.0.1" targetFramework="net45" />
  <package id="Microsoft.MSBuildCache.Local" version="0.1.340-preview" />
  <package id="Two.Parts" version="4.1"></package>
  <package id="Range" version="[1.0,2.0)" />
</packages>"#;
        let parsed = NugetConfigParser.parse_graph(nuget, None);
        let refs: Vec<_> = parsed.components.iter().map(component_ref).collect();
        assert_eq!(
            refs,
            [
                "pkg:nuget/Microsoft.Taef@11.0.260925001",
                "pkg:nuget/Microsoft.VisualStudio.Setup.Configuration.Native@2.3.2262",
                "pkg:nuget/Newtonsoft.Json@13.0.1",
                "pkg:nuget/Microsoft.MSBuildCache.Local@0.1.340-preview",
                "pkg:nuget/Two.Parts@4.1.0",
                "nuget:Range@[1.0,2.0)",
            ]
        );
        assert_eq!(
            parsed.components[1].dependency_scope(),
            Some(DependencyScope::Development)
        );
        assert!(parsed.components[2].properties.is_empty());
        assert_eq!(parsed.completeness, Completeness::Unknown);
        assert_eq!(parsed.root_completeness, Completeness::Unknown);

        let chocolatey =
            r#"<packages><package id="git" /><package id="vim" version="9.1" /></packages>"#;
        let comps = NugetConfigParser.parse(chocolatey);
        assert_eq!(comps.len(), 2);
        assert!(
            comps
                .iter()
                .all(|c| c.purl.is_none() && c.skipped_reason.is_some())
        );
    }

    #[test]
    fn a_packages_config_without_a_sign_of_nuget_gets_no_identity() {
        let list = |more: &str| {
            format!(
                r#"<packages><package id="git" version="2.40.0"{more} /><package id="b" version="1.0.0" /></packages>"#
            )
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let has_purls = |folder: &str, content: &str, beside: Option<&str>| {
            let folder = dir.path().join(folder);
            fs::create_dir_all(&folder).expect("mkdir");
            fs::write(folder.join("packages.config"), content).expect("write");
            if let Some(name) = beside {
                fs::write(folder.join(name), "<Project/>").expect("write");
            }
            let scanner = crate::sbom::NativeSbomScanner::with_default_parsers();
            let document = scanner.scan_path(&folder).expect("scan");
            assert_eq!(document.components.len(), 2);
            let with_purl = |c: &&Component| c.purl.is_some();
            match document.components.iter().filter(with_purl).count() {
                0 => false,
                2 => true,
                _ => panic!("{:?}", document.components),
            }
        };
        assert!(!has_purls("plain", &list(""), None));
        assert!(!has_purls("solution", &list(""), Some("App.sln")));
        assert!(has_purls("project", &list(""), Some("App.vcxproj")));
        assert!(has_purls("a/.nuget", &list(""), None));
        for sign in [
            "targetFramework",
            "developmentDependency",
            "allowedVersions",
        ] {
            assert!(has_purls(sign, &list(&format!(r#" {sign}="x""#)), None));
        }
        let install = list(r#" installArguments="/quiet""#);
        assert!(!has_purls("arguments", &install, Some("App.csproj")));
        let component = &NugetConfigParser.parse(&list(""))[0];
        let reason = component.skipped_reason.as_deref().expect("reason");
        assert!(reason.contains("Chocolatey"), "{reason}");
    }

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

    #[test]
    fn a_packages_config_named_after_a_project_needs_that_project() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = r#"<packages><package id="A" version="1.0.0" /></packages>"#;
        for (file, text) in [
            ("My App.csproj", "<Project/>"),
            ("packages.My_App.config", config),
            ("packages.Other.config", config),
        ] {
            fs::write(dir.path().join(file), text).expect("write");
        }
        let purls = |file: &str| -> Vec<Option<String>> {
            let scanner = crate::sbom::NativeSbomScanner::with_default_parsers();
            let found = scanner.scan_path(&dir.path().join(file)).expect("scan");
            assert!(found.unread_inputs.is_empty());
            found.components.into_iter().map(|c| c.purl).collect()
        };
        assert_eq!(
            purls("packages.My_App.config"),
            [Some("pkg:nuget/A@1.0.0".to_string())]
        );
        assert_eq!(purls("packages.Other.config"), [None]);
        // A file of another tool is not a damaged one, but on its own it is nothing to scan.
        let foreign = dir.path().join("packages.x.config");
        fs::write(&foreign, "a = 1").expect("write");
        let scanner = crate::sbom::NativeSbomScanner::with_default_parsers();
        let found = scanner.scan_path(dir.path()).expect("scan");
        assert!(found.unread_inputs.is_empty());
        assert!(scanner.scan_path(&foreign).is_err());
    }
}
