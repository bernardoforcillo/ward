//! Pure-Rust parser for C/C++ `vcpkg.json` manifests.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::Value;

use crate::models::Component;
use crate::sbom::native::LockfileParser;
use crate::sbom::native::util::{make_library_component, make_skipped_component};

/// Parses C/C++ `vcpkg.json` manifests.
///
/// Only `overrides` pin a version. Everything else gets the version of the baseline, which is in the
/// vcpkg repository, or a higher one that `version>=` asks for.
#[derive(Debug, Default, Clone, Copy)]
pub struct VcpkgManifestParser;

impl LockfileParser for VcpkgManifestParser {
    fn ecosystem(&self) -> &'static str {
        "vcpkg"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("vcpkg.json")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
            return Vec::new();
        };
        let mut found: BTreeMap<&str, Component> = BTreeMap::new();

        for item in root
            .get("overrides")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let version = [
                "version",
                "version-semver",
                "version-date",
                "version-string",
            ]
            .iter()
            .find_map(|key| item.get(key)?.as_str());
            if let (Some(name), Some(version)) = (item.get("name").and_then(Value::as_str), version)
            {
                let purl = format!("pkg:generic/vcpkg/{name}@{version}");
                found.insert(name, make_library_component(name, version, &purl));
            }
        }

        // A feature is only built when it is asked for, but the manifest does not say whether it is.
        let features = root.get("features").and_then(Value::as_object);
        let own_name = root.get("name").and_then(Value::as_str);
        let lists = root.get("dependencies").into_iter().chain(
            features
                .into_iter()
                .flatten()
                .filter_map(|(_, f)| f.get("dependencies")),
        );
        for dep in lists.filter_map(Value::as_array).flatten() {
            let name = dep.as_str().or_else(|| dep.get("name")?.as_str());
            // A feature can name the project itself, to include another feature.
            let Some(name) = name.filter(|n| !n.is_empty() && Some(*n) != own_name) else {
                continue;
            };
            let reason = match dep.get("version>=").and_then(Value::as_str) {
                Some(least) => format!("only a minimum version in vcpkg.json (`{least}`)"),
                None => "version comes from the vcpkg baseline".to_string(),
            };
            found
                .entry(name)
                .or_insert_with(|| make_skipped_component("vcpkg", name, None, &reason));
        }
        found.into_values().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// From `vcpkg.json` of microsoft/terminal, with two overrides left out and a minimum added.
    #[test]
    fn dependencies_without_an_exact_version_are_listed_with_the_reason() {
        let comps = VcpkgManifestParser.parse(
            r#"{ "name": "app", "dependencies": ["fmt", "ms-gsl",
                { "name": "curl", "version>=": "8.0.0" }, { "name": "fmt", "version>=": "9.0.0" }],
              "features": { "terminal": { "description": "x",
                "dependencies": ["jsoncpp", { "name": "app", "features": ["y"] }] } },
              "overrides": [{ "name": "fmt", "version": "12.1.0" }] }"#,
        );
        let listed: Vec<_> = comps
            .iter()
            .map(|c| {
                (
                    c.name.as_str(),
                    c.purl.as_deref(),
                    c.skipped_reason.as_deref(),
                )
            })
            .collect();
        let baseline = Some("version comes from the vcpkg baseline");
        assert_eq!(
            listed,
            [
                (
                    "curl",
                    None,
                    Some("only a minimum version in vcpkg.json (`8.0.0`)")
                ),
                ("fmt", Some("pkg:generic/vcpkg/fmt@12.1.0"), None),
                ("jsoncpp", None, baseline),
                ("ms-gsl", None, baseline),
            ]
        );
    }
}
