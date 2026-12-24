//! Packages that are *installed* in a filesystem (for example inside a container image) rather
//! than described by a lockfile: Python `*.dist-info/METADATA` and npm `node_modules/**/package.json`.
//!
//! Images such as `python:3.12` or `node:20` carry their runtime packages only in these
//! directories, so lockfile parsing alone misses them.

use serde_json::Value;

use crate::models::Component;
use crate::sbom::native::javascript::describe_from_manifest;
use crate::sbom::native::python::parse_installed_metadata;
use crate::sbom::native::util::make_library_component;

/// Kind of installed-package metadata file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstalledKind {
    /// `<site-packages>/<name>-<version>.dist-info/METADATA` (or `.egg-info/PKG-INFO`).
    PythonMetadata,
    /// `node_modules/<name>/package.json` (including scoped and nested packages), or
    /// `node_modules/.store/<slug>/package/package.json` as Yarn's `pnpm` linker lays them out.
    NpmPackageJson,
}

/// Classify a normalized (no leading slash) path as installed-package metadata.
pub fn installed_kind(path: &str) -> Option<InstalledKind> {
    let segments: Vec<&str> = path.split('/').collect();
    let n = segments.len();
    if n >= 3 {
        let file = segments[n - 1];
        let dir = segments[n - 2];
        let parent = segments[n - 3];
        let in_site = matches!(parent, "site-packages" | "dist-packages");
        if in_site
            && ((file == "METADATA" && dir.ends_with(".dist-info"))
                || (file == "PKG-INFO" && dir.ends_with(".egg-info")))
        {
            return Some(InstalledKind::PythonMetadata);
        }
    }
    if n >= 3 && segments[n - 1] == "package.json" {
        let pkg_dir = segments[n - 2];
        let above = segments[n - 3];
        let plain = above == "node_modules" && !pkg_dir.starts_with('@');
        let scoped = n >= 4 && segments[n - 4] == "node_modules" && above.starts_with('@');
        let stored =
            n >= 5 && pkg_dir == "package" && segments[n - 5..n - 3] == ["node_modules", ".store"];
        if plain || scoped || stored {
            return Some(InstalledKind::NpmPackageJson);
        }
    }
    None
}

fn parse_npm_package_json(text: &str) -> Option<Component> {
    let value: Value = serde_json::from_str(text).ok()?;
    let name = value.get("name")?.as_str()?.trim();
    let version = value.get("version")?.as_str()?.trim();
    if name.is_empty() || version.is_empty() {
        return None;
    }
    let mut comp = make_library_component(name, version, &format!("pkg:npm/{name}@{version}"));
    if let Some(manifest) = value.as_object() {
        describe_from_manifest(&mut comp, manifest);
    }
    Some(comp)
}

/// Parse installed-package metadata into a component tagged as installed (not locked), with the
/// license, creator and repository it states.
pub fn parse_installed(kind: InstalledKind, text: &str) -> Option<Component> {
    parse_with_requirements(kind, text).map(|(comp, _)| comp)
}

/// Like [`parse_installed`], with the `Requires-Dist` entries of a Python package.
pub(super) fn parse_with_requirements(
    kind: InstalledKind,
    text: &str,
) -> Option<(Component, Vec<String>)> {
    let (mut comp, requires) = match kind {
        InstalledKind::PythonMetadata => parse_installed_metadata(text),
        InstalledKind::NpmPackageJson => parse_npm_package_json(text).map(|c| (c, Vec::new())),
    }?;
    mark_installed(&mut comp);
    Some((comp, requires))
}

/// What a `package.json` says about the package it is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Identity {
    /// PURL of the npm release it can be.
    Purl(String),
    /// It is valid, but does not have both a name and a version.
    Unstated,
    Damaged,
}

impl Identity {
    /// Memory it needs beside itself.
    pub(crate) fn size(&self) -> u64 {
        match self {
            Self::Purl(purl) => purl.len() as u64,
            Self::Unstated | Self::Damaged => 0,
        }
    }
}

/// Read who the `package.json` with the content `text` belongs to, whatever it lies in.
pub(crate) fn npm_identity(text: &str) -> Identity {
    #[derive(serde::Deserialize)]
    struct Manifest {
        #[serde(default)]
        name: Value,
        #[serde(default)]
        version: Value,
    }
    let Ok(Manifest { name, version }) = serde_json::from_str(text) else {
        return Identity::Damaged;
    };
    let (Some(name), Some(version)) = (name.as_str(), version.as_str()) else {
        return Identity::Unstated;
    };
    let purl = release_purl(name.trim(), version);
    purl.map_or(Identity::Unstated, Identity::Purl)
}

/// PURL of the npm release with the version `raw` as a `package.json` states it. The registry and
/// the lockfiles have it without a leading `v` and without build metadata.
fn release_purl(name: &str, raw: &str) -> Option<String> {
    let version = raw.trim().trim_start_matches(['v', '=', ' ']);
    let version = version.split('+').next().unwrap_or(version);
    // The registry allows 214 characters for a name and 256 for a version.
    let is_possible = |text: &str| !text.is_empty() && text.len() <= 256;
    if !is_possible(name) || !is_possible(version) {
        return None;
    }
    make_library_component(name, version, &format!("pkg:npm/{name}@{version}")).purl
}

/// Record that `component` was found installed, not only locked.
pub(crate) fn mark_installed(component: &mut Component) {
    let source = "ward:source".to_string();
    component.properties.insert(source, "installed".to_string());
}

/// Applications from the npm registry that images keep outside `node_modules`: name, repository and
/// the folder their installer uses, with `{}` for the version.
const NPM_APPLICATIONS: [(&str, &str, &str); 3] = [
    ("ghost", "github.com/TryGhost/Ghost", "/versions/{}"),
    (
        "ghost-cli",
        "github.com/TryGhost/Ghost-CLI",
        "/lib/ghost-cli",
    ),
    ("yarn", "yarnpkg/yarn", "/yarn-v{}"),
];

/// Read the `package.json` at `path` of an application in an image.
///
/// Any project can have the name of a package in the npm registry, so only the applications Ward
/// knows get a PURL, in the folder of their installer. Others are listed when `is_project`.
pub(crate) fn parse_application(path: &str, text: &str, is_project: bool) -> Option<Component> {
    let mut comp = parse_npm_package_json(text)?;
    let manifest: Value = serde_json::from_str(text).ok()?;
    let repository = &manifest["repository"];
    let repository = repository.as_str().or_else(|| repository["url"].as_str());
    let repository = repository.unwrap_or_default().trim_end_matches(".git");
    let is_private = manifest["private"] == true;
    let version = comp.version.as_deref().unwrap_or_default();
    let is_known = !is_private
        && NPM_APPLICATIONS.iter().any(|(name, home, folder)| {
            let file = format!("{}/package.json", folder.replace("{}", version));
            comp.name == *name && repository.ends_with(home) && path.ends_with(&file)
        });
    if !is_known {
        if !is_project {
            return None;
        }
        comp.purl = None;
        comp.bom_ref = None;
        let reason = match is_private {
            true => "application that is not published to npm",
            false => "application, not known to be a package of the npm registry",
        };
        comp.skipped_reason = Some(reason.to_string());
    }
    comp.component_type = "application".to_string();
    mark_installed(&mut comp);
    Some(comp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_installed_package_paths() {
        let py = |p| installed_kind(p) == Some(InstalledKind::PythonMetadata);
        let npm = |p| installed_kind(p) == Some(InstalledKind::NpmPackageJson);
        assert!(py(
            "usr/local/lib/python3.12/site-packages/requests-2.31.0.dist-info/METADATA"
        ));
        assert!(py(
            "usr/lib/python3/dist-packages/foo-1.0.egg-info/PKG-INFO"
        ));
        assert!(!py(
            "usr/local/lib/python3.12/site-packages/requests/METADATA"
        ));
        assert!(npm("app/node_modules/express/package.json"));
        assert!(npm("app/node_modules/@scope/pkg/package.json"));
        assert!(npm("app/node_modules/a/node_modules/b/package.json"));
        assert!(npm(
            "app/node_modules/.store/ms-npm-2.0.0-ab/package/package.json"
        ));
        assert!(!npm("app/.store/ms-npm-2.0.0-ab/package/package.json"));
        // The application's own package.json and files deeper inside a package are not packages.
        assert!(!npm("app/package.json"));
        assert!(!npm("app/node_modules/express/lib/package.json"));
        assert!(!npm("app/node_modules/@scope/package.json"));
    }

    #[test]
    fn installed_packages_have_the_license_and_creator_they_state() {
        let python = |headers: &str| {
            let text = format!("Name: a\nVersion: 1\n{headers}\n\nAuthor: not a header\n");
            let c = parse_installed(InstalledKind::PythonMetadata, &text).expect("python");
            let creator = c.supplier.map(|s| (s.name, s.email.unwrap_or_default()));
            (c.licenses.join(","), creator.unwrap_or_default())
        };
        let mit = "Classifier: License :: OSI Approved :: MIT License";
        for (headers, license, name, email) in [
            (mit, "MIT", "", ""),
            (
                "License: New BSD\nAuthor: Jane\nAuthor-email: j@a.example, k@a.example",
                "BSD-3-Clause",
                "Jane",
                "j@a.example",
            ),
            (
                "License: BSD\nClassifier: License :: OSI Approved :: BSD License",
                "BSD",
                "",
                "",
            ),
            (&format!("License: see file\n{mit}"), "MIT", "", ""),
            (&format!("License: ISC\n{mit}"), "ISC", "", ""),
            // They contradict each other.
            (&format!("License: GPL\n{mit}"), "GPL,MIT", "", ""),
            (
                &format!("License: Proprietary\n{mit}"),
                "Proprietary,MIT",
                "",
                "",
            ),
            // A whole text, with an empty line in it.
            (
                &format!("License: Copyright (c) Jane\n        \n        Permission\n{mit}"),
                "MIT",
                "",
                "",
            ),
            (
                "License: Copyright (c) Jane\n        Permission",
                "",
                "",
                "",
            ),
            (
                "Author-email: \"Doe, Jane\" <j@a.example>",
                "",
                "Doe, Jane",
                "j@a.example",
            ),
            ("Maintainer: Kim", "", "Kim", ""),
        ] {
            let creator = (name.to_string(), email.to_string());
            assert_eq!(python(headers), (license.to_string(), creator), "{headers}");
        }

        let npm = |fields: &str| {
            let text = format!(r#"{{"name":"a","version":"1.0.0",{fields}}}"#);
            parse_installed(InstalledKind::NpmPackageJson, &text).expect("npm")
        };
        for (fields, licenses) in [
            (r#""licenses":[{"type":"Apache 2.0"}]"#, &["Apache-2.0"][..]),
            (
                r#""licenses":[{"type":"MIT"},{"type":"GPL-2.0-only"}]"#,
                &["MIT OR GPL-2.0-only"],
            ),
            (r#""licenses":["MIT","Custom"]"#, &["MIT", "Custom"]),
            (r#""licenses":"MIT""#, &["MIT"]),
            (r#""license":{"type":"MIT"},"licenses":["ISC"]"#, &["MIT"]),
            (r#""license":7"#, &[]),
        ] {
            assert_eq!(npm(fields).licenses, licenses, "{fields}");
        }
        let c = npm(r#""author":"Jane <j@a.example>","repository":"github:jane/a""#);
        let creator = c.supplier.expect("creator");
        assert_eq!(creator.email.as_deref(), Some("j@a.example"));
        assert_eq!(creator.url.as_deref(), Some("https://github.com/jane/a"));
    }

    #[test]
    fn parses_python_and_npm_metadata() {
        let meta = "Metadata-Version: 2.1\nName: Typing_Extensions\nVersion: 4.9.0\nLicense-Expression: PSF-2.0\n\nName: not-a-header\n";
        let c = parse_installed(InstalledKind::PythonMetadata, meta).expect("python");
        assert_eq!(c.purl.as_deref(), Some("pkg:pypi/typing-extensions@4.9.0"));
        assert_eq!(c.licenses, vec!["PSF-2.0".to_string()]);
        assert_eq!(
            c.properties.get("ward:source").map(String::as_str),
            Some("installed")
        );

        let pkg = r#"{"name":"@scope/pkg","version":"2.0.1","license":"MIT"}"#;
        let c = parse_installed(InstalledKind::NpmPackageJson, pkg).expect("npm");
        assert_eq!(c.purl.as_deref(), Some("pkg:npm/@scope/pkg@2.0.1"));
        assert_eq!(c.licenses, vec!["MIT".to_string()]);

        for version in ["1.0.0", " v1.0.0", "=1.0.0", "1.0.0+build.5"] {
            let text = format!("{{\"name\":\"@s/x\",\"version\":\"{version}\",\"main\":[1]}}");
            let purl = Identity::Purl("pkg:npm/@s/x@1.0.0".to_string());
            assert_eq!(npm_identity(&text), purl, "{version}");
        }
        assert_eq!(npm_identity("{\"version\":1}"), Identity::Unstated);
        assert_eq!(npm_identity("{"), Identity::Damaged);

        assert!(parse_installed(InstalledKind::NpmPackageJson, "{\"name\":\"x\"}").is_none());
        assert!(parse_installed(InstalledKind::PythonMetadata, "Name: x\n").is_none());
    }
}
