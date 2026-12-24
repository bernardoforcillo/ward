//! Pure-Rust parser for Dart / Flutter `pubspec.lock`.

use std::collections::BTreeSet;
use std::path::Path;

use crate::models::{Completeness, Component, DependencyScope};
use crate::sbom::cyclonedx::component_ref;
use crate::sbom::native::util::{make_library_component, make_skipped_component, with_repository};
use crate::sbom::native::{LockfileParser, ParsedLockfile, Roots};

/// Parses Dart/Flutter `pubspec.lock` files.
#[derive(Debug, Default, Clone, Copy)]
pub struct PubspecLockParser;

/// What the lockfile says about one package.
#[derive(Default)]
struct Package<'a> {
    name: &'a str,
    is_direct: Option<bool>,
    /// A dependency of the product. `direct dev` proves nothing: another package may need that one
    /// too, which the file does not say.
    is_main: bool,
    source: &'a str,
    /// The description, when it is not a map: the name of an SDK.
    sdk: &'a str,
    url: &'a str,
    version: &'a str,
}

/// Whether `url` serves pub.dev: itself, its former name, or the mirror Flutter documents for China.
fn is_pub_dev(url: &str) -> bool {
    matches!(
        url.trim_end_matches('/'),
        "https://pub.dev" | "https://pub.dartlang.org" | "https://pub.flutter-io.cn"
    )
}

impl Package<'_> {
    fn component(&self) -> Component {
        let (name, version) = (self.name, self.version);
        let skipped = |reason: &str| make_skipped_component("pub", name, Some(version), reason);
        match self.source {
            // Every release of pub writes a source, and for a hosted package its URL.
            "" | "hosted" if self.url.is_empty() || is_pub_dev(self.url) => {
                make_library_component(name, version, &format!("pkg:pub/{name}@{version}"))
            }
            "" | "hosted" => skipped("from another package repository, not from pub.dev"),
            "git" => with_repository(skipped("installed from Git, not from pub.dev"), self.url),
            "path" => skipped("local package, not a pub.dev release"),
            "sdk" if self.sdk.is_empty() => skipped("part of an SDK, not a pub.dev package"),
            "sdk" => skipped(&format!(
                "part of the {} SDK, not a pub.dev package",
                self.sdk
            )),
            other => skipped(&format!("source not known to Ward (`{other}`)")),
        }
    }
}

impl LockfileParser for PubspecLockParser {
    fn ecosystem(&self) -> &'static str {
        "pub"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("pubspec.lock")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        self.parse_graph(content, None).components
    }

    fn parse_graph(&self, content: &str, _manifest: Option<&str>) -> ParsedLockfile {
        let mut packages: Vec<Package> = Vec::new();
        let mut in_packages = false;
        for raw_line in content.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let indent = raw_line.len() - raw_line.trim_start().len();
            if indent == 0 {
                in_packages = trimmed == "packages:";
                continue;
            }
            let Some((key, value)) = trimmed.split_once(':').filter(|_| in_packages) else {
                continue;
            };
            let value = value.trim().trim_matches(['"', '\'']);
            if indent == 2 {
                packages.push(Package {
                    name: key.trim().trim_matches(['"', '\'']),
                    ..Package::default()
                });
                continue;
            }
            let Some(package) = packages.last_mut() else {
                continue;
            };
            match (indent, key) {
                (4, "dependency") => {
                    package.is_direct = Some(value.starts_with("direct"));
                    package.is_main = value == "direct main";
                }
                (4, "description") => package.sdk = value,
                (4, "source") => package.source = value,
                (4, "version") => package.version = value,
                (6, "url") => package.url = value,
                _ => {}
            }
        }

        let mut roots = Roots::default();
        let mut all_stated = true;
        let mut out = Vec::new();
        for package in packages.iter().filter(|p| !p.version.is_empty()) {
            let mut comp = package.component();
            comp.set_dependency_scope(package.is_main.then_some(DependencyScope::Runtime));
            if package.is_direct == Some(true) {
                roots.add(Some(&component_ref(&comp)));
            }
            all_stated &= package.is_direct.is_some();
            out.push(comp);
        }
        ParsedLockfile::new(
            out,
            Completeness::Unknown,
            BTreeSet::new(),
            all_stated.then_some(roots),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sbom::native::util::{VCS_URL_PROP, is_own_package};

    /// Entries of `mobile/pubspec.lock` of immich-app/immich, and one from a private repository.
    const LOCK: &str = r#"packages:
  _fe_analyzer_shared:
    dependency: transitive
    description:
      name: _fe_analyzer_shared
      sha256: "3b19a47f6ea7c2632760777c78174f47f6aec1e05f0cd611380d4593b8af1dbc"
      url: "https://pub.dev"
    source: hosted
    version: "96.0.0"
  cupertino_http:
    dependency: "direct main"
    description:
      path: "pkgs/cupertino_http"
      ref: "58b03c756b81d16b3975a8ae4b91d25360123bb5"
      resolved-ref: "58b03c756b81d16b3975a8ae4b91d25360123bb5"
      url: "https://github.com/mertalev/http"
    source: git
    version: "3.0.0-wip"
  flutter:
    dependency: "direct main"
    description: flutter
    source: sdk
    version: "0.0.0"
  openapi:
    dependency: "direct main"
    description:
      path: openapi
      relative: true
    source: path
    version: "1.0.0"
  secret:
    dependency: transitive
    description:
      name: secret
      url: "https://pub.corp.example"
    source: hosted
    version: "2.0.0"
sdks:
  dart: ">=3.12.0 <4.0.0"
"#;

    #[test]
    fn only_packages_of_pub_dev_get_a_registry_purl() {
        let parsed = PubspecLockParser.parse_graph(LOCK, None);
        let comps = &parsed.components;
        let listed: Vec<_> = comps.iter().map(component_ref).collect();
        assert_eq!(
            listed,
            [
                "pkg:pub/_fe_analyzer_shared@96.0.0",
                "pub:cupertino_http@3.0.0-wip",
                "pub:flutter@0.0.0",
                "pub:openapi@1.0.0",
                "pub:secret@2.0.0",
            ]
        );
        let reason = |i: usize| comps[i].skipped_reason.as_deref();
        assert_eq!(reason(1), Some("installed from Git, not from pub.dev"));
        assert_eq!(
            comps[1].properties[VCS_URL_PROP],
            "https://github.com/mertalev/http"
        );
        assert_eq!(
            reason(2),
            Some("part of the flutter SDK, not a pub.dev package")
        );
        assert!(is_own_package(&comps[3]));
        assert!(!is_own_package(&comps[4]) && comps[4].purl.is_none());
        assert_eq!(parsed.root_dependencies, listed[1..4]);
        assert_eq!(parsed.root_completeness, Completeness::Complete);
    }
}
