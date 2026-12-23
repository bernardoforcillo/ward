//! Pure-Rust parser for Dart / Flutter `pubspec.lock`.

use std::collections::BTreeSet;
use std::path::Path;

use crate::models::{Completeness, Component};
use crate::sbom::cyclonedx::component_ref;
use crate::sbom::native::util::make_library_component;
use crate::sbom::native::{LockfileParser, ParsedLockfile, Roots};

/// Parses Dart/Flutter `pubspec.lock` files.
#[derive(Debug, Default, Clone, Copy)]
pub struct PubspecLockParser;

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
        // `dependency: "direct main"` precedes the version of a package.
        let mut is_direct = None;
        let mut roots = Roots::default();
        let mut all_stated = true;
        let mut out = Vec::new();
        let mut in_packages = false;
        let mut current_name: Option<String> = None;

        for raw_line in content.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let indent = raw_line.len() - raw_line.trim_start().len();
            if indent == 0 {
                in_packages = trimmed == "packages:";
                current_name = None;
                continue;
            }
            if !in_packages {
                continue;
            }
            if indent == 2 && trimmed.ends_with(':') {
                current_name = Some(trimmed.trim_end_matches(':').trim().to_string());
                is_direct = None;
                continue;
            }
            if indent == 4
                && let Some(kind) = trimmed.strip_prefix("dependency:")
            {
                let kind = kind.trim().trim_matches(['"', '\'']);
                is_direct = Some(kind.starts_with("direct"));
                continue;
            }
            if indent == 4
                && let (Some(name), Some(ver)) = (&current_name, trimmed.strip_prefix("version:"))
            {
                let version = ver.trim().trim_matches(['"', '\'']);
                if !version.is_empty() {
                    let comp =
                        make_library_component(name, version, &format!("pkg:pub/{name}@{version}"));
                    if is_direct == Some(true) {
                        roots.add(Some(&component_ref(&comp)));
                    }
                    all_stated &= is_direct.is_some();
                    out.push(comp);
                    current_name = None;
                }
            }
        }
        ParsedLockfile::new(
            out,
            Completeness::Unknown,
            BTreeSet::new(),
            all_stated.then_some(roots),
        )
    }
}
