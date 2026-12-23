//! Pure-Rust parser for Zig `build.zig.zon`.

use std::path::Path;

use crate::models::Component;
use crate::sbom::native::LockfileParser;
use crate::sbom::native::util::{make_library_component, without_userinfo};

fn extract_version_from_url(url: &str) -> Option<String> {
    let url = without_userinfo(url);
    let file = url.rsplit('/').next()?;
    let stem = file
        .strip_suffix(".tar.gz")
        .or_else(|| file.strip_suffix(".tar.xz"))
        .or_else(|| file.strip_suffix(".zip"))
        .unwrap_or(file);
    let trimmed = stem.trim_start_matches(['v', 'V']);
    if !trimmed.is_empty() {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Parses Zig `build.zig.zon` dependency entries (`.<name> = .{ .url = "..." }`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ZigZonParser;

impl LockfileParser for ZigZonParser {
    fn ecosystem(&self) -> &'static str {
        "zig"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("build.zig.zon")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut out = Vec::new();
        let mut in_deps = false;
        let mut current_dep: Option<String> = None;

        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            if line.starts_with(".dependencies") {
                in_deps = true;
                continue;
            }
            if !in_deps {
                continue;
            }
            if line.starts_with('.') && line.contains("= .{") {
                if let Some((lhs, _)) = line.split_once('=') {
                    let dep_name = lhs.trim().trim_start_matches('.');
                    if !dep_name.is_empty() {
                        current_dep = Some(dep_name.to_string());
                    }
                }
                continue;
            }
            if let (Some(name), Some(rest)) = (&current_dep, line.strip_prefix(".url"))
                && let Some((_, rhs)) = rest.split_once('=')
            {
                let url = rhs.trim().trim_end_matches(',').trim_matches('"');
                if let Some(ver) = extract_version_from_url(url) {
                    out.push(make_library_component(
                        name,
                        &ver,
                        &format!("pkg:generic/zig/{name}@{ver}"),
                    ));
                    current_dep = None;
                }
            }
        }
        out
    }
}
