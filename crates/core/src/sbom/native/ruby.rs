//! Pure-Rust parser for Ruby `Gemfile.lock` with spec dependency graph.

use std::collections::HashMap;
use std::path::Path;

use crate::models::Component;
use crate::sbom::native::LockfileParser;
use crate::sbom::native::util::{
    VCS_URL_PROP, make_library_component, make_skipped_component, public_vcs_url, push_unique,
};

/// Parses Ruby `Gemfile.lock` `specs:` entries into normalized gem components with dependency edges.
///
/// Gems from `PATH`, `GIT` and `PLUGIN SOURCE` blocks are not RubyGems releases and are skipped
/// for vulnerability lookup.
#[derive(Debug, Default, Clone, Copy)]
pub struct GemfileLockParser;

fn gem_component(block: &str, remote: &str, name: &str, version: &str) -> Component {
    let reason = match block {
        "PATH" => "local gem, not a RubyGems release",
        "GIT" | "PLUGIN SOURCE" => "installed from Git, not from RubyGems",
        _ => return make_library_component(name, version, &format!("pkg:gem/{name}@{version}")),
    };
    let mut comp = make_skipped_component("gem", name, Some(version), reason);
    if block == "GIT"
        && let Some(url) = public_vcs_url(remote)
    {
        comp.properties.insert(VCS_URL_PROP.to_string(), url);
    }
    comp
}

impl LockfileParser for GemfileLockParser {
    fn ecosystem(&self) -> &'static str {
        "gem"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("Gemfile.lock")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut parsed: Vec<(Component, Vec<String>)> = Vec::new();
        let mut name_to_ref: HashMap<String, String> = HashMap::new();
        let mut in_specs = false;
        let mut block = "";
        let mut remote = "";

        for raw_line in content.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                in_specs = false;
                continue;
            }
            if !raw_line.starts_with(' ') {
                in_specs = false;
                block = trimmed;
                remote = "";
                continue;
            }
            let indent = raw_line.len() - raw_line.trim_start().len();
            if indent == 2 && trimmed == "specs:" {
                in_specs = true;
                continue;
            }
            if !in_specs {
                if let Some(url) = trimmed.strip_prefix("remote:") {
                    remote = url.trim();
                }
                continue;
            }
            if indent == 4 {
                if let Some((name, rest)) = trimmed.split_once(" (")
                    && let Some(version) = rest.strip_suffix(')')
                {
                    // As in Bundler, everything from the first `-` is the platform
                    // (`1.16.0-x86_64-linux`): advisories list only the version.
                    let version = version.split('-').next().unwrap_or("").trim();
                    let name = name.trim();
                    if !name.is_empty() && !version.is_empty() {
                        let comp = gem_component(block, remote, name, version);
                        if let Some(ref id) = comp.bom_ref {
                            name_to_ref.insert(name.to_ascii_lowercase(), id.clone());
                        }
                        // One entry per platform of the same gem.
                        parsed.push((comp, Vec::new()));
                    }
                }
            } else if indent == 6
                && let Some((_, deps)) = parsed.last_mut()
            {
                let dep_name = trimmed
                    .split(" (")
                    .next()
                    .unwrap_or(trimmed)
                    .trim()
                    .to_ascii_lowercase();
                if !dep_name.is_empty() {
                    deps.push(dep_name);
                }
            }
        }

        let mut out = Vec::with_capacity(parsed.len());
        for (mut comp, deps) in parsed {
            let self_ref = comp.bom_ref.clone().or_else(|| comp.purl.clone());
            for dep in deps {
                if let Some(target_ref) = name_to_ref.get(&dep)
                    && self_ref.as_deref() != Some(target_ref.as_str())
                {
                    push_unique(&mut comp.dependencies, target_ref.clone());
                }
            }
            out.push(comp);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_suffixes_and_non_registry_gems() {
        let comps = GemfileLockParser.parse(
            "GIT\n  remote: https://github.com/o/fork.git\n  revision: abc\n  specs:\n    fork (1.0)\n\n\
             PATH\n  remote: .\n  specs:\n    app (0.1.0)\n      fork (= 1.0)\n      nokogiri\n\n\
             GEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.13.9)\n\
             \u{20}   nokogiri (1.13.9-x86_64-linux)\n",
        );
        let purl = |i: usize| comps[i].purl.as_deref();
        assert_eq!(comps.len(), 4);
        assert_eq!(purl(0), None);
        assert_eq!(
            comps[0].properties[VCS_URL_PROP],
            "https://github.com/o/fork"
        );
        assert_eq!(purl(1), None);
        assert_eq!(
            comps[1].dependencies,
            ["gem:fork@1.0", "pkg:gem/nokogiri@1.13.9"]
        );
        assert_eq!(purl(2), Some("pkg:gem/nokogiri@1.13.9"));
        assert_eq!(purl(3), Some("pkg:gem/nokogiri@1.13.9"));
    }
}
