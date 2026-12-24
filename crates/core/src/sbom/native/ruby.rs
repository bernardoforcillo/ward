//! Pure-Rust parser for Ruby `Gemfile.lock` with spec dependency graph.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use crate::models::{Completeness, Component};
use crate::sbom::cyclonedx::component_ref;
use crate::sbom::native::util::{
    Known, VCS_URL_PROP, make_library_component, make_skipped_component, public_vcs_url,
    record_archive, record_platform_files,
};
use crate::sbom::native::{LockfileParser, ParsedLockfile, Roots};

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

/// Only the gem for all platforms, or the only one locked, is the file of `comp` as such.
fn record_gem_archives(comp: &mut Component, archives: &[String]) {
    let version = comp.version.as_deref().unwrap_or("");
    let plain = format!("/{}-{version}.gem", comp.name);
    match archives {
        [only] => record_archive(comp, only),
        several => match several.iter().find(|a| a.ends_with(&plain)) {
            Some(archive) => record_archive(comp, archive),
            None => record_platform_files(comp, several.iter().map(|a| (a.as_str(), None))),
        },
    }
}

impl LockfileParser for GemfileLockParser {
    fn ecosystem(&self) -> &'static str {
        "gem"
    }

    fn matches(&self, path: &Path) -> bool {
        // Bundler writes `gems.locked` for a `gems.rb`.
        matches!(
            path.file_name().and_then(|n| n.to_str()),
            Some("Gemfile.lock" | "gems.locked")
        )
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        self.parse_graph(content, None).components
    }

    fn parse_graph(&self, content: &str, _manifest: Option<&str>) -> ParsedLockfile {
        // Entries of the `DEPENDENCIES` block, which lists what the Gemfile asks for.
        let mut direct: Vec<String> = Vec::new();
        let mut has_direct = false;
        let mut parsed: Vec<(Component, Vec<String>)> = Vec::new();
        // Archives of each gem: one per platform, and one for all of them if there is any.
        let mut archives: HashMap<String, (Vec<String>, Known)> = HashMap::new();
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
                has_direct |= block == "DEPENDENCIES";
                remote = "";
                continue;
            }
            let indent = raw_line.len() - raw_line.trim_start().len();
            if indent == 2 && trimmed == "specs:" {
                in_specs = true;
                continue;
            }
            if block == "DEPENDENCIES" {
                // `rails (~> 7.1)`, or `app!` for a gem from a path or Git.
                let name = trimmed.split(" (").next().unwrap_or(trimmed);
                direct.push(name.trim_end_matches('!').trim().to_ascii_lowercase());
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
                    let full_version = version;
                    let version = version.split('-').next().unwrap_or("").trim();
                    let name = name.trim();
                    if !name.is_empty() && !version.is_empty() {
                        let comp = gem_component(block, remote, name, version);
                        if let Some(purl) = &comp.purl {
                            let base = remote.trim_end_matches('/');
                            let (files, known) = archives.entry(purl.clone()).or_default();
                            known
                                .push(files, format!("{base}/downloads/{name}-{full_version}.gem"));
                        }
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

        let mut incomplete = BTreeSet::new();
        let mut out = Vec::with_capacity(parsed.len());
        for (mut comp, deps) in parsed {
            let self_ref = component_ref(&comp);
            // The entries of one gem become one component, so its first entry has them for all.
            if let Some((files, _)) = comp.purl.as_ref().and_then(|p| archives.remove(p)) {
                record_gem_archives(&mut comp, &files);
            }
            let mut known = Known::default();
            for dep in deps {
                match name_to_ref.get(&dep) {
                    Some(target) if *target != self_ref => {
                        known.push(&mut comp.dependencies, target.clone());
                    }
                    Some(_) => {}
                    // Bundler itself, for example, is never listed.
                    None => {
                        incomplete.insert(self_ref.clone());
                    }
                }
            }
            out.push(comp);
        }
        let mut roots = Roots::default();
        for name in &direct {
            roots.add(name_to_ref.get(name).map(String::as_str));
        }
        ParsedLockfile::new(
            out,
            Completeness::Complete,
            incomplete,
            has_direct.then_some(roots),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sbom::cyclonedx::{archive_url, component_filename};
    use crate::sbom::native::util::{PLATFORM_FILES_PROP, resolve_and_deduplicate_components};

    #[test]
    fn the_file_of_one_platform_is_not_the_file_of_the_gem() {
        let parse = |specs: &str| {
            let gems = GemfileLockParser.parse(&format!(
                "GEM\n  remote: https://rubygems.org/\n  specs:\n{specs}"
            ));
            resolve_and_deduplicate_components(gems).remove(0)
        };
        let native = "    nokogiri (1.16.6-aarch64-linux)\n      racc (~> 1.4)\n    \
                      nokogiri (1.16.6-x86_64-linux)\n      racc (~> 1.4)\n";
        let several = parse(native);
        assert_eq!(archive_url(&several), None);
        // Nor is a name derived that no locked file has.
        assert_eq!(component_filename(&several), None);
        assert_eq!(
            several.properties[PLATFORM_FILES_PROP],
            "nokogiri-1.16.6-aarch64-linux.gem; nokogiri-1.16.6-x86_64-linux.gem"
        );
        for (specs, file) in [
            (
                format!("{native}    nokogiri (1.16.6)\n"),
                "nokogiri-1.16.6.gem",
            ),
            (
                "    nokogiri (1.16.6-x86_64-linux)\n".to_string(),
                "nokogiri-1.16.6-x86_64-linux.gem",
            ),
        ] {
            let gem = parse(&specs);
            assert_eq!(component_filename(&gem), Some((file.to_string(), false)));
            assert_eq!(
                archive_url(&gem),
                Some(format!("https://rubygems.org/downloads/{file}"))
            );
        }
    }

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
