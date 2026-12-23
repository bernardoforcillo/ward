//! Pure-Rust parsers for PlatformIO `platformio.ini` and `library.json`.

use std::path::Path;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::models::{Component, SbomEntity};
use crate::sbom::native::LockfileParser;
use crate::sbom::native::util::{
    ImpliedEdges, Known, dep_placeholder, encode_hex, make_library_component,
    make_skipped_component, without_userinfo,
};

/// Name of the library at `url` (without its scheme): the repository, also of an archive that a
/// forge makes of it, and otherwise the file.
fn name_from_url(url: &str) -> &str {
    let path = url.split(['#', '?']).next().unwrap_or(url);
    let parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    let repository = match parts.as_slice() {
        [
            _host,
            _owner,
            repo,
            "archive" | "zipball" | "tarball",
            _,
            ..,
        ] => Some(*repo),
        [_host, _owner, repo, "releases", "download", _, ..] => Some(*repo),
        // GitLab, where the repository may be in nested groups.
        _ => parts
            .windows(3)
            .find(|part| part[1] == "-" && matches!(part[2], "archive" | "releases"))
            .map(|part| part[0]),
    };
    let name = repository.or_else(|| parts.last().copied()).unwrap_or(url);
    let name = name.split('@').next().filter(|n| !n.is_empty());
    name.unwrap_or(url).trim().trim_end_matches(".git")
}

fn parse_pio_dep(entry: &str) -> Option<Component> {
    let cleaned = entry.split(';').next()?.trim().trim_matches(['"', '\'']);
    if cleaned.is_empty() {
        return None;
    }
    // `https://...`, `git+https://...` or `Name=https://...`.
    if let Some((scheme, url)) = without_userinfo(cleaned).split_once("://") {
        let (name, scheme) = match scheme.split_once('=') {
            Some((name, scheme)) => (name.trim(), scheme.trim()),
            None => (name_from_url(url), scheme),
        };
        let reason = match scheme {
            "file" | "symlink" => "local package, not a PlatformIO registry release",
            _ => "installed from Git or a URL, not the PlatformIO registry",
        };
        let mut component = make_skipped_component("platformio", name, None, reason);
        // Two sources can have the same name. The hash tells them apart without writing down a
        // local path or a token in the query.
        let digest = encode_hex(&Sha256::digest(url.as_bytes()));
        component.bom_ref = Some(format!("platformio:{}:{}", component.name, &digest[..12]));
        return Some(component);
    }
    let (name_part, ver_part) = cleaned.split_once('@')?;
    let name = name_part.trim();
    let version = ver_part
        .trim()
        .trim_start_matches(['^', '~', '=', '>', '<']);
    if name.is_empty() || version.is_empty() {
        return None;
    }
    let safe = name.replace(' ', "-");
    let raw_purl = if name.contains('/') {
        format!("pkg:github/{safe}@{version}")
    } else {
        format!("pkg:generic/platformio/{safe}@{version}")
    };
    Some(make_library_component(name, version, &raw_purl))
}

/// Parses PlatformIO `platformio.ini` (`lib_deps` and pinned `platform`), linking
/// each environment's `lib_deps` to its pinned `platform`.
#[derive(Debug, Default, Clone, Copy)]
pub struct PlatformIoParser;

impl LockfileParser for PlatformIoParser {
    fn ecosystem(&self) -> &'static str {
        "platformio"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("platformio.ini")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        Self::read(content).0
    }
}

impl PlatformIoParser {
    /// Components, and why some of their dependencies are left out, if they are.
    pub(crate) fn read(content: &str) -> (Vec<Component>, Option<String>) {
        let mut out = Vec::new();
        let mut in_lib_deps = false;
        let mut env_platforms: Vec<Component> = Vec::new();
        let mut env_libs: Vec<Component> = Vec::new();

        let mut edges = ImpliedEdges::default();
        let mut flush_section = |out: &mut Vec<Component>,
                                 platforms: &mut Vec<Component>,
                                 libs: &mut Vec<Component>| {
            edges.link(libs, platforms);
            out.append(platforms);
            out.append(libs);
        };

        for raw_line in content.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with(';') || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.starts_with('[') {
                flush_section(&mut out, &mut env_platforms, &mut env_libs);
                in_lib_deps = false;
                continue;
            }
            if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') {
                if let Some((k, v)) = trimmed.split_once('=') {
                    let key = k.trim();
                    if key == "lib_deps" {
                        in_lib_deps = true;
                        for part in v.split(',') {
                            if let Some(c) = parse_pio_dep(part) {
                                env_libs.push(c);
                            }
                        }
                    } else {
                        in_lib_deps = false;
                        if key == "platform"
                            && let Some(c) = parse_pio_dep(v)
                        {
                            env_platforms.push(c);
                        }
                    }
                }
            } else if in_lib_deps && let Some(c) = parse_pio_dep(trimmed) {
                env_libs.push(c);
            }
        }
        flush_section(&mut out, &mut env_platforms, &mut env_libs);
        (out, edges.problem())
    }
}

/// Parses PlatformIO `library.json` manifests (including `.pio/libdeps/*/*/library.json`)
/// with their explicit `dependencies` graph.
#[derive(Debug, Default, Clone, Copy)]
pub struct PlatformIoLibraryJsonParser;

impl LockfileParser for PlatformIoLibraryJsonParser {
    fn ecosystem(&self) -> &'static str {
        "platformio"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("library.json")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
            return Vec::new();
        };
        let (Some(name), Some(version)) = (
            root.get("name").and_then(Value::as_str),
            root.get("version").and_then(Value::as_str),
        ) else {
            return Vec::new();
        };
        let name = name.trim();
        let version = version.trim();
        if name.is_empty() || version.is_empty() {
            return Vec::new();
        }
        let safe = name.replace(' ', "-");
        let raw_purl = if name.contains('/') {
            format!("pkg:github/{safe}@{version}")
        } else {
            format!("pkg:generic/platformio/{safe}@{version}")
        };
        let mut comp = make_library_component(name, version, &raw_purl);

        if let Some(lic) = root.get("license").and_then(Value::as_str) {
            let trimmed = lic.trim();
            if !trimmed.is_empty() {
                comp.licenses.push(trimmed.to_string());
            }
        }
        if let Some(authors) = root.get("authors") {
            let first = authors.as_array().and_then(|a| a.first()).or(Some(authors));
            if let Some(obj) = first.and_then(Value::as_object)
                && let Some(a_name) = obj.get("name").and_then(Value::as_str)
            {
                let a_name = a_name.trim();
                if !a_name.is_empty() {
                    comp.supplier = Some(SbomEntity {
                        name: a_name.to_string(),
                        email: obj
                            .get("email")
                            .and_then(Value::as_str)
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty()),
                        url: obj
                            .get("url")
                            .and_then(Value::as_str)
                            .map(|s| without_userinfo(s.trim()))
                            .filter(|s| !s.is_empty()),
                    });
                }
            }
        }

        let mut known = Known::default();
        if let Some(deps) = root.get("dependencies") {
            match deps {
                Value::Array(arr) => {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            let dep_name = s.split('@').next().unwrap_or("").trim();
                            if !dep_name.is_empty() {
                                known.push(
                                    &mut comp.dependencies,
                                    dep_placeholder("platformio", dep_name),
                                );
                            }
                        } else if let Some(obj) = item.as_object()
                            && let Some(dep_name) = obj.get("name").and_then(Value::as_str)
                        {
                            let full_name = match obj.get("owner").and_then(Value::as_str) {
                                Some(owner) if !owner.trim().is_empty() => {
                                    format!("{}/{}", owner.trim(), dep_name.trim())
                                }
                                _ => dep_name.trim().to_string(),
                            };
                            if !full_name.is_empty() {
                                known.push(
                                    &mut comp.dependencies,
                                    dep_placeholder("platformio", &full_name),
                                );
                            }
                        }
                    }
                }
                Value::Object(map) => {
                    for dep_name in map.keys() {
                        let dep_name = dep_name.trim();
                        if !dep_name.is_empty() {
                            known.push(
                                &mut comp.dependencies,
                                dep_placeholder("platformio", dep_name),
                            );
                        }
                    }
                }
                _ => {}
            }
        }

        vec![comp]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn libraries_from_a_url_stay_visible_without_its_credentials() {
        let comps = PlatformIoParser.parse(
            "[env:a]\nplatform = https://u:SECRET@git.corp/p/platform-x.git#v1\nlib_deps =\n    \
             git+https://SECRET@git.corp/o/lib.git@1.0\n    Mine=https://u:SECRET@git.corp/o/m.zip\n    \
             symlink://../local\n    bblanchon/ArduinoJson@^7.0.0\n",
        );
        let names: Vec<&str> = comps.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "platform-x",
                "lib",
                "Mine",
                "local",
                "bblanchon/ArduinoJson"
            ]
        );
        assert!(comps[..4].iter().all(|c| c.purl.is_none()));
        assert!(!format!("{comps:?}").contains("SECRET"));
    }

    #[test]
    fn libraries_from_archives_are_named_after_the_repository_and_not_merged() {
        let urls = [
            "https://github.com/me-no-dev/ESPAsyncWebServer/archive/refs/heads/master.zip",
            "https://github.com/me-no-dev/AsyncTCP/archive/refs/heads/master.zip",
            "https://github.com/tasmota/platform-espressif32/releases/download/v1/p.zip",
            "https://gitlab.com/group/sub/lib/-/archive/main/lib-main.zip",
            "https://a.example/files/master.zip",
            "https://b.example/files/master.zip",
            "https://github.com/one/fork.git#v1",
            "https://github.com/two/fork.git",
            "https://github.com/x/spaced.git @ 1.2.0",
            "https://github.com/me-no-dev/AsyncTCP/archive/refs/heads/master.zip",
            "Mine=https://",
        ];
        let comps = PlatformIoParser.parse(&format!(
            "[env:a]\nlib_deps =\n    {}\n",
            urls.join("\n    ")
        ));
        assert_eq!(comps.len(), urls.len());
        let comps = crate::sbom::native::util::resolve_and_deduplicate_components(comps);
        let names: Vec<&str> = comps.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "ESPAsyncWebServer",
                "AsyncTCP",
                "platform-espressif32",
                "lib",
                "master.zip",
                "master.zip",
                "fork",
                "fork",
                "spaced",
                "Mine"
            ]
        );
    }
}
