//! Pure-Rust parsers for Arduino CLI (`sketch.yaml`) and Arduino libraries (`library.properties`).

use std::path::Path;

use crate::models::{Component, SbomEntity};
use crate::sbom::native::LockfileParser;
use crate::sbom::native::util::{
    ImpliedEdges, Known, dep_placeholder, make_library_component, without_userinfo,
};

fn parse_arduino_name_ver(raw: &str) -> Option<(String, String)> {
    let cleaned = raw
        .trim()
        .trim_start_matches('-')
        .trim()
        .trim_matches(['"', '\'']);
    let (name, rest) = cleaned.split_once('(')?;
    let ver = rest.strip_suffix(')')?.trim();
    let name = name.trim();
    if name.is_empty() || ver.is_empty() {
        None
    } else {
        Some((name.to_string(), ver.to_string()))
    }
}

fn make_arduino_component(name: &str, ver: &str) -> Component {
    let safe_name = name.replace([' ', ':'], "-");
    make_library_component(name, ver, &format!("pkg:generic/arduino/{safe_name}@{ver}"))
}

/// Parses Arduino CLI `sketch.yaml` profiles (`platforms` and `libraries`) with platform dependency edges.
#[derive(Debug, Default, Clone, Copy)]
pub struct ArduinoSketchParser;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SketchListKind {
    None,
    Platforms,
    Libraries,
}

impl LockfileParser for ArduinoSketchParser {
    fn ecosystem(&self) -> &'static str {
        "arduino"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("sketch.yaml")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        Self::read(content).0
    }
}

impl ArduinoSketchParser {
    /// Components, and why some of their dependencies are left out, if they are.
    pub(crate) fn read(content: &str) -> (Vec<Component>, Option<String>) {
        let mut out = Vec::new();
        let mut list_kind = SketchListKind::None;
        let mut profile_platforms: Vec<Component> = Vec::new();
        let mut profile_libraries: Vec<Component> = Vec::new();

        let mut edges = ImpliedEdges::default();
        let mut flush_profile = |out: &mut Vec<Component>,
                                 platforms: &mut Vec<Component>,
                                 libraries: &mut Vec<Component>| {
            edges.link(libraries, platforms);
            out.append(platforms);
            out.append(libraries);
        };

        for raw_line in content.lines() {
            let trimmed = raw_line.split('#').next().unwrap_or("").trim();
            if trimmed.is_empty() {
                continue;
            }
            let indent = raw_line.len() - raw_line.trim_start().len();
            if trimmed == "platforms:" {
                list_kind = SketchListKind::Platforms;
                continue;
            }
            if trimmed == "libraries:" {
                list_kind = SketchListKind::Libraries;
                continue;
            }
            if list_kind != SketchListKind::None && trimmed.starts_with('-') {
                let candidate = trimmed
                    .trim_start_matches('-')
                    .trim()
                    .strip_prefix("platform:")
                    .unwrap_or_else(|| trimmed.trim_start_matches('-').trim());
                if let Some((name, ver)) = parse_arduino_name_ver(candidate) {
                    let comp = make_arduino_component(&name, &ver);
                    match list_kind {
                        SketchListKind::Platforms => profile_platforms.push(comp),
                        SketchListKind::Libraries => profile_libraries.push(comp),
                        SketchListKind::None => {}
                    }
                }
            } else if trimmed.ends_with(':') {
                if indent <= 2 && trimmed != "profiles:" {
                    flush_profile(&mut out, &mut profile_platforms, &mut profile_libraries);
                }
                list_kind = SketchListKind::None;
            }
        }
        flush_profile(&mut out, &mut profile_platforms, &mut profile_libraries);
        (out, edges.problem())
    }
}

/// Parses Arduino library metadata files (`library.properties`), including `depends=` edges.
#[derive(Debug, Default, Clone, Copy)]
pub struct ArduinoLibraryParser;

impl LockfileParser for ArduinoLibraryParser {
    fn ecosystem(&self) -> &'static str {
        "arduino"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("library.properties")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut name: Option<String> = None;
        let mut version: Option<String> = None;
        let mut author: Option<String> = None;
        let mut url: Option<String> = None;
        let mut license: Option<String> = None;
        let mut depends: Vec<String> = Vec::new();
        let mut known = Known::default();
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if let Some(v) = line.strip_prefix("name=") {
                name = Some(v.trim().to_string());
            } else if let Some(v) = line.strip_prefix("version=") {
                version = Some(v.trim().to_string());
            } else if let Some(v) = line
                .strip_prefix("maintainer=")
                .or_else(|| line.strip_prefix("author="))
            {
                let val = v.trim();
                if !val.is_empty() && author.is_none() {
                    author = Some(val.to_string());
                }
            } else if let Some(v) = line.strip_prefix("url=") {
                let val = v.trim();
                if !val.is_empty() {
                    url = Some(without_userinfo(val));
                }
            } else if let Some(v) = line.strip_prefix("license=") {
                let val = v.trim();
                if !val.is_empty() {
                    license = Some(val.to_string());
                }
            } else if let Some(v) = line.strip_prefix("depends=") {
                for entry in v.split(',') {
                    let dep_name = entry.split('(').next().unwrap_or("").trim();
                    if !dep_name.is_empty() {
                        known.push(&mut depends, dep_placeholder("arduino", dep_name));
                    }
                }
            }
        }
        if let (Some(n), Some(v)) = (name, version)
            && !n.is_empty()
            && !v.is_empty()
        {
            let mut comp = make_arduino_component(&n, &v);
            comp.dependencies = depends;
            if let Some(a) = author {
                comp.supplier = Some(SbomEntity {
                    name: a,
                    email: None,
                    url,
                });
            }
            if let Some(lic) = license {
                comp.licenses.push(lic);
            }
            return vec![comp];
        }
        Vec::new()
    }
}
