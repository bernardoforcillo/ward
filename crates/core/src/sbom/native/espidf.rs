//! Pure-Rust parser for ESP-IDF Component Manager `dependencies.lock` with nested dependency graph.

use std::collections::HashMap;
use std::path::Path;

use crate::models::Component;
use crate::sbom::native::LockfileParser;
use crate::sbom::native::util::{Known, make_library_component};

/// Parses ESP-IDF Component Manager `dependencies.lock` YAML files.
#[derive(Debug, Default, Clone, Copy)]
pub struct EspIdfLockParser;

struct RawEspIdfComp {
    name: String,
    version: Option<String>,
    deps: Vec<String>,
}

impl LockfileParser for EspIdfLockParser {
    fn ecosystem(&self) -> &'static str {
        "espidf"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("dependencies.lock")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let mut raw_comps: Vec<RawEspIdfComp> = Vec::new();
        let mut in_deps = false;
        let mut in_nested_deps = false;
        let mut current: Option<RawEspIdfComp> = None;

        for raw_line in content.lines() {
            let trimmed = raw_line.split('#').next().unwrap_or("").trim();
            if trimmed.is_empty() {
                continue;
            }
            let indent = raw_line.len() - raw_line.trim_start().len();
            if indent == 0 {
                if let Some(c) = current.take() {
                    raw_comps.push(c);
                }
                in_deps = trimmed == "dependencies:";
                in_nested_deps = false;
                continue;
            }
            if !in_deps {
                continue;
            }
            if indent == 2 && trimmed.ends_with(':') {
                if let Some(c) = current.take() {
                    raw_comps.push(c);
                }
                let name = trimmed
                    .trim_end_matches(':')
                    .trim()
                    .trim_matches(['"', '\''])
                    .to_string();
                current = Some(RawEspIdfComp {
                    name,
                    version: None,
                    deps: Vec::new(),
                });
                in_nested_deps = false;
                continue;
            }
            if indent == 4 {
                in_nested_deps = trimmed == "dependencies:";
                if let (Some(comp), Some(ver)) = (&mut current, trimmed.strip_prefix("version:")) {
                    let version = ver.trim().trim_matches(['"', '\'']);
                    if !version.is_empty() {
                        comp.version = Some(version.to_string());
                    }
                }
                continue;
            }
            if in_nested_deps
                && indent == 6
                && let Some(comp) = &mut current
            {
                if let Some(dep_name) = trimmed.strip_suffix(':') {
                    let dep = dep_name.trim().trim_matches(['"', '\'']);
                    if !dep.is_empty() {
                        comp.deps.push(dep.to_string());
                    }
                } else if let Some(rest) = trimmed.strip_prefix("- name:") {
                    let dep = rest.trim().trim_matches(['"', '\'']);
                    if !dep.is_empty() {
                        comp.deps.push(dep.to_string());
                    }
                }
            }
        }
        if let Some(c) = current.take() {
            raw_comps.push(c);
        }

        let mut components: Vec<(Component, Vec<String>)> = Vec::new();
        let mut name_to_ref: HashMap<String, String> = HashMap::new();

        for raw in raw_comps {
            let Some(version) = raw.version else {
                continue;
            };
            let comp = make_library_component(
                &raw.name,
                &version,
                &format!("pkg:generic/espidf/{}@{version}", raw.name),
            );
            if let Some(ref_id) = comp.bom_ref.clone().or_else(|| comp.purl.clone()) {
                name_to_ref.insert(raw.name.clone(), ref_id);
            }
            components.push((comp, raw.deps));
        }

        let mut out = Vec::with_capacity(components.len());
        for (mut comp, deps) in components {
            let self_ref = comp.bom_ref.clone().or_else(|| comp.purl.clone());
            let mut known = Known::default();
            for dep in deps {
                if let Some(target_ref) = name_to_ref.get(&dep)
                    && self_ref.as_deref() != Some(target_ref.as_str())
                {
                    known.push(&mut comp.dependencies, target_ref.clone());
                }
            }
            out.push(comp);
        }
        out
    }
}
