//! Pure-Rust parsers for Zephyr RTOS `west.yml` manifests and `zephyr/module.yml` module descriptors.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use crate::models::Component;
use crate::sbom::native::LockfileParser;
use crate::sbom::native::util::{ImpliedEdges, Known, dep_placeholder, make_library_component};

/// Parses Zephyr RTOS `west.yml` manifest projects (`name`, `revision`, and `import:` relationships).
#[derive(Debug, Default, Clone, Copy)]
pub struct ZephyrWestParser;

struct WestProject {
    name: String,
    rev: String,
    has_import: bool,
}

impl LockfileParser for ZephyrWestParser {
    fn ecosystem(&self) -> &'static str {
        "zephyr"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("west.yml")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        Self::read(content).0
    }
}

impl ZephyrWestParser {
    /// Components, and why some of their dependencies are left out, if they are.
    pub(crate) fn read(content: &str) -> (Vec<Component>, Option<String>) {
        let mut projects: Vec<WestProject> = Vec::new();
        let mut current_name: Option<String> = None;
        let mut current_rev: Option<String> = None;
        let mut current_import = false;

        let flush = |projects: &mut Vec<WestProject>,
                     name: &mut Option<String>,
                     rev: &mut Option<String>,
                     has_import: &mut bool| {
            if let (Some(n), Some(r)) = (name.take(), rev.take()) {
                projects.push(WestProject {
                    name: n,
                    rev: r,
                    has_import: *has_import,
                });
            } else {
                *name = None;
                *rev = None;
            }
            *has_import = false;
        };

        for raw_line in content.lines() {
            let trimmed = raw_line.split('#').next().unwrap_or("").trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("- name:") {
                flush(
                    &mut projects,
                    &mut current_name,
                    &mut current_rev,
                    &mut current_import,
                );
                let n = rest.trim().trim_matches(['"', '\'']);
                if !n.is_empty() {
                    current_name = Some(n.to_string());
                }
            } else if let Some(rest) = trimmed.strip_prefix("revision:") {
                let r = rest.trim().trim_matches(['"', '\'']);
                if !r.is_empty() {
                    current_rev = Some(r.to_string());
                }
            } else if let Some(rest) = trimmed.strip_prefix("import:") {
                let val = rest.trim();
                current_import = val != "false";
            }
        }
        flush(
            &mut projects,
            &mut current_name,
            &mut current_rev,
            &mut current_import,
        );

        let mut components: Vec<Component> = projects
            .iter()
            .map(|p| {
                make_library_component(
                    &p.name,
                    &p.rev,
                    &format!("pkg:generic/zephyr/{}@{}", p.name, p.rev),
                )
            })
            .collect();

        // Projects with `import:` (typically `zephyr`) pull in sibling module projects in the manifest.
        let mut seen = HashSet::new();
        let plain: Vec<String> = components
            .iter()
            .zip(&projects)
            .filter(|(_, project)| !project.has_import)
            .filter_map(|(c, _)| c.bom_ref.clone().or_else(|| c.purl.clone()))
            .filter(|id| seen.insert(id.clone()))
            .collect();
        let mut edges = ImpliedEdges::default();
        for (comp, project) in components.iter_mut().zip(&projects) {
            if project.has_import {
                edges.add(comp, plain.iter());
            }
        }

        (components, edges.problem())
    }
}

/// Parses Zephyr module descriptors (`zephyr/module.yml`) to attach inter-module `depends:` edges
/// to the corresponding pinned projects from `west.yml`.
#[derive(Debug, Default, Clone, Copy)]
pub struct ZephyrModuleParser;

impl LockfileParser for ZephyrModuleParser {
    fn ecosystem(&self) -> &'static str {
        "zephyr"
    }

    fn matches(&self, path: &Path) -> bool {
        let normalized = path.to_string_lossy().replace('\\', "/");
        normalized.ends_with("/zephyr/module.yml") || normalized == "zephyr/module.yml"
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        Self::read(content).0
    }
}

/// Most modules one descriptor may depend on; every version of the module gets all of them.
const MAX_MODULE_DEPENDS: usize = 256;

impl ZephyrModuleParser {
    /// The module, and why some of its dependencies are left out, if they are.
    pub(crate) fn read(content: &str) -> (Vec<Component>, Option<String>) {
        let mut name: Option<String> = None;
        let mut depends: Vec<String> = Vec::new();
        let mut in_depends = false;
        let mut known = Known::default();

        for raw_line in content.lines() {
            let trimmed = raw_line.split('#').next().unwrap_or("").trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("name:") {
                let n = rest.trim().trim_matches(['"', '\'']);
                if !n.is_empty() && name.is_none() {
                    name = Some(n.to_string());
                }
                in_depends = false;
            } else if let Some(rest) = trimmed.strip_prefix("depends:") {
                let inline = rest.trim();
                if inline.starts_with('[') && inline.ends_with(']') {
                    for part in inline[1..inline.len() - 1].split(',') {
                        let dep = part.trim().trim_matches(['"', '\'']);
                        if !dep.is_empty() {
                            known.push(&mut depends, dep_placeholder("zephyr", dep));
                        }
                    }
                    in_depends = false;
                } else {
                    in_depends = true;
                }
            } else if in_depends && trimmed.starts_with('-') {
                let dep = trimmed
                    .trim_start_matches('-')
                    .trim()
                    .trim_matches(['"', '\'']);
                if !dep.is_empty() {
                    known.push(&mut depends, dep_placeholder("zephyr", dep));
                }
            } else if !raw_line.starts_with(' ') && trimmed.ends_with(':') {
                in_depends = false;
            }
        }

        let Some(mod_name) = name else {
            return (Vec::new(), None);
        };
        if depends.is_empty() {
            return (Vec::new(), None);
        }
        let problem = (depends.len() > MAX_MODULE_DEPENDS)
            .then(|| format!("depends on more than {MAX_MODULE_DEPENDS} modules"));
        depends.truncate(MAX_MODULE_DEPENDS);
        // Unversioned metadata stub folded into the matching versioned `west.yml` component.
        let module = Component {
            component_type: "library".to_string(),
            bom_ref: None,
            name: mod_name,
            version: None,
            purl: None,
            supplier: None,
            licenses: Vec::new(),
            hashes: BTreeMap::new(),
            dependencies: depends,
            properties: BTreeMap::new(),
            skipped_reason: None,
        };
        (vec![module], problem)
    }
}
