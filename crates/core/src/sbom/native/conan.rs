//! Pure-Rust parser for C/C++ Conan `conan.lock` (v1 graph and v2).

use std::collections::HashMap;
use std::path::Path;

use serde_json::Value;

use crate::models::Component;
use crate::sbom::native::LockfileParser;
use crate::sbom::native::util::{Known, make_library_component};

fn parse_conan_ref(reference: &str) -> Option<(String, String)> {
    let before_hash = reference.split('#').next()?.trim();
    let before_at = before_hash.split('@').next()?.trim();
    let (name, version) = before_at.split_once('/')?;
    if name.is_empty() || version.is_empty() {
        None
    } else {
        Some((name.to_string(), version.to_string()))
    }
}

/// Parses C/C++ Conan `conan.lock` (v1 with `graph_lock.nodes` dependency edges and v2 JSON).
#[derive(Debug, Default, Clone, Copy)]
pub struct ConanLockParser;

impl LockfileParser for ConanLockParser {
    fn ecosystem(&self) -> &'static str {
        "conan"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("conan.lock")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
            return Vec::new();
        };
        let mut out = Vec::new();

        for key in ["requires", "build_requires", "python_requires"] {
            if let Some(items) = root.get(key).and_then(Value::as_array) {
                for item in items.iter().filter_map(Value::as_str) {
                    if let Some((name, ver)) = parse_conan_ref(item) {
                        out.push(make_library_component(
                            &name,
                            &ver,
                            &format!("pkg:conan/{name}@{ver}"),
                        ));
                    }
                }
            }
        }

        if let Some(nodes) = root
            .get("graph_lock")
            .and_then(|g| g.get("nodes"))
            .and_then(Value::as_object)
        {
            let mut node_ref_by_id: HashMap<String, String> = HashMap::new();
            let mut parsed_nodes: Vec<(Component, Vec<String>)> = Vec::new();

            for (node_id, node) in nodes {
                let Some(r) = node.get("ref").and_then(Value::as_str) else {
                    continue;
                };
                let Some((name, ver)) = parse_conan_ref(r) else {
                    continue;
                };
                let comp = make_library_component(&name, &ver, &format!("pkg:conan/{name}@{ver}"));
                if let Some(ref_id) = comp.bom_ref.clone().or_else(|| comp.purl.clone()) {
                    node_ref_by_id.insert(node_id.clone(), ref_id);
                }
                let mut dep_ids = Vec::new();
                for dep_key in ["requires", "build_requires", "python_requires"] {
                    if let Some(arr) = node.get(dep_key).and_then(Value::as_array) {
                        for dep in arr.iter().filter_map(Value::as_str) {
                            dep_ids.push(dep.to_string());
                        }
                    }
                }
                parsed_nodes.push((comp, dep_ids));
            }

            for (mut comp, dep_ids) in parsed_nodes {
                let self_ref = comp.bom_ref.clone().or_else(|| comp.purl.clone());
                let mut known = Known::default();
                for dep_id in dep_ids {
                    if let Some(target_ref) = node_ref_by_id.get(&dep_id)
                        && self_ref.as_deref() != Some(target_ref.as_str())
                    {
                        known.push(&mut comp.dependencies, target_ref.clone());
                    }
                }
                out.push(comp);
            }
        }
        out
    }
}
