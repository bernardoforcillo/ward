//! Pure-Rust parser for Go `go.mod` and the module hashes of a sibling `go.sum`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use crate::models::{Completeness, Component};
use crate::sbom::cyclonedx::component_ref;
use crate::sbom::native::util::decode_base64;
use crate::sbom::native::{LockfileParser, ParsedLockfile, Roots};
use crate::sbom::purl::normalize_purl;

/// Parses Go `go.mod` `require` directives into normalized Golang components.
#[derive(Debug, Default, Clone, Copy)]
pub struct GoModParser;

/// Property with the `h1:` hash of a module in `go.sum`: a SHA-256 over the list of its files and
/// their hashes. It is not the hash of the `.zip` file anyone downloads, so it is not in `hashes`.
pub(crate) const MODULE_HASH_PROP: &str = "go:h1";

/// Parse a Go `go.sum` file into a `(module, version) -> h1:<base64>` lookup map.
///
/// Lines for `<version>/go.mod` cover only that file, not the module, and are left out.
pub fn parse_go_sum(content: &str) -> HashMap<(String, String), String> {
    let mut hashes: HashMap<(String, String), String> = HashMap::new();
    for raw_line in content.lines() {
        let mut parts = raw_line.split_whitespace();
        let (Some(module), Some(ver_raw), Some(hash_raw)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let Some(b64) = hash_raw.strip_prefix("h1:") else {
            continue;
        };
        if decode_base64(b64).is_some_and(|bytes| !bytes.is_empty())
            && !ver_raw.ends_with("/go.mod")
        {
            hashes.insert(
                (module.to_string(), ver_raw.to_string()),
                hash_raw.to_string(),
            );
        }
    }
    hashes
}

/// Whether Go marked this `require` entry as needed only by other modules.
fn is_indirect(line: &str) -> bool {
    line.split_once("//")
        .is_some_and(|(_, comment)| comment.trim().split(';').next() == Some("indirect"))
}

fn parse_require_entry(line: &str) -> Option<Component> {
    let cleaned = line.split("//").next().unwrap_or("").trim();
    let mut parts = cleaned.split_whitespace();
    let module = parts.next()?;
    let version = parts.next()?;
    if module.is_empty() || version.is_empty() {
        return None;
    }
    let purl = normalize_purl(Some(&format!("pkg:golang/{module}@{version}")));
    let skipped_reason = if purl.is_some() {
        None
    } else {
        Some("invalid or missing PURL".to_string())
    };
    Some(Component {
        component_type: "library".to_string(),
        bom_ref: purl.clone(),
        name: module.to_string(),
        version: Some(version.to_string()),
        purl,
        supplier: None,
        licenses: Vec::new(),
        hashes: BTreeMap::new(),
        dependencies: Vec::new(),
        properties: BTreeMap::new(),
        skipped_reason,
    })
}

/// Parsed `replace old [ver] => new [ver]` targets keyed by `(module, version-or-empty)`.
type Replacements = HashMap<(String, String), (String, Option<String>)>;

fn parse_replace_entry(line: &str, out: &mut Replacements) {
    let cleaned = line.split("//").next().unwrap_or("").trim();
    let Some((left, right)) = cleaned.split_once("=>") else {
        return;
    };
    let mut l = left.split_whitespace();
    let mut r = right.split_whitespace();
    let (Some(old), Some(new)) = (l.next(), r.next()) else {
        return;
    };
    out.insert(
        (old.to_string(), l.next().unwrap_or("").to_string()),
        (new.to_string(), r.next().map(ToString::to_string)),
    );
}

fn is_local_path(module: &str) -> bool {
    module.starts_with("./") || module.starts_with("../") || module.starts_with('/')
}

fn apply_replacement(comp: &mut Component, replacements: &Replacements) {
    let (Some(version), name) = (comp.version.clone(), comp.name.clone()) else {
        return;
    };
    let Some((new_module, new_version)) = replacements
        .get(&(name.clone(), version.clone()))
        .or_else(|| replacements.get(&(name.clone(), String::new())))
    else {
        return;
    };
    comp.properties
        .insert("go:replaced-from".to_string(), format!("{name}@{version}"));
    match (is_local_path(new_module), new_version) {
        (false, Some(new_version)) => {
            let purl = normalize_purl(Some(&format!("pkg:golang/{new_module}@{new_version}")));
            comp.skipped_reason = if purl.is_some() {
                None
            } else {
                Some("invalid or missing PURL".to_string())
            };
            comp.name = new_module.clone();
            comp.version = Some(new_version.clone());
            comp.bom_ref = purl.clone();
            comp.purl = purl;
        }
        _ => {
            // Local path replacement: the code is not the published module version.
            comp.skipped_reason = Some(format!("replaced by local path `{new_module}`"));
            comp.purl = None;
            comp.bom_ref = None;
        }
    }
}

impl LockfileParser for GoModParser {
    fn ecosystem(&self) -> &'static str {
        "golang"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("go.mod")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        self.parse_graph(content, None).components
    }

    fn parse_graph(&self, content: &str, _manifest: Option<&str>) -> ParsedLockfile {
        let mut direct: Vec<bool> = Vec::new();
        let mut out = Vec::new();
        let mut replacements = Replacements::new();
        let mut in_require_block = false;
        let mut in_replace_block = false;

        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            if line.starts_with("replace (") || line == "replace(" {
                in_replace_block = true;
                continue;
            }
            if in_replace_block {
                if line == ")" {
                    in_replace_block = false;
                } else {
                    parse_replace_entry(line, &mut replacements);
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("replace ") {
                parse_replace_entry(rest, &mut replacements);
                continue;
            }
            if line.starts_with("require (") || line == "require(" {
                in_require_block = true;
                continue;
            }
            if in_require_block {
                if line == ")" {
                    in_require_block = false;
                    continue;
                }
                if let Some(comp) = parse_require_entry(line) {
                    direct.push(!is_indirect(line));
                    out.push(comp);
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("require ")
                && let Some(comp) = parse_require_entry(rest)
            {
                direct.push(!is_indirect(rest));
                out.push(comp);
            }
        }
        let mut roots = Roots::default();
        for (comp, direct) in out.iter_mut().zip(direct) {
            apply_replacement(comp, &replacements);
            if direct {
                roots.add(Some(&component_ref(comp)));
            }
        }
        // Which module needs which is only in the module cache.
        ParsedLockfile::new(out, Completeness::Unknown, BTreeSet::new(), Some(roots))
    }
}
