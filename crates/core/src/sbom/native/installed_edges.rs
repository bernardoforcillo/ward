//! Dependencies between the Python and npm packages installed in an image, as their own metadata and
//! the folders they lie in state them.

use std::collections::HashMap;

use serde_json::Value;

use crate::models::{Component, UnreadInput};
use crate::sbom::cyclonedx::component_ref;
use crate::sbom::native::python::normalize_pypi_name;
use crate::sbom::native::util::{EdgeBudget, Known, TOO_MANY_IMPLIED};

/// Most links to follow, and folders to look in, for one npm dependency.
const MAX_STEPS: usize = 64;
/// Most bytes of paths to look up in one image. An application with 1,500 packages needs 4 MB.
const MAX_LOOKUP_BYTES: usize = 1024 * 1024 * 1024;
const TOO_LONG_SEARCH: &str = "names too many dependencies in too many folders";

/// The packages found so far, by position in the list of components.
#[derive(Default)]
pub(super) struct InstalledPackages<'a> {
    /// Folder of the distribution, position and `Requires-Dist` entries.
    python: Vec<(&'a str, usize, Vec<String>)>,
    /// Folder of the package, position and names in its `package.json`.
    npm: Vec<(&'a str, usize, Vec<String>)>,
}

impl<'a> InstalledPackages<'a> {
    /// A Python package in the `site-packages` folder `site`.
    pub(super) fn add_python(&mut self, site: &'a str, at: usize, requires: Vec<String>) {
        self.python.push((site, at, requires));
    }

    /// An npm package in `folder`, with the content of its `package.json`.
    pub(super) fn add_npm(&mut self, folder: &'a str, at: usize, manifest: &str) {
        let manifest: Value = serde_json::from_str(manifest).unwrap_or_default();
        let names = ["dependencies", "optionalDependencies", "peerDependencies"]
            .iter()
            .filter_map(|key| manifest[*key].as_object())
            .flat_map(|names| names.keys().cloned())
            .collect();
        self.npm.push((folder, at, names));
    }

    /// Add the edges to `components`. `link` gives the target of a symbolic link. Returns the file of
    /// a package whose edges did not fit into `edges`.
    pub(super) fn link(
        self,
        components: &mut [Component],
        link: impl Fn(&str) -> Option<&'a str>,
        edges: &EdgeBudget,
    ) -> Option<UnreadInput> {
        let mut found: Vec<(usize, &str, Vec<usize>)> = Vec::new();

        // `None` for a name that several versions have in one folder, of which one is a remnant.
        let mut by_name: HashMap<(&str, &str), Option<usize>> = HashMap::new();
        for (site, at, _) in &self.python {
            by_name
                .entry((*site, components[*at].name.as_str()))
                .and_modify(|known| *known = None)
                .or_insert(Some(*at));
        }
        for (site, at, requires) in &self.python {
            let python = python_version(site);
            let targets = requires.iter().filter_map(|entry| {
                let name = required_name(entry, python)?;
                *by_name.get(&(*site, name.as_str()))?
            });
            found.push((*at, *site, targets.collect()));
        }

        let folders: HashMap<&str, usize> =
            self.npm.iter().map(|(dir, at, _)| (*dir, *at)).collect();
        let mut left = MAX_LOOKUP_BYTES;
        let mut problem = None;
        for (folder, at, names) in &self.npm {
            let mut targets = Vec::new();
            for name in names {
                targets.extend(load_npm(&folders, &link, folder, name, &mut left));
            }
            found.push((*at, *folder, targets));
            if left == 0 {
                problem = Some(UnreadInput::new(folder, TOO_LONG_SEARCH));
                break;
            }
        }

        for (at, folder, targets) in found {
            let mut known = Known::default();
            for target in targets {
                let id = component_ref(&components[target]);
                if !edges.take(&id) {
                    return Some(UnreadInput::new(folder, TOO_MANY_IMPLIED));
                }
                known.push(&mut components[at].dependencies, id);
            }
        }
        problem
    }
}

/// The package that one in `folder` loads as `name`: Node.js looks in the `node_modules` of the
/// folder, then in that of every folder around it. `left` counts down the bytes that are looked up.
fn load_npm<'a>(
    folders: &HashMap<&str, usize>,
    link: &impl Fn(&str) -> Option<&'a str>,
    folder: &str,
    name: &str,
    left: &mut usize,
) -> Option<usize> {
    let mut dir = Some(folder);
    for _ in 0..MAX_STEPS {
        let here = dir?;
        *left = left.checked_sub(here.len() + name.len()).unwrap_or(0);
        if *left == 0 {
            return None;
        }
        let place = match here {
            "" => format!("node_modules/{name}"),
            here => format!("{here}/node_modules/{name}"),
        };
        if let Some(at) = folders.get(place.as_str()) {
            return Some(*at);
        }
        if let Some(mut target) = link(&place) {
            // What a link leads to is loaded, whether Ward knows it or not.
            for _ in 0..MAX_STEPS {
                match link(target) {
                    Some(next) => target = next,
                    None => break,
                }
            }
            return folders.get(target).copied();
        }
        dir = match here.rsplit_once('/') {
            Some((parent, _)) => Some(parent),
            None => (!here.is_empty()).then_some(""),
        };
    }
    None
}

/// The version in `usr/lib/python3.12/site-packages`.
fn python_version(site: &str) -> Option<(u32, u32)> {
    let (dirs, _) = site.rsplit_once('/')?;
    let version = dirs.rsplit('/').next()?.strip_prefix("python")?;
    parse_version(version)
}

fn parse_version(text: &str) -> Option<(u32, u32)> {
    let (major, minor) = text.split_once('.')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// Normalized name in a `Requires-Dist` entry that applies to an installation on Linux without
/// extras. `None` also when Ward cannot tell that from the marker.
fn required_name(entry: &str, python: Option<(u32, u32)>) -> Option<String> {
    let (requirement, marker) = match entry.split_once(';') {
        Some((requirement, marker)) => (requirement, Some(marker)),
        None => (entry, None),
    };
    let applies = marker.is_none_or(|marker| {
        let is_plain = !marker.contains(['(', ')']) && !marker.contains(" or ");
        is_plain && marker.split(" and ").all(|clause| holds(clause, python))
    });
    let requirement = requirement.trim_start();
    let is_name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_');
    let end = requirement.find(|c| !is_name(c));
    let name = normalize_pypi_name(&requirement[..end.unwrap_or(requirement.len())]);
    (applies && !name.is_empty()).then_some(name)
}

/// Whether one comparison of a marker certainly holds.
fn holds(clause: &str, python: Option<(u32, u32)>) -> bool {
    let clause = clause.trim();
    let Some(at) = clause.find(['=', '!', '<', '>', '~']) else {
        return false;
    };
    let (key, rest) = clause.split_at(at);
    let end = rest
        .find(|c| !matches!(c, '=' | '!' | '<' | '>' | '~'))
        .unwrap_or(rest.len());
    let (operator, value) = rest.split_at(end);
    let value = value.trim().trim_matches(['"', '\'']);
    let own = match key.trim() {
        "sys_platform" => "linux",
        "platform_system" => "Linux",
        "os_name" => "posix",
        "python_version" => {
            let (Some(own), Some(other)) = (python, parse_version(value)) else {
                return false;
            };
            return match operator {
                "==" => own == other,
                "!=" => own != other,
                "<" => own < other,
                "<=" => own <= other,
                ">" => own > other,
                ">=" => own >= other,
                _ => false,
            };
        }
        _ => return false,
    };
    match operator {
        "==" => own == value,
        "!=" => own != value,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requirements_count_when_their_marker_certainly_holds() {
        let python = python_version("usr/local/lib/python3.12/site-packages");
        assert_eq!(python, Some((3, 12)));
        for (entry, name) in [
            ("vine<6.0.0,>=5.0.0", Some("vine")),
            ("Prompt_Toolkit (>=3)", Some("prompt-toolkit")),
            ("requests[socks]>=2", Some("requests")),
            ("tomli; python_version < \"3.11\"", None),
            ("a; python_version >= '3.9'", Some("a")),
            (
                "a; python_version >= '3.9' and sys_platform != 'win32'",
                Some("a"),
            ),
            ("tzdata; platform_system == \"Windows\"", None),
            ("a; extra == 'test'", None),
            ("a; python_version >= '3.9' and extra == 'test'", None),
            ("a; python_version < '3' or os_name == 'posix'", None),
            ("a; platform_machine == 'x86_64'", None),
            ("", None),
        ] {
            assert_eq!(required_name(entry, python).as_deref(), name, "{entry}");
        }
        assert_eq!(required_name("a; python_version >= '3.9'", None), None);
    }
}
