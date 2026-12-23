//! Pure-Rust parser for CocoaPods `Podfile.lock` (iOS / Objective-C / Swift).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

use crate::models::{Completeness, Component};
use crate::sbom::cyclonedx::component_ref;
use crate::sbom::native::util::{
    Known, MAX_REF_LEN, make_library_component, make_skipped_component, with_repository,
};
use crate::sbom::native::{LockfileParser, ParsedLockfile, Roots};

/// Parses CocoaPods `Podfile.lock`: the pods, where each comes from and what it depends on.
///
/// The subspecs of a pod (`Firebase/Core`) are parts of it, so they are one component.
#[derive(Debug, Default, Clone, Copy)]
pub struct CocoaPodsLockParser;

/// Name of the pod that `text` (`Firebase/Core (= 1.0)`) is about, or a part of.
fn pod_name(text: &str) -> &str {
    let name = text.split(" (").next().unwrap_or(text);
    name.split('/').next().unwrap_or(name).trim()
}

/// Whether `repository`, as `SPEC REPOS` names it, is the public one.
fn is_trunk(repository: &str) -> bool {
    let repository = repository.to_ascii_lowercase();
    let repository = repository.trim_end_matches('/').trim_end_matches(".git");
    matches!(
        repository,
        "trunk"
            | "https://cdn.cocoapods.org"
            | "https://github.com/cocoapods/specs"
            | "git@github.com:cocoapods/specs"
    )
}

/// Where a pod comes from when it is not from a spec repository.
#[derive(Default)]
struct External<'a> {
    /// `path`, `git`, `podspec` and so on, as in the Podfile.
    kind: &'a str,
    /// What the Podfile gives for the kind: a URL or a path.
    location: &'a str,
}

impl External<'_> {
    /// Whether the path is in a folder where npm or Flutter puts packages of others.
    fn is_installed(&self) -> bool {
        let mut folders = self.location.split('/');
        folders.any(|folder| matches!(folder, "node_modules" | ".symlinks"))
    }
}

fn pod_component(
    (name, version): (&str, &str),
    external: Option<&External>,
    is_private: bool,
) -> Component {
    let skipped = |reason: &str| make_skipped_component("cocoapods", name, Some(version), reason);
    match external {
        Some(external) => match external.kind {
            // React Native and Flutter projects take pods from the packages npm and pub installed.
            "path" if external.is_installed() => {
                skipped("installed with a package of npm or pub, not from CocoaPods")
            }
            "path" => skipped("local package, not a CocoaPods release"),
            "git" => with_repository(
                skipped("installed from Git, not from CocoaPods"),
                external.location,
            ),
            "podspec" => skipped("installed from a podspec file, not from CocoaPods"),
            _ => skipped("installed from another source, not from CocoaPods"),
        },
        None if is_private => skipped("from another spec repository, not from CocoaPods"),
        None => make_library_component(name, version, &format!("pkg:cocoapods/{name}@{version}")),
    }
}

impl LockfileParser for CocoaPodsLockParser {
    fn ecosystem(&self) -> &'static str {
        "cocoapods"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("Podfile.lock")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        self.parse_graph(content, None).components
    }

    fn parse_graph(&self, content: &str, _manifest: Option<&str>) -> ParsedLockfile {
        let mut pods: Vec<(&str, &str, Vec<&str>)> = Vec::new();
        let mut index: HashMap<(&str, &str), usize> = HashMap::new();
        let mut current = None;
        let mut direct: Option<Vec<&str>> = None;
        let mut private: HashSet<&str> = HashSet::new();
        let mut external: HashMap<&str, External> = HashMap::new();
        let mut section = "";
        // The name that the entries below it belong to: a spec repository or a pod.
        let mut owner = "";

        for raw_line in content.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let indent = raw_line.len() - raw_line.trim_start().len();
            if indent == 0 {
                section = trimmed;
                if section == "DEPENDENCIES:" {
                    direct = Some(Vec::new());
                }
                (owner, current) = ("", None);
                continue;
            }
            let item = trimmed.strip_prefix("- ");
            let entry = item.unwrap_or(trimmed);
            let entry = entry
                .strip_suffix(':')
                .unwrap_or(entry)
                .trim_matches(['"', '\'']);
            match (section, indent, item) {
                ("PODS:", 2, Some(_)) => {
                    current = None;
                    let Some((_, version)) = entry.split_once(" (") else {
                        continue;
                    };
                    let version = version.strip_suffix(')').unwrap_or("").trim();
                    let name = pod_name(entry);
                    if !name.is_empty() && !version.is_empty() {
                        current = Some(*index.entry((name, version)).or_insert_with(|| {
                            pods.push((name, version, Vec::new()));
                            pods.len() - 1
                        }));
                    }
                }
                ("PODS:", 4, Some(_)) => {
                    if let Some(at) = current {
                        pods[at].2.push(pod_name(entry));
                    }
                }
                ("DEPENDENCIES:", 2, Some(_)) => {
                    direct.get_or_insert_default().push(pod_name(entry));
                }
                ("SPEC REPOS:" | "EXTERNAL SOURCES:" | "CHECKOUT OPTIONS:", 2, None) => {
                    owner = entry;
                }
                ("SPEC REPOS:", 4, Some(_)) if !is_trunk(owner) => {
                    private.insert(pod_name(entry));
                }
                ("EXTERNAL SOURCES:" | "CHECKOUT OPTIONS:", 4, None) => {
                    // `:git: https://github.com/a/b.git`
                    let Some((key, value)) =
                        trimmed.strip_prefix(':').and_then(|t| t.split_once(':'))
                    else {
                        continue;
                    };
                    let source = external.entry(pod_name(owner)).or_default();
                    if matches!(key, "path" | "git" | "podspec") {
                        source.kind = key;
                        source.location = value.trim().trim_matches(['"', '\'']);
                    }
                }
                _ => {}
            }
        }

        let mut refs: HashMap<&str, String> = HashMap::new();
        let mut parsed = Vec::with_capacity(pods.len());
        for (name, version, needs) in pods {
            let comp = pod_component((name, version), external.get(name), private.contains(name));
            let id = component_ref(&comp);
            if id.len() <= MAX_REF_LEN {
                refs.insert(name, id);
            }
            parsed.push((comp, needs));
        }
        let mut incomplete = BTreeSet::new();
        let mut out = Vec::with_capacity(parsed.len());
        for (mut comp, needs) in parsed {
            let own = component_ref(&comp);
            let mut known = Known::default();
            for name in needs {
                match refs.get(name) {
                    Some(target) if *target != own => {
                        known.push(&mut comp.dependencies, target.clone());
                    }
                    Some(_) => {}
                    None => {
                        incomplete.insert(own.clone());
                    }
                }
            }
            out.push(comp);
        }
        let roots = direct.map(|direct| {
            let mut roots = Roots::default();
            for name in direct {
                roots.add(refs.get(name).map(String::as_str));
            }
            roots
        });
        ParsedLockfile::new(out, Completeness::Complete, incomplete, roots)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sbom::native::util::{VCS_URL_PROP, is_own_package};

    /// Entries of the lockfiles of artsy/eigen and immich-app/immich, and one from a private
    /// repository.
    const LOCK: &str = r#"PODS:
  - Interstellar (2.0.0):
    - Interstellar/Core (= 2.0.0)
  - Interstellar/Core (2.0.0)
  - boost (1.84.0)
  - Flutter (1.0.0)
  - fluttertoast (0.0.2)
  - "GoogleUtilities/Logger (7.13.3)":
    - GoogleUtilities/Environment
    - PromisesObjC (< 3.0, >= 1.2)
  - GoogleUtilities/Environment (7.13.3):
    - Corp/UI (= 1.0)
  - PromisesObjC (2.4.0)
  - Corp (1.0):
    - NotLocked

DEPENDENCIES:
  - "boost (from `../node_modules/react-native/third-party-podspecs/boost.podspec`)"
  - Flutter (from `Flutter`)
  - GoogleUtilities/Logger (~> 7.0)
  - Interstellar (from `https://github.com/artsy/Interstellar.git`, branch `observable-unsubscribe`)

SPEC REPOS:
  "https://git.corp.example/specs.git":
    - Corp
  https://github.com/CocoaPods/Specs.git:
    - GoogleUtilities
  trunk:
    - PromisesObjC

EXTERNAL SOURCES:
  boost:
    :podspec: "../node_modules/react-native/third-party-podspecs/boost.podspec"
  Flutter:
    :path: Flutter
  fluttertoast:
    :path: ".symlinks/plugins/fluttertoast/ios"
  Interstellar:
    :branch: observable-unsubscribe
    :git: https://github.com/artsy/Interstellar.git

CHECKOUT OPTIONS:
  Interstellar:
    :commit: ca22646f5a8449795fba3d3436a045da0aeb5949
    :git: https://github.com/artsy/Interstellar.git

SPEC CHECKSUMS:
  boost: 7e761d76ca2ce687f7cc98e698152abd03a18f90

COCOAPODS: 1.16.2
"#;

    #[test]
    fn only_pods_of_the_public_specs_get_a_registry_purl() {
        let comps = CocoaPodsLockParser.parse(LOCK);
        let listed: Vec<_> = comps.iter().map(component_ref).collect();
        assert_eq!(
            listed,
            [
                "cocoapods:Interstellar@2.0.0",
                "cocoapods:boost@1.84.0",
                "cocoapods:Flutter@1.0.0",
                "cocoapods:fluttertoast@0.0.2",
                "pkg:cocoapods/GoogleUtilities@7.13.3",
                "pkg:cocoapods/PromisesObjC@2.4.0",
                "cocoapods:Corp@1.0",
            ]
        );
        let own: Vec<bool> = comps.iter().map(is_own_package).collect();
        assert_eq!(own, [false, false, true, false, false, false, false]);
        assert_eq!(
            comps[0].properties[VCS_URL_PROP],
            "https://github.com/artsy/Interstellar"
        );
    }

    #[test]
    fn subspecs_pass_their_dependencies_to_the_pod() {
        let parsed = CocoaPodsLockParser.parse_graph(LOCK, None);
        let comps = &parsed.components;
        assert!(comps[0].dependencies.is_empty(), "itself");
        assert_eq!(
            comps[4].dependencies,
            ["pkg:cocoapods/PromisesObjC@2.4.0", "cocoapods:Corp@1.0"]
        );
        assert_eq!(parsed.completeness, Completeness::Complete);
        assert_eq!(
            parsed.incomplete,
            BTreeSet::from(["cocoapods:Corp@1.0".to_string()])
        );
        assert_eq!(
            parsed.root_dependencies,
            [
                "cocoapods:boost@1.84.0",
                "cocoapods:Flutter@1.0.0",
                "pkg:cocoapods/GoogleUtilities@7.13.3",
                "cocoapods:Interstellar@2.0.0",
            ]
        );
        assert_eq!(parsed.root_completeness, Completeness::Complete);
    }
}
