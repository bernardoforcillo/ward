//! Pure-Rust parser for Deno's `deno.lock` (all formats from the unversioned one to version 5).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use serde_json::{Map, Value};

use super::javascript::{build_npm_component_with_hash, split_npm_spec};
use super::util::{Known, make_skipped_component, record_archive, without_userinfo};
use super::{LockfileParser, ParsedLockfile, Roots};
use crate::models::{Completeness, Component};
use crate::sbom::cyclonedx::component_ref;

type Table = Map<String, Value>;

/// Property with the `integrity` of a JSR package. JSR has no archive this could be the hash of, so
/// it is not in `hashes`.
const JSR_INTEGRITY_PROP: &str = "deno:integrity";

/// Parses `deno.lock`: npm packages, JSR packages and modules loaded from URLs.
#[derive(Debug, Default, Clone, Copy)]
pub struct DenoLockParser;

/// The sections of a lockfile, wherever its version keeps them.
#[derive(Default)]
struct Sections<'a> {
    npm: Option<&'a Table>,
    jsr: Option<&'a Table>,
    /// Specifier (`npm:chalk@5`) -> package (`npm:chalk@5.3.0`).
    specifiers: BTreeMap<String, String>,
    remote: Option<&'a Table>,
    workspace: Option<&'a Table>,
}

fn table<'a>(parent: &'a Table, key: &str) -> Result<Option<&'a Table>, String> {
    match parent.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(table)) => Ok(Some(table)),
        Some(_) => Err(format!("`{key}` is not an object")),
    }
}

/// Split `jsr:@scope/name@range` in front of the range.
fn split_specifier(specifier: &str) -> (&str, Option<&str>) {
    let after_scheme = specifier.find(':').map_or(0, |at| at + 1);
    match split_npm_spec(&specifier[after_scheme..]) {
        Some((name, range)) => (&specifier[..after_scheme + name.len()], Some(range)),
        None => (specifier, None),
    }
}

fn sections(root: &Table) -> Result<Sections<'_>, String> {
    let version = match root.get("version") {
        Some(Value::String(version)) => version.as_str(),
        // The first format is nothing but a map from URLs to hashes.
        None if root.values().all(Value::is_string) => {
            return Ok(Sections {
                remote: Some(root),
                ..Sections::default()
            });
        }
        _ => return Err("no lockfile version".to_string()),
    };
    let mut specifiers = BTreeMap::new();
    let mut found = Sections {
        remote: table(root, "remote")?,
        workspace: table(root, "workspace")?,
        ..Sections::default()
    };
    let listed = match version {
        "2" => {
            let npm = table(root, "npm")?;
            found.npm = npm.map(|npm| table(npm, "packages")).transpose()?.flatten();
            npm.map(|npm| table(npm, "specifiers"))
                .transpose()?
                .flatten()
        }
        "3" => match table(root, "packages")? {
            Some(packages) => {
                found.npm = table(packages, "npm")?;
                found.jsr = table(packages, "jsr")?;
                table(packages, "specifiers")?
            }
            None => None,
        },
        "4" | "5" => {
            found.npm = table(root, "npm")?;
            found.jsr = table(root, "jsr")?;
            table(root, "specifiers")?
        }
        other => {
            let version: String = other.chars().take(20).collect();
            return Err(format!("lockfile version {version} is not supported"));
        }
    };
    for (specifier, resolved) in listed.into_iter().flatten() {
        let Some(resolved) = resolved.as_str() else {
            return Err("a specifier has no version".to_string());
        };
        match version {
            "2" => specifiers.insert(format!("npm:{specifier}"), format!("npm:{resolved}")),
            "3" => specifiers.insert(specifier.clone(), resolved.to_string()),
            _ => {
                let (name, _) = split_specifier(specifier);
                specifiers.insert(specifier.clone(), format!("{name}@{resolved}"))
            }
        };
    }
    found.specifiers = specifiers;
    for packages in [found.npm, found.jsr].into_iter().flatten() {
        if !packages
            .iter()
            .all(|(id, entry)| split_npm_spec(id).is_some() && entry.is_object())
        {
            return Err("a package entry has no version or is not an object".to_string());
        }
    }
    Ok(found)
}

/// Why a `deno.lock` with valid JSON cannot be read completely.
pub(super) fn deno_problem(root: &Value) -> Option<String> {
    sections(root.as_object()?).err()
}

/// Packages an npm entry depends on, as `npm:name@version`, or `npm:name` when only one version is
/// locked. Up to version 3 they are a map from the name in the code to the package.
fn npm_needs(entry: &Table) -> impl Iterator<Item = String> + '_ {
    ["dependencies", "optionalDependencies"]
        .iter()
        .filter_map(|key| entry.get(*key))
        .flat_map(|needs| match needs {
            Value::Array(list) => list.iter().collect::<Vec<_>>(),
            Value::Object(map) => map.values().collect(),
            _ => Vec::new(),
        })
        .filter_map(Value::as_str)
        // `alias@npm:name@version`
        .map(|need| match need.split_once("@npm:") {
            Some((_, real)) => format!("npm:{real}"),
            None => format!("npm:{need}"),
        })
}

/// The package a module URL belongs to, with its version if the URL has one, so that the files of
/// one package are one component: `https://deno.land/std@0.224.0/fs/mod.ts` is
/// `https://deno.land/std` 0.224.0. Without a version only the host is known to be common.
fn remote_package(url: &str) -> (String, Option<String>) {
    let url = without_userinfo(url.split(['?', '#']).next().unwrap_or(url));
    let Some((scheme, rest)) = url.split_once("://") else {
        return (url, None);
    };
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let segments: Vec<&str> = path.split('/').collect();
    if host == "raw.githubusercontent.com"
        && let [owner, repository, revision, _, ..] = segments[..]
    {
        let name = format!("{scheme}://{host}/{owner}/{repository}");
        return (name, Some(revision.to_string()));
    }
    let mut name = format!("{scheme}://{host}");
    for segment in segments {
        match segment.rsplit_once('@') {
            Some((package, version)) if !package.is_empty() && !version.is_empty() => {
                name = format!("{name}/{package}");
                return (name, Some(version.to_string()));
            }
            _ => {
                name.push('/');
                name.push_str(segment);
            }
        }
    }
    (format!("{scheme}://{host}"), None)
}

/// Refs of the locked packages by `npm:name@version` and, for shortened names, by name.
#[derive(Default)]
struct Refs {
    by_id: HashMap<String, String>,
    by_name: HashMap<String, BTreeSet<String>>,
}

impl Refs {
    fn add(&mut self, id: String, target: String) {
        let (name, _) = split_specifier(&id);
        let known = self.by_name.entry(name.to_string()).or_default();
        known.insert(target.clone());
        self.by_id.insert(id, target);
    }

    /// The package `id` stands for. A bare name counts only when it is unambiguous.
    fn get(&self, id: &str) -> Option<&str> {
        let by_name = || {
            let known = self.by_name.get(id)?;
            known.first().filter(|_| known.len() == 1)
        };
        self.by_id.get(id).or_else(by_name).map(String::as_str)
    }
}

impl LockfileParser for DenoLockParser {
    fn ecosystem(&self) -> &'static str {
        "npm"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("deno.lock")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        self.parse_graph(content, None).components
    }

    fn parse_graph(&self, content: &str, _manifest: Option<&str>) -> ParsedLockfile {
        let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
            return ParsedLockfile::default();
        };
        let Ok(found) = sections(&root) else {
            return ParsedLockfile::default();
        };
        // Packages replaced by a folder on this disk; Deno 2 first called them `patches`.
        let links: Vec<&Table> = ["links", "patches"]
            .iter()
            .filter_map(|key| found.workspace?.get(*key)?.as_object())
            .collect();

        let mut refs = Refs::default();
        let mut parsed: Vec<(Component, Vec<String>)> = Vec::new();
        for (id, entry) in found.npm.into_iter().flatten() {
            let (Some((name, full)), Some(entry)) = (split_npm_spec(id), entry.as_object()) else {
                continue;
            };
            // `1.0.0_react@18.2.0` names the peer dependencies the package was installed with.
            let version = full.split('_').next().unwrap_or(full);
            let is_linked = |links: &&Table| links.contains_key(&format!("npm:{name}@{version}"));
            let comp = if links.iter().any(is_linked) {
                let reason = "local package, not an npm registry release";
                make_skipped_component("npm", name, Some(version), reason)
            } else {
                let integrity = entry.get("integrity").and_then(Value::as_str);
                let mut comp = build_npm_component_with_hash(name, version, integrity);
                // Written only when the registry has it in an unusual place.
                if let Some(url) = entry.get("tarball").and_then(Value::as_str) {
                    record_archive(&mut comp, url);
                }
                comp
            };
            refs.add(format!("npm:{id}"), component_ref(&comp));
            parsed.push((comp, npm_needs(entry).collect()));
        }
        // A shortened specifier, `jsr:@std/fs`, stands for the only one there is of this package.
        let mut by_name: HashMap<&str, BTreeSet<&str>> = HashMap::new();
        for (specifier, id) in &found.specifiers {
            let (name, _) = split_specifier(specifier);
            by_name.entry(name).or_default().insert(id);
        }
        let resolve = |specifier: &str| -> Option<String> {
            if let Some(id) = found.specifiers.get(specifier) {
                return Some(id.clone());
            }
            let known = by_name.get(specifier)?;
            let only = known.first().filter(|_| known.len() == 1)?;
            Some(only.to_string())
        };
        for (id, entry) in found.jsr.into_iter().flatten() {
            let Some((name, version)) = split_npm_spec(id) else {
                continue;
            };
            let reason = "JSR package, which no advisory source of Ward covers";
            let mut comp = make_skipped_component("jsr", name, Some(version), reason);
            if let Some(integrity) = entry.get("integrity").and_then(Value::as_str)
                && integrity.bytes().all(|b| b.is_ascii_hexdigit())
            {
                comp.properties
                    .insert(JSR_INTEGRITY_PROP.to_string(), integrity.to_string());
            }
            refs.add(format!("jsr:{id}"), component_ref(&comp));
            let needs = entry.get("dependencies").and_then(Value::as_array);
            let needs = needs.into_iter().flatten().filter_map(Value::as_str);
            // One that is not locked keeps its name, to be missed below.
            let needs = needs.map(|need| resolve(need).unwrap_or_else(|| need.to_string()));
            parsed.push((comp, needs.collect()));
        }

        let mut incomplete = BTreeSet::new();
        let mut components = Vec::with_capacity(parsed.len());
        for (mut comp, needs) in parsed {
            let id = component_ref(&comp);
            let mut known = Known::default();
            for need in needs {
                match refs.get(&need) {
                    Some(target) if target == id => {}
                    Some(target) => known.push(&mut comp.dependencies, target.to_string()),
                    None => {
                        incomplete.insert(id.clone());
                    }
                }
            }
            components.push(comp);
        }
        let modules: BTreeSet<_> = found
            .remote
            .into_iter()
            .flat_map(Map::keys)
            .map(|url| remote_package(url))
            .collect();
        for (name, version) in modules {
            let reason = "loaded from a URL, not from a package registry";
            let comp = make_skipped_component("deno", &name, version.as_deref(), reason);
            // What these modules import is not recorded.
            incomplete.insert(component_ref(&comp));
            components.push(comp);
        }

        // The file names what the configuration files ask for. Code can also import a specifier or
        // a URL directly, and nothing marks those as direct dependencies.
        let mut roots = Roots::default();
        roots.add(None);
        let members = found
            .workspace
            .and_then(|w| w.get("members")?.as_object())
            .into_iter()
            .flat_map(Map::values)
            .filter_map(Value::as_object);
        for member in found.workspace.into_iter().chain(members) {
            let of_package_json = member.get("packageJson").and_then(Value::as_object);
            for config in [Some(member), of_package_json].into_iter().flatten() {
                let needs = config.get("dependencies").and_then(Value::as_array);
                for need in needs.into_iter().flatten().filter_map(Value::as_str) {
                    let id = resolve(need);
                    roots.add(id.as_deref().and_then(|id| refs.get(id)));
                }
            }
        }
        ParsedLockfile::new(components, Completeness::Complete, incomplete, Some(roots))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(content: &str) -> ParsedLockfile {
        let root: Value = serde_json::from_str(content).expect("JSON");
        assert_eq!(deno_problem(&root), None);
        DenoLockParser.parse_graph(content, None)
    }

    const LOCK: &str = r#"{
      "version": "5",
      "specifiers": {
        "jsr:@std/fs@1": "1.0.1", "jsr:@std/path@1": "1.0.2", "jsr:@std/path@^1.0.1": "1.0.2",
        "npm:peers@1": "1.0.0_react@18.2.0", "npm:react@18": "18.2.0"
      },
      "jsr": {
        "@std/fs@1.0.1": {"integrity": "abc123", "dependencies": ["jsr:@std/path@1", "npm:react"]},
        "@std/path@1.0.2": {"integrity": "abc124", "dependencies": ["jsr:@std/linked"]}
      },
      "npm": {
        "peers@1.0.0_react@18.2.0": {"integrity": "sha512-AAAA",
          "dependencies": ["react", "wrap@7.0.0", "wrap-old@npm:wrap@6.0.0"],
          "optionalDependencies": ["gone"]},
        "react@18.2.0": {"integrity": "sha512-AAAA", "tarball": "https://u:SECRET@npm.example/r.tgz"},
        "wrap@6.0.0": {"integrity": "sha512-AAAA"},
        "wrap@7.0.0": {"integrity": "sha512-AAAA"},
        "patched@1.0.0": {}
      },
      "remote": {
        "https://deno.land/std@0.224.0/a.ts": "1", "https://deno.land/std@0.224.0/fs/b.ts": "2",
        "https://user:SECRET@code.example/lib/c.ts?token=SECRET": "3"
      },
      "workspace": {
        "dependencies": ["jsr:@std/fs@1"],
        "members": {"m": {"packageJson": {"dependencies": ["npm:peers@1"]}}},
        "links": {"npm:patched@1.0.0": {}}
      }
    }"#;

    #[test]
    fn packages_edges_and_direct_dependencies_are_read() {
        let parsed = parse(LOCK);
        let get = |id: &str| {
            let mut all = parsed.components.iter();
            all.find(|c| component_ref(c) == id).expect(id)
        };
        assert_eq!(parsed.components.len(), 9);
        let peers = get("pkg:npm/peers@1.0.0");
        assert_eq!(
            peers.dependencies,
            [
                "pkg:npm/react@18.2.0",
                "pkg:npm/wrap@7.0.0",
                "pkg:npm/wrap@6.0.0"
            ]
        );
        assert_eq!(peers.hashes["SHA-512"], "000000");
        let fs = get("jsr:@std/fs@1.0.1");
        assert_eq!(
            fs.dependencies,
            ["jsr:@std/path@1.0.2", "pkg:npm/react@18.2.0"]
        );
        assert!(fs.purl.is_none() && fs.hashes.is_empty());
        assert_eq!(fs.properties[JSR_INTEGRITY_PROP], "abc123");
        let patched = get("npm:patched@1.0.0").skipped_reason.as_deref();
        assert!(patched.is_some_and(|r| r.starts_with("local package,")));
        get("deno:https://deno.land/std@0.224.0");
        get("deno:https://code.example");
        assert!(!format!("{parsed:?}").contains("SECRET"));
        for id in ["pkg:npm/peers@1.0.0", "jsr:@std/path@1.0.2"] {
            assert!(parsed.incomplete.contains(id), "{id}");
        }
        assert_eq!(
            parsed.root_dependencies,
            ["jsr:@std/fs@1.0.1", "pkg:npm/peers@1.0.0"]
        );
        assert_eq!(parsed.root_completeness, Completeness::Incomplete);
    }

    #[test]
    fn older_formats_are_read_too() {
        let url = "https://deno.land/x/oak@v12.0.0/mod.ts";
        let one = parse(&format!(r#"{{"{url}": "1"}}"#));
        assert_eq!(one.components[0].name, "https://deno.land/x/oak");
        assert_eq!(one.components[0].version.as_deref(), Some("v12.0.0"));

        let packages = r#"{"a@1.0.0": {"integrity": "sha512-AAAA", "dependencies": {"c": "b@2.0.0"}},
            "b@2.0.0": {"integrity": "sha512-AAAA", "dependencies": {}}}"#;
        let two = format!(
            r#"{{"version": "2", "remote": {{}}, "npm": {{"specifiers": {{"a": "a@1.0.0"}}, "packages": {packages}}}}}"#
        );
        let three = format!(
            r#"{{"version": "3", "packages": {{"specifiers": {{"npm:a@1": "npm:a@1.0.0"}}, "npm": {packages}}},
                "workspace": {{"dependencies": ["npm:a@1"]}}}}"#
        );
        for lock in [&two, &three] {
            let parsed = parse(lock);
            assert_eq!(parsed.components.len(), 2);
            assert_eq!(parsed.components[0].dependencies, ["pkg:npm/b@2.0.0"]);
            assert!(parsed.incomplete.is_empty());
        }
        assert_eq!(parse(&three).root_dependencies, ["pkg:npm/a@1.0.0"]);
    }

    #[test]
    fn module_urls_are_grouped_by_package() {
        for (url, name, version) in [
            (
                "https://esm.sh/@a/b@1.0/x.js",
                "https://esm.sh/@a/b",
                Some("1.0"),
            ),
            ("https://esm.sh/v135/@a/b", "https://esm.sh", None),
            (
                "https://raw.githubusercontent.com/o/r/abc/mod.ts",
                "https://raw.githubusercontent.com/o/r",
                Some("abc"),
            ),
            ("not a url", "not a url", None),
        ] {
            let expected = (name.to_string(), version.map(ToString::to_string));
            assert_eq!(remote_package(url), expected, "{url}");
        }
    }
}
