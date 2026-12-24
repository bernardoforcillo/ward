//! Pure-Rust parser for Elixir Hex `mix.lock`.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use crate::models::{Completeness, Component, DependencyScope};
use crate::sbom::cyclonedx::component_ref;
use crate::sbom::native::util::{
    Known, MAX_REF_LEN, derive_scopes, make_library_component, make_skipped_component,
    with_repository,
};
use crate::sbom::native::{LockfileParser, ParsedLockfile, Roots};

/// Property with the application a Hex package provides, when that has another name. Elixir projects
/// and other packages refer to it by this one.
const APP_PROP: &str = "ward:hex:app";

/// Most terms in one entry of the lockfile, and how deeply they may be nested. Real entries have a
/// few hundred, five deep.
const MAX_TERMS: usize = 100_000;
const MAX_DEPTH: usize = 16;

/// Parses Elixir Hex `mix.lock` files.
#[derive(Debug, Default, Clone, Copy)]
pub struct MixLockParser;

/// The kinds of Elixir terms Mix writes to a lockfile.
#[derive(Debug, PartialEq)]
enum Term {
    /// A string, an atom, a number or a boolean.
    Text(String),
    /// A tuple or a list.
    Sequence(Vec<Term>),
    /// `key: value` or `"key" => value`.
    Pair(String, Box<Term>),
}

impl Term {
    fn text(&self) -> &str {
        match self {
            Self::Text(text) => text,
            _ => "",
        }
    }

    fn items(&self) -> &[Self] {
        match self {
            Self::Sequence(items) => items,
            _ => &[],
        }
    }

    /// Value of `key` in a keyword list.
    fn get(&self, key: &str) -> &str {
        let mut items = self.items().iter();
        let value = items.find_map(|item| match item {
            Self::Pair(name, value) if name == key => Some(value.text()),
            _ => None,
        });
        value.unwrap_or("")
    }
}

/// Reads terms from the front of a text.
struct Reader<'a> {
    rest: &'a str,
    /// Terms the current entry may still have.
    terms: usize,
}

impl Reader<'_> {
    /// Drop white space, commas and comments.
    fn skip(&mut self) {
        loop {
            self.rest = self
                .rest
                .trim_start_matches(|c: char| c.is_whitespace() || c == ',');
            if !self.rest.starts_with('#') {
                return;
            }
            self.rest = self.rest.find('\n').map_or("", |at| &self.rest[at..]);
        }
    }

    fn eat(&mut self, token: &str) -> bool {
        let rest = self.rest.strip_prefix(token);
        self.rest = rest.unwrap_or(self.rest);
        rest.is_some()
    }

    /// The string after its opening quote.
    fn string(&mut self) -> Option<String> {
        let mut out = String::new();
        let mut escaped = false;
        for (at, c) in self.rest.char_indices() {
            match c {
                _ if escaped => {
                    out.push(c);
                    escaped = false;
                }
                '\\' => escaped = true,
                '"' => {
                    self.rest = &self.rest[at + 1..];
                    return Some(out);
                }
                _ => out.push(c),
            }
        }
        None
    }

    /// The next term, or `None` when the text is not one Mix writes.
    fn term(&mut self, depth: usize) -> Option<Term> {
        self.terms = self.terms.checked_sub(1)?;
        self.skip();
        if let Some((open, close)) = [("{", "}"), ("[", "]")]
            .into_iter()
            .find(|(open, _)| self.rest.starts_with(open))
        {
            if depth == MAX_DEPTH {
                return None;
            }
            self.eat(open);
            let mut items = Vec::new();
            loop {
                self.skip();
                if self.eat(close) {
                    return Some(Term::Sequence(items));
                }
                items.push(self.term(depth + 1)?);
            }
        }
        let is_atom = self.eat(":");
        let text = if self.eat("\"") {
            self.string()?
        } else {
            let is_part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '.' | '-' | '@');
            let end = self.rest.find(|c| !is_part(c)).unwrap_or(self.rest.len());
            let (text, rest) = self.rest.split_at(end);
            self.rest = rest;
            if text.is_empty() {
                return None;
            }
            text.to_string()
        };
        if is_atom {
            return Some(Term::Text(text));
        }
        let is_key = self.eat(":") || {
            let is_arrow = self.rest.trim_start().starts_with("=>");
            if is_arrow {
                self.rest = self.rest.trim_start();
                self.eat("=>");
            }
            is_arrow
        };
        if !is_key {
            return Some(Term::Text(text));
        }
        if depth == MAX_DEPTH {
            return None;
        }
        Some(Term::Pair(text, Box::new(self.term(depth + 1)?)))
    }
}

/// One package of the lockfile, with the applications it needs.
struct Locked {
    app: String,
    component: Component,
    /// Name of the application, and whether the package can do without it. `None` when the entry
    /// does not list them.
    needs: Option<Vec<(String, bool)>>,
}

fn locked(app: String, entry: &Term) -> Locked {
    let items = entry.items();
    let text = |at: usize| items.get(at).map_or("", Term::text);
    // `{:git, url, revision, options}`
    if text(0) == "git" {
        let reason = "installed from Git, not from Hex";
        let comp = make_skipped_component("hex", &app, Some(text(2)), reason);
        let component = with_repository(comp, text(1));
        return Locked {
            app,
            component,
            needs: None,
        };
    }
    // `{:hex, name, version, inner checksum, managers, dependencies, repository, checksum}`, of which
    // older releases of Hex write only the first ones.
    let (name, version) = (text(1), text(2));
    if text(0) != "hex" || name.is_empty() || version.is_empty() {
        let kind = text(0).chars().take(40).collect::<String>();
        let reason = format!("source not known to Ward (`{kind}`)");
        let component = make_skipped_component("hex", &app, None, &reason);
        return Locked {
            app,
            component,
            needs: None,
        };
    }
    let mut component = match text(6) {
        "" | "hexpm" => make_library_component(name, version, &format!("pkg:hex/{name}@{version}")),
        // An organization on hex.pm (`hexpm:acme`), or a server of its own.
        _ => {
            let reason = "from another Hex repository, not from the public one";
            make_skipped_component("hex", name, Some(version), reason)
        }
    };
    if app != name {
        let props = &mut component.properties;
        props.insert(APP_PROP.to_string(), app.clone());
    }
    // The checksum of the archive as it is downloaded; the inner one covers only a part of it.
    let checksum = text(7);
    if checksum.len() == 64 && checksum.bytes().all(|b| b.is_ascii_hexdigit()) {
        let hashes = &mut component.hashes;
        hashes.insert("SHA-256".to_string(), checksum.to_ascii_lowercase());
    }
    // `{:plug, "~> 1.7", [hex: :plug, repo: "hexpm", optional: false]}`
    let needs = items.get(5).map(|needs| {
        let needs = needs.items().iter().map(Term::items);
        needs
            .filter_map(|need| {
                let is_optional = need.iter().any(|part| part.get("optional") == "true");
                Some((need.first()?.text().to_string(), is_optional))
            })
            .collect()
    });
    Locked {
        app,
        component,
        needs,
    }
}

/// The direct dependencies that a `mix.exs` lists, with the use of each. It is a program, so `None`
/// unless it has the form that `mix new` gives it: `deps: deps()`, and a function with a plain list.
fn declared_uses(manifest: &str) -> Option<Vec<(String, Option<DependencyScope>)>> {
    // An umbrella project, whose applications have dependencies of their own.
    if manifest.contains("apps_path") {
        return None;
    }
    let (_, after) = manifest.split_once("deps: deps()")?;
    if !after.trim_start().starts_with([',', ']']) {
        return None;
    }
    let mut bodies = ["def deps do", "defp deps do"]
        .into_iter()
        .flat_map(|head| manifest.split(head).skip(1));
    let body = bodies.next().filter(|_| bodies.next().is_none())?;
    // Phoenix writes `runtime: Mix.env() == :dev`, which does not say where a package is used.
    let body = body.replace("Mix.env() == ", "");
    let mut reader = Reader {
        rest: &body,
        terms: MAX_TERMS,
    };
    let Term::Sequence(items) = reader.term(0)? else {
        return None;
    };
    reader.skip();
    if !reader.rest.starts_with("end") {
        return None;
    }
    let use_of = |item: &Term| {
        let (name, options) = item.items().split_first()?;
        // `{:a, "~> 1.0", [only: :dev]}` is the same as without brackets.
        let options: Vec<(&str, &Term)> = options
            .iter()
            .flat_map(|option| match option {
                Term::Pair(..) => std::slice::from_ref(option),
                other => other.items(),
            })
            .filter_map(|option| match option {
                Term::Pair(key, value) => Some((key.as_str(), &**value)),
                _ => None,
            })
            .collect();
        // What another folder of the project needs is in the lockfile too.
        let is_local = |(key, _): &(&str, &Term)| matches!(*key, "path" | "in_umbrella");
        if name.text().is_empty() || options.iter().any(is_local) {
            return None;
        }
        let only = options.iter().find(|(key, _)| *key == "only");
        let scope = only.map_or(Some(DependencyScope::Runtime), |(_, only)| {
            let environments = match only {
                Term::Sequence(list) => list.as_slice(),
                single => std::slice::from_ref(*single),
            };
            let is = |name: &'static str| move |environment: &Term| environment.text() == name;
            if environments.iter().any(is("prod")) {
                Some(DependencyScope::Runtime)
            } else if environments.is_empty() {
                None
            } else if environments.iter().all(is("test")) {
                Some(DependencyScope::Test)
            } else {
                let is_known = |e: &Term| matches!(e.text(), "dev" | "test");
                let is_known = environments.iter().all(is_known);
                is_known.then_some(DependencyScope::Development)
            }
        });
        Some((name.text().to_string(), scope))
    };
    items.iter().map(use_of).collect()
}

impl MixLockParser {
    /// The packages of a lockfile, and why some are missing, if they are.
    fn read(content: &str) -> (Vec<Locked>, Option<String>) {
        let mut reader = Reader {
            rest: content,
            terms: 0,
        };
        let mut found = Vec::new();
        let mut entries = || -> Option<()> {
            reader.skip();
            if reader.rest.is_empty() {
                return Some(());
            }
            if !reader.eat("%{") {
                return None;
            }
            loop {
                reader.skip();
                if reader.eat("}") {
                    return Some(());
                }
                reader.terms = MAX_TERMS;
                match reader.term(0)? {
                    Term::Pair(app, entry) if !app.is_empty() => found.push(locked(app, &entry)),
                    _ => return None,
                }
            }
        };
        let problem = match entries() {
            Some(()) => None,
            None => Some(format!(
                "not a complete Mix lockfile (damaged after {} packages)",
                found.len()
            )),
        };
        (found, problem)
    }

    /// Why `content` cannot be read completely, if it cannot.
    pub(crate) fn problem(content: &str) -> Option<String> {
        Self::read(content).1
    }
}

impl LockfileParser for MixLockParser {
    fn ecosystem(&self) -> &'static str {
        "hex"
    }

    fn matches(&self, path: &Path) -> bool {
        path.file_name().and_then(|n| n.to_str()) == Some("mix.lock")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        self.parse_graph(content, None).components
    }

    fn manifest(&self) -> Option<&'static str> {
        Some("mix.exs")
    }

    fn parse_graph(&self, content: &str, manifest: Option<&str>) -> ParsedLockfile {
        let (found, _) = Self::read(content);
        let mut refs: HashMap<String, String> = HashMap::new();
        for package in &found {
            let id = component_ref(&package.component);
            if id.len() <= MAX_REF_LEN {
                refs.insert(package.app.clone(), id);
            }
        }
        let mut incomplete = BTreeSet::new();
        let mut out = Vec::with_capacity(found.len());
        for package in found {
            let mut comp = package.component;
            let own = component_ref(&comp);
            let mut known = Known::default();
            let mut is_complete = package.needs.is_some();
            for (app, is_optional) in package.needs.into_iter().flatten() {
                match refs.get(&app) {
                    Some(target) if *target != own => {
                        known.push(&mut comp.dependencies, target.clone());
                    }
                    Some(_) => {}
                    None => is_complete &= is_optional,
                }
            }
            if !is_complete {
                incomplete.insert(own);
            }
            out.push(comp);
        }
        // The lockfile does not say what is used where.
        let seeds: Option<Vec<_>> = manifest.and_then(declared_uses).and_then(|uses| {
            let find = |(app, scope)| Some((refs.get(&app)?.clone(), scope));
            uses.into_iter().map(find).collect()
        });
        if let Some(seeds) = seeds {
            derive_scopes(&mut out, &seeds, &BTreeSet::new(), &incomplete);
        }
        // Mix keeps entries of packages that are no longer used, and does not say what a Git package
        // needs. So one that nothing depends on is not certain to be a direct dependency.
        let mut roots = Roots::default();
        roots.add(None);
        ParsedLockfile::new(out, Completeness::Complete, incomplete, Some(roots))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sbom::native::util::VCS_URL_PROP;

    /// Entries of the lockfile of plausible/analytics, and one from an organization on hex.pm.
    const LOCK: &str = r#"%{
  "chatterbox": {:hex, :ts_chatterbox, "0.16.0", "9d062f566235b6deb5ff94c4a4eb332b7cff28d9ccf281b91de10fe74e1f59fe", [:rebar3], [{:hpack, "~> 0.3.0", [hex: :hpack_erl, repo: "hexpm", optional: false]}], "hexpm", "34c145c702f3a8d22f49a189eb34579ef3db68f9a98a82d19b5cf6e390aad54f"},
  "cloak": {:hex, :cloak, "1.1.4", "aba387b22ea4d80d92d38ab1890cc528b06e0e7ef2a4581d71c3fdad59e997e7", [:mix], [{:jason, "~> 1.0", [hex: :jason, repo: "hexpm", optional: true]}], "hexpm", "92b20527b9aba3d939fab0dd32ce592ff86361547cfdc87d74edce6f980eb3d7"},
  "con_cache": {:git, "https://github.com/aerosol/con_cache", "d050e133742e512cf2caa4598607e60dd0161072", [branch: "ensure-dirty-ops-emit-telemetry"]},
  "corp_ui": {:hex, :corp_ui, "1.0.0", "", [:mix], [{:missing, "~> 1.0", [hex: :missing, repo: "hexpm", optional: false]}], "hexpm:acme", ""},
  "hpack": {:hex, :hpack_erl, "0.3.0", "2461899cc4ab6a0ef8e970c1661c5fc6a52d3c25580bc6dd204f84ce94669926", [:rebar3], [], "hexpm", "d6137d7079169d8c485c6962dfe261af5b9ef60fbc557344511c1e65e3d95fb0"},
  "old": {:hex, :old, "0.1.0"},
}
"#;

    #[test]
    fn packages_have_the_name_on_hex_and_others_no_purl() {
        let comps = MixLockParser.parse(LOCK);
        let listed: Vec<_> = comps.iter().map(component_ref).collect();
        assert_eq!(
            listed,
            [
                "pkg:hex/ts_chatterbox@0.16.0",
                "pkg:hex/cloak@1.1.4",
                "hex:con_cache@d050e133742e512cf2caa4598607e60dd0161072",
                "hex:corp_ui@1.0.0",
                "pkg:hex/hpack_erl@0.3.0",
                "pkg:hex/old@0.1.0",
            ]
        );
        assert_eq!(comps[0].properties[APP_PROP], "chatterbox");
        assert!(comps[1].properties.is_empty());
        let git = &comps[2];
        assert_eq!(
            git.skipped_reason.as_deref(),
            Some("installed from Git, not from Hex")
        );
        assert_eq!(
            git.properties[VCS_URL_PROP],
            "https://github.com/aerosol/con_cache"
        );
        // The last checksum is the one of the archive.
        assert_eq!(
            comps[4].hashes["SHA-256"],
            "d6137d7079169d8c485c6962dfe261af5b9ef60fbc557344511c1e65e3d95fb0"
        );
        assert!(comps[3].hashes.is_empty() && comps[5].hashes.is_empty());
    }

    #[test]
    fn dependencies_are_found_by_the_name_of_the_application() {
        let parsed = MixLockParser.parse_graph(LOCK, None);
        assert_eq!(
            parsed.components[0].dependencies,
            ["pkg:hex/hpack_erl@0.3.0"]
        );
        // What an optional dependency would be is not missing.
        let incomplete: Vec<&str> = parsed.incomplete.iter().map(String::as_str).collect();
        assert_eq!(
            incomplete,
            [
                "hex:con_cache@d050e133742e512cf2caa4598607e60dd0161072",
                "hex:corp_ui@1.0.0",
                "pkg:hex/old@0.1.0",
            ]
        );
        assert!(parsed.root_dependencies.is_empty());
    }

    #[test]
    fn a_damaged_lockfile_keeps_what_was_read_and_says_so() {
        for complete in ["", "%{}\n", "%{\n}", LOCK, r#"%{"a" => {:hex, :a, "1"}}"#] {
            assert_eq!(MixLockParser::problem(complete), None, "{complete}");
        }
        let cut = &LOCK[..LOCK.find("\"con_cache\"").unwrap() + 20];
        assert_eq!(MixLockParser.parse(cut).len(), 2);
        let deep = format!("%{{\"a\": {}", "{".repeat(100_000));
        let long = format!("%{{\"a\": [{}]}}", "1,".repeat(MAX_TERMS));
        for damaged in [cut, &deep, &long, "%{\"a\": \"", "%{\"a\"}", "x"] {
            assert!(MixLockParser::problem(damaged).is_some());
        }
    }
}
