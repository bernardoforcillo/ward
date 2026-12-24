//! What a Maven POM inherits from its parents in the scanned directory: properties, the versions of
//! `<dependencyManagement>`, and which artifacts are modules of the same project.
//!
//! Only files of the scan are read. A parent that is elsewhere, an imported BOM and what profiles
//! manage are not evaluated, so what they would add stays unresolved.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::ops::Range;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use super::inputs::{self, XML_WITHOUT_TAGS, xml_tag_end};
use super::java::{extract_xml_tag, pom_properties, strip_spans};
use super::{IGNORED_DIRS, project_dir};

/// Most parents of one POM. Real projects have a few.
const MAX_PARENTS: usize = 16;
/// Memory for the POMs of one scan, which are kept until it ends, by the size of their text.
const MAX_POM_BYTES: u64 = 256 * 1024 * 1024;
/// Most work to connect the POMs of one scan, in units of about one text to resolve. Large projects,
/// with thousands of modules, need some hundred thousand.
const MAX_WORK: u64 = 20_000_000;
/// Work of asking the file system for a path, for each folder in it.
const FOLDER_WORK: u64 = 50;
/// The same for one managed entry with references, which can lead through several properties.
const ENTRY_WORK: u64 = 10;
/// Longest group, artifact or version, which many modules can inherit from one file, and most
/// references resolved for one.
const MAX_VALUE_LEN: usize = 256;
const MAX_EXPANSIONS: usize = 16;

/// The `<parent>` of a POM, as written.
#[derive(Debug, Default)]
struct Parent {
    group: String,
    artifact: String,
    version: String,
    /// Where the POM says its parent lies. Empty when it is not next to it.
    relative_path: String,
}

/// An entry of `<dependencyManagement>` whose coordinates have references: key and version.
type OpenEntry = ([String; 3], String);

/// One POM as written, without plugins and dependencies.
#[derive(Debug, Default)]
pub(crate) struct Pom {
    group: Option<String>,
    artifact: Option<String>,
    version: Option<String>,
    parent: Option<Parent>,
    properties: HashMap<String, String>,
    /// Those of the first profile that has any. It may not be active, so they count last.
    profile_properties: HashMap<String, String>,
    /// Managed versions by [`management_key`].
    managed: HashMap<String, String>,
    open_managed: Vec<OpenEntry>,
    /// Also those of profiles.
    modules: Vec<String>,
}

/// Type and classifier of a dependency, which are part of what `<dependencyManagement>` goes by.
pub(super) fn dependency_kind(block: &str) -> String {
    let kind = extract_xml_tag(block, "type").unwrap_or_else(|| "jar".to_string());
    let classifier = extract_xml_tag(block, "classifier").unwrap_or_default();
    format!("{kind}:{classifier}")
}

fn management_key(group: &str, artifact: &str, kind: &str) -> String {
    format!("{group}:{artifact}:{kind}")
}

/// Where the content of each direct child element `name` lies, in the part of `xml` that is the
/// content of their parent.
fn children(xml: &str, parent: Range<usize>, name: &str) -> Vec<Range<usize>> {
    let xml = &xml[..parent.end];
    let mut found = Vec::new();
    let mut at = parent.start;
    let mut depth = 0usize;
    let mut open = None;
    while let Some(offset) = xml[at..].find('<') {
        at += offset;
        let rest = &xml[at..];
        if let Some((start, end)) = XML_WITHOUT_TAGS.iter().find(|(s, _)| rest.starts_with(s)) {
            let Some(len) = rest[start.len()..].find(end) else {
                break;
            };
            at += start.len() + len + end.len();
            continue;
        }
        let Some(len) = xml_tag_end(rest) else {
            break;
        };
        let tag = &rest[1..len];
        let next = at + len + 1;
        if tag.starts_with('/') {
            depth = depth.saturating_sub(1);
            if depth == 0
                && let Some(start) = open.take()
            {
                found.push(start..at);
            }
        } else if !tag.starts_with('!') {
            let is_empty = tag.ends_with('/');
            let is_wanted = depth == 0
                && tag.split(|c: char| c.is_whitespace() || c == '/').next() == Some(name);
            match (is_wanted, is_empty) {
                (true, true) => found.push(next..next),
                (true, false) => open = Some(next),
                _ => {}
            }
            depth += usize::from(!is_empty);
        }
        at = next;
    }
    found
}

/// Where the content of the elements lies that `path` leads to from the `<project>` of a POM. What
/// has the same name elsewhere, such as the `<build>` or `<properties>` of a plugin, does not count.
pub(super) fn in_project(content: &str, path: &[&str]) -> Vec<Range<usize>> {
    let mut found = children(content, 0..content.len(), "project");
    found.truncate(1);
    for name in path {
        let parents = found.into_iter();
        found = parents.flat_map(|p| children(content, p, name)).collect();
    }
    found
}

/// The text of the first element at `path`, unless it is empty.
pub(super) fn text_in_project(content: &str, path: &[&str]) -> Option<String> {
    let text = content[in_project(content, path).first()?.clone()].trim();
    (!text.is_empty()).then(|| text.to_string())
}

impl Pom {
    /// Read a POM whose comments are removed.
    pub(super) fn read(content: &str) -> Self {
        let text = |path: &[&str]| text_in_project(content, path);
        let properties = |path: &[&str]| -> HashMap<String, String> {
            let blocks = in_project(content, path).into_iter();
            let mut read = blocks.map(|block| pom_properties(&content[block]));
            let first = read.find(|properties| !properties.is_empty());
            first.unwrap_or_default().into_iter().collect()
        };
        let mut pom = Self {
            group: text(&["groupId"]),
            artifact: text(&["artifactId"]),
            version: text(&["version"]),
            profile_properties: properties(&["profiles", "profile", "properties"]),
            properties: properties(&["properties"]),
            ..Self::default()
        };
        let managed = ["dependencyManagement", "dependencies", "dependency"];
        for entry in in_project(content, &managed) {
            let entry = strip_spans(&content[entry], "<exclusions>", "</exclusions>");
            let get = |tag: &str| extract_xml_tag(&entry, tag);
            let (Some(group), Some(artifact), Some(version)) =
                (get("groupId"), get("artifactId"), get("version"))
            else {
                continue;
            };
            let kind = dependency_kind(&entry);
            if group.contains("${") || artifact.contains("${") {
                pom.open_managed.push(([group, artifact, kind], version));
            } else {
                let key = management_key(&group, &artifact, &kind);
                pom.managed.insert(key, version);
            }
        }
        if !in_project(content, &["parent"]).is_empty() {
            let get = |tag: &str| text(&["parent", tag]).unwrap_or_default();
            let is_stated = !in_project(content, &["parent", "relativePath"]).is_empty();
            pom.parent = Some(Parent {
                group: get("groupId"),
                artifact: get("artifactId"),
                version: get("version"),
                relative_path: match is_stated {
                    true => get("relativePath"),
                    false => "../pom.xml".to_string(),
                },
            });
        }
        // The code is the project's own, whichever profile is active.
        for path in [
            &["modules", "module"][..],
            &["profiles", "profile", "modules", "module"],
        ] {
            let modules = in_project(content, path).into_iter();
            pom.modules
                .extend(modules.map(|module| content[module].trim().to_string()));
        }
        pom
    }

    /// Whether the POM is the one `child` names as its parent.
    fn is_named_by(self: &Arc<Self>, child: &Parent) -> bool {
        let own = Model {
            chain: vec![Arc::clone(self)],
            ..Model::default()
        };
        let is = |raw: Option<&str>, named: &str| {
            raw.is_some_and(|raw| raw == named || own.resolve(raw).is_ok_and(|v| v == named))
        };
        is(own.group(), &child.group)
            && is(self.artifact.as_deref(), &child.artifact)
            && is(own.version(), &child.version)
    }
}

/// A POM with the parents that were found, and what is known about its project.
#[derive(Debug, Default)]
pub(crate) struct Model {
    /// The POM itself, then its parent and so on.
    chain: Vec<Arc<Pom>>,
    /// Managed versions of the entries with references, for each POM of the chain.
    open_managed: Vec<HashMap<String, String>>,
    /// `group:artifact:version` of the modules of the project.
    modules: Arc<HashSet<String>>,
}

impl Model {
    /// The model of a POM without looking for its parents. Comments are removed from `content`.
    pub(super) fn alone(content: &str) -> Self {
        let pom = Arc::new(Pom::read(content));
        Self {
            chain: vec![pom],
            ..Self::default()
        }
        .with_open_entries()
    }

    fn with_open_entries(mut self) -> Self {
        let maps = self.chain.iter().map(|pom| {
            let entries = pom.open_managed.iter();
            let resolved = entries.filter_map(|([group, artifact, kind], version)| {
                let (group, artifact) = (self.resolve(group).ok()?, self.resolve(artifact).ok()?);
                Some((management_key(&group, &artifact, kind), version.clone()))
            });
            resolved.collect()
        });
        self.open_managed = maps.collect();
        self
    }

    /// Group of the project, inherited when it states none.
    fn group(&self) -> Option<&str> {
        let pom = self.chain.first()?;
        let parent = || pom.parent.as_ref().map(|parent| parent.group.as_str());
        pom.group.as_deref().or_else(parent)
    }

    fn version(&self) -> Option<&str> {
        let pom = self.chain.first()?;
        let parent = || pom.parent.as_ref().map(|parent| parent.version.as_str());
        pom.version.as_deref().or_else(parent)
    }

    fn property(&self, name: &str) -> Option<&str> {
        let parent = || self.chain.first()?.parent.as_ref();
        let stated = match name {
            "project.version" | "pom.version" => self.version(),
            "project.groupId" | "pom.groupId" => self.group(),
            "project.artifactId" | "pom.artifactId" => self.chain.first()?.artifact.as_deref(),
            "project.parent.version" | "parent.version" => parent().map(|p| p.version.as_str()),
            "project.parent.groupId" | "parent.groupId" => parent().map(|p| p.group.as_str()),
            _ => None,
        };
        let inherited = || self.chain.iter().find_map(|pom| pom.properties.get(name));
        stated
            .filter(|value| !value.is_empty())
            .or_else(|| inherited().map(String::as_str))
            .or_else(|| {
                self.chain
                    .first()?
                    .profile_properties
                    .get(name)
                    .map(String::as_str)
            })
    }

    /// Expand the `${name}` references in `raw`; returns `Err(name)` for the first unresolved one.
    pub(super) fn resolve(&self, raw: &str) -> Result<String, String> {
        if raw.len() > MAX_VALUE_LEN {
            return Err("too long".to_string());
        }
        let mut value = raw.to_string();
        for _ in 0..MAX_EXPANSIONS {
            let Some(start) = value.find("${") else {
                return Ok(value);
            };
            let Some(len) = value[start..].find('}') else {
                return Err(raw.to_string());
            };
            let name = value[start + 2..start + len].to_string();
            let Some(replacement) = self.property(&name) else {
                return Err(name);
            };
            if value.len() + replacement.len() > MAX_VALUE_LEN {
                return Err(name);
            }
            value.replace_range(start..start + len + 1, replacement);
        }
        Err(raw.to_string())
    }

    /// The version `<dependencyManagement>` of the POM or its parents gives a dependency, as
    /// written. The nearest one counts.
    pub(super) fn managed_version(&self, group: &str, artifact: &str, kind: &str) -> Option<&str> {
        let key = management_key(group, artifact, kind);
        self.chain
            .iter()
            .zip(&self.open_managed)
            .find_map(|(pom, open)| pom.managed.get(&key).or_else(|| open.get(&key)))
            .map(String::as_str)
    }

    /// Whether the artifact is a module of the same project.
    pub(super) fn is_module(&self, group: &str, artifact: &str, version: &str) -> bool {
        !self.modules.is_empty()
            && self
                .modules
                .contains(&format!("{group}:{artifact}:{version}"))
    }
}

/// The POMs that the projects of one scan have in common, each read once. Several threads use them.
#[derive(Default)]
pub(crate) struct PomFiles {
    /// By canonical path; `None` for a file that cannot be read or is too much.
    poms: Mutex<HashMap<PathBuf, Option<Arc<Pom>>>>,
    /// Path of the parent of each POM, `None` when it is not in the scan.
    parents: Mutex<HashMap<PathBuf, Option<PathBuf>>>,
    projects: OnceLock<Projects>,
    bytes: AtomicU64,
    work: AtomicU64,
}

/// Which POMs of the scan belong to the same project.
#[derive(Default)]
struct Projects {
    /// Number of the project of each POM, by canonical path.
    of: HashMap<PathBuf, usize>,
    /// `group:artifact:version` of the POMs of each project.
    modules: HashMap<usize, Arc<HashSet<String>>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The POMs a scan of `target` reads: the file itself, or all below the folder.
fn find_poms(target: &Path) -> Vec<PathBuf> {
    if target.is_file() {
        return vec![target.to_path_buf()];
    }
    let mut found = Vec::new();
    let mut open = vec![target.to_path_buf()];
    while let Some(dir) = open.pop() {
        // The scan itself reports a folder that cannot be listed.
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let (Ok(kind), name) = (entry.file_type(), entry.file_name()) else {
                continue;
            };
            if kind.is_file() && name == "pom.xml" {
                found.push(entry.path());
            } else if kind.is_dir() && !IGNORED_DIRS.iter().any(|ignored| name == *ignored) {
                open.push(entry.path());
            }
        }
    }
    found.sort();
    found
}

/// The number that stands for all that are connected with `at`.
fn first_of(links: &mut [usize], mut at: usize) -> usize {
    while links[at] != at {
        links[at] = links[links[at]];
        at = links[at];
    }
    at
}

impl PomFiles {
    fn is_used_up(&self) -> bool {
        self.work.load(Ordering::Relaxed) >= MAX_WORK
            || self.bytes.load(Ordering::Relaxed) >= MAX_POM_BYTES
    }

    /// Why POMs may lack what they inherit, if a limit of the scan was reached.
    pub(crate) fn problem(&self) -> Option<String> {
        self.is_used_up()
            .then(|| "scan limit reached: work on connected Maven POMs".to_string())
    }

    fn read(&self, path: &Path) -> Option<Arc<Pom>> {
        if let Some(known) = lock(&self.poms).get(path) {
            return known.clone();
        }
        let size = fs::metadata(path).map_or(0, |meta| meta.len());
        let before = self.bytes.fetch_add(size, Ordering::Relaxed);
        let pom = (before + size < MAX_POM_BYTES)
            .then(|| inputs::read_text(path).ok())
            .flatten()
            .map(|text| Arc::new(Pom::read(&strip_spans(&text, "<!--", "-->"))));
        lock(&self.poms).insert(path.to_path_buf(), pom.clone());
        pom
    }

    /// Canonical path of the POM that `reference` names, a file or its folder, seen from the POM at
    /// the canonical path `from`. `None` when it is not in `base`.
    fn find(&self, base: &Path, from: &Path, reference: &str) -> Option<PathBuf> {
        // Asking the file system takes the longer the deeper the folder is. Without links, the path
        // of a POM that was read already is enough.
        let mut path = from.parent()?.to_path_buf();
        for part in Path::new(reference).components() {
            match part {
                Component::CurDir => {}
                Component::ParentDir => {
                    path.pop();
                }
                part => path.push(part),
            }
        }
        let poms = lock(&self.poms);
        for path in [path.join("pom.xml"), path] {
            if path.starts_with(base) && poms.get(&path).is_some_and(Option::is_some) {
                return Some(path);
            }
        }
        drop(poms);
        let path = from.parent()?.join(reference);
        let folders = path.components().count() as u64;
        self.work
            .fetch_add(folders * FOLDER_WORK, Ordering::Relaxed);
        if self.is_used_up() {
            return None;
        }
        let path = fs::canonicalize(path).ok()?;
        let path = match path.is_dir() {
            true => fs::canonicalize(path.join("pom.xml")).ok()?,
            false => path,
        };
        (path.starts_with(base) && path.is_file()).then_some(path)
    }

    /// The parent in `base` of `pom`, which is at `path`, and where it is. Paths are canonical.
    fn parent(&self, base: &Path, path: &Path, pom: &Pom) -> Option<(PathBuf, Arc<Pom>)> {
        let parent = pom.parent.as_ref();
        let parent = parent.filter(|parent| !parent.relative_path.is_empty())?;
        let known = lock(&self.parents).get(path).cloned();
        let found = known.unwrap_or_else(|| {
            let found = self.find(base, path, &parent.relative_path);
            let found = found.filter(|p| self.read(p).is_some_and(|pom| pom.is_named_by(parent)));
            lock(&self.parents).insert(path.to_path_buf(), found.clone());
            found
        })?;
        let pom = self.read(&found)?;
        Some((found, pom))
    }

    /// The POM at `path` with its parents in `base`. Both paths are canonical.
    fn chain(&self, base: &Path, path: &Path) -> Model {
        let mut chain: Vec<Arc<Pom>> = self.read(path).into_iter().collect();
        let mut at = path.to_path_buf();
        while chain.len() <= MAX_PARENTS
            && let Some((next, pom)) = chain.last().and_then(|pom| self.parent(base, &at, pom))
        {
            chain.push(pom);
            at = next;
        }
        Model {
            chain,
            ..Model::default()
        }
    }

    /// Connect each POM in the scan of `target` with its parent and its modules. What is connected is
    /// one project. A POM that nothing connects with the others, such as a copy of a library or a
    /// test file, says nothing about them: Maven takes the published artifact.
    fn connect(&self, base: &Path, target: &Path) -> Projects {
        let mut paths = find_poms(target);
        for path in &paths {
            self.read(path);
        }
        let mut of: HashMap<PathBuf, usize> = HashMap::new();
        for (number, path) in paths.iter().enumerate() {
            of.insert(path.clone(), number);
        }
        let mut links: Vec<usize> = (0..paths.len()).collect();
        let mut at = 0;
        while let Some(path) = paths.get(at).cloned() {
            let pom = self.read(&path).unwrap_or_default();
            let parent = self.parent(base, &path, &pom).map(|(path, _)| path);
            let mut names = HashSet::new();
            let names = pom.modules.iter().filter(|name| names.insert(*name));
            let modules = names.map_while(|name| {
                self.work.fetch_add(1, Ordering::Relaxed);
                (!self.is_used_up()).then(|| self.find(base, &path, name))
            });
            for path in parent.into_iter().chain(modules.flatten()) {
                let other = *of.entry(path.clone()).or_insert_with(|| {
                    links.push(paths.len());
                    paths.push(path);
                    paths.len() - 1
                });
                let (one, other) = (first_of(&mut links, at), first_of(&mut links, other));
                links[one.max(other)] = one.min(other);
            }
            at += 1;
        }
        let mut modules: HashMap<usize, HashSet<String>> = HashMap::new();
        for (path, number) in &mut of {
            *number = first_of(&mut links, *number);
            let model = self.chain(base, path);
            let Some(pom) = model.chain.first() else {
                continue;
            };
            let coordinates = [model.group(), pom.artifact.as_deref(), model.version()];
            let [group, artifact, version] =
                coordinates.map(|part| part.and_then(|raw| model.resolve(raw).ok()));
            if let (Some(group), Some(artifact), Some(version)) = (group, artifact, version) {
                let modules = modules.entry(*number).or_default();
                modules.insert(format!("{group}:{artifact}:{version}"));
            }
        }
        Projects {
            of,
            modules: modules.into_iter().map(|(n, m)| (n, Arc::new(m))).collect(),
        }
    }

    /// The model of the POM at `path`, whose text without comments is `content`. Parents and modules
    /// are read only in `target`, the directory or file of the whole scan.
    pub(super) fn model(&self, target: &Path, path: &Path, content: &str) -> Model {
        let paths =
            || Ok::<_, std::io::Error>((fs::canonicalize(target)?, fs::canonicalize(path)?));
        let Some((target, path)) = paths().ok().filter(|_| !self.is_used_up()) else {
            return Model::alone(content);
        };
        let base = project_dir(&target);
        let projects = self.projects.get_or_init(|| self.connect(base, &target));
        let mut model = self.chain(base, &path);
        if model.chain.is_empty() {
            return Model::alone(content);
        }
        let open: usize = model.chain.iter().map(|pom| pom.open_managed.len()).sum();
        self.work
            .fetch_add(open as u64 * ENTRY_WORK, Ordering::Relaxed);
        let number = projects.of.get(&path);
        let modules = number.and_then(|number| projects.modules.get(number));
        model.modules = modules.cloned().unwrap_or_default();
        model.with_open_entries()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Component, SbomDocument};
    use crate::sbom::NativeSbomScanner;
    use crate::sbom::native::java::parse_pom_file;
    use crate::sbom::native::util::is_own_package;

    /// Parts of `android/pom.xml` of google/guava.
    const PARENT: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.google.guava</groupId>
  <artifactId>guava-parent</artifactId>
  <version>999.0.0-HEAD-android-SNAPSHOT</version>
  <packaging>pom</packaging>
  <properties>
    <truth.version>1.4.5</truth.version>
    <jspecify.version>1.0.1</jspecify.version>
    <own.version>1</own.version>
  </properties>
  <modules>
    <module>guava</module>
    <module>guava-tests</module>
  </modules>
  <build><plugins><plugin><artifactId>p</artifactId><version>9</version></plugin></plugins></build>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>org.jspecify</groupId>
        <artifactId>jspecify</artifactId>
        <version>${jspecify.version}</version>
      </dependency>
      <dependency>
        <groupId>${project.groupId}</groupId>
        <artifactId>listenablefuture</artifactId>
        <version>1.0</version>
      </dependency>
      <dependency>
        <groupId>x</groupId>
        <artifactId>typed</artifactId>
        <version>1.0</version>
        <type>test-jar</type>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>"#;

    /// Parts of `android/guava-tests/pom.xml`, with entries for the special cases.
    const MODULE: &str = r#"<project>
  <parent>
    <groupId>com.google.guava</groupId>
    <artifactId>guava-parent</artifactId>
    <version>999.0.0-HEAD-android-SNAPSHOT</version>
  </parent>
  <artifactId>guava-tests</artifactId>
  <properties><own.version>2</own.version></properties>
  <dependencies>
    <dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId><version>${project.version}</version></dependency>
    <dependency><groupId>com.google.truth</groupId><artifactId>truth</artifactId><version>${truth.version}</version></dependency>
    <dependency><groupId>org.jspecify</groupId><artifactId>jspecify</artifactId></dependency>
    <dependency><groupId>com.google.guava</groupId><artifactId>listenablefuture</artifactId></dependency>
    <dependency><groupId>x</groupId><artifactId>own</artifactId><version>${own.version}</version></dependency>
    <dependency><groupId>x</groupId><artifactId>typed</artifactId></dependency>
  </dependencies>
  <build><plugins><plugin><artifactId>q</artifactId><dependencies>
    <dependency><groupId>org.jspecify</groupId><artifactId>jspecify</artifactId></dependency>
  </dependencies></plugin></plugins></build>
</project>"#;

    const SIBLING: &str = "<project><parent><groupId>com.google.guava</groupId>\
        <artifactId>guava-parent</artifactId><version>999.0.0-HEAD-android-SNAPSHOT</version>\
        </parent><artifactId>guava</artifactId></project>";

    fn write(dir: &Path, files: &[(&str, &str)]) {
        for (path, content) in files {
            let path = dir.join(path);
            fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            fs::write(path, content).expect("write");
        }
    }

    fn scan(path: &Path) -> SbomDocument {
        let scanner = NativeSbomScanner::with_default_parsers();
        scanner.scan_path(path).expect("scan")
    }

    fn versions(components: &[Component]) -> Vec<String> {
        let shown = |c: &Component| match (&c.purl, &c.version) {
            (Some(purl), _) => purl.clone(),
            (None, Some(version)) => format!("{}@{version}", c.name),
            (None, None) => c.name.clone(),
        };
        let mut all: Vec<String> = components.iter().map(shown).collect();
        all.sort();
        all
    }

    #[test]
    fn a_module_gets_versions_from_its_parent_in_the_scanned_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(
            dir.path(),
            &[
                ("pom.xml", PARENT),
                ("guava/pom.xml", SIBLING),
                ("guava-tests/pom.xml", MODULE),
            ],
        );
        let document = scan(dir.path());
        assert_eq!(
            versions(&document.components),
            [
                "com.google.guava:guava@999.0.0-HEAD-android-SNAPSHOT",
                // The one of a plugin, for which the managed version does not count.
                "org.jspecify:jspecify",
                "pkg:maven/com.google.guava/listenablefuture@1.0",
                "pkg:maven/com.google.truth/truth@1.4.5",
                "pkg:maven/org.jspecify/jspecify@1.0.1",
                "pkg:maven/x/own@2",
                "pkg:maven/x/typed@1.0",
                // Managed only as a test JAR.
                "x:typed",
            ]
        );
        let sibling = document
            .components
            .iter()
            .find(|c| c.name.ends_with(":guava"));
        assert!(is_own_package(sibling.expect("sibling")));

        // Alone, the module does not show them: nothing outside the target is read.
        for target in ["guava-tests", "guava-tests/pom.xml"] {
            let alone = scan(&dir.path().join(target));
            let known = versions(&alone.components);
            let known: Vec<_> = known.iter().filter(|c| c.starts_with("pkg:")).collect();
            // Without the parent, nothing says that `guava` is a module of the same project.
            assert_eq!(
                known,
                [
                    "pkg:maven/com.google.guava/guava@999.0.0-HEAD-android-SNAPSHOT",
                    "pkg:maven/x/own@2"
                ]
            );
        }
    }

    #[test]
    fn only_the_parent_a_pom_names_counts() {
        let truth = |parent: &str, module: &str| {
            let dir = tempfile::tempdir().expect("tempdir");
            write(dir.path(), &[("pom.xml", parent), ("a/b/pom.xml", module)]);
            let found = scan(dir.path()).components;
            let truth = found.iter().find(|c| c.name.ends_with(":truth"));
            truth.expect("truth").version.clone()
        };
        let at = |path: &str| MODULE.replace("  </parent>", &format!("{path}</parent>"));
        let known = Some("1.4.5".to_string());
        let named = at("<relativePath>../../pom.xml</relativePath>");
        assert_eq!(truth(PARENT, &named), known);
        assert_eq!(
            truth(PARENT, &at("<relativePath>../..</relativePath>")),
            known
        );
        // The default is the folder above, which has none.
        assert_eq!(truth(PARENT, MODULE), None);
        assert_eq!(truth(PARENT, &at("<relativePath/>")), None);
        assert_eq!(truth(PARENT, &at("<relativePath> </relativePath>")), None);
        assert_eq!(truth(&PARENT.replace("999.0.0", "998.0.0"), &named), None);
        // A version from a property, as in projects that set it for a build.
        let stated = "<version>999.0.0-HEAD-android-SNAPSHOT</version>\n  <packaging>";
        let revision = PARENT.replace(stated, "<version>${revision}</version>\n  <packaging>");
        assert_ne!(revision, PARENT);
        let set = "<properties><revision>999.0.0-HEAD-android-SNAPSHOT</revision>";
        assert_eq!(truth(&revision.replace("<properties>", set), &named), known);
        assert_eq!(truth(&revision, &named), None);
    }

    #[test]
    fn parents_and_properties_in_a_circle_end() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pom = |name: &str, other: &str| {
            format!(
                "<project><parent><groupId>g</groupId><artifactId>{other}</artifactId>\
                 <version>1</version><relativePath>../{other}</relativePath></parent>\
                 <artifactId>{name}</artifactId><modules><module>../{other}</module></modules>\
                 <properties><{name}>${{{other}}}</{name}><big>{}</big></properties><dependencies>\
                 <dependency><groupId>g</groupId><artifactId>x</artifactId><version>${{a}}</version>\
                 </dependency><dependency><groupId>g</groupId><artifactId>y</artifactId>\
                 <version>${{big}}</version></dependency></dependencies></project>",
                "${b}".repeat(10_000)
            )
        };
        write(
            dir.path(),
            &[("a/pom.xml", &pom("a", "b")), ("b/pom.xml", &pom("b", "a"))],
        );
        let found = scan(dir.path());
        assert!(found.unread_inputs.is_empty());
        assert!(found.components.iter().all(|c| c.version.is_none()));
    }

    const LOG4J: &str = "<project><groupId>org.apache.logging.log4j</groupId>\
        <artifactId>p</artifactId><version>2.17.1</version>MORE</project>";
    const LOG4J_PARENT: &str = "<parent><groupId>org.apache.logging.log4j</groupId>\
        <artifactId>p</artifactId><version>2.17.1</version></parent>";

    #[test]
    fn a_build_inside_the_configuration_of_a_plugin_does_not_end_the_one_of_the_project() {
        let dir = tempfile::tempdir().expect("tempdir");
        let module = format!(
            "<project>{LOG4J_PARENT}<build><plugins><plugin><groupId>io.fabric8</groupId>\
             <artifactId>docker-maven-plugin</artifactId><version>0.43.0</version><configuration>\
             <images><image><build><from>x</from></build></image></images></configuration></plugin>\
             <plugin><groupId>org.springframework.boot</groupId>\
             <artifactId>spring-boot-maven-plugin</artifactId><version>2.14.0</version>\
             <dependencies><dependency><groupId>x</groupId><artifactId>of-plugin</artifactId>\
             <version>1</version></dependency></dependencies></plugin></plugins></build>\
             <artifactId>svc</artifactId><dependencies><dependency>\
             <groupId>${{project.groupId}}</groupId><artifactId>log4j-core</artifactId>\
             <version>${{project.version}}</version></dependency></dependencies></project>"
        );
        write(
            dir.path(),
            &[
                ("pom.xml", &LOG4J.replace("MORE", "")),
                ("svc/pom.xml", &module),
            ],
        );
        let document = scan(dir.path());
        let core = "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1";
        assert_eq!(
            versions(&document.components),
            [core, "pkg:maven/x/of-plugin@1"]
        );
        // The dependency of the plugin is not one of the project.
        let alone = parse_pom_file(
            &module,
            dir.path(),
            &dir.path().join("svc/pom.xml"),
            &PomFiles::default(),
        );
        assert_eq!(alone.root_dependencies, [core]);
        // The name of the product.
        let metadata = scan(&dir.path().join("svc")).metadata;
        assert_eq!(metadata.name.as_deref(), Some("svc"));
        assert_eq!(metadata.version, None);
    }

    #[test]
    fn modules_that_only_a_profile_lists_are_code_of_the_project() {
        let dir = tempfile::tempdir().expect("tempdir");
        let parent = LOG4J.replace(
            "MORE",
            "<modules><module>lib</module></modules><profiles><profile><id>all</id><modules>\
             <module>app</module></modules></profile></profiles>",
        );
        let lib = format!("<project>{LOG4J_PARENT}<artifactId>log4j-core</artifactId></project>");
        let app = format!(
            "<project>{LOG4J_PARENT}<artifactId>app</artifactId><dependencies><dependency>\
             <groupId>${{project.groupId}}</groupId><artifactId>log4j-core</artifactId>\
             <version>${{project.version}}</version></dependency></dependencies></project>"
        );
        let back = lib.replace("log4j-core", "lib").replace(
            "</project>",
            "<dependencies><dependency><groupId>org.apache.logging.log4j</groupId>\
             <artifactId>app</artifactId><version>${project.version}</version></dependency>\
             </dependencies></project>",
        );
        write(
            dir.path(),
            &[
                ("pom.xml", &parent),
                ("lib/pom.xml", &back),
                ("app/pom.xml", &app),
            ],
        );
        let found = scan(dir.path()).components;
        assert_eq!(
            versions(&found),
            [
                "org.apache.logging.log4j:app@2.17.1",
                // No module, so a published package.
                "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1",
            ]
        );
    }

    const USES_CORE: &str = "<dependencies><dependency><groupId>${project.groupId}</groupId>\
        <artifactId>log4j-core</artifactId><version>${project.version}</version></dependency>\
        </dependencies></project>";

    #[test]
    fn the_root_can_inherit_from_a_folder_below_it() {
        // As in Quarkus: the root has the modules, and its parent is one of them.
        let dir = tempfile::tempdir().expect("tempdir");
        let below = LOG4J_PARENT.replace(
            "</parent>",
            "<relativePath>parent/pom.xml</relativePath></parent>",
        );
        let of_root = LOG4J_PARENT.replace("<artifactId>p<", "<artifactId>root<");
        let modules = ["parent", "lib", "app", "bom"].map(|m| format!("<module>{m}</module>"));
        let root = format!(
            "<project>{below}<artifactId>root</artifactId><modules>{}</modules></project>",
            modules.concat()
        );
        let lib = format!("<project>{of_root}<artifactId>log4j-core</artifactId></project>");
        let app = format!("<project>{of_root}<artifactId>app</artifactId>{USES_CORE}");
        // As in Log4j and Keycloak: only the list of modules connects this one with the others.
        let bom = LOG4J.replace("<artifactId>p<", "<artifactId>bom<");
        let bom = bom.replace("MORE</project>", USES_CORE);
        write(
            dir.path(),
            &[
                ("parent/pom.xml", &LOG4J.replace("MORE", "")),
                ("pom.xml", &root),
                ("lib/pom.xml", &lib),
                ("app/pom.xml", &app),
                ("bom/pom.xml", &bom),
            ],
        );
        let own = ["org.apache.logging.log4j:log4j-core@2.17.1"];
        assert_eq!(versions(&scan(dir.path()).components), own);
        for project in ["app", "bom"] {
            let files = PomFiles::default();
            let path = dir.path().join(project).join("pom.xml");
            let text = fs::read_to_string(&path).expect("read");
            let found = parse_pom_file(&text, dir.path(), &path, &files).components;
            assert_eq!(versions(&found), own, "{project}");
        }
    }

    #[test]
    fn a_copy_of_a_library_that_is_no_part_of_the_project_does_not_hide_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let app = LOG4J.replace("<artifactId>p<", "<artifactId>app<");
        let copy = LOG4J.replace("<artifactId>p<", "<artifactId>log4j-core<");
        write(
            dir.path(),
            &[
                ("pom.xml", &app.replace("MORE</project>", USES_CORE)),
                ("src/test/resources/x/pom.xml", &copy.replace("MORE", "")),
            ],
        );
        let core = ["pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1"];
        assert_eq!(versions(&scan(dir.path()).components), core);
    }

    #[test]
    fn missing_modules_count_by_the_depth_of_the_folder_and_only_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = fs::canonicalize(dir.path()).expect("path");
        let folder = base.join("d/".repeat(100));
        fs::create_dir_all(&folder).expect("mkdir");
        let path = folder.join("pom.xml");
        let work = |modules: &str| {
            let text = LOG4J.replace("MORE", &format!("<modules>{modules}</modules>"));
            fs::write(&path, &text).expect("write");
            let files = PomFiles::default();
            files.model(&base, &path, &text);
            files.work.load(Ordering::Relaxed)
        };
        let once = work("<module>x</module>");
        assert!(once > 100 * FOLDER_WORK, "{once}");
        assert_eq!(work(&"<module>x</module>".repeat(1000)), once);
        assert!(work("<module>x</module><module>y</module>") >= 2 * once);

        // At the limit, the file is not read in full.
        let files = Arc::new(PomFiles::default());
        files.work.store(MAX_WORK - 10, Ordering::Relaxed);
        let context = crate::sbom::native::ScanContext {
            poms: Arc::clone(&files),
            ..Default::default()
        };
        let scanner = NativeSbomScanner::with_default_parsers();
        let (document, _) = scanner
            .scan_project(&base, &base, &HashSet::new(), &context)
            .expect("scan");
        assert_eq!(document.unread_inputs.len(), 1);
        assert!(document.unread_inputs[0].reason.contains("scan limit"));
    }

    #[test]
    fn only_the_properties_of_the_project_count() {
        // As in the POM of Log4j 2.14.1.
        let people = "<developers><developer><id>a</id><properties><picUrl>x</picUrl>\
            <v>1</v></properties></developer></developers>";
        let own = "<properties combine.children=\"append\"><v>5.3.3</v></properties>";
        let profile = "<profiles><profile><id>p</id><properties><v>2</v><w>3</w></properties>\
            </profile></profiles>";
        let version = |blocks: &str, version: &str| {
            Model::alone(&LOG4J.replace("MORE", blocks))
                .resolve(version)
                .ok()
        };
        let known = |version: &str| Some(version.to_string());
        let all = format!("{people}{profile}{own}");
        assert_eq!(version(&all, "${v}"), known("5.3.3"));
        assert_eq!(version(&all, "${picUrl}"), None);
        // One that only a profile sets is better than none.
        assert_eq!(version(&all, "${w}"), known("3"));
        for block in ["<properties><z>1</z></properties>", "<properties/>"] {
            for blocks in [format!("{profile}{block}"), format!("{block}{profile}")] {
                assert_eq!(version(&blocks, "${v}"), known("2"), "{blocks}");
            }
        }
        assert_eq!(version(&format!("{people}{profile}"), "${v}"), known("2"));
        assert_eq!(version(people, "${v}"), None);
    }

    #[test]
    fn elements_of_damaged_poms_are_found_without_a_panic() {
        for content in [
            "",
            "<",
            "<project",
            "<project>",
            "</project><project/>",
            "<project><version>1",
            "<project><version></project>",
            "<project><!-- <version>1</version>",
            "<project><![CDATA[<version>",
            "<project><a b='>\u{e9}",
        ] {
            assert_eq!(text_in_project(content, &["version"]), None, "{content}");
        }
        let odd = "<?xml version='1.0'?><project a='>'><x><version>2</version></x><y/>\
            <![CDATA[<version>3</version>]]><version >1</version ></project>";
        assert_eq!(text_in_project(odd, &["version"]).as_deref(), Some("1"));
        let deep = "<a>".repeat(200_000);
        assert!(in_project(&format!("<project>{deep}"), &["a", "a"]).is_empty());
    }
}
