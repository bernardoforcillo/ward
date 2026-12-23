//! Direct NuGet packages of `.csproj`, `.fsproj` and `.vbproj` files without `packages.lock.json`.
//!
//! A project file says what it asks for, not what is restored. Only a package with one exact
//! version is reported as such; everything else stays visible with the reason why it has none, and
//! the packages those bring with them are unknown. This is a reader for the declarations, not an
//! implementation of MSBuild: conditions are never evaluated, so it lists what any of them can add.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::inputs;
use super::util::{make_library_component, make_skipped_component};
use super::{ParsedLockfile, Roots};
use crate::models::{Completeness, Component};
use crate::sbom::cyclonedx::component_ref;

/// Largest project or props file that is read.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Most elements open at once, and versions one item may give; real files have far fewer.
const MAX_OPEN_ELEMENTS: usize = 256;
const MAX_ITEM_VERSIONS: usize = 32;
/// Most files one project may import, and how deep they may import each other.
const MAX_IMPORTS: usize = 64;
const MAX_IMPORT_DEPTH: usize = 16;
/// Most properties, imports, packages and versions read for one project.
const MAX_STATEMENTS: usize = 50_000;
/// How many statements an import counts for: it looks for files.
const IMPORT_STATEMENTS: usize = 20;
/// Most work for the projects of one scan, about one unit for each short statement a project has
/// or imports. Projects can share one long file, so a limit for each of them is not enough. The
/// largest repositories, with thousands of projects, take some ten million.
const MAX_SCAN_WORK: u64 = 300_000_000;
/// Most packages in the projects of one scan. A shared file gives each of its packages to all.
const MAX_SCAN_PACKAGES: u64 = 500_000;
/// Memory for the files that projects import, which are kept until the scan ends. An estimate.
const MAX_SHARED_BYTES: u64 = 256 * 1024 * 1024;
/// Longest package name, as in NuGet.
const MAX_ID_LEN: usize = 100;
/// Most property references resolved for one text, and its largest length.
const MAX_EXPANSIONS: usize = 64;
const MAX_EXPANDED_LEN: usize = 1024;

/// Whether `path` is the project file of a .NET language.
pub(crate) fn is_project_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| matches!(e, "csproj" | "fsproj" | "vbproj"))
}

/// Whether a lockfile next to the project states what is really restored.
pub(crate) fn has_lockfile(project: &Path) -> bool {
    // Symbolic links are not followed, so nothing reads a lockfile behind one.
    let lockfile = project.with_file_name("packages.lock.json");
    fs::symlink_metadata(lockfile).is_ok_and(|meta| meta.is_file())
}

/// A value, and whether it holds only under some condition. Many packages can share one.
type Declared = (Arc<str>, bool);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    Include,
    Update,
    Remove,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ItemKind {
    /// `PackageReference`, or `GlobalPackageReference`, which every project gets.
    Reference,
    /// `PackageVersion` of central package management.
    Version,
}

/// A statement of an MSBuild file that matters for its packages, in the order of the file.
enum Fact {
    Property {
        name: String,
        value: Declared,
    },
    Item {
        kind: ItemKind,
        operation: Operation,
        ids: String,
        versions: Vec<Declared>,
        overrides: Vec<Declared>,
        conditional: bool,
    },
    Import {
        path: String,
        conditional: bool,
        /// The condition asks whether the file is there.
        if_exists: bool,
    },
    /// The project names its SDK, which surrounds the whole file.
    Sdk,
    /// Import of the part of the build tools that reads the `Directory.*` files: `.props` or
    /// `.targets`.
    BuildTools {
        is_props: bool,
        conditional: bool,
    },
}

/// Value of the attribute `name` in the text of a tag after the element name.
pub(super) fn attribute<'a>(attributes: &'a str, name: &str) -> Option<&'a str> {
    let mut rest = attributes;
    loop {
        let (key, after) = rest.split_once('=')?;
        let after = after.trim_start();
        let quote = after.chars().next().filter(|c| matches!(c, '"' | '\''))?;
        let (value, next) = after[1..].split_once(quote)?;
        if key.trim().eq_ignore_ascii_case(name) {
            return Some(value.trim());
        }
        rest = next;
    }
}

/// An element that is still open.
struct Element<'a> {
    name: &'a str,
    attributes: &'a str,
    /// It, or something around it, has a condition.
    conditional: bool,
    text: String,
    has_children: bool,
    /// Versions given as child elements.
    versions: Vec<Declared>,
    overrides: Vec<Declared>,
}

fn too_many_statements() -> String {
    format!("has more than {MAX_STATEMENTS} properties, packages and versions")
}

/// Read the statements of an MSBuild file. Damaged XML gives those in front of the damage. The
/// reason says why reading stopped early, if it did.
fn read_facts(text: &str) -> (Vec<Fact>, Option<String>) {
    let mut facts = Vec::new();
    let mut open: Vec<Element> = Vec::new();
    // Depth of the outermost `Target`: its content runs in a build, after the restore.
    let mut target: Option<usize> = None;
    let mut rest = text;
    while let Some(start) = rest.find('<') {
        if let Some(element) = open.last_mut() {
            element.text.push_str(&rest[..start]);
        }
        rest = &rest[start..];
        let skipped = [("<!--", "-->"), ("<![CDATA[", "]]>"), ("<?", "?>")];
        if let Some((prefix, end)) = skipped.iter().find(|(p, _)| rest.starts_with(p)) {
            let Some(len) = rest[prefix.len()..].find(end) else {
                break;
            };
            rest = &rest[prefix.len() + len + end.len()..];
            continue;
        }
        let Some(end) = inputs::xml_tag_end(rest) else {
            break;
        };
        let tag = &rest[1..end];
        rest = &rest[end + 1..];
        if tag.starts_with('!') {
            continue;
        }
        let closes = tag.starts_with('/');
        if !closes {
            let body = tag.strip_suffix('/').unwrap_or(tag);
            let name = body.split(char::is_whitespace).next().unwrap_or("");
            let attributes = &body[name.len()..];
            let conditional = open.last().is_some_and(|e| e.conditional)
                || attribute(attributes, "Condition").is_some_and(|c| !c.is_empty())
                || name.eq_ignore_ascii_case("Otherwise");
            if let Some(parent) = open.last_mut() {
                parent.has_children = true;
            }
            if open.is_empty()
                && name.eq_ignore_ascii_case("Project")
                && attribute(attributes, "Sdk").is_some_and(|sdk| !sdk.is_empty())
            {
                facts.push(Fact::Sdk);
            }
            if name.eq_ignore_ascii_case("Target") && target.is_none() {
                target = Some(open.len());
            }
            if open.len() >= MAX_OPEN_ELEMENTS {
                return (facts, Some("nested too deeply".to_string()));
            }
            open.push(Element {
                name,
                attributes,
                conditional,
                text: String::new(),
                has_children: false,
                versions: Vec::new(),
                overrides: Vec::new(),
            });
        }
        if closes || tag.ends_with('/') {
            let Some(element) = open.pop() else {
                break;
            };
            match target {
                Some(depth) if depth == open.len() => target = None,
                Some(_) => {}
                None => close_element(element, &mut open, &mut facts),
            }
            if facts.len() > MAX_STATEMENTS {
                return (facts, Some(too_many_statements()));
            }
        }
    }
    (facts, None)
}

/// Whether the build tools file at `path` reads the `Directory.*.props` files (`true`) or
/// `Directory.Build.targets` (`false`).
fn reads_directory_files(path: &str) -> Option<bool> {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    match name.to_ascii_lowercase().as_str() {
        "sdk.props" | "microsoft.common.props" => Some(true),
        "sdk.targets"
        | "microsoft.common.targets"
        | "microsoft.csharp.targets"
        | "microsoft.fsharp.targets"
        | "microsoft.visualbasic.targets" => Some(false),
        _ => None,
    }
}

fn close_element(element: Element, open: &mut [Element], facts: &mut Vec<Fact>) {
    let is = |name: &str| element.name.eq_ignore_ascii_case(name);
    let get = |name: &str| attribute(element.attributes, name);
    if is("Import") {
        // An SDK is part of the build tools, as is what older projects import from their folder.
        let is_tool = |path: &str| {
            let path = path.to_ascii_lowercase();
            let folders = [
                "msbuildextensionspath",
                "msbuildtoolspath",
                "msbuildbinpath",
                "vstoolspath",
            ];
            let name = path.strip_prefix("$(").unwrap_or("");
            get("Sdk").is_some() || folders.iter().any(|folder| name.starts_with(folder))
        };
        if let Some(path) = get("Project") {
            let condition = get("Condition").unwrap_or("").to_ascii_lowercase();
            let if_exists = condition.starts_with("exists(");
            let only_exists = if_exists && condition.matches(['(', '=']).count() == 1;
            let outer = open.last().is_some_and(|e| e.conditional);
            let conditional = outer || !(condition.is_empty() || only_exists);
            if !is_tool(path) {
                facts.push(Fact::Import {
                    path: path.to_string(),
                    conditional,
                    if_exists: condition.contains("exists("),
                });
            } else if let Some(is_props) = reads_directory_files(path) {
                facts.push(Fact::BuildTools {
                    is_props,
                    conditional,
                });
            }
        }
        return;
    }
    let Some(parent) = open.last_mut() else {
        return;
    };
    let value = || (Arc::from(element.text.trim()), element.conditional);
    if parent.name.eq_ignore_ascii_case("PropertyGroup") {
        if !element.has_children {
            facts.push(Fact::Property {
                name: element.name.to_ascii_lowercase(),
                value: value(),
            });
        }
        return;
    }
    if is("Version") {
        parent.versions.push(value());
        return;
    }
    if is("VersionOverride") {
        parent.overrides.push(value());
        return;
    }
    let kind = if is("PackageReference") || is("GlobalPackageReference") {
        ItemKind::Reference
    } else if is("PackageVersion") {
        ItemKind::Version
    } else {
        return;
    };
    let operation = [
        ("Include", Operation::Include),
        ("Update", Operation::Update),
        ("Remove", Operation::Remove),
    ];
    let found = operation
        .iter()
        .find_map(|(name, operation)| Some((*operation, get(name)?)));
    let Some((operation, ids)) = found else {
        return;
    };
    let given = |name: &str| get(name).map(|version| (Arc::from(version), false));
    let versions = given("Version").into_iter().chain(element.versions);
    let overrides = given("VersionOverride")
        .into_iter()
        .chain(element.overrides);
    let listed = |declared: Vec<Declared>| match declared.len() > MAX_ITEM_VERSIONS {
        true => vec![("too many versions".into(), false)],
        false => declared,
    };
    let (versions, overrides) = (listed(versions.collect()), listed(overrides.collect()));
    facts.push(Fact::Item {
        kind,
        operation,
        ids: ids.to_string(),
        versions,
        overrides,
        conditional: element.conditional,
    });
}

/// The nearest file called `name` in `dir` or above it, as MSBuild looks for it.
fn find_above(dir: &Path, name: &str) -> Option<PathBuf> {
    dir.ancestors().map(|d| d.join(name)).find(|p| p.is_file())
}

/// The version NuGet writes for `raw`, when it is exact: `[1.0]` and `1.0` are both `1.0.0`.
/// `None` for ranges, floating versions and anything that is no version.
pub(super) fn exact_version(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let version = match raw.strip_prefix('[') {
        Some(inner) => inner.strip_suffix(']')?.trim(),
        None => raw,
    };
    let version = version.split('+').next()?;
    let (numbers, label) = match version.split_once('-') {
        Some((numbers, label)) => (numbers, Some(label)),
        None => (version, None),
    };
    let mut parts = Vec::new();
    for part in numbers.split('.') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let part = part.trim_start_matches('0');
        parts.push(if part.is_empty() { "0" } else { part });
    }
    if parts.len() > 4 {
        return None;
    }
    if parts.len() == 4 && parts[3] == "0" {
        parts.pop();
    }
    while parts.len() < 3 {
        parts.push("0");
    }
    let numbers = parts.join(".");
    let Some(label) = label else {
        return Some(numbers);
    };
    let valid = !label.is_empty()
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    valid.then(|| format!("{numbers}-{label}"))
}

pub(super) fn is_package_id(id: &str) -> bool {
    (1..=MAX_ID_LEN).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// The declarations that can be in force: the last one without a condition, and those after it.
fn in_force<T>(declared: &[T], is_conditional: impl Fn(&T) -> bool) -> &[T] {
    let last = declared.iter().rposition(|d| !is_conditional(d));
    &declared[last.unwrap_or(0)..]
}

/// `text` for a message: short, on one line.
fn quoted(text: &str) -> String {
    let short: String = text
        .chars()
        .take(80)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    format!("`{short}`")
}

/// A property where the reading has come to.
struct Property {
    /// `None` when a condition or something it refers to leaves it open.
    value: Option<Arc<str>>,
    /// Place of the last definition without a condition in the order of evaluation.
    place: usize,
}

/// A package the project refers to, whichever and however many statements do.
struct Reference {
    id: String,
    versions: Vec<Declared>,
    overrides: Vec<Declared>,
}

/// Everything known about one project after its files were read in the order of MSBuild.
#[derive(Default)]
struct Evaluation {
    properties: HashMap<String, Property>,
    /// By lower-case package name, as are the versions of central package management.
    references: BTreeMap<String, Reference>,
    central: HashMap<String, Vec<Declared>>,
    /// Definitions seen so far.
    place: usize,
    /// Where an imported file was not read. It may have changed every property defined before.
    gap: Option<usize>,
    /// Statements seen so far, and whether they were more than [`MAX_STATEMENTS`].
    statements: usize,
    is_full: bool,
    /// Work on long texts, in addition to the statements.
    text_work: usize,
}

impl Evaluation {
    /// Replace `$(Name)` in `raw` by what the properties hold now. `None` when a value is not
    /// certain. `dirs` are those of the current file and of the project, where both are known.
    fn expand(&self, raw: &str, dirs: Option<(&Path, &Path)>) -> Option<String> {
        if raw.len() > MAX_EXPANDED_LEN || raw.contains("@(") || raw.contains("%(") {
            return None;
        }
        let mut out = String::new();
        let mut rest = raw;
        let mut budget = MAX_EXPANSIONS;
        while let Some(at) = rest.find("$(") {
            out.push_str(&rest[..at]);
            let (name, after) = rest[at + 2..].split_once(')')?;
            budget = budget.checked_sub(1)?;
            let name = name.trim().to_ascii_lowercase();
            match (name.as_str(), dirs) {
                ("msbuildthisfiledirectory", Some((dir, _))) | ("projectdir", Some((_, dir))) => {
                    out.push_str(&format!("{}/", dir.display()));
                }
                ("msbuildprojectdirectory", Some((_, dir))) => {
                    out.push_str(&dir.display().to_string());
                }
                _ => out.push_str(self.certain_value(&name)?),
            }
            if out.len() > MAX_EXPANDED_LEN {
                return None;
            }
            rest = after;
        }
        out.push_str(rest);
        Some(out)
    }

    /// Value of a property, when no condition and no unread file leaves it open.
    fn certain_value(&self, name: &str) -> Option<&str> {
        let property = self.properties.get(name)?;
        let is_open = self.gap.is_some_and(|gap| property.place < gap);
        property.value.as_deref().filter(|_| !is_open)
    }

    /// Set a property. As in MSBuild `value` holds what the properties in it are at this point:
    /// changing those later does not change it.
    fn define(&mut self, name: &str, value: Option<String>, conditional: bool) {
        self.place += 1;
        let value = value.map(Arc::from);
        let place = self.place;
        match self.properties.get_mut(name) {
            Some(known) if conditional => {
                if known.value != value {
                    known.value = None;
                }
            }
            _ => {
                let value = value.filter(|_| !conditional);
                let property = Property { value, place };
                self.properties.insert(name.to_string(), property);
            }
        }
    }

    /// Count the work of reading `text`, or of rejecting it when it is too long.
    fn read_text(&mut self, text: &str) {
        self.text_work += text.len().min(MAX_EXPANDED_LEN) / 32;
    }

    /// Whether `count` more statements may be read.
    fn has_room(&mut self, count: usize) -> bool {
        self.statements += count;
        self.is_full |= self.statements > MAX_STATEMENTS;
        !self.is_full
    }

    /// Remember that a file imported here was not read.
    fn miss_import(&mut self) {
        self.place += 1;
        self.gap = Some(self.place);
    }

    fn apply_item(
        &mut self,
        (kind, operation): (ItemKind, Operation),
        id: &str,
        versions: &[Declared],
        overrides: &[Declared],
        conditional: bool,
    ) {
        let key = id.to_ascii_lowercase();
        if operation == Operation::Remove {
            if !conditional && kind == ItemKind::Version {
                self.central.remove(&key);
            } else if !conditional {
                self.references.remove(&key);
            }
            return;
        }
        let only_if = |declared: &[Declared], conditional: bool| -> Vec<Declared> {
            let declared = declared.iter();
            declared
                .map(|(version, inner)| (version.clone(), *inner || conditional))
                .collect()
        };
        if kind == ItemKind::Version {
            let known = self.central.entry(key).or_default();
            known.extend(only_if(versions, conditional));
            return;
        }
        // The F# SDK includes this one without saying so in the project.
        let is_included =
            operation == Operation::Include || key == "fsharp.core" && !versions.is_empty();
        if let Some(known) = self.references.get_mut(&key) {
            // A second reference stands beside the first, an update may replace its version.
            let conditional = conditional || operation == Operation::Include;
            known.versions.extend(only_if(versions, conditional));
            known.overrides.extend(only_if(overrides, conditional));
        } else if is_included {
            // That the whole reference is conditional does not make its version uncertain.
            let reference = Reference {
                id: id.to_string(),
                versions: versions.to_vec(),
                overrides: overrides.to_vec(),
            };
            self.references.insert(key, reference);
        }
    }

    fn components(&mut self, has_central_file: bool) -> Vec<Component> {
        let central_is_off = self
            .expand("$(ManagePackageVersionsCentrally)", None)
            .is_some_and(|value| value.eq_ignore_ascii_case("false"));
        let mut out = Vec::new();
        for reference in self.references.values() {
            let expanded = self.expand(&reference.id, None);
            let reason = match expanded {
                Some(_) => "not a valid package name",
                None => "package name depends on a property Ward cannot resolve",
            };
            let Some(id) = expanded.filter(|id| is_package_id(id)) else {
                let name = quoted(&reference.id);
                out.push(make_skipped_component("nuget", &name, None, reason));
                continue;
            };
            let central = self.central.get(&id.to_ascii_lowercase());
            let central = central.filter(|_| !central_is_off).map(Vec::as_slice);
            let declared = [&reference.overrides, &reference.versions]
                .into_iter()
                .map(Vec::as_slice)
                .chain(central)
                .find(|versions| !versions.is_empty())
                .unwrap_or(&[]);
            if declared.is_empty() {
                let reason = match (has_central_file, self.gap) {
                    (_, Some(_)) => "no version found, and an imported MSBuild file was not read",
                    (true, None) => "no version in the project file or Directory.Packages.props",
                    (false, None) => "no version in the project file",
                };
                out.push(make_skipped_component("nuget", &id, None, reason));
            }
            for (raw, _) in in_force(declared, |(_, conditional)| *conditional) {
                // Names from properties can lead many references to one long list.
                if out.len() >= MAX_STATEMENTS {
                    self.is_full = true;
                    return out;
                }
                let version = self.expand(raw, None);
                let comp = match version.as_deref().map(exact_version) {
                    Some(Some(version)) => {
                        let purl = format!("pkg:nuget/{id}@{version}");
                        make_library_component(&id, &version, &purl)
                    }
                    found => {
                        let is_long = raw.len() > MAX_EXPANDED_LEN;
                        let raw = quoted(raw);
                        let reason = match found {
                            Some(_) => format!("version not pinned ({raw})"),
                            None if is_long => format!("version is too long ({raw})"),
                            None => {
                                format!("version depends on a property Ward cannot resolve ({raw})")
                            }
                        };
                        make_skipped_component("nuget", &id, None, &reason)
                    }
                };
                out.push(comp);
            }
        }
        out
    }
}

/// What a project file and the files it imports say.
pub(crate) struct Project {
    pub(crate) parsed: ParsedLockfile,
    /// Why the project file itself is damaged, if it is.
    pub(crate) problem: Option<String>,
    /// Whether an imported file was not read. It could name more direct packages.
    pub(crate) has_unread_import: bool,
}

/// Statements of a file that projects import, and why some are missing, if they are.
type SharedFile = (Vec<Fact>, Option<String>);

/// What the projects of one scan have in common, also when several threads read them.
#[derive(Default)]
pub(crate) struct ProjectFiles {
    /// Every file that a project imports is read once.
    shared: Mutex<HashMap<PathBuf, Arc<SharedFile>>>,
    /// By canonical path of the projects read: whether one that names packages also has an import
    /// that was not read.
    direct_only: Mutex<HashMap<PathBuf, Option<bool>>>,
    /// What the projects took so far of [`MAX_SCAN_WORK`] and [`MAX_SCAN_PACKAGES`].
    work: AtomicU64,
    packages: AtomicU64,
    /// What `shared` takes of [`MAX_SHARED_BYTES`].
    shared_bytes: AtomicU64,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl ProjectFiles {
    fn is_used_up(&self) -> bool {
        self.work.load(Ordering::Relaxed) >= MAX_SCAN_WORK
            || self.packages.load(Ordering::Relaxed) >= MAX_SCAN_PACKAGES
    }

    fn read_shared(&self, path: &Path) -> Arc<SharedFile> {
        if let Some(file) = lock(&self.shared).get(path) {
            return Arc::clone(file);
        }
        let file = read_file(path);
        let mut shared = lock(&self.shared);
        let entry = shared.entry(path.to_path_buf());
        let kept = entry.or_insert_with(|| {
            let text = fs::metadata(path).map_or(0, |meta| meta.len());
            let size = text + (file.0.len() * size_of::<Fact>()) as u64;
            let before = self.shared_bytes.fetch_add(size, Ordering::Relaxed);
            if before + size <= MAX_SHARED_BYTES {
                return Arc::new(file);
            }
            self.shared_bytes.fetch_sub(size, Ordering::Relaxed);
            let limit = MAX_SHARED_BYTES / (1024 * 1024);
            let reason = format!("the imported MSBuild files need more than {limit} MiB of memory");
            Arc::new((Vec::new(), Some(reason)))
        });
        Arc::clone(kept)
    }

    /// Whether the project at `path` names packages of its own or through an import, and then
    /// whether something it imports was not read. A project that the scan read is not read again.
    pub(crate) fn direct_only(self: &Arc<Self>, base: &Path, path: &Path) -> Option<bool> {
        let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let known = lock(&self.direct_only).get(&canonical).copied();
        known.unwrap_or_else(|| ProjectReader::new(self).read(base, path).direct_only())
    }
}

/// Reads the project files of one target.
#[derive(Default)]
pub(crate) struct ProjectReader {
    files: Arc<ProjectFiles>,
    /// Shared files that could not be read completely and were already reported, and the reasons
    /// for the others until they are taken.
    reported: HashSet<PathBuf>,
    problems: Vec<(PathBuf, String)>,
}

/// Where the files of one project may lie, and which were read.
struct Visit<'a> {
    allowed: &'a [PathBuf],
    project_dir: &'a Path,
    seen: HashSet<PathBuf>,
    has_sdk: bool,
    /// `Directory.*` files to read where the project imports the build tools.
    props: Vec<PathBuf>,
    targets: Vec<PathBuf>,
}

fn read_file(path: &Path) -> (Vec<Fact>, Option<String>) {
    match fs::metadata(path) {
        Ok(meta) if meta.len() > MAX_FILE_BYTES => {
            return (Vec::new(), Some("larger than 4 MiB".to_string()));
        }
        Err(e) => return (Vec::new(), Some(e.to_string())),
        Ok(_) => {}
    }
    match inputs::read_input(path) {
        Ok(input) => {
            let (facts, stopped) = read_facts(&input.text);
            (facts, input.problem.or(stopped))
        }
        Err(reason) => (Vec::new(), Some(reason)),
    }
}

impl Project {
    fn direct_only(&self) -> Option<bool> {
        let names_any = !self.parsed.components.is_empty() || self.problem.is_some();
        (names_any || self.has_unread_import).then_some(self.has_unread_import)
    }
}

impl ProjectReader {
    /// Reader for one of the targets that share `files`.
    pub(crate) fn new(files: &Arc<ProjectFiles>) -> Self {
        Self {
            files: Arc::clone(files),
            ..Self::default()
        }
    }

    /// Shared files found damaged since the last call.
    pub(crate) fn take_problems(&mut self) -> Vec<(PathBuf, String)> {
        std::mem::take(&mut self.problems)
    }

    /// Direct packages of the project at `path`. Files it imports are read only below `root` or next to the `Directory.*` files that apply to it.
    pub(crate) fn read(&mut self, root: &Path, path: &Path) -> Project {
        if self.files.is_used_up() {
            return Project {
                parsed: ParsedLockfile::default(),
                problem: Some("scan limit reached: work on .NET project files".to_string()),
                has_unread_import: false,
            };
        }
        let (facts, problem) = read_file(path);
        let path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let dir = path.parent().unwrap_or(&path);
        let shared = |name: &str| find_above(dir, name);
        let before = [
            shared("Directory.Build.props"),
            shared("Directory.Packages.props"),
        ];
        let has_central_file = before[1].is_some();
        let after = shared("Directory.Build.targets");

        let mut allowed: Vec<PathBuf> = before
            .iter()
            .chain([&after])
            .flatten()
            .filter_map(|p| p.parent().map(Path::to_path_buf))
            .collect();
        allowed.push(dir.to_path_buf());
        allowed.extend(fs::canonicalize(root).ok().filter(|root| root.is_dir()));
        let before: Vec<PathBuf> = before.into_iter().flatten().collect();
        // The SDK reads the `Directory.*.props` files before the project. Without one, the project
        // may set properties before it imports the build tools that read them.
        let has_sdk = facts.iter().any(|fact| matches!(fact, Fact::Sdk));
        let evaluate = |reader: &mut Self, props_first: bool| {
            let mut evaluation = Evaluation::default();
            let mut visit = Visit {
                allowed: &allowed,
                project_dir: dir,
                seen: HashSet::from([path.clone()]),
                has_sdk,
                props: before.clone(),
                targets: after.iter().cloned().collect(),
            };
            if props_first {
                for file in std::mem::take(&mut visit.props) {
                    reader.apply_file(&file, false, 0, &mut visit, &mut evaluation);
                }
            }
            reader.apply(&facts, dir, false, 0, &mut visit, &mut evaluation);
            for file in std::mem::take(&mut visit.targets) {
                reader.apply_file(&file, false, 0, &mut visit, &mut evaluation);
            }
            let work = evaluation.statements + evaluation.text_work + 1;
            reader.files.work.fetch_add(work as u64, Ordering::Relaxed);
            (evaluation, visit.props.is_empty())
        };
        let (mut evaluation, was_read) = evaluate(self, has_sdk);
        if !was_read {
            (evaluation, _) = evaluate(self, true);
        }

        let components = evaluation.components(has_central_file);
        let packages = components.len() as u64;
        self.files.packages.fetch_add(packages, Ordering::Relaxed);
        let problem = problem.or_else(|| evaluation.is_full.then(too_many_statements));
        // An SDK adds packages of its own, so these are never known to be all.
        let mut roots = Roots::default();
        roots.add(None);
        for comp in &components {
            roots.add(Some(&component_ref(comp)));
        }
        let parsed = ParsedLockfile::new(
            components,
            Completeness::Unknown,
            Default::default(),
            Some(roots),
        );
        let project = Project {
            parsed,
            problem,
            has_unread_import: evaluation.gap.is_some(),
        };
        lock(&self.files.direct_only).insert(path, project.direct_only());
        project
    }

    fn apply_file(
        &mut self,
        path: &Path,
        conditional: bool,
        depth: usize,
        visit: &mut Visit,
        evaluation: &mut Evaluation,
    ) {
        if !visit.seen.insert(path.to_path_buf()) {
            return;
        }
        let file = self.files.read_shared(path);
        let (facts, problem) = &*file;
        if let Some(reason) = problem
            && self.reported.insert(path.to_path_buf())
        {
            self.problems.push((path.to_path_buf(), reason.clone()));
        }
        let dir = path.parent().unwrap_or(path);
        self.apply(facts, dir, conditional, depth, visit, evaluation);
    }

    fn apply(
        &mut self,
        facts: &[Fact],
        dir: &Path,
        outer: bool,
        depth: usize,
        visit: &mut Visit,
        evaluation: &mut Evaluation,
    ) {
        for fact in facts {
            let statements = match fact {
                Fact::Item { ids, .. } => ids.len() / MAX_EXPANDED_LEN,
                Fact::Import { .. } => IMPORT_STATEMENTS,
                _ => 1,
            };
            if !evaluation.has_room(statements) {
                return;
            }
            let dirs = Some((dir, visit.project_dir));
            match fact {
                Fact::Property { name, value } => {
                    evaluation.read_text(&value.0);
                    let text = evaluation.expand(&value.0, dirs);
                    evaluation.define(name, text, value.1 || outer);
                }
                Fact::Sdk => {}
                Fact::BuildTools {
                    is_props,
                    conditional,
                } => {
                    // Those of a named SDK surround the project and are read only once.
                    if visit.has_sdk {
                        continue;
                    }
                    let files = match is_props {
                        true => std::mem::take(&mut visit.props),
                        false => std::mem::take(&mut visit.targets),
                    };
                    for file in files {
                        let conditional = *conditional || outer;
                        self.apply_file(&file, conditional, depth, visit, evaluation);
                    }
                }
                Fact::Item {
                    kind,
                    operation,
                    ids,
                    versions,
                    overrides,
                    conditional,
                } => {
                    let count = (versions.len() + overrides.len()).max(1);
                    for id in ids.split(';').map(str::trim).filter(|id| !id.is_empty()) {
                        if !evaluation.has_room(count) {
                            return;
                        }
                        let what = (*kind, *operation);
                        let conditional = *conditional || outer;
                        evaluation.apply_item(what, id, versions, overrides, conditional);
                    }
                }
                Fact::Import {
                    path,
                    conditional,
                    if_exists,
                } => {
                    let target = match path.contains("GetPathOfFileAbove") {
                        // `$([MSBuild]::GetPathOfFileAbove('Directory.Build.props', '...../'))`
                        true => match (path.split('\'').nth(1), dir.parent()) {
                            (Some(name), Some(above)) if !name.contains(['/', '\\', '$']) => {
                                match find_above(above, name) {
                                    Some(found) => Some(found),
                                    // Nothing above: nothing to import.
                                    None => continue,
                                }
                            }
                            _ => None,
                        },
                        false => evaluation
                            .expand(path, dirs)
                            .map(|raw| dir.join(raw.replace('\\', "/"))),
                    };
                    let is_missing = |path: &PathBuf| !path.exists();
                    if *if_exists && target.as_ref().is_some_and(is_missing) {
                        continue;
                    }
                    let target = target
                        .and_then(|path| fs::canonicalize(path).ok())
                        .filter(|path| path.is_file())
                        .filter(|path| visit.allowed.iter().any(|dir| path.starts_with(dir)))
                        .filter(|_| depth < MAX_IMPORT_DEPTH && visit.seen.len() < MAX_IMPORTS);
                    match target {
                        Some(path) => {
                            let conditional = *conditional || outer;
                            self.apply_file(&path, conditional, depth + 1, visit, evaluation);
                        }
                        None => evaluation.miss_import(),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sbom::native::NativeSbomScanner;

    #[test]
    fn imported_files_are_kept_within_a_limit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = |name: &str| dir.path().join(name);
        let many = format!(
            "<Project><PropertyGroup>{}</PropertyGroup></Project>",
            "<p/>".repeat(60_000)
        );
        fs::write(path("many.props"), many).expect("write");
        fs::write(
            path("a.props"),
            "<Project><PropertyGroup><X>1</X></PropertyGroup></Project>",
        )
        .expect("write");
        let files = ProjectFiles::default();
        let (facts, problem) = &*files.read_shared(&path("many.props"));
        assert_eq!(facts.len(), MAX_STATEMENTS + 1);
        assert!(problem.as_deref().is_some_and(|p| p.contains("50000")));
        assert!(files.shared_bytes.load(Ordering::Relaxed) > 60_000 * 4);

        files
            .shared_bytes
            .store(MAX_SHARED_BYTES, Ordering::Relaxed);
        let (facts, problem) = &*files.read_shared(&path("a.props"));
        assert!(facts.is_empty());
        assert!(problem.as_deref().is_some_and(|p| p.contains("256 MiB")));
    }

    /// `name@version`, or `name: reason`, of the packages found below a tree of `files`.
    fn scan(files: &[(&str, &str)]) -> (Vec<String>, Vec<String>) {
        let dir = tempfile::tempdir().expect("tempdir");
        for (path, content) in files {
            let path = dir.path().join(path);
            fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            fs::write(path, content).expect("write");
        }
        let scanner = NativeSbomScanner::with_default_parsers();
        let document = scanner.scan_path(dir.path()).expect("scan");
        let mut found: Vec<String> = document
            .components
            .iter()
            .map(|c| match (&c.purl, &c.skipped_reason) {
                (Some(purl), _) => purl.replace("pkg:nuget/", ""),
                (None, reason) => format!("{}: {}", c.name, reason.clone().unwrap_or_default()),
            })
            .collect();
        found.sort();
        let unread = document.unread_inputs.iter().map(|u| u.path.clone());
        (found, unread.collect())
    }

    fn project(items: &str) -> String {
        format!("<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup>{items}</ItemGroup></Project>")
    }

    #[test]
    fn only_exact_versions_are_versions() {
        for (raw, version) in [
            ("1.2.3", Some("1.2.3")),
            (" [9.0] ", Some("9.0.0")),
            ("1.02.3.0", Some("1.2.3")),
            ("1.2.3.4", Some("1.2.3.4")),
            ("4.0.0-rc.1+build.5", Some("4.0.0-rc.1")),
            ("1.*", None),
            ("1.0.0-*", None),
            ("*", None),
            ("[1.0,2.0)", None),
            ("(1.0,)", None),
            ("[1.0", None),
            ("1.0.0-", None),
            ("1.2.3.4.5", None),
            ("1..2", None),
            ("", None),
        ] {
            assert_eq!(exact_version(raw).as_deref(), version, "{raw}");
        }
    }

    #[test]
    fn versions_come_from_the_project_or_the_central_file() {
        let (found, unread) = scan(&[
            (
                "Directory.Packages.props",
                r#"<Project>
  <PropertyGroup><Known>[4.0.1]</Known><Open Condition="'$(X)' == ''">1.0</Open></PropertyGroup>
  <Import Project="$(MsBuildThisFileDirectory)eng\More.props" />
  <ItemGroup>
    <PackageVersion Include="Central" Version="2.0.0" />
    <PackageVersion Include="FromProperty" Version="$(Known)" />
    <PackageVersion Include="FromOpenProperty" Version="$(Open)" />
    <PackageVersion Include="FromNowhere" Version="$(Missing)" />
    <PackageVersion Include="PerTarget" Version="8.0.0" Condition="a" />
    <PackageVersion Include="PerTarget" Version="9.0.0" Condition="b" />
    <PackageVersion Include="Unused" Version="1.0.0" />
    <GlobalPackageReference Include="Everywhere" Version="7.0.0" />
  </ItemGroup>
</Project>"#,
            ),
            (
                "eng/More.props",
                "<Project><ItemGroup><PackageVersion Include=\"Imported\" Version=\"3.0\"/></ItemGroup></Project>",
            ),
            (
                "src/a/A.csproj",
                &project(
                    r#"<PackageReference Include="central" /> <!-- <PackageReference Include="No"/> -->
    <PackageReference Include="FromProperty;Imported" />
    <PackageReference Include="FromOpenProperty" />
    <PackageReference Include="FromNowhere" />
    <PackageReference Include="PerTarget" />
    <PackageReference Include="Own"><Version>1.5.0</Version></PackageReference>
    <PackageReference Include="Central.Not" VersionOverride="6.0.0" />
    <PackageReference Include="Range" Version="[1.0,2.0)" />
    <PackageReference Include="Floating" Version="1.*" />
    <PackageReference Include="Bare" />
    <PackageReference Include="$(Which)" Version="1.0.0" />
    <PackageReference Include="Gone" Version="1.0.0" /><PackageReference Remove="Gone" />"#,
                ),
            ),
        ]);
        assert_eq!(unread, [""; 0]);
        assert_eq!(
            found,
            [
                "Bare: no version in the project file or Directory.Packages.props",
                "Central.Not@6.0.0",
                "Everywhere@7.0.0",
                "Floating: version not pinned (`1.*`)",
                "FromNowhere: version depends on a property Ward cannot resolve (`$(Missing)`)",
                "FromOpenProperty: version depends on a property Ward cannot resolve (`$(Open)`)",
                "FromProperty@4.0.1",
                "Imported@3.0.0",
                "Own@1.5.0",
                "PerTarget@8.0.0",
                "PerTarget@9.0.0",
                "Range: version not pinned (`[1.0,2.0)`)",
                "`$(Which)`: package name depends on a property Ward cannot resolve",
                "central@2.0.0",
            ]
        );
    }

    #[test]
    fn a_property_may_have_been_changed_by_a_file_that_was_not_read() {
        let versions = |import: &str| {
            let project = format!(
                r#"<Project><PropertyGroup><V>1.0.0</V></PropertyGroup>{import}
<ItemGroup><PackageReference Include="A" Version="$(V)"/></ItemGroup>
<Target Name="t"><PropertyGroup><V>2.0.0</V></PropertyGroup></Target></Project>"#
            );
            scan(&[("p/A.fsproj", &project)]).0
        };
        assert_eq!(versions(""), ["A@1.0.0"]);
        assert_eq!(
            versions("<Import Project=\"$(MSBuildToolsPath)\\Microsoft.CSharp.targets\"/>"),
            ["A@1.0.0"]
        );
        assert_eq!(
            versions("<Import Project=\"gone.props\" Condition=\"Exists('gone.props')\"/>"),
            ["A@1.0.0"]
        );
        for import in [
            "<Import Project=\"gone.props\"/>",
            "<Import Project=\"$(MSBuildThisFileDirectory)gone.props\"/>",
            "<Import Project=\"$(Somewhere)/x.props\"/>",
            "<Import Project=\"/etc/passwd\"/>",
            "<PropertyGroup><V Condition=\"x\">2.0.0</V></PropertyGroup>",
            "<PropertyGroup><V>$(V)$(Unknown)</V></PropertyGroup>",
        ] {
            assert!(versions(import)[0].contains("cannot resolve"), "{import}");
        }
    }

    #[test]
    fn a_property_holds_what_others_were_when_it_was_set() {
        let versions = |properties: &str| {
            let project = format!(
                r#"<Project Sdk="x"><PropertyGroup>{properties}</PropertyGroup>
<ItemGroup><PackageReference Include="A" Version="$(V)"/></ItemGroup></Project>"#
            );
            scan(&[("p/A.csproj", &project)]).0
        };
        let resolved = "<Base>1.0.0</Base><V>$(Base)</V><Base>2.0.0</Base>";
        assert_eq!(versions(resolved), ["A@1.0.0"]);
        assert_eq!(versions("<V>1.0.0</V><V>$(V)</V>"), ["A@1.0.0"]);
        for open in [
            // Not set yet, so MSBuild finds nothing there.
            "<V>$(Base)</V><Base>2.0.0</Base>",
            "<Base>1.0.0</Base><Base Condition='x'>2.0.0</Base><V>$(Base)</V><Base>1.0.0</Base>",
        ] {
            assert!(versions(open)[0].contains("cannot resolve"), "{open}");
        }

        let (found, _) = scan(&[
            (
                "Directory.Packages.props",
                r#"<Project><PropertyGroup><Lib>1.0.0</Lib><V>$(Lib)</V></PropertyGroup>
<ItemGroup><PackageVersion Include="A" Version="$(V)"/><PackageVersion Include="B" Version="$(Lib)"/></ItemGroup></Project>"#,
            ),
            (
                "p/A.csproj",
                r#"<Project Sdk="x"><PropertyGroup><Lib>3.0.0</Lib></PropertyGroup>
<ItemGroup><PackageReference Include="A;B"/></ItemGroup></Project>"#,
            ),
        ]);
        assert_eq!(found, ["A@1.0.0", "B@3.0.0"]);
    }

    #[test]
    fn directory_files_are_read_where_the_build_tools_are_imported() {
        let set = |version: &str| {
            format!("<Project><PropertyGroup><V>{version}</V></PropertyGroup></Project>")
        };
        let versions = |project: &str| {
            let (props, targets) = (set("$(Mine)"), set("$(V).5"));
            let project = project
                .replace("SET", "<PropertyGroup><Mine>1.0</Mine></PropertyGroup>")
                .replace("PROPS", "<Import Project='Sdk.props' Sdk='x'/>")
                .replace(
                    "TARGETS",
                    "<Import Project='$(MSBuildToolsPath)\\Microsoft.CSharp.targets'/>",
                )
                .replace(
                    "USE",
                    "<ItemGroup><PackageReference Include='A' Version='$(V)'/></ItemGroup>",
                );
            scan(&[
                ("Directory.Build.props", &props),
                ("Directory.Build.targets", &targets),
                ("p/A.csproj", &project),
            ])
            .0
        };
        assert_eq!(
            versions("<Project>SET PROPS USE TARGETS</Project>"),
            ["A@1.0.5"]
        );
        let late = "<PropertyGroup><V>7.0.0</V></PropertyGroup>";
        let last = format!("<Project>SET PROPS USE TARGETS{late}</Project>");
        assert_eq!(versions(&last), ["A@7.0.0"]);
        // The SDK reads them before the project sets anything.
        for project in [
            "<Project Sdk='x'>SET PROPS USE</Project>",
            "<Project>PROPS SET USE</Project>",
            "<Project>SET USE</Project>",
        ] {
            assert!(versions(project)[0].contains("cannot resolve"), "{project}");
        }
    }

    #[test]
    fn a_lockfile_replaces_the_project_file() {
        let lock = r#"{"version": 1, "dependencies": {"net8.0": {
            "A": {"type": "Direct", "resolved": "1.5.0"}, "B": {"type": "Transitive", "resolved": "1.0.0"}}}}"#;
        let app = project("<PackageReference Include=\"A\" Version=\"1.0.0\"/>");
        let files = [("p/A.csproj", app.as_str()), ("p/packages.lock.json", lock)];
        assert_eq!(scan(&files).0, ["A@1.5.0", "B@1.0.0"]);
        assert_eq!(scan(&files[..1]).0, ["A@1.0.0"]);
    }

    #[test]
    fn damaged_files_are_reported_and_shared_ones_once() {
        let app = project("<PackageReference Include=\"A\" Version=\"1.0.0\"/>");
        let (_, unread) = scan(&[
            ("Directory.Build.props", "<Project><PropertyGroup>"),
            ("a/A.csproj", &app),
            ("b/B.csproj", &app),
            ("c/C.vbproj", "<Project"),
        ]);
        assert_eq!(unread, ["Directory.Build.props", "c/C.vbproj"]);

        // A shared file above the scanned directory is not one in it.
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("src/a")).expect("mkdir");
        fs::write(dir.path().join("Directory.Build.props"), "<Project>").expect("write");
        fs::write(dir.path().join("src/a/A.csproj"), &app).expect("write");
        let scanner = NativeSbomScanner::with_default_parsers();
        for (target, path) in [
            ("src", "../Directory.Build.props"),
            ("src/a/A.csproj", "../../Directory.Build.props"),
        ] {
            let document = scanner.scan_path(&dir.path().join(target)).expect("scan");
            assert_eq!(document.unread_inputs.len(), 1);
            assert_eq!(document.unread_inputs[0].path, path);
        }

        let deep = format!("<Project>{}", "<a>".repeat(100_000));
        assert!(read_facts(&deep).1.is_some());
    }

    #[test]
    fn a_project_file_cut_anywhere_is_read_without_a_panic() {
        let text = "\u{feff}<Project a='é'><!-- é --><PropertyGroup><V x=\"$(é\">$(V</V></PropertyGroup>\
            <Import Project=\"$([MSBuild]::GetPathOfFileAbove('é'))\"/><ItemGroup>\
            <PackageReference Include=\"é;$(\" Version=\"$(V)$(\"/></ItemGroup></Project>";
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("a.csproj");
        for (end, _) in text.char_indices() {
            fs::write(&path, &text[..end]).expect("write");
            let project = ProjectReader::default().read(dir.path(), &path);
            assert!(project.problem.is_some(), "{}", &text[..end]);
        }
    }

    #[test]
    fn hostile_project_files_take_neither_time_nor_memory() {
        // `P0` is `P1` twice, and so on.
        let mut text = String::from("<Project><PropertyGroup>");
        for i in 0..200 {
            text.push_str(&format!("<P{i}>$(P{0})$(P{0})</P{i}>", i + 1));
        }
        text.push_str("</PropertyGroup><ItemGroup>");
        for i in 0..20_000 {
            text.push_str(&format!("<PackageReference Include='A' Version='{i}'/>"));
            text.push_str("<PackageReference Update='A' Version='$(P0)'/>");
        }
        text.push_str("</ItemGroup></Project>");
        let started = std::time::Instant::now();
        assert!(!scan(&[("a/A.csproj", &text)]).0.is_empty());

        // Many packages with one long version, which takes 40 GB when each has a copy.
        let ids: String = (0..40_000).map(|i| format!("p{i};")).collect();
        let long = "1".repeat(1_000_000);
        let item = |ids: &str| {
            project(&format!(
                "<PackageReference Include=\"{ids}\" Version=\"{long}\"/>"
            ))
        };
        let (found, unread) = scan(&[("a/A.csproj", &item(&ids))]);
        assert_eq!(found.len(), 40_000);
        assert!(
            found[0].contains("version is too long (`111"),
            "{}",
            found[0]
        );
        assert_eq!(unread, [""; 0]);
        // More than Ward keeps: the project is not read completely.
        let (found, unread) = scan(&[("a/A.csproj", &item(&"p;".repeat(MAX_STATEMENTS + 1)))]);
        assert_eq!((found.len(), unread), (1, vec!["a/A.csproj".to_string()]));

        // Many names that turn out to be one package with many versions.
        let mut text = String::from("<Project><PropertyGroup>");
        let mut items = String::new();
        for i in 0..20_000 {
            text.push_str(&format!("<P{i}>A</P{i}>"));
            items.push_str(&format!("<PackageReference Include='$(P{i})'/>"));
            items.push_str(&format!(
                "<PackageVersion Include='A' Version='{i}' Condition='x'/>"
            ));
        }
        text.push_str(&format!(
            "</PropertyGroup><ItemGroup>{items}</ItemGroup></Project>"
        ));
        assert_eq!(scan(&[("a/A.csproj", &text)]).1, ["a/A.csproj"]);
        assert!(started.elapsed().as_secs() < 30);
    }

    #[cfg(unix)]
    #[test]
    fn a_lockfile_behind_a_symbolic_link_does_not_hide_the_packages_of_its_project() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("a.csproj");
        let item = "<PackageReference Include='A' Version='1.0.0'/>";
        fs::write(&path, project(item)).expect("write");
        fs::write(dir.path().join("locked.json"), "{}").expect("write");
        std::os::unix::fs::symlink("locked.json", dir.path().join("packages.lock.json"))
            .expect("link");
        let scanner = NativeSbomScanner::with_default_parsers();
        let document = scanner.scan_path(dir.path()).expect("scan");
        assert_eq!(document.components.len(), 1);
        assert!(document.warnings[0].contains("Only direct packages checked"));
    }

    #[test]
    fn the_projects_of_a_scan_share_its_files_and_its_limits() {
        let dir = tempfile::tempdir().expect("tempdir");
        let props = dir.path().join("Directory.Build.props");
        let item = |id: &str| project(&format!("<PackageReference Include='{id}' Version='1'/>"));
        fs::write(&props, item("Shared")).expect("write");
        let mut paths = Vec::new();
        for name in ["a", "b", "c"] {
            let folder = dir.path().join(name);
            fs::create_dir(&folder).expect("mkdir");
            fs::write(folder.join("x.csproj"), item(name)).expect("write");
            paths.push(folder);
        }
        let scanner = NativeSbomScanner::with_default_parsers();
        let context = crate::sbom::native::ScanContext::default();
        let scan = |path: &Path| {
            let scanned = scanner.scan_project(dir.path(), path, &HashSet::new(), &context);
            scanned.expect("scan").0
        };
        assert_eq!(scan(&paths[0]).components.len(), 2);
        let work = context.msbuild.work.load(Ordering::Relaxed);
        assert!((2..100).contains(&work), "{work}");
        assert_eq!(context.msbuild.packages.load(Ordering::Relaxed), 2);
        // Neither the shared file nor a project is read a second time.
        fs::write(
            paths[0].join("x.csproj"),
            "<Project><Import Project='$(X)'/></Project>",
        )
        .expect("write");
        fs::write(&props, item("Changed")).expect("write");
        let second = scan(&paths[1]);
        assert!(second.components.iter().any(|c| c.name == "Shared"));
        let known = fs::canonicalize(&paths[0]).expect("path").join("x.csproj");
        let known = context.msbuild.direct_only(dir.path(), &known);
        assert_eq!(known, Some(false));

        for (counter, limit) in [
            (&context.msbuild.work, MAX_SCAN_WORK),
            (&context.msbuild.packages, MAX_SCAN_PACKAGES),
        ] {
            let before = counter.swap(limit, Ordering::Relaxed);
            let last = scan(&paths[2]);
            assert_eq!(last.components, []);
            assert_eq!(last.unread_inputs[0].path, "x.csproj");
            assert!(last.unread_inputs[0].reason.contains("scan limit reached"));
            counter.store(before, Ordering::Relaxed);
        }
    }

    #[test]
    fn properties_and_imports_count_for_the_limit_of_a_project() {
        let properties = "<P>1</P>".repeat(MAX_STATEMENTS + 1);
        let properties = format!("<Project><PropertyGroup>{properties}</PropertyGroup></Project>");
        let import = "<Import Project='none.props' Condition=\"Exists('none.props')\"/>";
        let imports = import.repeat(MAX_STATEMENTS / IMPORT_STATEMENTS + 1);
        let imports = format!("<Project>{imports}</Project>");
        let reference = project("<PackageReference Include='A' Version='1.0.0'/>");
        let file = "Directory.Build.targets";
        // A file that exceeds the limit on its own is named too.
        for (shared, expected) in [
            (properties, vec![file, "a/A.csproj"]),
            (imports, vec!["a/A.csproj"]),
        ] {
            let files = [(file, shared.as_str()), ("a/A.csproj", &reference)];
            let (found, unread) = scan(&files);
            assert_eq!(found, ["A@1.0.0"]);
            assert_eq!(unread, expected);
        }
    }
}
