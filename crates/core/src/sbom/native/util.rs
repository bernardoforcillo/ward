//! Shared helpers for native lockfile parsers (component construction, dependency resolution, and hash decoding).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use crate::models::{
    Component, DependencyScope, LIFECYCLE_NOTE_PROP, LIFECYCLE_STATUS_PROP, SbomEntity, UnreadInput,
};
use crate::sbom::cyclonedx::component_ref;
use crate::sbom::native::jar::ARCHIVE_PATH_PROP;
use crate::sbom::purl::normalize_purl;

/// Internal property key carrying a discovered VCS repository URL into CycloneDX `externalReferences`.
pub(crate) const VCS_URL_PROP: &str = "ward:vcs_url";

/// Internal property key carrying the public download URL a lockfile names for a package. Empty when
/// the package comes from a registry that is not public, so no public URL may be assumed.
pub(crate) const DOWNLOAD_URL_PROP: &str = "ward:download_url";

/// BSI TR-03183-2 property with the actual file name of a component.
pub(crate) const FILENAME_PROP: &str = "bsi:component:filename";

/// Property listing the builds of a release for different platforms, when the lockfile names several
/// and none that stands for the release as such: which one a product contains is not known.
pub(crate) const PLATFORM_FILES_PROP: &str = "ward:platform_files";

/// Registry hosts whose archive URLs may be published in an SBOM.
const PUBLIC_ARCHIVE_HOSTS: [&str; 4] = [
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "files.pythonhosted.org",
    "rubygems.org",
];

/// The file name in an archive URL, and the URL without credentials, query and fragment, which is
/// empty when the host is not a public registry. `None` when `raw_url` is not a URL.
fn split_archive_url(raw_url: &str) -> Option<(String, &str)> {
    let url = raw_url.split(['?', '#']).next().unwrap_or("").trim();
    let (scheme, rest) = url.split_once("://")?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let host = authority.rsplit('@').next().unwrap_or("");
    let is_public = scheme == "https" && PUBLIC_ARCHIVE_HOSTS.contains(&host);
    let public_url = match is_public {
        true => format!("https://{host}/{path}"),
        false => String::new(),
    };
    Some((public_url, path.rsplit('/').next().unwrap_or("")))
}

/// Remember the archive a lockfile names for `comp`: its file name, and its URL without
/// credentials, query and fragment when the host is a public registry.
pub(crate) fn record_archive(comp: &mut Component, raw_url: &str) {
    if let Some((public_url, file)) = split_archive_url(raw_url) {
        comp.properties
            .insert(DOWNLOAD_URL_PROP.to_string(), public_url);
        record_filename(comp, file);
    }
}

fn is_file_name(name: &str) -> bool {
    name.contains('.') && !name.contains(['/', '\\']) && !name.contains(char::is_control)
}

/// Remember the builds for different platforms a lockfile lists for `comp`, given as URL or file
/// name with the SHA-256 it states, without calling any of them the file of the component.
pub(crate) fn record_platform_files<'a>(
    comp: &mut Component,
    files: impl IntoIterator<Item = (&'a str, Option<&'a str>)>,
) {
    let mut listed = Vec::new();
    for (archive, sha256) in files {
        let file = match split_archive_url(archive) {
            Some((public_url, file)) => {
                if public_url.is_empty() {
                    mark_private_registry(comp);
                }
                file
            }
            None => archive,
        };
        if is_file_name(file) {
            listed.push(match sha256 {
                Some(hash) => format!("{file} sha256:{hash}"),
                None => file.to_string(),
            });
        }
    }
    if !listed.is_empty() {
        comp.properties
            .insert(PLATFORM_FILES_PROP.to_string(), listed.join("; "));
    }
}

/// Remember the archive file name a lockfile gives for `comp`.
pub(crate) fn record_filename(comp: &mut Component, name: &str) {
    if is_file_name(name) {
        comp.properties
            .insert(FILENAME_PROP.to_string(), name.to_string());
    }
}

/// Remember that `comp` comes from a registry that is not public.
pub(crate) fn mark_private_registry(comp: &mut Component) {
    comp.properties
        .insert(DOWNLOAD_URL_PROP.to_string(), String::new());
}

/// `text` without the user name and password of every URL in it. Whatever a parser copies from a
/// file may end up in an SBOM, which is made to be handed on.
pub(crate) fn without_userinfo(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("://") {
        let (scheme, after) = rest.split_at(at + 3);
        out.push_str(scheme);
        let ends_authority = |c: char| {
            c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | '`' | '<' | '>' | ')')
        };
        let authority = &after[..after.find(ends_authority).unwrap_or(after.len())];
        rest = &after[authority.rfind('@').map_or(0, |at| at + 1)..];
    }
    out.push_str(rest);
    out
}

/// Normalize a VCS repository URL: without credentials, `git+` / `scm:git:` prefixes and trailing
/// `.git`.
pub(crate) fn normalize_vcs_url(raw: &str) -> Option<String> {
    let raw = without_userinfo(raw);
    let mut s = raw.trim();
    for prefix in ["git+", "scm:git:"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim();
        }
    }
    if let Some(rest) = s.strip_prefix("git://") {
        return Some(format!("https://{}", rest.trim_end_matches(".git")));
    }
    if s.starts_with("http://") || s.starts_with("https://") {
        let cleaned = s.trim_end_matches(".git");
        return (!cleaned.is_empty()).then(|| cleaned.to_string());
    }
    None
}

/// Browsable form of a Git dependency URL in a lockfile: like [`normalize_vcs_url`], but without
/// query and revision, which can hold a token too.
pub(crate) fn public_vcs_url(raw: &str) -> Option<String> {
    let url = normalize_vcs_url(raw.split(['#', '?']).next()?)?;
    let (scheme, rest) = url.split_once("://")?;
    let (authority, path) = rest.split_once('/')?;
    let host = authority.rsplit('@').next()?;
    let path = path.split('@').next()?.trim_end_matches(".git");
    (!host.is_empty() && !path.is_empty()).then(|| format!("{scheme}://{host}/{path}"))
}

/// `comp` with the repository `raw_url` it comes from, when that is a URL to browse.
pub(crate) fn with_repository(mut comp: Component, raw_url: &str) -> Component {
    if let Some(url) = public_vcs_url(raw_url) {
        comp.properties.insert(VCS_URL_PROP.to_string(), url);
    }
    comp
}

/// Remember that a lockfile marks `comp` with `status`, `deprecated` or `abandoned`, and the `note`
/// it gives.
pub(crate) fn record_lifecycle(comp: &mut Component, status: &str, note: &str) {
    comp.properties
        .insert(LIFECYCLE_STATUS_PROP.to_string(), status.to_string());
    // Escapes in a lockfile can stand for the codes that control a terminal.
    let is_text = |c: &char| c.is_whitespace() || !c.is_control();
    let note = without_userinfo(&note.chars().filter(is_text).collect::<String>());
    let note = note.split_whitespace().collect::<Vec<_>>().join(" ");
    if !note.is_empty() {
        comp.properties
            .insert(LIFECYCLE_NOTE_PROP.to_string(), note);
    }
}

/// Give `known` what `other`, the same package from another file, says about its lifecycle, unless
/// it has a statement itself.
pub(crate) fn merge_lifecycle(known: &mut Component, other: &Component) {
    if known.properties.contains_key(LIFECYCLE_STATUS_PROP) {
        return;
    }
    for key in [LIFECYCLE_STATUS_PROP, LIFECYCLE_NOTE_PROP] {
        if let Some(value) = other.properties.get(key) {
            known.properties.insert(key.to_string(), value.clone());
        }
    }
}

/// The components with each ref.
fn by_ref(components: &[Component]) -> HashMap<String, Vec<usize>> {
    let mut by_ref: HashMap<String, Vec<usize>> = HashMap::new();
    for (at, comp) in components.iter().enumerate() {
        by_ref.entry(component_ref(comp)).or_default().push(at);
    }
    by_ref
}

/// Record what the `components` of a lockfile are used for that only says it of the direct
/// dependencies, `seeds`, and names all edges between packages.
///
/// A package gets the strongest use that leads to it. Whatever no seed leads to is unknown, and so
/// is what it needs. `members` are the scanned projects themselves, whose dependencies are seeds.
/// When something that is not only for development has a dependency that could not be found, listed
/// in `incomplete`, any package could be that one, and none is called one for development.
pub(crate) fn derive_scopes(
    components: &mut [Component],
    seeds: &[(String, Option<DependencyScope>)],
    members: &BTreeSet<String>,
    incomplete: &BTreeSet<String>,
) {
    let by_ref = by_ref(components);
    let at = |id: &String| by_ref.get(id).into_iter().flatten().copied();
    let is_member: Vec<bool> = components
        .iter()
        .map(|comp| members.contains(&component_ref(comp)))
        .collect();
    let spread = |seen: &mut Vec<bool>, mut queue: Vec<usize>| {
        let mut reached = Vec::new();
        while let Some(next) = queue.pop() {
            if is_member[next] || std::mem::replace(&mut seen[next], true) {
                continue;
            }
            reached.push(next);
            queue.extend(components[next].dependencies.iter().flat_map(at));
        }
        reached
    };
    let all_seeds = seeds.iter().flat_map(|(id, _)| at(id)).collect();
    let mut declared = vec![false; components.len()];
    spread(&mut declared, all_seeds);

    let mut seen = vec![false; components.len()];
    let mut scopes = vec![None; components.len()];
    let mut is_certain = true;
    for scope in [
        Some(DependencyScope::Runtime),
        None,
        Some(DependencyScope::Development),
        Some(DependencyScope::Test),
    ] {
        let mut from: Vec<usize> = seeds
            .iter()
            .filter(|(_, stated)| *stated == scope)
            .flat_map(|(id, _)| at(id))
            .collect();
        if scope.is_none() {
            from.extend((0..components.len()).filter(|at| !declared[*at]));
        }
        let is_other = scope.is_some_and(|scope| scope != DependencyScope::Runtime);
        for at in spread(&mut seen, from) {
            is_certain &= is_other || !incomplete.contains(&component_ref(&components[at]));
            scopes[at] = scope.filter(|_| !is_other || is_certain);
        }
    }
    for (comp, scope) in components.iter_mut().zip(scopes) {
        comp.set_dependency_scope(scope);
    }
}

/// Whatever a package needs is used wherever the package is. Files that list the same packages can
/// say different things about them, so make sure of it after joining them.
pub(crate) fn spread_runtime_use(components: &mut [Component]) {
    let mut scopes: Vec<Option<DependencyScope>> =
        components.iter().map(Component::dependency_scope).collect();
    let is_limited = |scope: Option<DependencyScope>| {
        scope.is_some_and(|scope| scope != DependencyScope::Runtime)
    };
    if !scopes.iter().any(|scope| is_limited(*scope)) {
        return;
    }
    let by_ref = by_ref(components);
    // Unknown use goes last, as it does not change what is certain.
    for spread in [Some(DependencyScope::Runtime), None] {
        let mut queue: Vec<usize> = (0..components.len())
            // A project lists what it needs for development among its dependencies.
            .filter(|at| scopes[*at] == spread && !is_own_package(&components[*at]))
            .collect();
        while let Some(next) = queue.pop() {
            let needs = components[next].dependencies.iter();
            for at in needs.filter_map(|id| by_ref.get(id)).flatten().copied() {
                let is_weaker = match spread {
                    Some(_) => scopes[at] != spread,
                    None => is_limited(scopes[at]),
                };
                if is_weaker {
                    scopes[at] = spread;
                    queue.push(at);
                }
            }
        }
    }
    for (comp, scope) in components.iter_mut().zip(scopes) {
        comp.set_dependency_scope(scope);
    }
}

/// Parse an author/maintainer string such as `"Name <email> (url)"`, `"Name <email>"`, or `"Name"`.
pub(crate) fn parse_author_entity(raw: &str, fallback_url: Option<String>) -> Option<SbomEntity> {
    let raw = without_userinfo(raw);
    let mut rest = raw.trim();
    if rest.is_empty() {
        return None;
    }

    let mut extracted_url: Option<String> = None;
    if let (Some(lp), Some(rp)) = (rest.rfind('('), rest.rfind(')'))
        && rp > lp
        && rp == rest.len() - 1
    {
        let candidate = rest[lp + 1..rp].trim();
        if candidate.starts_with("http://") || candidate.starts_with("https://") {
            extracted_url = Some(candidate.to_string());
            rest = rest[..lp].trim();
        }
    }

    let mut email: Option<String> = None;
    if let (Some(lt), Some(gt)) = (rest.find('<'), rest.rfind('>'))
        && gt > lt
    {
        let e = rest[lt + 1..gt].trim();
        if !e.is_empty() {
            email = Some(e.to_string());
        }
        rest = rest[..lt].trim();
    }

    let name = if rest.is_empty() {
        email.as_deref().unwrap_or("")
    } else {
        rest
    };
    if name.is_empty() {
        return None;
    }

    Some(SbomEntity {
        name: name.to_string(),
        email,
        url: extracted_url.or(fallback_url.map(|url| without_userinfo(&url))),
    })
}

/// Prefix used for cross-file dependency placeholders resolved after scanning all files.
pub(crate) const DEP_PLACEHOLDER_PREFIX: &str = "dep:";

/// Normalize a package/library identifier for case- and separator-insensitive matching.
pub(crate) fn normalize_dep_name(name: &str) -> String {
    name.trim()
        .to_ascii_lowercase()
        .replace([' ', '_', ':'], "-")
}

/// Build a cross-file dependency placeholder (`dep:<ecosystem>:<normalized-name>`).
pub(crate) fn dep_placeholder(ecosystem: &str, name: &str) -> String {
    format!(
        "{DEP_PLACEHOLDER_PREFIX}{}:{}",
        ecosystem.to_ascii_lowercase(),
        normalize_dep_name(name)
    )
}

/// What one list already holds, to add to it without duplicates. The lists of a file are as long as
/// its author likes, so a long one is not searched for every new value.
#[derive(Default)]
pub(crate) struct Known(HashSet<String>);

impl Known {
    /// Lists up to this length are searched, which needs no copies.
    const SHORT: usize = 32;

    /// Push `value` into `list` only if it is not already present. `list` is the same in every
    /// call, and nothing else adds to it.
    pub(crate) fn push(&mut self, list: &mut Vec<String>, value: String) {
        if list.len() < Self::SHORT {
            if !list.contains(&value) {
                list.push(value);
            }
            return;
        }
        if self.0.is_empty() {
            self.0.extend(list.iter().cloned());
        }
        if !self.0.contains(&value) {
            self.0.insert(value.clone());
            list.push(value);
        }
    }
}

/// Longest reference that edges of a file with short names for its packages may point to. Each edge is
/// a copy, so a long one would take far more memory than the file.
pub(crate) const MAX_REF_LEN: usize = 1024;

/// Most memory for the edges that the files of a scan imply without writing them down, such as one
/// from each library to each platform. Real files have a few hundred.
const MAX_IMPLIED_BYTES: usize = 64 * 1024 * 1024;

pub(crate) const TOO_MANY_IMPLIED: &str = "implies too many dependencies between its entries";

/// Memory of an edge to `target`.
fn edge_size(target: &str) -> usize {
    target.len() + 2 * size_of::<String>()
}

/// Files whose components have no other edges than implied ones.
const IMPLYING_FILES: [&str; 3] = ["platformio.ini", "sketch.yaml", "west.yml"];

/// What the implied edges of one scan may still use. Its projects can be read by several threads.
#[derive(Clone)]
pub(crate) struct EdgeBudget(Arc<Mutex<usize>>);

impl Default for EdgeBudget {
    fn default() -> Self {
        Self::new(MAX_IMPLIED_BYTES)
    }
}

impl EdgeBudget {
    pub(crate) fn new(bytes: usize) -> Self {
        Self(Arc::new(Mutex::new(bytes)))
    }

    /// Count an edge to `target`, unless it does not fit any more.
    pub(crate) fn take(&self, target: &str) -> bool {
        let mut left = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let rest = left.checked_sub(edge_size(target));
        *left = rest.unwrap_or(*left);
        rest.is_some()
    }

    /// Count the edges of `parsed`, the components of the file called `name`, if they are implied.
    /// Those that do not fit are dropped, and the reason why the file was not read completely is
    /// returned.
    pub(crate) fn keep(&self, name: &str, parsed: &mut [Component]) -> Option<String> {
        if !IMPLYING_FILES.contains(&name) {
            return None;
        }
        let mut is_full = false;
        for comp in parsed {
            let fitting = comp.dependencies.iter().take_while(|dep| self.take(dep));
            let fitting = fitting.count();
            is_full |= fitting < comp.dependencies.len();
            comp.dependencies.truncate(fitting);
            comp.dependencies.shrink_to_fit();
        }
        is_full.then(|| TOO_MANY_IMPLIED.to_string())
    }
}

/// Counts the implied edges while one file is read, which can be too many on its own.
pub(crate) struct ImpliedEdges {
    left: usize,
    /// Whether edges were left out.
    pub(crate) is_full: bool,
}

impl Default for ImpliedEdges {
    fn default() -> Self {
        Self {
            left: MAX_IMPLIED_BYTES,
            is_full: false,
        }
    }
}

impl ImpliedEdges {
    /// Let `comp` depend on `targets`, which holds no duplicates.
    pub(crate) fn add<'a>(
        &mut self,
        comp: &mut Component,
        targets: impl Iterator<Item = &'a String>,
    ) {
        for target in targets {
            let size = edge_size(target);
            let Some(left) = self.left.checked_sub(size).filter(|_| !self.is_full) else {
                self.is_full = true;
                return;
            };
            self.left = left;
            comp.dependencies.push(target.clone());
        }
    }

    /// Let every one of `libraries` depend on all `platforms`.
    pub(crate) fn link(&mut self, libraries: &mut [Component], platforms: &[Component]) {
        let mut seen = HashSet::new();
        let mut refs: Vec<String> = platforms
            .iter()
            .filter_map(|p| p.bom_ref.clone().or_else(|| p.purl.clone()))
            .collect();
        refs.retain(|id| seen.insert(id.clone()));
        for library in libraries {
            self.add(library, refs.iter());
        }
    }

    /// Why the file was not read completely, if it was not.
    pub(crate) fn problem(&self) -> Option<String> {
        self.is_full.then(|| TOO_MANY_IMPLIED.to_string())
    }
}

/// Path, hash and file name of a Java archive describe one file. Before `second` is merged into
/// `first`, leave them to only one of the two: `first`, unless it was found inside another archive,
/// for which there is no hash, and `second` is an archive of its own.
fn keep_one_archive(first: &mut Component, second: &mut Component) {
    if !first.properties.contains_key(ARCHIVE_PATH_PROP)
        || !second.properties.contains_key(ARCHIVE_PATH_PROP)
    {
        return;
    }
    let is_second = first.hashes.is_empty() && !second.hashes.is_empty();
    let other = if is_second { first } else { second };
    other.hashes.clear();
    other.properties.remove(ARCHIVE_PATH_PROP);
    other.properties.remove(FILENAME_PROP);
}

/// Internal property with the file that a metadata stub (`zephyr/module.yml`) comes from.
const STUB_FILE_PROP: &str = "ward:stub_file";

/// A component that only adds dependencies to the versioned components of its name.
fn is_stub(comp: &Component) -> bool {
    comp.version.is_none()
        && comp.purl.is_none()
        && comp.skipped_reason.is_none()
        && !comp.dependencies.is_empty()
}

/// Remember the file of the metadata stubs in `parsed`, in case they cannot be used completely.
pub(crate) fn label_stubs(parsed: &mut [Component], file: &str) {
    for stub in parsed.iter_mut().filter(|comp| is_stub(comp)) {
        stub.properties
            .insert(STUB_FILE_PROP.to_string(), file.to_string());
    }
}

/// [`resolve_components`] outside a scan of files.
pub(crate) fn resolve_and_deduplicate_components(raw_components: Vec<Component>) -> Vec<Component> {
    resolve_components(raw_components, &EdgeBudget::default()).0
}

/// Deduplicate components while merging metadata (`dependencies`, `hashes`, `licenses`),
/// fold unversioned metadata stubs (e.g. `zephyr/module.yml`) into matching versioned components,
/// and resolve `dep:<ecosystem>:<name>` cross-file dependency placeholders into real `bom-ref`s.
///
/// Every version of a module gets the dependencies of its stub, which count against `edges`. Also
/// returns the files of the stubs that did not fit.
pub(crate) fn resolve_components(
    raw_components: Vec<Component>,
    edges: &EdgeBudget,
) -> (Vec<Component>, Vec<UnreadInput>) {
    let mut index_by_key: HashMap<String, usize> = HashMap::new();
    let mut merged: Vec<Component> = Vec::new();
    // What the lists of a component hold, by its position in `merged`.
    let mut known_dependencies: HashMap<usize, Known> = HashMap::new();
    let mut known_licenses: HashMap<usize, Known> = HashMap::new();
    let mut unversioned_stubs: Vec<Component> = Vec::new();

    for mut comp in raw_components {
        if is_stub(&comp) {
            unversioned_stubs.push(comp);
            continue;
        }
        let key = comp.purl.clone().or_else(|| comp.bom_ref.clone());
        let key = key.unwrap_or_else(|| {
            format!(
                "{}@{}",
                comp.name,
                comp.version.as_deref().unwrap_or_default()
            )
        });
        if let Some(&idx) = index_by_key.get(&key) {
            let existing = &mut merged[idx];
            keep_one_archive(existing, &mut comp);
            existing.merge_dependency_scope(comp.dependency_scope());
            comp.set_dependency_scope(None);
            let known = known_dependencies.entry(idx).or_default();
            for dep in comp.dependencies {
                known.push(&mut existing.dependencies, dep);
            }
            for (alg, val) in comp.hashes {
                existing.hashes.entry(alg).or_insert(val);
            }
            let known = known_licenses.entry(idx).or_default();
            for lic in comp.licenses {
                known.push(&mut existing.licenses, lic);
            }
            if existing.supplier.is_none() && comp.supplier.is_some() {
                existing.supplier = comp.supplier;
            }
            for (k, v) in comp.properties {
                existing.properties.entry(k).or_insert(v);
            }
        } else {
            index_by_key.insert(key, merged.len());
            merged.push(comp);
        }
    }

    // Fold unversioned metadata stubs (like `zephyr/module.yml`) into matching versioned components.
    let mut named: HashMap<String, Vec<usize>> = HashMap::new();
    if !unversioned_stubs.is_empty() {
        for (idx, comp) in merged.iter().enumerate() {
            named
                .entry(normalize_dep_name(&comp.name))
                .or_default()
                .push(idx);
        }
    }
    // Build lookup maps for resolving `dep:<ecosystem>:<name>` placeholders.
    let mut by_eco_name: HashMap<(String, String), String> = HashMap::new();
    let mut by_name: HashMap<String, String> = HashMap::new();

    for comp in &merged {
        let Some(ref_id) = comp.bom_ref.clone().or_else(|| comp.purl.clone()) else {
            continue;
        };
        let norm_full = normalize_dep_name(&comp.name);
        let norm_short = comp
            .name
            .rsplit('/')
            .next()
            .map(normalize_dep_name)
            .unwrap_or_else(|| norm_full.clone());

        by_name
            .entry(norm_full.clone())
            .or_insert_with(|| ref_id.clone());
        by_name
            .entry(norm_short.clone())
            .or_insert_with(|| ref_id.clone());

        if let Some(purl) = &comp.purl
            && let Some(eco) = infer_placeholder_ecosystem(purl)
        {
            by_eco_name
                .entry((eco.clone(), norm_full))
                .or_insert_with(|| ref_id.clone());
            by_eco_name
                .entry((eco, norm_short))
                .or_insert_with(|| ref_id.clone());
        }
    }

    let resolve = |dep: &str| -> Option<&String> {
        let (eco, name) = dep.strip_prefix(DEP_PLACEHOLDER_PREFIX)?.split_once(':')?;
        by_eco_name
            .get(&(eco.to_string(), name.to_string()))
            .or_else(|| by_name.get(name))
    };

    let mut unread = Vec::new();
    for stub in unversioned_stubs {
        let targets = named.get(&normalize_dep_name(&stub.name));
        // Each copy counts, also of an edge that is there already, which bounds the work too.
        let is_complete = targets.into_iter().flatten().all(|&idx| {
            let known = known_dependencies.entry(idx).or_default();
            stub.dependencies.iter().all(|dep| {
                let fits = edges.take(resolve(dep).unwrap_or(dep));
                if fits {
                    known.push(&mut merged[idx].dependencies, dep.clone());
                }
                fits
            })
        });
        if !is_complete {
            let file = stub.properties.get(STUB_FILE_PROP).unwrap_or(&stub.name);
            unread.push(UnreadInput::new(file, TOO_MANY_IMPLIED));
        }
    }

    for comp in &mut merged {
        let self_ref = comp.bom_ref.clone().or_else(|| comp.purl.clone());
        let mut resolved = Vec::with_capacity(comp.dependencies.len());
        let mut known = Known::default();
        for dep in std::mem::take(&mut comp.dependencies) {
            if dep.starts_with(DEP_PLACEHOLDER_PREFIX) {
                if let Some(target_ref) = resolve(&dep)
                    && self_ref.as_deref() != Some(target_ref.as_str())
                {
                    known.push(&mut resolved, target_ref.clone());
                }
            } else if self_ref.as_deref() != Some(dep.as_str()) {
                known.push(&mut resolved, dep);
            }
        }
        comp.dependencies = resolved;
    }
    spread_runtime_use(&mut merged);

    (merged, unread)
}

fn infer_placeholder_ecosystem(purl: &str) -> Option<String> {
    let rest = purl.strip_prefix("pkg:")?;
    let (ptype, after_type) = rest.split_once('/')?;
    if ptype == "generic"
        && let Some((ns, _)) = after_type.split_once('/')
    {
        return Some(ns.to_ascii_lowercase());
    }
    if ptype == "github" {
        return Some("platformio".to_string());
    }
    Some(ptype.to_ascii_lowercase())
}

/// Build a normalized library [`Component`] from a name, version, and candidate PURL.
pub(crate) fn make_library_component(name: &str, version: &str, raw_purl: &str) -> Component {
    let purl = normalize_purl(Some(raw_purl));
    let skipped_reason = if purl.is_some() {
        None
    } else {
        Some("invalid or missing PURL".to_string())
    };
    Component {
        component_type: "library".to_string(),
        bom_ref: purl.clone(),
        name: name.to_string(),
        version: Some(version.to_string()),
        purl,
        supplier: None,
        licenses: Vec::new(),
        hashes: BTreeMap::new(),
        dependencies: Vec::new(),
        properties: BTreeMap::new(),
        skipped_reason,
    }
}

/// Build a [`Component`] that is not a known registry release (a local path, a Git checkout, an
/// unpinned requirement). It gets no PURL, because advisories for a registry package of the same
/// name would not describe it, and stays in the SBOM as a visible gap with `reason`.
pub(crate) fn make_skipped_component(
    ecosystem: &str,
    name: &str,
    version: Option<&str>,
    reason: &str,
) -> Component {
    // A dependency from a URL may have nothing but that URL as its name.
    let name = without_userinfo(name);
    let version = version.filter(|v| !v.is_empty()).map(without_userinfo);
    let mut bom_ref = format!("{ecosystem}:{name}");
    if let Some(v) = &version {
        bom_ref.push('@');
        bom_ref.push_str(v);
    }
    Component {
        component_type: "library".to_string(),
        bom_ref: Some(bom_ref),
        name,
        version,
        purl: None,
        supplier: None,
        licenses: Vec::new(),
        hashes: BTreeMap::new(),
        dependencies: Vec::new(),
        properties: BTreeMap::new(),
        skipped_reason: Some(without_userinfo(reason)),
    }
}

/// How many brackets of a TOML array are open after `line`, when `depth` were before it. Brackets
/// inside strings and comments do not count.
pub(crate) fn toml_array_depth(line: &str, mut depth: usize) -> usize {
    let mut quote = None;
    let mut escaped = false;
    for c in line.chars() {
        match (quote, c) {
            _ if escaped => escaped = false,
            (Some('"'), '\\') => escaped = true,
            (Some(open), c) if c == open => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'') => quote = Some(c),
            (None, '#') => break,
            (None, '[') => depth += 1,
            (None, ']') => depth = depth.saturating_sub(1),
            (None, _) => {}
        }
    }
    depth
}

/// Whether a component without PURL is code of the scanned project itself (a workspace member or a
/// path dependency), which no advisory describes, rather than a dependency that is not checked.
/// Parsers mark it with a reason that starts like this; Git, URL and archive sources never do.
pub(crate) fn is_own_package(comp: &Component) -> bool {
    comp.purl.is_none()
        && comp
            .skipped_reason
            .as_deref()
            .is_some_and(|r| r.starts_with("local package,") || r.starts_with("local gem,"))
}

/// Decode standard base64 bytes into raw bytes (ignoring whitespace and padding).
pub(crate) fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;

    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

/// Encode raw bytes as lowercase hexadecimal.
pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Decode an SRI integrity string (e.g. `sha512-<base64>` or `sha256-<base64>`)
/// into `(CycloneDX_algorithm, lowercase_hex)`.
pub(crate) fn decode_sri_to_hex(sri: &str) -> Option<(String, String)> {
    let (alg_raw, b64) = sri.trim().split_once('-')?;
    let alg = match alg_raw.to_ascii_lowercase().as_str() {
        "sha512" => "SHA-512",
        "sha384" => "SHA-384",
        "sha256" => "SHA-256",
        "sha1" => "SHA-1",
        _ => return None,
    };
    let bytes = decode_base64(b64)?;
    if bytes.is_empty() {
        return None;
    }
    Some((alg.to_string(), encode_hex(&bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_vcs_url_drops_credentials_and_revisions() {
        for raw in [
            "git+https://user:secret@github.com/a/b.git#abc",
            "git+https://github.com/a/b.git@feature/x#egg=b",
            "https://github.com/a/b?rev=main#abc",
        ] {
            assert_eq!(
                public_vcs_url(raw).as_deref(),
                Some("https://github.com/a/b"),
                "{raw}"
            );
        }
        assert_eq!(public_vcs_url("../local"), None);
    }

    #[test]
    fn no_text_taken_from_a_file_keeps_the_credentials_of_a_url() {
        for (raw, clean) in [
            ("https://u:SECRET@h/a.git", "https://h/a.git"),
            ("git+https://SECRET@h", "git+https://h"),
            (
                "a (http://u:SECRET@h) b://SECRET@h?x",
                "a (http://h) b://h?x",
            ),
            ("https://h/@s/p?mail=a@b", "https://h/@s/p?mail=a@b"),
            ("Jo <jo@example.com>", "Jo <jo@example.com>"),
            ("https://", "https://"),
        ] {
            assert_eq!(without_userinfo(raw), clean);
        }
        assert_eq!(
            normalize_vcs_url("https://u:SECRET@h/a.git").as_deref(),
            Some("https://h/a")
        );
        let author = |raw: &str| {
            let url = Some("https://u:SECRET@h".to_string());
            format!("{:?}", parse_author_entity(raw, url))
        };
        let skipped = make_skipped_component(
            "npm",
            "https://u:SECRET@h/a.tgz",
            Some("https://SECRET@h"),
            "from https://SECRET@h",
        );
        for text in [
            author("A"),
            author("A (https://u:SECRET@x)"),
            format!("{skipped:?}"),
        ] {
            assert!(!text.contains("SECRET"), "{text}");
        }
    }

    #[test]
    fn toml_arrays_end_at_their_own_bracket() {
        for (line, before, after) in [
            ("dependencies = [", 0, 1),
            (r#"{ name = "a", extra = ["b"] },"#, 1, 1),
            (r#""a]\"]", # ]"#, 1, 1),
            ("']',", 1, 1),
            (r#"] # ["#, 1, 0),
            ("]]", 1, 0),
        ] {
            assert_eq!(toml_array_depth(line, before), after, "{line}");
        }
    }

    #[test]
    fn recorded_archives_do_not_leak_private_urls_or_credentials() {
        for (raw, url) in [
            (
                "https://user:tok@registry.npmjs.org/a/-/a-1.0.0.tgz?token=x#abc",
                "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
            ),
            ("https://npm.corp.example/a/-/a-1.0.0.tgz?token=x", ""),
            (
                "https://registry.npmjs.org@evil.example/a/-/a-1.0.0.tgz",
                "",
            ),
        ] {
            let mut comp = make_library_component("a", "1.0.0", "pkg:npm/a@1.0.0");
            record_archive(&mut comp, raw);
            assert_eq!(comp.properties[DOWNLOAD_URL_PROP], url, "{raw}");
            assert_eq!(comp.properties[FILENAME_PROP], "a-1.0.0.tgz", "{raw}");
        }
    }

    #[test]
    fn skipped_components_with_dependencies_are_not_metadata_stubs() {
        let mut git = make_skipped_component("npm", "from-git", None, "from Git");
        git.dependencies.push("pkg:npm/ms@2.1.3".to_string());
        assert_eq!(resolve_and_deduplicate_components(vec![git]).len(), 1);
    }

    #[test]
    fn a_package_that_one_file_needs_at_runtime_is_not_for_development() {
        let mut dev = make_library_component("a", "1", "pkg:nuget/a@1");
        let runtime = dev.clone();
        dev.set_dependency_scope(Some(DependencyScope::Development));
        for (files, expected) in [
            (vec![dev.clone(), dev.clone()], true),
            (vec![dev.clone(), runtime.clone()], false),
            (vec![runtime, dev], false),
        ] {
            let merged = resolve_and_deduplicate_components(files);
            assert_eq!(merged[0].dependency_scope().is_some(), expected);
        }
    }

    #[test]
    fn skipped_components_of_different_ecosystems_are_not_merged() {
        let merged = resolve_and_deduplicate_components(vec![
            make_skipped_component("pypi", "redis", None, "not pinned"),
            make_skipped_component("gem", "redis", None, "from Git"),
            make_skipped_component("pypi", "redis", None, "not pinned"),
        ]);
        assert_eq!(merged.len(), 2);
    }

    #[test]
    fn components_with_long_lists_are_merged_in_linear_time() {
        let n = 20_000;
        let part = |from: usize| {
            let mut comp = make_library_component("a", "1", "pkg:npm/a@1");
            comp.dependencies = (from..from + n).map(|i| format!("pkg:npm/d@{i}")).collect();
            comp.licenses = comp.dependencies.clone();
            comp
        };
        let mut stub = part(0);
        (stub.version, stub.purl, stub.bom_ref) = (None, None, None);
        stub.dependencies.push("pkg:npm/last@1".to_string());
        let started = std::time::Instant::now();
        let merged = resolve_and_deduplicate_components(vec![part(0), stub, part(n / 2)]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].dependencies.len(), n + n / 2 + 1);
        assert_eq!(merged[0].dependencies[n], format!("pkg:npm/d@{n}"));
        assert_eq!(merged[0].licenses.len(), n + n / 2);
        assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
    }

    #[test]
    fn copies_of_a_module_descriptor_share_one_budget() {
        let version =
            |v: &str| make_library_component("m", v, &format!("pkg:generic/zephyr/m@{v}"));
        let other = make_library_component("b", "1", "pkg:generic/zephyr/b@1");
        let edge = edge_size("pkg:generic/zephyr/b@1");
        let scan = |bytes: usize| {
            let mut stub = version("0");
            (stub.version, stub.purl, stub.bom_ref) = (None, None, None);
            stub.dependencies = vec![dep_placeholder("zephyr", "b")];
            let mut stubs = [stub];
            label_stubs(&mut stubs, "m/zephyr/module.yml");
            let [stub] = stubs;
            let raw = vec![version("1"), version("2"), other.clone(), stub];
            let (merged, unread) = resolve_components(raw, &EdgeBudget::new(bytes));
            assert!(merged.iter().all(|c| c.properties.is_empty()));
            let edges = merged.iter().map(|c| c.dependencies.len()).sum::<usize>();
            (edges, unread)
        };
        // Counted with the length of the reference the placeholder stands for.
        assert_eq!(scan(2 * edge), (2, Vec::new()));
        let (edges, unread) = scan(2 * edge - 1);
        assert_eq!(edges, 1);
        assert_eq!(unread.len(), 1);
        assert_eq!(unread[0].path, "m/zephyr/module.yml");
        assert_eq!(unread[0].reason, TOO_MANY_IMPLIED);
    }
}
