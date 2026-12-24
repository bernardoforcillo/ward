//! CycloneDX 1.4–1.6 parsing and serialization with full `dependencies` graph support.

use std::borrow::Cow;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::hashfetch;
use crate::models::{
    Completeness, Component, DependencyScope, NOT_LOOKED_UP, SbomDocument, SbomEntity,
    SbomMetadata, SbomTool,
};
use crate::sbom::image::{ImageIdentity, is_image_os};
use crate::sbom::native::util::{
    DOWNLOAD_URL_PROP, FILENAME_PROP, PLATFORM_FILES_PROP, VCS_URL_PROP,
};
use crate::sbom::occurrences::component_key;
use crate::sbom::purl::{normalize_purl, synthesize_purl};
use crate::sbom::spdx::combined_license;

/// Property listing the fields whose value is not known, instead of a made-up value.
pub(crate) const UNKNOWN_PROP: &str = "ward:unknown";
/// Property listing the `bsi:component:*` values Ward derived from the package type or the
/// registry's naming scheme, rather than read from a lockfile or the artifact.
pub(crate) const BSI_INFERRED_PROP: &str = "ward:bsi:inferred";
/// Metadata property that says that no vulnerability data was asked for.
pub(crate) const LOOKUP_PROP: &str = "ward:vulnerability-lookup";

/// Set when a component was found in more files than its `evidence` names.
const OCCURRENCES_INCOMPLETE_PROP: &str = "ward:occurrences:incomplete";
/// Author and product supplier that older versions wrote when none was given.
const LEGACY_AUTHOR: &str = "Ward SBOM Generator";

pub(crate) fn is_unknown_license(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.is_empty() || trimmed.eq_ignore_ascii_case("NOASSERTION")
}

/// Whether `content` is a well-formed hex digest for `alg` (a malformed one would make the whole
/// SBOM schema-invalid, so it is dropped instead of written).
pub(crate) fn is_valid_hash(alg: &str, content: &str) -> bool {
    let expected = match alg.to_ascii_uppercase().replace('-', "").as_str() {
        "MD5" => Some(32),
        "SHA1" => Some(40),
        "SHA256" | "SHA3256" => Some(64),
        "SHA384" | "SHA3384" => Some(96),
        "SHA512" | "SHA3512" => Some(128),
        _ => None,
    };
    content.bytes().all(|b| b.is_ascii_hexdigit())
        && match expected {
            Some(len) => content.len() == len,
            None => matches!(content.len(), 32 | 40 | 64 | 96 | 128),
        }
}

/// SPDX license identifiers (and exception ids) accepted by the CycloneDX schema.
static SPDX_IDS: &str = include_str!("spdx_license_ids.txt");

/// Canonical (correctly cased) SPDX id for `candidate`, if it is a known identifier.
fn canonical_spdx_id(candidate: &str) -> Option<&'static str> {
    static INDEX: std::sync::OnceLock<HashMap<String, &'static str>> = std::sync::OnceLock::new();
    INDEX
        .get_or_init(|| {
            SPDX_IDS
                .lines()
                .map(|id| (id.to_ascii_lowercase(), id))
                .collect()
        })
        .get(&candidate.to_ascii_lowercase())
        .copied()
}

/// Normalize a declared license string into an SPDX-style expression.
///
/// Cargo writes dual licenses as `MIT/Apache-2.0`; SPDX expects `MIT OR Apache-2.0`.
pub(crate) fn normalize_license_expression(license: &str) -> String {
    let license = license.trim();
    if license.contains('/') && !license.contains(char::is_whitespace) {
        license.replace('/', " OR ")
    } else {
        license.to_string()
    }
}

/// Whether a [`canonical_spdx_id`] names a license exception, valid only after `WITH`.
fn is_license_exception(id: &str) -> bool {
    matches!(
        id,
        "GPL-CC-1.0" | "Linux-syscall-note" | "LLGPL" | "SHL-2.0" | "SHL-2.1"
    ) || id.contains("exception") && !id.contains("-with-")
}

/// Whether `id` is what SPDX allows after `LicenseRef-` and `DocumentRef-`.
fn is_id_string(id: &str) -> bool {
    let valid = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-');
    !id.is_empty() && id.bytes().all(valid)
}

/// Operand of a license expression: a listed id, an id with the `+` operator, or a `LicenseRef-`.
fn spdx_license_operand(token: &str) -> Option<String> {
    if let Some(custom) = token.strip_prefix("LicenseRef-") {
        return is_id_string(custom).then(|| token.to_string());
    }
    let license = |id: &str| canonical_spdx_id(id).filter(|id| !is_license_exception(id));
    if let Some(id) = license(token) {
        return Some(id.to_string());
    }
    license(token.strip_suffix('+')?).map(|id| format!("{id}+"))
}

/// `license` as a valid SPDX license expression with canonical identifiers, or `None` when it is
/// free text (`SEE LICENSE IN LICENSE`), which SPDX validators reject.
pub(crate) fn spdx_license_expression(license: &str) -> Option<String> {
    license_expression(&normalize_license_expression(license), spdx_license_operand)
}

/// Whether `license` is a valid SPDX license expression as it stands, which may refer to a license
/// that another SPDX document defines.
pub(crate) fn is_spdx_license_expression(license: &str) -> bool {
    license_expression(license, |token| {
        let id = token
            .strip_prefix("DocumentRef-")
            .and_then(|rest| rest.split_once(':'));
        match id {
            Some((document, custom)) => (is_id_string(document)
                && custom.starts_with("LicenseRef-"))
            .then(|| spdx_license_operand(custom))?,
            None => spdx_license_operand(token),
        }
    })
    .is_some()
}

fn license_expression(license: &str, operand: fn(&str) -> Option<String>) -> Option<String> {
    let spaced = license.replace('(', " ( ").replace(')', " ) ");
    let mut out = String::new();
    let mut depth = 0usize;
    // `true` where the grammar wants a license or `(`, `false` where it wants an operator or `)`.
    let mut wants_operand = true;
    let mut tokens = spaced.split_whitespace();
    while let Some(token) = tokens.next() {
        match (wants_operand, token.to_ascii_uppercase().as_str()) {
            (true, "(") => {
                depth += 1;
                out.push('(');
            }
            (true, _) => {
                out.push_str(&operand(token)?);
                wants_operand = false;
            }
            (false, ")") => {
                depth = depth.checked_sub(1)?;
                out.push(')');
            }
            (false, "WITH") => {
                let exception = canonical_spdx_id(tokens.next()?)?;
                if out.ends_with(')') || !is_license_exception(exception) {
                    return None;
                }
                out.push_str(" WITH ");
                out.push_str(exception);
            }
            (false, operator @ ("AND" | "OR")) => {
                out.push_str(&format!(" {operator} "));
                wants_operand = true;
            }
            (false, _) => return None,
        }
    }
    (!wants_operand && depth == 0).then_some(out)
}

/// CycloneDX license entry: an `expression` for compound SPDX expressions, an `id` only for a known
/// SPDX identifier, and a free-form `name` otherwise (an unknown `id` is schema-invalid, and
/// validators reject other text as an expression).
fn license_to_cdx(license: &str) -> Value {
    let normalized = normalize_license_expression(license);
    if let Some(id) = canonical_spdx_id(&normalized) {
        return json!({ "license": { "id": id } });
    }
    match spdx_license_expression(license) {
        Some(expression) if expression.contains([' ', '(']) => json!({ "expression": expression }),
        _ => json!({ "license": { "name": normalized } }),
    }
}

/// CycloneDX license list. Up to version 1.6 it has either any number of licenses or a single
/// expression, so several licenses with an expression among them, which all apply, become one.
fn licenses_to_cdx(licenses: &[String]) -> Vec<Value> {
    let entries: Vec<Value> = licenses
        .iter()
        .filter(|license| !is_unknown_license(license))
        .map(|license| license_to_cdx(license))
        .collect();
    if entries.len() < 2 || entries.iter().all(|e| e.get("expression").is_none()) {
        return entries;
    }
    if let Ok(Some(expression)) = combined_license(licenses) {
        return vec![license_to_cdx(&expression)];
    }
    // Free text cannot be part of an expression: write each one as a name.
    entries
        .into_iter()
        .map(|entry| match entry.get("expression") {
            Some(expression) => json!({ "license": { "name": expression } }),
            None => entry,
        })
        .collect()
}

fn licenses_from_cdx(raw: Option<&Value>) -> Vec<String> {
    let mut out = Vec::new();
    let Some(items) = raw.and_then(Value::as_array) else {
        return out;
    };
    for item in items {
        if let Some(s) = item.as_str() {
            if !is_unknown_license(s) {
                out.push(s.to_string());
            }
            continue;
        }
        let Some(obj) = item.as_object() else {
            continue;
        };
        let license_obj = obj.get("license").and_then(Value::as_object).unwrap_or(obj);
        if let Some(ident) = license_obj
            .get("id")
            .or_else(|| license_obj.get("name"))
            .and_then(Value::as_str)
            && !is_unknown_license(ident)
        {
            out.push(ident.to_string());
        }
        if let Some(expr) = obj.get("expression").and_then(Value::as_str)
            && !is_unknown_license(expr)
        {
            out.push(expr.to_string());
        }
    }
    out
}

fn hashes_from_cdx(raw: Option<&Value>) -> BTreeMap<String, String> {
    let mut hashes = BTreeMap::new();
    let Some(items) = raw.and_then(Value::as_array) else {
        return hashes;
    };
    for item in items {
        if let Some(obj) = item.as_object()
            && let (Some(alg), Some(content)) = (
                obj.get("alg").and_then(Value::as_str),
                obj.get("content").and_then(Value::as_str),
            )
            && !alg.is_empty()
            && !content.is_empty()
        {
            hashes.insert(alg.to_string(), content.to_string());
        }
    }
    hashes
}

fn properties_from_cdx(raw: Option<&Value>) -> BTreeMap<String, String> {
    let mut props = BTreeMap::new();
    let Some(items) = raw.and_then(Value::as_array) else {
        return props;
    };
    for item in items {
        if let Some(obj) = item.as_object()
            && let (Some(name), Some(val)) = (
                obj.get("name").and_then(Value::as_str),
                obj.get("value").and_then(Value::as_str),
            )
            && !name.is_empty()
        {
            // The BSI taxonomy allows each property once; joined values fail the check for it.
            match props.entry(name.to_string()) {
                Entry::Occupied(mut known)
                    if name.starts_with("bsi:component:") && known.get() != val =>
                {
                    known.insert(format!("{}; {val}", known.get()));
                }
                Entry::Occupied(mut known) => {
                    known.insert(val.to_string());
                }
                Entry::Vacant(slot) => {
                    slot.insert(val.to_string());
                }
            }
        }
    }
    props
}

fn entity_from_cdx(raw: Option<&Value>) -> Option<SbomEntity> {
    let obj = raw?.as_object()?;
    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .map_or("", str::trim);
    let email = obj
        .get("email")
        .and_then(Value::as_str)
        .or_else(|| {
            obj.get("contact")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|c| c.get("email"))
                .and_then(Value::as_str)
        })
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let url = obj
        .get("url")
        .and_then(|u| {
            u.as_str()
                .or_else(|| u.as_array().and_then(|a| a.first()).and_then(Value::as_str))
        })
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    // An address alone identifies an entity too, which is all BSI TR-03183-2 asks for.
    let name = match name {
        "" => email.as_deref().or(url.as_deref())?,
        name => name,
    };
    Some(SbomEntity {
        name: name.to_string(),
        email: email.clone(),
        url: url.clone(),
    })
}

fn entity_to_cdx_supplier(entity: &SbomEntity) -> Value {
    let mut obj = Map::new();
    obj.insert("name".to_string(), json!(entity.name));
    if let Some(url) = &entity.url {
        obj.insert("url".to_string(), json!([url]));
    }
    if let Some(email) = &entity.email {
        obj.insert("contact".to_string(), json!([{ "email": email }]));
    }
    Value::Object(obj)
}

fn entity_to_cdx_author(entity: &SbomEntity) -> Value {
    let mut obj = Map::new();
    obj.insert("name".to_string(), json!(entity.name));
    if let Some(email) = &entity.email {
        obj.insert("email".to_string(), json!(email));
    }
    Value::Object(obj)
}

impl SbomEntity {
    /// Whether an email address or URL tells how to reach this entity.
    pub(crate) fn has_contact(&self) -> bool {
        self.email.is_some() || self.url.is_some()
    }
}

/// `(type, path without version and qualifiers)` of a PURL.
fn purl_type_and_path(purl: &str) -> Option<(&str, &str)> {
    let (kind, rest) = purl.strip_prefix("pkg:")?.split_once('/')?;
    let rest = rest.split(['?', '#']).next().unwrap_or(rest);
    // A scoped npm name starts with `@`, so the version follows the last one.
    let path = match rest.rsplit_once('@') {
        Some((path, _)) if !path.is_empty() => path,
        _ => rest,
    };
    Some((kind, path))
}

/// URL that downloads the package archive itself: the one the lockfile names, or the documented
/// location on the ecosystem's public registry. `None` when the package comes from elsewhere.
pub(crate) fn archive_url(component: &Component) -> Option<String> {
    if let Some(url) = component.properties.get(DOWNLOAD_URL_PROP) {
        return (!url.is_empty()).then(|| url.clone());
    }
    let purl = component.purl.as_deref()?;
    let version = component.version.as_deref()?;
    match purl_type_and_path(purl)?.0 {
        "nuget" => {
            let name = component.name.to_ascii_lowercase();
            let version = version.to_ascii_lowercase();
            Some(format!(
                "https://api.nuget.org/v3-flatcontainer/{name}/{version}/{name}.{version}.nupkg"
            ))
        }
        "cargo" | "golang" => hashfetch::archive_url(purl),
        _ => None,
    }
}

/// Page of the ecosystem's public registry that describes the package.
fn registry_page(component: &Component) -> Option<String> {
    // An empty download URL marks a package from a registry that is not public.
    if component
        .properties
        .get(DOWNLOAD_URL_PROP)
        .is_some_and(String::is_empty)
    {
        return None;
    }
    let (kind, path) = purl_type_and_path(component.purl.as_deref()?)?;
    let name = &component.name;
    let at = |base: String, version_prefix: &str, end: &str| match &component.version {
        Some(v) => format!("{base}{version_prefix}{v}{end}"),
        None => format!("{base}{end}"),
    };
    Some(match kind {
        "cargo" => at(format!("https://crates.io/crates/{name}"), "/", ""),
        "npm" => at(format!("https://www.npmjs.com/package/{name}"), "/v/", ""),
        "pypi" => at(format!("https://pypi.org/project/{name}"), "/", "/"),
        "golang" => at(format!("https://pkg.go.dev/{path}"), "@", ""),
        "maven" => format!("https://central.sonatype.com/artifact/{path}"),
        "nuget" => at(format!("https://www.nuget.org/packages/{name}"), "/", ""),
        "composer" => format!("https://packagist.org/packages/{path}"),
        "gem" => at(
            format!("https://rubygems.org/gems/{name}"),
            "/versions/",
            "",
        ),
        "conan" => format!("https://conan.io/center/recipes/{name}"),
        _ => return None,
    })
}

/// Repository URL of the component, from its metadata or from a PURL that names a repository.
fn repository_url(component: &Component) -> Option<String> {
    if let Some(url) = component.properties.get(VCS_URL_PROP)
        && !url.trim().is_empty()
    {
        return Some(url.trim().to_string());
    }
    let (kind, path) = purl_type_and_path(component.purl.as_deref()?)?;
    match kind {
        "github" => Some(format!("https://github.com/{path}")),
        "golang" => {
            let mut segments = path.split('/');
            let host = segments
                .next()
                .filter(|h| matches!(*h, "github.com" | "gitlab.com"))?;
            let (owner, repo) = (segments.next()?, segments.next()?);
            Some(format!("https://{host}/{owner}/{repo}"))
        }
        _ => None,
    }
}

/// CycloneDX `externalReferences`: the archive itself with its SHA-512 (`distribution`), the
/// registry page (`website`) and the repository (`vcs`).
fn external_references(component: &Component) -> Vec<Value> {
    let mut refs: Vec<Value> = Vec::new();
    if let Some(url) = archive_url(component) {
        let mut reference = json!({ "type": "distribution", "url": url });
        // SBOMs of older Ward versions, as other tools do, give the `contentHash` of a NuGet
        // lockfile here, which leaves out the signature and so does not match the file.
        let is_nuget = url.ends_with(".nupkg");
        if let Some(sha512) = valid_hash(component, "SHA-512").filter(|_| !is_nuget) {
            reference["hashes"] = json!([{ "alg": "SHA-512", "content": sha512 }]);
        }
        refs.push(reference);
    }
    if let Some(url) = registry_page(component) {
        refs.push(json!({ "type": "website", "url": url }));
    }
    if let Some(url) = repository_url(component) {
        refs.push(json!({ "type": "vcs", "url": url }));
    }
    refs
}

/// Well-formed digest of `component` for `algorithm`, however its name is spelled.
pub(crate) fn valid_hash<'a>(component: &'a Component, algorithm: &str) -> Option<&'a str> {
    let plain = |alg: &str| alg.to_ascii_uppercase().replace('-', "");
    component
        .hashes
        .iter()
        .find(|(alg, value)| plain(alg) == plain(algorithm) && is_valid_hash(alg, value))
        .map(|(_, value)| value.as_str())
}

/// File name of the archive: the one the lockfile states for every platform, or `true` with the
/// name the registry derives from package name and version. Wheels and modules have no such fixed
/// name.
pub(crate) fn component_filename(component: &Component) -> Option<(String, bool)> {
    if let Some(name) = component.properties.get(FILENAME_PROP) {
        return Some((name.clone(), false));
    }
    // The lockfile names other files than the one the registry would derive.
    if component.properties.contains_key(PLATFORM_FILES_PROP) {
        return None;
    }
    let (kind, _) = purl_type_and_path(component.purl.as_deref()?)?;
    let (name, version) = (&component.name, component.version.as_deref()?);
    let filename = match kind {
        "cargo" => format!("{name}-{version}.crate"),
        "gem" => format!("{name}-{version}.gem"),
        "nuget" => format!("{name}.{version}.nupkg").to_ascii_lowercase(),
        _ => return None,
    };
    Some((filename, true))
}

/// The component's properties as written: with the BSI TR-03183-2 `bsi:component:*` ones, and a
/// marker for each that was derived. A value that cannot be derived is left out.
pub(crate) fn effective_bsi_properties(component: &Component) -> BTreeMap<String, String> {
    let mut props = component.properties.clone();
    props.remove(VCS_URL_PROP);
    props.remove(DOWNLOAD_URL_PROP);
    let kind = component
        .purl
        .as_deref()
        .and_then(purl_type_and_path)
        .map_or("", |(kind, path)| match path.starts_with("opkg/") {
            true => "opkg",
            false => kind,
        });
    // An executable file, or a package: an archive whose content can be listed.
    let (executable, archive, structured) = match (component.component_type.as_str(), kind) {
        ("application", _) => (Some("executable"), Some("no archive"), Some("unstructured")),
        (
            _,
            "cargo" | "npm" | "pypi" | "golang" | "maven" | "nuget" | "gem" | "composer" | "pub"
            | "hex" | "cran" | "conan" | "deb" | "apk" | "rpm" | "opkg",
        ) => (Some("non-executable"), Some("archive"), Some("structured")),
        _ => (None, None, None),
    };
    let mut inferred: Vec<&str> = Vec::new();
    for (name, value) in [
        ("archive", archive),
        ("executable", executable),
        ("structured", structured),
    ] {
        if let (Entry::Vacant(slot), Some(value)) =
            (props.entry(format!("bsi:component:{name}")), value)
        {
            slot.insert(value.to_string());
            inferred.push(name);
        }
    }
    if let Some((filename, true)) = component_filename(component) {
        props.insert(FILENAME_PROP.to_string(), filename);
        inferred.push("filename");
    }
    if !inferred.is_empty() {
        props.insert(BSI_INFERRED_PROP.to_string(), inferred.join(","));
    }
    props
}

/// The component's properties as they are, or will be, in the written SBOM. Ward derives values only
/// for components it found itself; what someone else's file does not say stays unsaid.
pub(crate) fn bsi_properties<'a>(
    document: &SbomDocument,
    component: &'a Component,
) -> Cow<'a, BTreeMap<String, String>> {
    match is_generated(document) {
        true => Cow::Owned(effective_bsi_properties(component)),
        false => Cow::Borrowed(&component.properties),
    }
}

/// The fields of `component` whose value is not known.
fn unknown_fields(component: &Component) -> Vec<&'static str> {
    let has_hash = component.hashes.iter().any(|(a, v)| is_valid_hash(a, v));
    [
        ("supplier", component.supplier.is_none()),
        ("version", component.version.is_none()),
        (
            "license",
            component.licenses.iter().all(|l| is_unknown_license(l)),
        ),
        ("hash", !has_hash),
    ]
    .iter()
    .filter_map(|(name, unknown)| unknown.then_some(*name))
    .collect()
}

/// Whether Ward built `document` itself, so what it does not say is what Ward does not know,
/// rather than something the author of a file left out.
pub(crate) fn is_generated(document: &SbomDocument) -> bool {
    document.bom_format == "CycloneDX" && !document.raw.contains_key("bomFormat")
}

/// What `document` says about the completeness of the direct dependencies of `component`.
pub(crate) fn stated_completeness(
    document: &SbomDocument,
    component: &Component,
) -> Option<Completeness> {
    let stated = document
        .dependency_completeness
        .get(&component_ref(component))
        .copied();
    stated.or_else(|| is_generated(document).then_some(Completeness::Unknown))
}

/// What `document` says about the completeness of its root dependencies.
pub(crate) fn stated_root_completeness(document: &SbomDocument) -> Option<Completeness> {
    document
        .root_completeness
        .or_else(|| is_generated(document).then_some(Completeness::Unknown))
}

/// Whether `document` lists `id` as something that Ward does not write into another SBOM.
pub(crate) fn is_left_out(document: &SbomDocument, id: &str) -> bool {
    document.other_refs.contains(id) || document.file_refs.contains(id)
}

/// What can be said about the list `refs` when its entries that are no component of `document` are
/// not written. `is_component` tells the others.
pub(crate) fn written_completeness(
    document: &SbomDocument,
    refs: &[String],
    stated: Option<Completeness>,
    is_component: impl Fn(&str) -> bool,
) -> Option<Completeness> {
    let mut missing = refs.iter().filter(|r| !is_component(r)).peekable();
    if missing.peek().is_none() {
        return stated;
    }
    // Of an entry that the document does not list either, Ward knows nothing to state.
    let left_out = missing.any(|r| is_left_out(document, r));
    let stated = stated.or(left_out.then_some(Completeness::Incomplete));
    stated.map(|known| known.min(Completeness::Incomplete))
}

/// Report BSI TR-03183-2 field completeness gaps on an [`SbomDocument`].
///
/// Flags components with missing license metadata (which are omitted from CycloneDX `licenses`
/// rather than written as `NOASSERTION`) and components whose creator/author is not known.
pub fn bsi_compliance_warnings(document: &SbomDocument) -> Vec<String> {
    use crate::sbom::compliance::{Check, Profile, run_check};
    [Check::ComponentLicense, Check::ComponentSupplier]
        .into_iter()
        .filter_map(|check| run_check(check, document))
        .map(|msg| format!("{}: {msg}", Profile::Bsi.label()))
        .collect()
}

/// Load a CycloneDX JSON file directly if `path` is a readable file with `"bomFormat": "CycloneDX"`.
pub fn load_cyclonedx_file(path: &Path) -> Option<Map<String, Value>> {
    if !path.is_file() {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    let Value::Object(map) = serde_json::from_str::<Value>(&text).ok()? else {
        return None;
    };
    let is_cdx = map
        .get("bomFormat")
        .and_then(Value::as_str)
        .map(|s| s.eq_ignore_ascii_case("cyclonedx"))
        .unwrap_or(false);
    if is_cdx { Some(map) } else { None }
}

/// The first usable entity in the fields that name who created something, preferring one that can
/// be contacted. CycloneDX has one object there, but the BSI examples show an array.
fn first_entity(candidates: &[Option<&Value>]) -> Option<SbomEntity> {
    let entities: Vec<SbomEntity> = candidates
        .iter()
        .flatten()
        .flat_map(|value| match value {
            Value::Array(items) => items.iter().collect(),
            other => vec![*other],
        })
        .filter_map(|value| entity_from_cdx(Some(value)))
        .filter(|entity| entity.name != LEGACY_AUTHOR)
        .collect();
    let contact = entities.iter().position(SbomEntity::has_contact);
    entities.into_iter().nth(contact.unwrap_or(0))
}

/// Normalize a single raw CycloneDX component object.
pub fn normalize_component(raw: &Map<String, Value>) -> Option<Component> {
    let name = raw.get("name").and_then(Value::as_str)?;
    if name.is_empty() {
        return None;
    }
    let purl =
        normalize_purl(raw.get("purl").and_then(Value::as_str)).or_else(|| synthesize_purl(raw));
    let bom_ref = raw
        .get("bom-ref")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| purl.clone());
    let skipped_reason = if purl.is_some() {
        None
    } else {
        Some("invalid or missing PURL".to_string())
    };
    let version = raw.get("version").and_then(|v| match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    });
    let properties = properties_from_cdx(raw.get("properties"));
    let supplier = first_entity(&[
        raw.get("manufacturer"),
        raw.get("supplier"),
        raw.get("authors"),
    ])
    // Older versions wrote the registry when they did not know the supplier.
    .filter(|_| {
        properties.get("ward:supplier:source").map(String::as_str) != Some("registry-fallback")
    });
    let mut hashes = hashes_from_cdx(raw.get("hashes"));
    for (alg, value) in distribution_hashes(raw) {
        let known = hashes.get(&alg).is_some_and(|v| is_valid_hash(&alg, v));
        if !known {
            hashes.insert(alg, value);
        }
    }
    Some(Component {
        component_type: raw
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("library")
            .to_string(),
        bom_ref,
        name: name.to_string(),
        version,
        purl,
        supplier,
        licenses: licenses_from_cdx(raw.get("licenses")),
        hashes,
        dependencies: Vec::new(),
        properties,
        skipped_reason,
    })
}

/// Hashes on the `distribution` references, where BSI TR-03183-2 places the hash of the deployable
/// component.
pub(crate) fn distribution_hashes(raw: &Map<String, Value>) -> BTreeMap<String, String> {
    raw.get("externalReferences")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|r| r.get("type").and_then(Value::as_str) == Some("distribution"))
        .flat_map(|r| hashes_from_cdx(r.get("hashes")))
        .collect()
}

/// Every component (or service) in `list`, including those nested under the same `key`.
///
/// Nesting means assembly, not dependency, so it adds no dependency edge. The walk keeps its own
/// stack, so depth is limited only by the JSON parser and nothing is dropped.
fn flatten<'a>(list: Option<&'a Value>, key: &str, out: &mut Vec<&'a Map<String, Value>>) {
    let children = |list: Option<&'a Value>| list.and_then(Value::as_array).into_iter().flatten();
    let mut stack: Vec<&Value> = children(list).rev().collect();
    while let Some(raw) = stack.pop() {
        if let Some(obj) = raw.as_object() {
            out.push(obj);
            stack.extend(children(obj.get(key)).rev());
        }
    }
}

/// Like [`parse_cyclonedx`], for a scan: also returns the described component when it has a PURL.
pub(crate) fn parse_cyclonedx_target(
    payload: &Map<String, Value>,
) -> (SbomDocument, Option<Component>) {
    let document = parse_cyclonedx(payload);
    let root = payload
        .get("metadata")
        .and_then(|m| m.get("component"))
        .and_then(Value::as_object)
        .filter(|c| {
            let purl = c.get("purl").and_then(Value::as_str);
            purl.is_some_and(|purl| !purl.trim().is_empty())
        })
        .and_then(|raw| {
            // Components nested in the root are part of it, which does not make it the product.
            let id = raw.get("bom-ref").or_else(|| raw.get("purl"));
            let dependencies = id
                .and_then(Value::as_str)
                .and_then(|id| dependency_graph(payload).remove(id));
            Some(Component {
                dependencies: dependencies.unwrap_or_default(),
                ..normalize_component(raw)?
            })
        });
    (document, root)
}

/// Every component object of a CycloneDX document except the root one.
pub(crate) fn raw_components(payload: &Map<String, Value>) -> Vec<&Map<String, Value>> {
    let root = payload.get("metadata").and_then(|m| m.get("component"));
    let mut out = Vec::new();
    flatten(payload.get("components"), "components", &mut out);
    flatten(
        root.and_then(|c| c.get("components")),
        "components",
        &mut out,
    );
    out.retain(|component| !is_image_os(component));
    out
}

/// The entries of the `dependencies` graph.
fn dependency_graph(payload: &Map<String, Value>) -> HashMap<&str, Vec<String>> {
    let entries = payload.get("dependencies").and_then(Value::as_array);
    entries
        .into_iter()
        .flatten()
        .filter_map(|item| {
            let targets = item.get("dependsOn").and_then(Value::as_array);
            let targets = targets.into_iter().flatten().filter_map(Value::as_str);
            let id = item.get("ref").and_then(Value::as_str)?;
            Some((id, targets.map(ToString::to_string).collect()))
        })
        .collect()
}

/// What the `compositions` state about the dependencies of each ref.
fn completeness_from_cdx(payload: &Map<String, Value>) -> BTreeMap<String, Completeness> {
    let mut out: BTreeMap<String, Completeness> = BTreeMap::new();
    let compositions = payload.get("compositions").and_then(Value::as_array);
    for composition in compositions.into_iter().flatten() {
        let stated = match composition.get("aggregate").and_then(Value::as_str) {
            Some("complete") => Completeness::Complete,
            Some("unknown") => Completeness::Unknown,
            Some(aggregate) if aggregate.starts_with("incomplete") => Completeness::Incomplete,
            _ => continue,
        };
        // BSI TR-03183-2 accepts either list.
        for id in ["dependencies", "assemblies"]
            .iter()
            .filter_map(|key| composition.get(*key).and_then(Value::as_array))
            .flatten()
            .filter_map(Value::as_str)
        {
            let known = out.entry(id.to_string()).or_insert(stated);
            *known = (*known).min(stated);
        }
    }
    out
}

/// Parse a CycloneDX JSON object into a normalized [`SbomDocument`], preserving `dependencies`.
///
/// Components nested in other components, or in the root component, are listed like top-level ones.
pub fn parse_cyclonedx(payload: &Map<String, Value>) -> SbomDocument {
    let metadata_raw = payload.get("metadata").and_then(Value::as_object);
    let component_raw = metadata_raw
        .and_then(|m| m.get("component"))
        .and_then(Value::as_object);

    let mut tools = Vec::new();
    if let Some(tools_raw) = metadata_raw.and_then(|m| m.get("tools")) {
        let items: Option<&Vec<Value>> = if let Some(obj) = tools_raw.as_object() {
            obj.get("components")
                .or_else(|| obj.get("services"))
                .and_then(Value::as_array)
        } else {
            tools_raw.as_array()
        };
        if let Some(list) = items {
            for item in list {
                if let Some(obj) = item.as_object()
                    && let Some(name) = obj.get("name").and_then(Value::as_str)
                    && !name.is_empty()
                {
                    tools.push(SbomTool {
                        name: name.to_string(),
                        version: obj
                            .get("version")
                            .and_then(Value::as_str)
                            .map(ToString::to_string),
                    });
                }
            }
        }
    }

    let parsed_ts = metadata_raw
        .and_then(|m| m.get("timestamp"))
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<Timestamp>().ok());

    let mut components: Vec<Component> = raw_components(payload)
        .into_iter()
        .filter_map(normalize_component)
        .collect();

    let root_ref = component_raw
        .and_then(|c| c.get("bom-ref").or_else(|| c.get("purl")))
        .and_then(Value::as_str)
        .map(ToString::to_string);

    let dep_map = dependency_graph(payload);
    let mut root_dependencies = root_ref
        .as_deref()
        .and_then(|r| dep_map.get(r).cloned())
        .unwrap_or_default();

    let mut with_entry: HashSet<String> = dep_map.keys().map(ToString::to_string).collect();
    for comp in &mut components {
        if let Some(deps) = comp
            .bom_ref
            .as_deref()
            .and_then(|r| dep_map.get(r))
            .or_else(|| comp.purl.as_deref().and_then(|p| dep_map.get(p)))
        {
            comp.dependencies = deps.clone();
            with_entry.extend(comp.bom_ref.clone());
        }
    }
    // BSI TR-03183-2 also accepts the components nested in the product as its list.
    let nested = component_raw.and_then(|c| c.get("components"));
    if root_ref.as_ref().is_none_or(|r| !with_entry.contains(r)) {
        root_dependencies = nested
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|c| normalize_component(c.as_object()?))
            .map(|c| component_ref(&c))
            .collect();
    }
    if let Some(root) = &root_ref
        && (!root_dependencies.is_empty() || components.is_empty())
    {
        with_entry.insert(root.clone());
    }

    let mut dependency_completeness = completeness_from_cdx(payload);
    // CycloneDX: the dependencies of what has no entry in the graph may not be known, whatever a
    // composition says about its assembly.
    for (id, stated) in &mut dependency_completeness {
        if *stated == Completeness::Complete && !with_entry.contains(id) {
            *stated = match root_ref.as_ref() == Some(id) {
                // The document has components, and does not say which of them the product needs.
                true => Completeness::Incomplete,
                false => Completeness::Unknown,
            };
        }
    }
    let mut root_completeness = root_ref
        .as_deref()
        .and_then(|r| dependency_completeness.remove(r));

    let mut services = Vec::new();
    flatten(payload.get("services"), "services", &mut services);
    let other_refs = services
        .iter()
        .filter_map(|s| s.get("bom-ref").and_then(Value::as_str))
        .map(ToString::to_string)
        .collect();

    let root_properties = properties_from_cdx(component_raw.and_then(|c| c.get("properties")));
    let is_unknown = |field: &str| {
        root_properties
            .get(UNKNOWN_PROP)
            .is_some_and(|fields| fields.split(',').any(|f| f == field))
    };
    let root_text = |key: &str| {
        component_raw
            .and_then(|c| c.get(key))
            .and_then(Value::as_str)
            .filter(|_| !is_unknown(key))
            .map(ToString::to_string)
    };
    let mut product_version = root_text("version");
    // Files of older versions, which had no `compositions`, passed off a made-up version and a
    // guessed list of direct dependencies as facts.
    let is_legacy =
        !payload.contains_key("compositions") && tools.iter().any(|t| t.name == "ward-native");
    if is_legacy {
        product_version = product_version.filter(|v| v != "0.0.0");
        root_completeness = Some(Completeness::Unknown);
    }

    let serial_number = payload
        .get("serialNumber")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("urn:uuid:{}", Uuid::new_v4()));

    let version = payload
        .get("version")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(1);

    SbomDocument {
        bom_format: payload
            .get("bomFormat")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("CycloneDX")
            .to_string(),
        spec_version: payload
            .get("specVersion")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("1.6")
            .to_string(),
        serial_number,
        version,
        metadata: SbomMetadata {
            timestamp: parsed_ts,
            name: root_text("name"),
            version: product_version,
            component_type: component_raw
                .and_then(|c| c.get("type"))
                .and_then(Value::as_str)
                .unwrap_or("application")
                .to_string(),
            author: first_entity(&[
                metadata_raw.and_then(|m| m.get("manufacturer")),
                metadata_raw.and_then(|m| m.get("authors")),
            ]),
            supplier: first_entity(&[
                component_raw.and_then(|c| c.get("manufacturer")),
                component_raw.and_then(|c| c.get("supplier")),
                metadata_raw.and_then(|m| m.get("supplier")),
            ]),
            tools,
            lifecycle: metadata_raw
                .and_then(|m| m.get("lifecycles"))
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|l| l.get("phase"))
                .and_then(Value::as_str)
                .map(ToString::to_string),
            image: None,
        },
        components,
        root_dependencies,
        root_completeness,
        dependency_completeness,
        other_refs,
        raw: payload.clone(),
        ..SbomDocument::default()
    }
}

pub(crate) fn component_ref(component: &Component) -> String {
    component
        .bom_ref
        .clone()
        .or_else(|| component.purl.clone())
        .unwrap_or_else(|| {
            format!(
                "{}@{}",
                component.name,
                component.version.as_deref().unwrap_or("unknown")
            )
        })
}

/// Rebuild a CycloneDX 1.6 JSON value from a normalized [`SbomDocument`], including `dependencies`.
pub fn serialize_cyclonedx(document: &SbomDocument) -> Value {
    if !document.raw.is_empty() {
        let mut out = document.raw.clone();
        out.entry("bomFormat".to_string())
            .or_insert_with(|| Value::String("CycloneDX".to_string()));
        out.entry("specVersion".to_string())
            .or_insert_with(|| Value::String(document.spec_version.clone()));
        // Any change would break the signature of the author.
        if !out.contains_key("signature") {
            state_lookup(&mut out, document.not_looked_up);
            out.entry("serialNumber".to_string())
                .or_insert_with(|| Value::String(document.serial_number.clone()));
        }
        return Value::Object(out);
    }

    let metadata = &document.metadata;
    let root_name = metadata.name.as_deref().unwrap_or("unknown");
    let root_ref = match &metadata.version {
        Some(version) => format!("pkg:generic/{root_name}@{version}"),
        None => format!("pkg:generic/{root_name}"),
    };

    let mut components: Vec<Value> = document
        .components
        .iter()
        .map(|component| {
            let mut item = Map::new();
            item.insert("type".to_string(), json!(component.component_type));
            item.insert("bom-ref".to_string(), json!(component_ref(component)));
            item.insert("name".to_string(), json!(component.name));
            if let Some(version) = &component.version {
                item.insert("version".to_string(), json!(version));
            }
            if let Some(purl) = &component.purl {
                item.insert("purl".to_string(), json!(purl));
            }
            // "Test and other non-runtime purposes". What is only for development gets no scope but
            // the property: a bundler can put it into the product.
            if component.dependency_scope() == Some(DependencyScope::Test) {
                item.insert("scope".to_string(), json!("excluded"));
            }
            if let Some(supplier) = &component.supplier {
                // Ward reads it from the author metadata of the package, so it is the creator too.
                let entity = entity_to_cdx_supplier(supplier);
                item.insert("manufacturer".to_string(), entity.clone());
                item.insert("supplier".to_string(), entity);
            }
            let lics = licenses_to_cdx(&component.licenses);
            if !lics.is_empty() {
                item.insert("licenses".to_string(), Value::Array(lics));
            }
            let hashes: Vec<Value> = component
                .hashes
                .iter()
                .filter(|(alg, content)| is_valid_hash(alg, content))
                .map(|(alg, content)| json!({ "alg": alg, "content": content }))
                .collect();
            if !hashes.is_empty() {
                item.insert("hashes".to_string(), Value::Array(hashes));
            }
            let ext_refs = external_references(component);
            if !ext_refs.is_empty() {
                item.insert("externalReferences".to_string(), Value::Array(ext_refs));
            }
            let mut properties = bsi_properties(document, component).into_owned();
            let unknown = unknown_fields(component);
            if !unknown.is_empty() {
                properties.insert(UNKNOWN_PROP.to_string(), unknown.join(","));
            }
            let mut properties: Vec<Value> = properties
                .iter()
                .map(|(k, v)| json!({ "name": k, "value": v }))
                .collect();
            let found = document.occurrences.get(&component_key(component));
            if let Some(found) = found {
                let files = found.files.iter();
                let occurrences: Vec<Value> =
                    files.map(|file| json!({ "location": file })).collect();
                item.insert(
                    "evidence".to_string(),
                    json!({ "occurrences": occurrences }),
                );
                if found.more {
                    properties
                        .push(json!({ "name": OCCURRENCES_INCOMPLETE_PROP, "value": "true" }));
                }
            }
            if !properties.is_empty() {
                item.insert("properties".to_string(), Value::Array(properties));
            }
            Value::Object(item)
        })
        .collect();
    let image = metadata.image.as_ref();
    components.extend(image.and_then(ImageIdentity::cyclonedx_os));

    // A missing entry means that the dependencies are not known; an empty one that there are none.
    let mut dependencies: Vec<Value> = Vec::with_capacity(document.components.len() + 1);
    let mut stated: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    let mut seen: HashSet<String> = HashSet::new();
    let root = (
        root_ref.clone(),
        &document.root_dependencies,
        stated_root_completeness(document),
    );
    let own = document.components.iter().map(|component| {
        (
            component_ref(component),
            &component.dependencies,
            stated_completeness(document, component),
        )
    });
    for (id, depends_on, completeness) in std::iter::once(root).chain(own) {
        if !seen.insert(id.clone()) {
            continue;
        }
        let mut unique = HashSet::new();
        let targets: Vec<&String> = depends_on
            .iter()
            .filter(|d| !is_left_out(document, d) && unique.insert(*d))
            .collect();
        // Files of an SPDX document are not in the written one.
        let completeness = written_completeness(document, depends_on, completeness, |d| {
            !is_left_out(document, d)
        });
        if !targets.is_empty() || completeness == Some(Completeness::Complete) {
            dependencies.push(json!({ "ref": id, "dependsOn": targets }));
        }
        let aggregate = match completeness {
            Some(Completeness::Complete) => "complete",
            Some(Completeness::Incomplete) => "incomplete",
            Some(Completeness::Unknown) => "unknown",
            // The document that is converted does not say, so neither does the written one.
            None => continue,
        };
        stated.entry(aggregate).or_default().insert(id);
    }
    let compositions: Vec<Value> = stated
        .iter()
        .map(|(aggregate, refs)| json!({ "aggregate": aggregate, "dependencies": refs }))
        .collect();

    let ts = document.metadata.timestamp.unwrap_or_else(Timestamp::now);
    let tools: Vec<Value> = document
        .metadata
        .tools
        .iter()
        .map(|t| {
            let mut m = Map::new();
            m.insert("type".to_string(), json!("application"));
            m.insert("name".to_string(), json!(t.name));
            if let Some(v) = &t.version {
                m.insert("version".to_string(), json!(v));
            }
            Value::Object(m)
        })
        .collect();

    let mut root = json!({
        "type": metadata.component_type,
        "bom-ref": root_ref,
        "name": root_name,
    });
    let mut unknown = Vec::new();
    if metadata.name.is_none() {
        unknown.push("name");
    }
    match &metadata.version {
        Some(version) => root["version"] = json!(version),
        None => unknown.push("version"),
    }
    match &metadata.supplier {
        Some(supplier) => {
            root["manufacturer"] = entity_to_cdx_supplier(supplier);
            root["supplier"] = entity_to_cdx_supplier(supplier);
        }
        None => unknown.push("supplier"),
    }
    let unknown_property = |fields: &str| json!([{ "name": UNKNOWN_PROP, "value": fields }]);
    if !unknown.is_empty() {
        root["properties"] = unknown_property(&unknown.join(","));
    }
    if let Some(image) = image {
        if let Some(purl) = image.purl() {
            root["purl"] = json!(purl);
        }
        if let Some((alg, content)) = image.manifest_hash() {
            root["hashes"] = json!([{ "alg": alg, "content": content }]);
        }
        let mut properties = image.cyclonedx_properties();
        if !properties.is_empty() {
            if let Some(Value::Array(own)) = root.get_mut("properties").map(Value::take) {
                properties.splice(0..0, own);
            }
            root["properties"] = Value::Array(properties);
        }
    }

    let mut metadata_obj = Map::new();
    metadata_obj.insert("timestamp".to_string(), json!(ts.to_string()));
    match &metadata.author {
        Some(author) => {
            metadata_obj.insert("authors".to_string(), json!([entity_to_cdx_author(author)]));
            if author.has_contact() {
                metadata_obj.insert("manufacturer".to_string(), entity_to_cdx_supplier(author));
            }
        }
        // The author is who runs Ward, never Ward itself.
        None => {
            metadata_obj.insert("properties".to_string(), unknown_property("author"));
        }
    }
    if let Some(supplier) = &metadata.supplier {
        metadata_obj.insert("supplier".to_string(), entity_to_cdx_supplier(supplier));
    }
    metadata_obj.insert("component".to_string(), root);
    metadata_obj.insert("tools".to_string(), json!({ "components": tools }));
    if let Some(phase) = &document.metadata.lifecycle {
        metadata_obj.insert("lifecycles".to_string(), json!([{ "phase": phase }]));
    }

    let mut out = json!({
        "bomFormat": "CycloneDX",
        // An SPDX document that is converted has the version of that format.
        "specVersion": match document.bom_format.as_str() {
            "CycloneDX" => document.spec_version.as_str(),
            _ => "1.6",
        },
        "serialNumber": document.serial_number,
        "version": document.version,
        "metadata": Value::Object(metadata_obj),
        "components": components,
        "dependencies": dependencies,
        "compositions": compositions,
    });
    if document.not_looked_up
        && let Some(out) = out.as_object_mut()
    {
        state_lookup(out, true);
    }
    out
}

/// Whether a CycloneDX document says that nothing was looked up.
pub fn states_no_lookup(document: &Map<String, Value>) -> bool {
    let properties = document
        .get("metadata")
        .and_then(|m| m.get("properties"))
        .and_then(Value::as_array);
    properties.is_some_and(|known| known.iter().any(|p| p["name"] == LOOKUP_PROP))
}

/// Say in the metadata of `document` that nothing was looked up, or take the statement of an earlier
/// scan out, as this one did look.
fn state_lookup(document: &mut Map<String, Value>, not_looked_up: bool) {
    let known = document
        .get_mut("metadata")
        .and_then(|m| m.get_mut("properties"))
        .and_then(Value::as_array_mut);
    if let Some(known) = known {
        known.retain(|p| p["name"] != LOOKUP_PROP);
    }
    if !not_looked_up {
        return;
    }
    let metadata = document.entry("metadata").or_insert_with(|| json!({}));
    let Some(metadata) = metadata.as_object_mut() else {
        return;
    };
    let properties = metadata.entry("properties").or_insert_with(|| json!([]));
    if let Some(properties) = properties.as_array_mut() {
        properties.push(json!({ "name": LOOKUP_PROP, "value": NOT_LOOKED_UP }));
    }
}

#[cfg(test)]
mod license_serialization_tests {
    use super::*;

    #[test]
    fn malformed_hashes_are_rejected() {
        assert!(is_valid_hash("SHA-256", &"a".repeat(64)));
        assert!(is_valid_hash("SHA-512", &"F".repeat(128)));
        assert!(!is_valid_hash("SHA-512", "000000"));
        assert!(!is_valid_hash("SHA-512", &"a".repeat(130)));
        assert!(!is_valid_hash("SHA-256", &"g".repeat(64)));
        assert!(!is_valid_hash("SHA-256", &"a".repeat(128))); // right charset, wrong algorithm
    }

    #[test]
    fn spdx_expressions_are_validated_and_canonicalized() {
        for (raw, expected) in [
            ("mit", Some("MIT")),
            ("MIT/X11", Some("MIT OR X11")),
            (
                "(MIT or Apache-2.0) AND BSD-3-Clause",
                Some("(MIT OR Apache-2.0) AND BSD-3-Clause"),
            ),
            (
                "Apache-2.0 WITH LLVM-exception",
                Some("Apache-2.0 WITH LLVM-exception"),
            ),
            ("Apache-2.0+", Some("Apache-2.0+")),
            ("LicenseRef-Acme-1", Some("LicenseRef-Acme-1")),
            ("SEE LICENSE IN LICENSE", None),
            ("Custom OR MIT", None),
            ("MIT OR", None),
            ("(MIT", None),
            ("MIT)", None),
            ("()", None),
            ("MIT WITH Apache-2.0", None),
            ("LLVM-exception", None),
            ("", None),
        ] {
            assert_eq!(spdx_license_expression(raw).as_deref(), expected, "{raw}");
        }
    }

    #[test]
    fn nested_components_are_listed_without_dependency_edges() {
        let payload = json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": { "component": {
                "name": "root", "bom-ref": "root", "type": "application",
                "components": [{ "name": "in-root", "purl": "pkg:npm/in-root@1.0.0" }],
            }},
            "components": [
                { "name": "app", "bom-ref": "app", "purl": "pkg:npm/app@1.0.0", "components": [
                    { "components": [{ "name": "deep", "purl": "pkg:npm/deep@1.0.0" }] },
                    { "name": "lodash", "bom-ref": "app|lodash", "purl": "pkg:npm/lodash@4.17.20" },
                ]},
                { "name": "ms", "bom-ref": "ms", "purl": "pkg:npm/ms@2.0.0" },
            ],
            "dependencies": [{ "ref": "app|lodash", "dependsOn": ["ms"] }],
        });
        let doc = parse_cyclonedx(payload.as_object().expect("object"));
        let names: Vec<&str> = doc.components.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["app", "deep", "lodash", "ms", "in-root"]);
        assert!(doc.components[0].dependencies.is_empty());
        assert_eq!(doc.components[2].dependencies, ["ms"]);
    }

    #[test]
    fn license_forms_follow_the_cyclonedx_schema() {
        // Known SPDX id (case is canonicalized).
        assert_eq!(license_to_cdx("mit"), json!({ "license": { "id": "MIT" } }));
        // Cargo's slash notation becomes an OR expression.
        assert_eq!(
            license_to_cdx("MIT/Apache-2.0"),
            json!({ "expression": "MIT OR Apache-2.0" })
        );
        // Compound expressions stay expressions.
        assert_eq!(
            license_to_cdx("(MIT OR Apache-2.0) AND BSD-3-Clause"),
            json!({ "expression": "(MIT OR Apache-2.0) AND BSD-3-Clause" })
        );
        // Not a SPDX id: a free-form name, never an invalid `id`.
        assert_eq!(
            license_to_cdx("Custom Corp EULA"),
            json!({ "license": { "name": "Custom Corp EULA" } })
        );
        // From RPM packages: operators do not make text an SPDX expression.
        for text in [
            "LGPLv2+ and GPLv3+",
            "BSD or GPLv2",
            "Copyright only AND MIT",
        ] {
            assert_eq!(license_to_cdx(text), json!({ "license": { "name": text } }));
        }
    }

    #[test]
    fn an_expression_is_never_listed_next_to_another_license() {
        for (licenses, expected) in [
            (
                &["MIT", "Custom EULA"][..],
                json!([{ "license": { "id": "MIT" } }, { "license": { "name": "Custom EULA" } }]),
            ),
            (
                &["Zlib", "MIT OR GPL-2.0-only", "MIT/Apache-2.0"],
                json!([{ "expression":
                    "Zlib AND (MIT OR GPL-2.0-only) AND (MIT OR Apache-2.0)" }]),
            ),
            // The same choice twice, and a value that says nothing.
            (
                &["MIT OR Zlib", "NOASSERTION", "MIT/Zlib"],
                json!([{ "expression": "MIT OR Zlib" }]),
            ),
            (
                &["MIT", "MIT WITH LLVM-exception"],
                json!([{ "expression": "MIT AND MIT WITH LLVM-exception" }]),
            ),
            (
                &["MIT", "MIT OR Zlib", "Custom EULA"],
                json!([
                    { "license": { "id": "MIT" } },
                    { "license": { "name": "MIT OR Zlib" } },
                    { "license": { "name": "Custom EULA" } },
                ]),
            ),
        ] {
            let licenses: Vec<String> = licenses.iter().map(ToString::to_string).collect();
            assert_eq!(json!(licenses_to_cdx(&licenses)), expected);
        }
    }
}
