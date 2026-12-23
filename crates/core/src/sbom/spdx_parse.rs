//! Reading SPDX 2.3 JSON and SPDX 3.0.1 JSON-LD into the normalized [`SbomDocument`], so the
//! compliance profiles can check SBOMs that are not CycloneDX.
//!
//! Only what the profiles look at is read: document metadata, packages with their versions, PURLs,
//! hashes, licenses and suppliers, and the dependency graph.

use std::collections::{BTreeMap, HashMap, HashSet};

use jiff::Timestamp;
use serde_json::{Map, Value};

use crate::models::{Completeness, Component, DependencyScope, SbomDocument, SbomEntity, SbomTool};
use crate::sbom::cyclonedx::{BSI_INFERRED_PROP, is_unknown_license, is_valid_hash, valid_hash};
use crate::sbom::native::rpm::LICENSE_PROP;
use crate::sbom::native::util::FILENAME_PROP;
use crate::sbom::occurrences::FOUND_COMMENT;
use crate::sbom::spdx::RPM_LICENSE_COMMENT;
use crate::sbom::spdx3::{INFERRED_COMMENT, NO_ASSERTION_ELEMENT, NONE_ELEMENT, UNSTATED_COMMENT};

/// Parse an SPDX 2.3 or 3.0.1 JSON document; `None` when `payload` is neither.
///
/// The only package a document describes is its root and ends up in the metadata. When it describes
/// several, they all are components.
pub fn parse_spdx(payload: &Map<String, Value>) -> Option<SbomDocument> {
    parse(payload).map(|(document, _)| document)
}

/// Like [`parse_spdx`], for a scan: also returns the root when it has a PURL.
pub(crate) fn parse_spdx_target(
    payload: &Map<String, Value>,
) -> Option<(SbomDocument, Option<Component>)> {
    let (document, root) = parse(payload)?;
    Some((document, root.filter(|r| r.purl.is_some())))
}

/// The document, and its root package when there is exactly one.
fn parse(payload: &Map<String, Value>) -> Option<(SbomDocument, Option<Component>)> {
    if let Some(version) = payload.get("spdxVersion").and_then(Value::as_str) {
        return version.starts_with("SPDX-2.").then(|| parse_v2(payload));
    }
    let context = payload.get("@context")?.to_string();
    if !context.contains("spdx.org/rdf/3") {
        return None;
    }
    payload.get("@graph")?.as_array().map(|g| parse_v3(g))
}

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

fn list<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// The string at `key`, or the strings in the list there.
fn ids<'a>(value: &'a Value, key: &str) -> impl Iterator<Item = &'a str> {
    text(value, key)
        .into_iter()
        .chain(list(value, key).iter().filter_map(Value::as_str))
}

/// The value without surrounding space, or `None` when nothing is left.
fn filled(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(ToString::to_string)
}

/// The first of `entities`, preferring one that can be contacted.
fn preferred(entities: Vec<SbomEntity>) -> Option<SbomEntity> {
    let contact = entities.iter().position(SbomEntity::has_contact);
    entities.into_iter().nth(contact.unwrap_or(0))
}

/// Take what is no element out of SPDX 2 relationship `targets`, and return what it says about the
/// completeness of the list.
fn split_statement(targets: &mut Vec<String>) -> Option<Completeness> {
    let has_unknown = targets.iter().any(|t| t == "NOASSERTION");
    let has_none = targets.iter().any(|t| t == "NONE");
    targets.retain(|t| !matches!(t.as_str(), "NONE" | "NOASSERTION"));
    match (has_unknown, targets.is_empty()) {
        (true, true) => Some(Completeness::Unknown),
        (true, false) => Some(Completeness::Incomplete),
        (false, _) => has_none.then_some(Completeness::Complete),
    }
}

fn timestamp(value: Option<&str>) -> Option<Timestamp> {
    value.and_then(|s| s.parse::<Timestamp>().ok())
}

/// `SHA512` / `sha512` to the CycloneDX spelling `SHA-512` the checks use.
fn hash_name(algorithm: &str) -> String {
    let upper = algorithm.to_ascii_uppercase();
    match upper.strip_prefix("SHA") {
        Some(bits) if !bits.starts_with(['-', '3']) => format!("SHA-{bits}"),
        _ => upper,
    }
}

/// `Organization: ACME (a@b.c)` or `Person: Jane Doe`.
fn entity_v2(raw: &str) -> Option<SbomEntity> {
    let rest = raw
        .strip_prefix("Organization:")
        .or_else(|| raw.strip_prefix("Person:"))?
        .trim();
    // A name can have parentheses of its own: `Jane Doe (ACME) (a@b.c)`.
    let contact = rest
        .strip_suffix(')')
        .and_then(|rest| rest.rsplit_once(" ("))
        .filter(|(_, email)| email.is_empty() || email.contains('@'));
    let (name, email) = match contact {
        Some((name, email)) => (name, Some(email.to_string())),
        None => (rest, None),
    };
    (!name.is_empty()).then(|| SbomEntity {
        name: name.to_string(),
        email: email.filter(|e| !e.is_empty()),
        url: None,
    })
}

/// What Ward writes when a declared license is no SPDX expression.
const LICENSE_COMMENT: &str = "Declared license is not an SPDX expression: ";

/// What Ward writes when the lockfile states what a package is used for: the last line of the
/// package's comment.
pub(super) const SCOPE_COMMENT: &str = "Use of the package, as the lockfile states it: ";

/// Split the lines that Ward adds to the `comment` of a package from it: the files the package was
/// found in, which are not read back, and its scope, which is.
fn split_comment(comment: Option<&str>) -> (Option<&str>, Option<DependencyScope>) {
    let Some(mut rest) = comment else {
        return (None, None);
    };
    let last_line = |text: &'_ str| text.rfind('\n').map_or(0, |at| at + 1);
    let start = last_line(rest);
    let scope = rest[start..]
        .strip_prefix(SCOPE_COMMENT)
        .and_then(DependencyScope::parse);
    if scope.is_some() {
        rest = rest[..start].trim_end_matches('\n');
    }
    let start = last_line(rest);
    if rest[start..].starts_with(FOUND_COMMENT) {
        rest = rest[..start].trim_end_matches('\n');
    }
    (Some(rest), scope)
}

/// Take the [`RPM_LICENSE_COMMENT`] out of the comment on a package.
fn split_rpm_license(comment: Option<&str>) -> (Option<&str>, Option<&str>) {
    let Some(comment) = comment else {
        return (None, None);
    };
    let (text, line) = match comment.rsplit_once('\n') {
        Some((text, line)) => (Some(text), line),
        None => (None, comment),
    };
    match line.strip_prefix(RPM_LICENSE_COMMENT) {
        Some(license) => (text, Some(license)),
        None => (Some(comment), None),
    }
}

/// Read what Ward keeps in the comment on a package: licenses that are no SPDX expression, which it
/// adds, and the one an RPM package states.
fn read_comment(item: &mut Component, comment: Option<&str>) {
    let (text, stated) = split_rpm_license(comment);
    item.licenses.extend(commented_licenses(text));
    if let Some(license) = stated {
        let property = LICENSE_PROP.to_string();
        item.properties.insert(property, license.to_string());
    }
}

/// The declared licenses kept in a [`LICENSE_COMMENT`].
fn commented_licenses(comment: Option<&str>) -> Vec<String> {
    comment
        .and_then(|c| c.strip_prefix(LICENSE_COMMENT))
        .into_iter()
        .flat_map(|licenses| licenses.split("; "))
        .filter(|l| !is_unknown_license(l))
        .map(ToString::to_string)
        .collect()
}

/// Whether `supplier` is the registry that older versions of Ward wrote when they did not know
/// who made a package.
fn is_registry_fallback(tools: &[SbomTool], supplier: &SbomEntity, purl: Option<&str>) -> bool {
    let Some((kind, path)) = purl
        .and_then(|p| p.strip_prefix("pkg:"))
        .and_then(|p| p.split_once('/'))
    else {
        return supplier.name == "Unknown" && written_by_ward(tools);
    };
    let registry = match kind {
        "cargo" => "crates.io",
        "npm" => "npm",
        "pypi" => "PyPI",
        "golang" => "Go Module Proxy",
        "maven" => "Maven Central",
        "nuget" => "NuGet",
        "composer" => "Packagist",
        "gem" => "RubyGems",
        "conan" => "ConanCenter",
        "deb" => "Debian / Ubuntu",
        "apk" => "Alpine Linux",
        "generic" => match path.split('/').next().unwrap_or("") {
            "arduino" => "Arduino",
            "platformio" => "PlatformIO Registry",
            "zephyr" => "Zephyr Project",
            "espidf" => "ESP-IDF Component Registry",
            "opkg" => "OpenWrt / opkg",
            namespace => namespace,
        },
        "github" => path.split('/').next().unwrap_or(""),
        kind => kind,
    };
    supplier.name == registry && supplier.email.is_none() && written_by_ward(tools)
}

fn written_by_ward(tools: &[SbomTool]) -> bool {
    tools.iter().any(|t| t.name.starts_with("ward-"))
}

fn component(name: &str, id: &str, version: Option<&str>) -> Component {
    Component {
        component_type: "library".to_string(),
        bom_ref: Some(id.to_string()),
        name: name.to_string(),
        version: version.map(ToString::to_string),
        purl: None,
        supplier: None,
        licenses: Vec::new(),
        hashes: BTreeMap::new(),
        dependencies: Vec::new(),
        properties: BTreeMap::new(),
        skipped_reason: None,
    }
}

/// Take the root out of the components when `described` names a single package. The metadata comes
/// from the first described package either way.
///
/// `unnamed` is the name Ward writes for a product without one, because SPDX requires a name.
/// `contained` is what each package contains, which counts as the list of a root that names no
/// dependencies: BSI TR-03183-2 accepts either, and Syft and Trivy write only this for images.
fn split_root(
    doc: &mut SbomDocument,
    described: &[&str],
    unnamed: Option<&str>,
    contained: &mut HashMap<&str, Vec<String>>,
) -> Option<Component> {
    let root = take_root(doc, described, unnamed);
    if let Some(id) = root.as_ref().and_then(|r| r.bom_ref.as_deref())
        && doc.root_dependencies.is_empty()
        && doc.root_completeness != Some(Completeness::Complete)
    {
        let mut targets = contained.remove(id).unwrap_or_default();
        let stated = split_statement(&mut targets).filter(|s| *s != Completeness::Complete);
        // Files in a package are no components of the SBOM.
        targets.retain(|t| !doc.file_refs.contains(t));
        doc.root_dependencies = targets;
        doc.root_completeness = doc.root_completeness.or(stated);
    }
    // The supplier of the product is stated by its user, only that of a package can be made up.
    let is_fallback = |item: &Component| {
        item.supplier
            .as_ref()
            .is_some_and(|s| is_registry_fallback(&doc.metadata.tools, s, item.purl.as_deref()))
    };
    let made_up: Vec<bool> = doc.components.iter().map(is_fallback).collect();
    for (item, _) in doc.components.iter_mut().zip(made_up).filter(|(_, m)| *m) {
        item.supplier = None;
    }
    root
}

fn take_root(
    doc: &mut SbomDocument,
    described: &[&str],
    unnamed: Option<&str>,
) -> Option<Component> {
    let mut positions: HashMap<&str, usize> = HashMap::new();
    for (index, item) in doc.components.iter().enumerate() {
        if let Some(id) = item.bom_ref.as_deref() {
            positions.entry(id).or_insert(index);
        }
    }
    // Taking the position out leaves a package that is described twice in the list once.
    let found: Vec<(usize, &str)> = described
        .iter()
        .filter_map(|id| Some((positions.remove(id)?, *id)))
        .collect();
    let &(index, _) = found.first()?;
    let first = &doc.components[index];
    doc.metadata.name = (Some(first.name.as_str()) != unnamed).then(|| first.name.clone());
    doc.metadata.version = first.version.clone();
    doc.metadata.supplier = first.supplier.clone();
    if found.len() > 1 {
        doc.root_dependencies = found.iter().map(|(_, id)| id.to_string()).collect();
        return None;
    }
    doc.root_dependencies = first.dependencies.clone();
    doc.root_completeness = first
        .bom_ref
        .as_deref()
        .and_then(|id| doc.dependency_completeness.remove(id));
    Some(doc.components.remove(index))
}

fn parse_v2(payload: &Map<String, Value>) -> (SbomDocument, Option<Component>) {
    let version = payload.get("spdxVersion").and_then(Value::as_str);
    let mut doc = SbomDocument {
        bom_format: "SPDX".to_string(),
        spec_version: version
            .and_then(|v| v.strip_prefix("SPDX-"))
            .unwrap_or("2.3")
            .to_string(),
        ..SbomDocument::default()
    };
    if let Some(info) = payload.get("creationInfo") {
        doc.metadata.timestamp = timestamp(text(info, "created"));
        for creator in list(info, "creators").iter().filter_map(Value::as_str) {
            if let Some(tool) = creator.strip_prefix("Tool:") {
                doc.metadata.tools.push(SbomTool {
                    name: tool.trim().to_string(),
                    version: None,
                });
            } else if doc.metadata.author.is_none() {
                doc.metadata.author = entity_v2(creator);
            }
        }
    }

    let relationships = payload
        .get("relationships")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let described: Vec<&str> = relationships
        .iter()
        .filter(|r| text(r, "relationshipType") == Some("DESCRIBES"))
        .filter_map(|r| text(r, "relatedSpdxElement"))
        .chain(
            payload
                .get("documentDescribes")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str),
        )
        .collect();

    let mut depends: HashMap<&str, Vec<String>> = HashMap::new();
    let mut contained: HashMap<&str, Vec<String>> = HashMap::new();
    for rel in relationships {
        let (Some(a), Some(b)) = (text(rel, "spdxElementId"), text(rel, "relatedSpdxElement"))
        else {
            continue;
        };
        match text(rel, "relationshipType") {
            Some("DEPENDS_ON" | "HAS_PREREQUISITE") => {
                depends.entry(a).or_default().push(b.to_string())
            }
            // Also `DEV_DEPENDENCY_OF` and the other scopes; `npm sbom` writes all of these.
            Some(t) if t.ends_with("DEPENDENCY_OF") || t == "PREREQUISITE_FOR" => {
                depends.entry(b).or_default().push(a.to_string());
            }
            Some("CONTAINS") => contained.entry(a).or_default().push(b.to_string()),
            Some("CONTAINED_BY") => contained.entry(b).or_default().push(a.to_string()),
            _ => {}
        }
    }

    doc.file_refs = ["files", "snippets"]
        .iter()
        .filter_map(|key| payload.get(*key).and_then(Value::as_array))
        .flatten()
        .filter_map(|e| text(e, "SPDXID"))
        .map(ToString::to_string)
        .collect();

    // Older versions guessed the dependencies of the product, and did not write its supplier.
    let mut is_guessed = false;
    let packages = payload
        .get("packages")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    for package in packages {
        let (Some(name), Some(id)) = (text(package, "name"), text(package, "SPDXID")) else {
            continue;
        };
        is_guessed |= id == "SPDXRef-Root"
            && package.get("supplier").is_none()
            && written_by_ward(&doc.metadata.tools);
        let mut item = component(name, id, text(package, "versionInfo"));
        item.supplier = text(package, "supplier").and_then(entity_v2);
        item.purl = list(package, "externalRefs")
            .iter()
            .find(|r| text(r, "referenceType") == Some("purl"))
            .and_then(|r| filled(text(r, "referenceLocator")));
        item.licenses = ["licenseConcluded", "licenseDeclared"]
            .iter()
            .filter_map(|key| text(package, key))
            .find(|l| !matches!(*l, "NOASSERTION" | "NONE"))
            .map(|l| vec![l.to_string()])
            .unwrap_or_default();
        read_comment(&mut item, text(package, "licenseComments"));
        if let Some(filename) = text(package, "packageFileName") {
            item.properties
                .insert(FILENAME_PROP.to_string(), filename.to_string());
        }
        item.set_dependency_scope(split_comment(text(package, "comment")).1);
        for checksum in list(package, "checksums") {
            if let (Some(alg), Some(value)) =
                (text(checksum, "algorithm"), text(checksum, "checksumValue"))
            {
                item.hashes.insert(hash_name(alg), value.to_string());
            }
        }
        let mut targets = depends.remove(id).unwrap_or_default();
        if let Some(stated) = split_statement(&mut targets) {
            doc.dependency_completeness.insert(id.to_string(), stated);
        }
        item.dependencies = targets;
        doc.components.push(item);
    }
    let root = split_root(
        &mut doc,
        &described,
        payload.get("documentNamespace").and_then(Value::as_str),
        &mut contained,
    );
    if is_guessed && doc.root_completeness.is_none() {
        doc.root_completeness = Some(Completeness::Unknown);
    }
    (doc, root)
}

/// Whether `element` is one that lists others, and can name the product among them.
fn is_collection(element: &Value) -> bool {
    matches!(
        text(element, "type"),
        Some("SpdxDocument" | "software_Sbom" | "Bom")
    )
}

/// Read what BSI TR-03183-2 maps to the deployable file of a package: its name, its hashes and,
/// in `software_additionalPurpose`, the executable, archive and structured properties.
fn read_artifact(item: &mut Component, file: &Value) {
    for hash in list(file, "verifiedUsing") {
        if let (Some(alg), Some(value)) = (text(hash, "algorithm"), text(hash, "hashValue")) {
            let name = hash_name(alg);
            if valid_hash(item, &name).is_none() && is_valid_hash(&name, value) {
                item.hashes.insert(name, value.to_string());
            }
        }
    }
    let mut set = |name: &str, value: String| item.properties.insert(name.to_string(), value);
    if let Some(name) = filled(text(file, "name")) {
        set(FILENAME_PROP, name);
    }
    let purposes: Vec<&str> = ids(file, "software_additionalPurpose").collect();
    let has = |purpose: &str| purposes.contains(&purpose);
    let structured = match (has("container"), has("firmware")) {
        (true, false) => Some("structured"),
        (false, true) => Some("unstructured"),
        _ => None,
    };
    if let Some(value) = structured {
        set("bsi:component:structured", value.to_string());
    }
    // One of the two above is always there, so without it the others may be left out by chance.
    for (purpose, no) in [("executable", "non-executable"), ("archive", "no archive")] {
        let value = has(purpose).then_some(purpose);
        if let Some(value) = value.or_else(|| structured.and(Some(no))) {
            set(&format!("bsi:component:{purpose}"), value.to_string());
        }
    }
    let comments = text(file, "comment").unwrap_or_default();
    if let Some(inferred) = comments
        .lines()
        .find_map(|l| l.strip_prefix(INFERRED_COMMENT))
    {
        set(BSI_INFERRED_PROP, inferred.to_string());
    }
}

fn parse_v3(graph: &[Value]) -> (SbomDocument, Option<Component>) {
    let mut doc = SbomDocument {
        bom_format: "SPDX".to_string(),
        spec_version: "3.0.1".to_string(),
        ..SbomDocument::default()
    };
    let by_id: HashMap<&str, &Value> = graph
        .iter()
        .filter_map(|e| Some((text(e, "spdxId").or_else(|| text(e, "@id"))?, e)))
        .collect();
    let of_type = |t: &'static str| graph.iter().filter(move |e| text(e, "type") == Some(t));
    let agent = |id: &str| -> Option<SbomEntity> {
        let element = by_id.get(id)?;
        if !matches!(text(element, "type"), Some("Organization" | "Person")) {
            return None;
        }
        let email = list(element, "externalIdentifier")
            .iter()
            .filter(|i| text(i, "externalIdentifierType") == Some("email"))
            .find_map(|i| filled(text(i, "identifier")));
        let url = list(element, "externalIdentifier")
            .iter()
            .filter_map(|i| text(i, "identifier"))
            .find(|i| i.starts_with("https://") || i.starts_with("http://"))
            .map(ToString::to_string);
        // As in CycloneDX, an address alone identifies an entity too.
        let name = filled(text(element, "name"))
            .or_else(|| email.clone())
            .or_else(|| url.clone())?;
        Some(SbomEntity { name, email, url })
    };

    if let Some(info) = of_type("CreationInfo").next() {
        if let Some(version) = text(info, "specVersion") {
            doc.spec_version = version.to_string();
        }
        doc.metadata.timestamp = timestamp(text(info, "created"));
        doc.metadata.author = preferred(ids(info, "createdBy").filter_map(agent).collect());
        doc.metadata.tools = list(info, "createdUsing")
            .iter()
            .filter_map(Value::as_str)
            .filter_map(|id| by_id.get(id))
            .filter_map(|tool| text(tool, "name"))
            .map(|name| SbomTool {
                name: name.to_string(),
                version: None,
            })
            .collect();
    }

    // What each element says about its dependencies, and about what it contains.
    let mut depends: HashMap<&str, (Vec<String>, Option<Completeness>)> = HashMap::new();
    let mut contains: HashMap<&str, (Vec<String>, Option<Completeness>)> = HashMap::new();
    // Older versions of Ward guessed the dependencies of the product.
    let mut guessed: HashSet<&str> = HashSet::new();
    let mut artifacts: HashMap<&str, &Value> = HashMap::new();
    let mut describes: Vec<&str> = Vec::new();
    let mut licenses: HashMap<&str, Vec<String>> = HashMap::new();
    // Dependencies with a scope, such as development ones, have a type of their own.
    for rel in of_type("Relationship").chain(of_type("LifecycleScopedRelationship")) {
        let Some(from) = text(rel, "from") else {
            continue;
        };
        let to = list(rel, "to").iter().filter_map(Value::as_str);
        match text(rel, "relationshipType") {
            Some(kind @ ("dependsOn" | "contains")) => {
                let has_none = to.clone().any(|t| t == NONE_ELEMENT);
                let stated = match text(rel, "completeness") {
                    // The field is optional, but this target is a statement of its own.
                    _ if to.clone().any(|t| t == NO_ASSERTION_ELEMENT) => {
                        Some(Completeness::Unknown)
                    }
                    // A complete list without entries has to say that there are none.
                    Some("complete") if to.clone().next().is_none() => Some(Completeness::Unknown),
                    Some("complete") => Some(Completeness::Complete),
                    Some("incomplete") => Some(Completeness::Incomplete),
                    Some("noAssertion") => Some(Completeness::Unknown),
                    _ => has_none.then_some(Completeness::Complete),
                };
                if stated.is_none() && text(rel, "comment") != Some(UNSTATED_COMMENT) {
                    guessed.insert(from);
                }
                let lists = match kind {
                    "dependsOn" => &mut depends,
                    _ => &mut contains,
                };
                let (targets, known) = lists.entry(from).or_default();
                *known = match (*known, stated) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
                targets.extend(
                    to.filter(|t| ![NONE_ELEMENT, NO_ASSERTION_ELEMENT].contains(t))
                        .map(ToString::to_string),
                );
            }
            Some("hasDistributionArtifact") => {
                let mut files = to
                    .filter_map(|id| by_id.get(id))
                    .filter(|e| text(e, "type") == Some("software_File"));
                if let Some(file) = files.next() {
                    artifacts.entry(from).or_insert(file);
                }
            }
            Some("describes") if by_id.get(from).is_some_and(|e| is_collection(e)) => {
                describes.extend(to);
            }
            Some("hasDeclaredLicense" | "hasConcludedLicense") => {
                licenses.entry(from).or_default().extend(
                    to.filter_map(|id| by_id.get(id))
                        .filter_map(|l| text(l, "simplelicensing_licenseExpression"))
                        .map(ToString::to_string),
                );
            }
            _ => {}
        }
    }

    // The document may name an SBOM as its root element, which then names the product.
    let mut described: Vec<&str> = of_type("SpdxDocument")
        .flat_map(|d| ids(d, "rootElement"))
        .flat_map(|id| match by_id.get(id) {
            Some(e) if is_collection(e) => ids(e, "rootElement").collect(),
            _ => vec![id],
        })
        .collect();
    let is_package = |id: &&str| -> bool {
        let element = by_id.get(id);
        element.is_some_and(|e| text(e, "type") == Some("software_Package"))
    };
    if !described.iter().any(is_package) {
        described = describes;
    }
    let ids_of = |types: [&'static str; 2]| {
        types
            .into_iter()
            .flat_map(of_type)
            .filter_map(|e| text(e, "spdxId"))
            .map(ToString::to_string)
            .collect()
    };
    doc.other_refs = ids_of(["ai_AIPackage", "dataset_DatasetPackage"]);
    doc.file_refs = ids_of(["software_File", "software_Snippet"]);
    // A list of the files in a package is none of its dependencies, however complete it is.
    contains.retain(|_, (targets, _)| {
        let had_targets = !targets.is_empty();
        targets.retain(|t| !doc.file_refs.contains(t));
        !had_targets || !targets.is_empty()
    });
    for package in of_type("software_Package") {
        let (Some(name), Some(id)) = (text(package, "name"), text(package, "spdxId")) else {
            continue;
        };
        let mut item = component(name, id, text(package, "software_packageVersion"));
        let creators = ids(package, "originatedBy").chain(ids(package, "suppliedBy"));
        item.supplier = preferred(creators.filter_map(agent).collect());
        item.purl = filled(text(package, "software_packageUrl")).or_else(|| {
            list(package, "externalIdentifier")
                .iter()
                .filter(|i| {
                    let kind = text(i, "externalIdentifierType");
                    kind.is_some_and(|k| k.eq_ignore_ascii_case("packageUrl"))
                })
                .find_map(|i| filled(text(i, "identifier")))
        });
        item.licenses = licenses.remove(id).unwrap_or_default();
        let (comment, scope) = split_comment(text(package, "comment"));
        read_comment(&mut item, comment);
        item.set_dependency_scope(scope);
        // BSI TR-03183-2 accepts either list, if its completeness is stated.
        let is_stated = |lists: &HashMap<&str, (Vec<String>, Option<Completeness>)>| {
            lists.get(id).is_some_and(|(_, stated)| stated.is_some())
        };
        let own = match !depends.contains_key(id) && is_stated(&contains) {
            true => contains.remove(id),
            false => depends.remove(id),
        };
        let (dependencies, stated) = own.unwrap_or_default();
        item.dependencies = dependencies;
        if let Some(stated) = stated {
            doc.dependency_completeness.insert(id.to_string(), stated);
        }
        for hash in list(package, "verifiedUsing") {
            if let (Some(alg), Some(value)) = (text(hash, "algorithm"), text(hash, "hashValue")) {
                item.hashes.insert(hash_name(alg), value.to_string());
            }
        }
        if let Some(file) = artifacts.get(id) {
            read_artifact(&mut item, file);
        }
        doc.components.push(item);
    }
    let mut contained: HashMap<&str, Vec<String>> = contains
        .into_iter()
        .map(|(id, (targets, _))| (id, targets))
        .collect();
    let root = split_root(&mut doc, &described, Some("unknown"), &mut contained);
    let root_id = root.as_ref().and_then(|r| r.bom_ref.as_deref());
    if doc.root_completeness.is_none()
        && root_id.is_some_and(|id| guessed.contains(id))
        && written_by_ward(&doc.metadata.tools)
    {
        doc.root_completeness = Some(Completeness::Unknown);
    }
    (doc, root)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_name_keeps_its_own_parentheses() {
        let read = |raw: &str| entity_v2(raw).map(|e| (e.name, e.email));
        let entity = |name: &str, email: Option<&str>| {
            Some((name.to_string(), email.map(ToString::to_string)))
        };
        assert_eq!(
            read("Person: Jane Doe (GCS) (gcs@debian.org)"),
            entity("Jane Doe (GCS)", Some("gcs@debian.org"))
        );
        assert_eq!(
            read("Organization: ACME (a@b.c)"),
            entity("ACME", Some("a@b.c"))
        );
        assert_eq!(read("Organization: ACME ()"), entity("ACME", None));
        assert_eq!(
            read("Organization: ACME (Berlin)"),
            entity("ACME (Berlin)", None)
        );
    }
    use crate::sbom::{cyclonedx_to_spdx, serialize_spdx3};

    fn source() -> SbomDocument {
        let mut doc = SbomDocument::default();
        doc.metadata.name = Some("app".into());
        doc.metadata.version = Some("1.0.0".into());
        doc.metadata.timestamp = Some(Timestamp::now());
        doc.metadata.author = Some(SbomEntity {
            name: "ACME".into(),
            email: Some("sbom@example.com".into()),
            url: None,
        });
        doc.components = ["a", "b"]
            .iter()
            .map(|name| {
                let mut c = component(name, &format!("pkg:cargo/{name}@1.0.0"), Some("1.0.0"));
                c.purl = c.bom_ref.clone();
                c.licenses = vec!["MIT".into()];
                c.hashes.insert("SHA-512".into(), "a".repeat(128));
                c
            })
            .collect();
        doc.components[0].dependencies = vec!["pkg:cargo/b@1.0.0".into()];
        doc.root_dependencies = vec!["pkg:cargo/a@1.0.0".into()];
        doc
    }

    #[test]
    fn everything_ward_writes_into_one_comment_is_read_back() {
        let purl = "pkg:rpm/redhat/a@1-1?distro=redhat-9";
        let mut item = crate::sbom::native::util::make_library_component("a", "1-1", purl);
        item.licenses = vec!["ASL 2.0 with extras".to_string()];
        let property = LICENSE_PROP.to_string();
        item.properties.insert(property, "ASL 2.0".to_string());
        item.set_dependency_scope(Some(DependencyScope::Test));
        let key = crate::sbom::occurrences::component_key(&item);
        let mut document = SbomDocument::default();
        let found = document.occurrences.entry(key).or_default();
        found.files.insert("a/package-lock.json".to_string());
        document.components.push(item.clone());
        for written in [cyclonedx_to_spdx(&document), serialize_spdx3(&document)] {
            assert!(written.to_string().contains("a/package-lock.json"));
            let read = parse_spdx(written.as_object().expect("object")).expect("SPDX");
            let read = &read.components[0];
            assert_eq!(read.licenses, item.licenses);
            assert_eq!(read.properties[LICENSE_PROP], "ASL 2.0");
            assert_eq!(read.dependency_scope(), Some(DependencyScope::Test));
        }
    }

    #[test]
    fn the_license_an_rpm_package_states_survives_both_spdx_versions() {
        let mut doc = source();
        let stated = ["ASL 2.0", "BSD and\nGPLv3+"];
        for (component, stated) in doc.components.iter_mut().zip(stated) {
            let property = LICENSE_PROP.to_string();
            component.properties.insert(property, stated.to_string());
        }
        doc.components[0].licenses = vec!["Apache-2.0".into()];
        doc.components[1].licenses = vec!["no expression".into()];
        for written in [cyclonedx_to_spdx(&doc), serialize_spdx3(&doc)] {
            let read = parse_spdx(written.as_object().expect("object")).expect("SPDX");
            let licenses: Vec<_> = read.components.iter().map(|c| c.licenses.clone()).collect();
            assert_eq!(licenses, [["Apache-2.0"], ["no expression"]]);
            let kept: Vec<_> = read
                .components
                .iter()
                .map(|c| c.properties[LICENSE_PROP].as_str())
                .collect();
            assert_eq!(kept, ["ASL 2.0", "BSD and GPLv3+"]);
            let denied = |name: &str| {
                crate::licenses::find_violations(&read.components, &[name.to_string()]).len()
            };
            assert_eq!(
                [denied("ASL*"), denied("GPLv3"), denied("GPLv2")],
                [1, 1, 0]
            );
        }
    }

    #[test]
    fn reads_back_what_ward_writes_in_both_spdx_versions() {
        for written in [cyclonedx_to_spdx(&source()), serialize_spdx3(&source())] {
            let doc = parse_spdx(written.as_object().expect("object")).expect("spdx");
            assert_eq!(doc.metadata.name.as_deref(), Some("app"));
            assert_eq!(doc.metadata.version.as_deref(), Some("1.0.0"));
            assert_eq!(
                doc.metadata.author.as_ref().map(|a| a.name.as_str()),
                Some("ACME")
            );
            assert!(doc.metadata.timestamp.is_some());
            assert!(!doc.metadata.tools.is_empty());
            assert_eq!(doc.components.len(), 2);
            assert_eq!(doc.root_dependencies.len(), 1);
            let a = doc.components.iter().find(|c| c.name == "a").expect("a");
            assert_eq!(a.purl.as_deref(), Some("pkg:cargo/a@1.0.0"));
            assert_eq!(a.licenses, ["MIT"]);
            assert!(a.hashes.contains_key("SHA-512"));
            assert_eq!(a.dependencies.len(), 1);
            assert_eq!(a.supplier, None);
        }
    }

    /// Both SPDX versions of a document that describes the first `described` of its two packages.
    fn flat(described: usize, first_purl: &str) -> [Value; 2] {
        let purls = [first_purl, "pkg:npm/ms@2.0.0"];
        let ids = &["SPDXRef-a", "SPDXRef-b"][..described];
        let packages: Vec<Value> = [("SPDXRef-a", purls[0]), ("SPDXRef-b", purls[1])]
            .iter()
            .map(|(id, purl)| {
                json!({ "SPDXID": id, "name": id, "externalRefs": [
                    { "referenceType": "purl", "referenceLocator": purl }] })
            })
            .collect();
        let describes: Vec<Value> = ids
            .iter()
            .map(|id| {
                json!({ "spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                    "relatedSpdxElement": id })
            })
            .collect();
        [
            json!({ "spdxVersion": "SPDX-2.3", "packages": packages,
                "relationships": describes, "documentDescribes": ids }),
            json!({ "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
                { "type": "SpdxDocument", "rootElement": ids },
                { "type": "software_Package", "spdxId": "SPDXRef-a", "name": "a",
                    "software_packageUrl": purls[0] },
                { "type": "software_Package", "spdxId": "SPDXRef-b", "name": "b",
                    "software_packageUrl": purls[1] },
            ] }),
        ]
    }

    #[test]
    fn a_single_described_package_is_the_root() {
        let lodash = "pkg:npm/lodash@4.17.20";
        for (described, components) in [(2, 2), (1, 1)] {
            for doc in flat(described, lodash) {
                let (document, root) =
                    parse_spdx_target(doc.as_object().expect("object")).expect("spdx");
                assert_eq!(document.components.len(), components, "{doc}");
                let root = root.and_then(|r| r.purl);
                assert_eq!(root.as_deref(), (described == 1).then_some(lodash), "{doc}");
            }
        }
    }

    #[test]
    fn statements_about_the_dependencies_of_the_root_are_read() {
        let [v2, v3] = flat(1, "pkg:npm/app@1.0.0");
        for (target, element, expected) in [
            ("NONE", NONE_ELEMENT, Completeness::Complete),
            ("NOASSERTION", NO_ASSERTION_ELEMENT, Completeness::Unknown),
        ] {
            let mut old = v2.clone();
            old["relationships"] = json!([{ "spdxElementId": "SPDXRef-a",
                "relationshipType": "DEPENDS_ON", "relatedSpdxElement": target }]);
            let mut new = v3.clone();
            new["@graph"].as_array_mut().expect("graph").push(
                json!({ "type": "Relationship", "relationshipType": "dependsOn",
                    "from": "SPDXRef-a", "to": [element] }),
            );
            for doc in [old, new] {
                let parsed = parse_spdx(doc.as_object().expect("object")).expect("spdx");
                assert!(parsed.root_dependencies.is_empty(), "{doc}");
                assert_eq!(parsed.root_completeness, Some(expected), "{doc}");
                assert!(parsed.dependency_completeness.is_empty(), "{doc}");
            }
        }
        // Several described packages are components, and keep their own statements.
        let [mut both, _] = flat(2, "pkg:npm/app@1.0.0");
        both["relationships"] = json!([{ "spdxElementId": "SPDXRef-a",
            "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "NONE" }]);
        let parsed = parse_spdx(both.as_object().expect("object")).expect("spdx");
        assert_eq!(parsed.root_completeness, None);
        assert_eq!(
            parsed.dependency_completeness["SPDXRef-a"],
            Completeness::Complete
        );
    }

    #[test]
    fn dependencies_of_every_scope_are_read() {
        let [v2, v3] = flat(1, "pkg:npm/app@1.0.0");
        let edges = [
            ("SPDXRef-a", "DEPENDS_ON", "SPDXRef-b"),
            ("SPDXRef-a", "HAS_PREREQUISITE", "SPDXRef-b"),
            ("SPDXRef-b", "DEPENDENCY_OF", "SPDXRef-a"),
            ("SPDXRef-b", "DEV_DEPENDENCY_OF", "SPDXRef-a"),
            ("SPDXRef-b", "OPTIONAL_DEPENDENCY_OF", "SPDXRef-a"),
            ("SPDXRef-b", "PREREQUISITE_FOR", "SPDXRef-a"),
        ];
        let mut docs: Vec<Value> = edges
            .iter()
            .map(|(from, kind, to)| {
                let mut doc = v2.clone();
                doc["relationships"] = json!([{ "spdxElementId": from, "relationshipType": kind,
                    "relatedSpdxElement": to }]);
                doc
            })
            .collect();
        for kind in ["Relationship", "LifecycleScopedRelationship"] {
            let mut doc = v3.clone();
            doc["@graph"].as_array_mut().expect("graph").push(
                json!({ "type": kind, "relationshipType": "dependsOn", "from": "SPDXRef-a",
                    "to": ["SPDXRef-b"] }),
            );
            docs.push(doc);
        }
        for doc in docs {
            let parsed = parse_spdx(doc.as_object().expect("object")).expect("spdx");
            assert_eq!(parsed.root_dependencies, ["SPDXRef-b"], "{doc}");
        }
    }

    #[test]
    fn other_json_is_rejected() {
        for other in [json!({"a": 1}), json!({"bomFormat": "CycloneDX"})] {
            assert!(parse_spdx(other.as_object().expect("object")).is_none());
        }
    }
}
