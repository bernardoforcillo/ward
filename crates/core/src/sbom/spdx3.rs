//! SPDX 3.0.1 JSON-LD serialization (Core, Software and SimpleLicensing profiles).
//!
//! BSI TR-03183-2 v2.1.0 accepts SPDX 3.0.1 or later (or CycloneDX 1.6+). The graph keeps the
//! same facts as the SPDX 2.3 export: packages with PURL, hashes, supplier and declared
//! licenses, plus `dependsOn` relationships built from the dependency graph.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use jiff::Timestamp;
use serde_json::{Value, json};

use crate::models::{Completeness, Component, NOT_LOOKED_UP, SbomDocument, SbomEntity};
use crate::sbom::cyclonedx::{
    BSI_INFERRED_PROP, archive_url, bsi_properties, component_ref, is_left_out, is_unknown_license,
    is_valid_hash, spdx_license_expression, stated_completeness, stated_root_completeness,
    valid_hash, written_completeness,
};
use crate::sbom::native::util::FILENAME_PROP;
use crate::sbom::occurrences::{Occurrences, component_key};
use crate::sbom::spdx::license_comment;
use crate::sbom::spdx_parse::SCOPE_COMMENT;

const CONTEXT: &str = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld";
/// SPDX's own elements for "there are none" and "not known".
pub(crate) const NONE_ELEMENT: &str = "https://spdx.org/rdf/3.0.1/terms/Core/NoneElement";
pub(crate) const NO_ASSERTION_ELEMENT: &str =
    "https://spdx.org/rdf/3.0.1/terms/Core/NoAssertionElement";
/// Comment on the product's list when the converted SBOM does not say whether it is complete. Files
/// of older versions lack it, and their list may be guessed.
pub(crate) const UNSTATED_COMMENT: &str =
    "The source SBOM does not state whether this list is complete.";
/// What BSI TR-03183-2 wants said about `software_additionalPurpose`.
const PURPOSE_COMMENT: &str =
    "software_additionalPurpose field is used to indicate the properties of BSI TR-03183-2";
/// Starts the list of the values in a `software_File` that Ward derived.
pub(crate) const INFERRED_COMMENT: &str =
    "Derived by Ward from the package type or name, not read from the file: ";
const CREATION_INFO: &str = "_:creationinfo";

fn hash_algorithm(alg: &str) -> Option<&'static str> {
    match alg.to_ascii_uppercase().replace('-', "").as_str() {
        "SHA1" => Some("sha1"),
        "SHA256" => Some("sha256"),
        "SHA384" => Some("sha384"),
        "SHA512" => Some("sha512"),
        "MD5" => Some("md5"),
        _ => None,
    }
}

fn primary_purpose(component_type: &str) -> &'static str {
    match component_type {
        "application" => "application",
        "framework" => "framework",
        "container" => "container",
        "firmware" => "firmware",
        "file" => "file",
        "operating-system" => "operatingSystem",
        "device" => "device",
        _ => "library",
    }
}

/// Target list and `completeness` of a `dependsOn` relationship with the known targets `to`, or
/// `None` when the document says nothing at all.
fn dependency_statement(
    mut to: Vec<String>,
    completeness: Option<Completeness>,
) -> Option<(Vec<String>, Option<&'static str>)> {
    if to.is_empty() {
        to.push(match completeness? {
            Completeness::Complete => NONE_ELEMENT.to_string(),
            _ => NO_ASSERTION_ELEMENT.to_string(),
        });
    }
    let completeness = completeness.map(|c| match c {
        Completeness::Complete => "complete",
        Completeness::Incomplete => "incomplete",
        Completeness::Unknown => "noAssertion",
    });
    Some((to, completeness))
}

/// Convert a normalized [`SbomDocument`] into an SPDX 3.0.1 JSON-LD document.
pub fn serialize_spdx3(document: &SbomDocument) -> Value {
    let ns = document.serial_number.trim_end_matches('/').to_string();
    let id = |kind: &str, n: usize| format!("{ns}/{kind}/{n}");

    let created = document
        .metadata
        .timestamp
        .unwrap_or_else(Timestamp::now)
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string();

    let mut graph: Vec<Value> = Vec::new();

    // Agents: the author (if any), the SBOM tool as a software agent, and component suppliers.
    let tool_id = id("tool", 0);
    let agent_ward_id = id("agent", 0);
    let mut created_by = vec![agent_ward_id.clone()];
    let mut agents: Vec<Value> = vec![json!({
        "type": "SoftwareAgent",
        "spdxId": agent_ward_id,
        "creationInfo": CREATION_INFO,
        "name": "ward",
    })];
    let mut agent_ids: HashMap<String, String> = HashMap::new();
    let mut next_agent = 1usize;
    let mut organization = |entity: &SbomEntity, agents: &mut Vec<Value>| {
        let text = |value: &Option<String>| value.clone().unwrap_or_default();
        let key = format!(
            "{}|{}|{}",
            entity.name,
            text(&entity.email),
            text(&entity.url)
        );
        if let Some(existing) = agent_ids.get(&key) {
            return existing.clone();
        }
        let agent_id = id("agent", next_agent);
        next_agent += 1;
        let mut org = json!({
            "type": "Organization",
            "spdxId": agent_id,
            "creationInfo": CREATION_INFO,
            "name": entity.name,
        });
        let identifiers: Vec<Value> = [("email", &entity.email), ("urlScheme", &entity.url)]
            .iter()
            .filter_map(|(kind, value)| {
                Some(json!({
                    "type": "ExternalIdentifier",
                    "externalIdentifierType": kind,
                    "identifier": value.as_ref()?,
                }))
            })
            .collect();
        if !identifiers.is_empty() {
            org["externalIdentifier"] = Value::Array(identifiers);
        }
        agents.push(org);
        agent_ids.insert(key, agent_id.clone());
        agent_id
    };
    if let Some(author) = &document.metadata.author {
        let author_id = organization(author, &mut agents);
        created_by.insert(0, author_id);
    }

    // Packages.
    let root_id = id("package", 0);
    let mut elements: Vec<String> = vec![root_id.clone()];
    let mut packages: Vec<Value> = Vec::new();
    let mut root = json!({
        "type": "software_Package",
        "spdxId": root_id,
        "creationInfo": CREATION_INFO,
        "name": document.metadata.name.clone().unwrap_or_else(|| "unknown".to_string()),
        "software_primaryPurpose": primary_purpose(&document.metadata.component_type),
    });
    if let Some(version) = &document.metadata.version {
        root["software_packageVersion"] = json!(version);
    }
    if let Some(image) = &document.metadata.image {
        if let Some(purl) = image.purl() {
            root["software_packageUrl"] = json!(purl);
        }
        let hash = image.manifest_hash();
        if let Some((algorithm, value)) =
            hash.and_then(|(alg, value)| Some((hash_algorithm(alg)?, value)))
        {
            root["verifiedUsing"] =
                json!([{ "type": "Hash", "algorithm": algorithm, "hashValue": value }]);
        }
        root["comment"] = json!(image.comment());
    }
    if let Some(supplier) = &document.metadata.supplier {
        let supplier_id = organization(supplier, &mut agents);
        root["originatedBy"] = json!([supplier_id]);
        root["suppliedBy"] = json!(supplier_id);
    }
    packages.push(root);

    let mut ref_to_id: HashMap<String, String> = HashMap::new();
    let mut license_ids: BTreeMap<String, String> = BTreeMap::new();
    let mut license_elements: Vec<Value> = Vec::new();
    let mut files: Vec<Value> = Vec::new();
    let mut relationships: Vec<Value> = Vec::new();
    let mut rel_n = 0usize;
    let mut next_rel = || {
        rel_n += 1;
        rel_n
    };

    for (idx, component) in document.components.iter().enumerate() {
        let pkg_id = id("package", idx + 1);
        ref_to_id
            .entry(component_ref(component))
            .or_insert_with(|| pkg_id.clone());
        if let Some(purl) = &component.purl {
            ref_to_id
                .entry(purl.clone())
                .or_insert_with(|| pkg_id.clone());
        }
        elements.push(pkg_id.clone());
        let mut package = package_value(component, &pkg_id, &mut organization, &mut agents);
        let mut free_text: Vec<&str> = Vec::new();
        for declared in component.licenses.iter().filter(|l| !is_unknown_license(l)) {
            let Some(license) = spdx_license_expression(declared) else {
                free_text.push(declared);
                continue;
            };
            let lic_id = license_ids
                .entry(license.clone())
                .or_insert_with(|| {
                    let lic_id = id("license", license_elements.len());
                    license_elements.push(json!({
                        "type": "simplelicensing_LicenseExpression",
                        "spdxId": lic_id,
                        "creationInfo": CREATION_INFO,
                        "simplelicensing_licenseExpression": license,
                    }));
                    lic_id
                })
                .clone();
            relationships.push(json!({
                "type": "Relationship",
                "spdxId": id("relationship", next_rel()),
                "creationInfo": CREATION_INFO,
                "from": pkg_id,
                "relationshipType": "hasDeclaredLicense",
                "to": [lic_id],
            }));
        }
        let problem = (!free_text.is_empty()).then(|| {
            // The comment has a line for each statement.
            let licenses = free_text.join("; ").replace('\n', " ");
            format!("Declared license is not an SPDX expression: {licenses}")
        });
        let mut comments = Vec::from_iter(license_comment(problem, component));
        let found = document.occurrences.get(&component_key(component));
        comments.extend(found.map(Occurrences::text));
        if let Some(scope) = component.dependency_scope() {
            comments.push(format!("{SCOPE_COMMENT}{}", scope.as_str()));
        }
        if !comments.is_empty() {
            package["comment"] = json!(comments.join("\n"));
        }
        packages.push(package);
        if let Some(file) = file_value(document, component, &id("file", idx + 1)) {
            relationships.push(json!({
                "type": "Relationship",
                "spdxId": id("relationship", next_rel()),
                "creationInfo": CREATION_INFO,
                "from": pkg_id,
                "relationshipType": "hasDistributionArtifact",
                "to": [file["spdxId"]],
            }));
            files.push(file);
        }
    }

    // Dependency graph, one `dependsOn` relationship per source element.
    let targets = |refs: &[String], stated: Option<Completeness>| {
        let mut seen = HashSet::new();
        let known = refs.iter().filter_map(|d| ref_to_id.get(d));
        let unique = known.filter(|id| seen.insert(*id));
        let known = unique.cloned().collect::<Vec<String>>();
        let is_known = |d: &str| ref_to_id.contains_key(d);
        (
            known,
            written_completeness(document, refs, stated, is_known),
        )
    };
    let mut root = (
        root_id.clone(),
        targets(
            &document.root_dependencies,
            stated_root_completeness(document),
        ),
    );
    // A dependency of the product that the source names but does not list must not get lost: the
    // edge leads nowhere here, too.
    let missing: BTreeSet<&String> = document
        .root_dependencies
        .iter()
        .filter(|d| !ref_to_id.contains_key(*d) && !is_left_out(document, d))
        .collect();
    root.1
        .0
        .extend((1..=missing.len()).map(|n| id("missing", n)));
    let own = document.components.iter().enumerate().map(|(idx, c)| {
        (
            id("package", idx + 1),
            targets(&c.dependencies, stated_completeness(document, c)),
        )
    });
    for (from, (to, completeness)) in std::iter::once(root).chain(own) {
        let Some((to, completeness)) = dependency_statement(to, completeness) else {
            continue;
        };
        let mut relationship = json!({
            "type": "Relationship",
            "spdxId": id("relationship", next_rel()),
            "creationInfo": CREATION_INFO,
            "from": from,
            "relationshipType": "dependsOn",
            "to": to,
        });
        if let Some(completeness) = completeness {
            relationship["completeness"] = json!(completeness);
        } else if relationship["from"] == json!(root_id) {
            relationship["comment"] = json!(UNSTATED_COMMENT);
        }
        relationships.push(relationship);
    }

    // Data license of the SBOM document itself.
    let data_license_id = id("license", license_elements.len());
    license_elements.push(json!({
        "type": "simplelicensing_LicenseExpression",
        "spdxId": data_license_id,
        "creationInfo": CREATION_INFO,
        "simplelicensing_licenseExpression": "CC0-1.0",
    }));

    graph.push(json!({
        "type": "CreationInfo",
        "@id": CREATION_INFO,
        "specVersion": "3.0.1",
        "createdBy": created_by,
        "createdUsing": [tool_id],
        "created": created,
    }));
    graph.push(json!({
        "type": "Tool",
        "spdxId": tool_id,
        "creationInfo": CREATION_INFO,
        "name": format!("ward-{}", env!("CARGO_PKG_VERSION")),
    }));
    graph.extend(agents);

    let mut all_elements = elements.clone();
    all_elements.extend(
        license_elements
            .iter()
            .chain(&files)
            .filter_map(|l| l["spdxId"].as_str().map(ToString::to_string)),
    );
    all_elements.extend(
        relationships
            .iter()
            .filter_map(|r| r["spdxId"].as_str().map(ToString::to_string)),
    );

    let mut about = json!({
        "type": "SpdxDocument",
        "spdxId": ns,
        "creationInfo": CREATION_INFO,
        "name": document.metadata.name.clone().unwrap_or_else(|| ns.clone()),
        "profileConformance": ["core", "software", "simpleLicensing"],
        "dataLicense": data_license_id,
        "rootElement": [root_id],
        "element": all_elements,
    });
    if document.not_looked_up {
        about["comment"] = json!(NOT_LOOKED_UP);
    }
    graph.push(about);
    graph.extend(packages);
    graph.extend(files);
    graph.extend(license_elements);
    graph.extend(relationships);

    json!({ "@context": CONTEXT, "@graph": graph })
}

fn package_value(
    component: &Component,
    pkg_id: &str,
    organization: &mut impl FnMut(&SbomEntity, &mut Vec<Value>) -> String,
    agents: &mut Vec<Value>,
) -> Value {
    let mut pkg = json!({
        "type": "software_Package",
        "spdxId": pkg_id,
        "creationInfo": CREATION_INFO,
        "name": component.name,
        "software_primaryPurpose": primary_purpose(&component.component_type),
    });
    if let Some(version) = &component.version {
        pkg["software_packageVersion"] = json!(version);
    }
    if let Some(purl) = &component.purl {
        pkg["software_packageUrl"] = json!(purl);
    }
    let hashes: Vec<Value> = component
        .hashes
        .iter()
        .filter(|(alg, value)| is_valid_hash(alg, value))
        .filter_map(|(alg, value)| {
            hash_algorithm(alg)
                .map(|a| json!({ "type": "Hash", "algorithm": a, "hashValue": value }))
        })
        .collect();
    if !hashes.is_empty() {
        pkg["verifiedUsing"] = Value::Array(hashes);
    }
    if let Some(url) = archive_url(component) {
        pkg["software_downloadLocation"] = json!(url);
    }
    if let Some(supplier) = &component.supplier {
        // Ward reads it from the author metadata of the package, so it is the creator too.
        let supplier_id = organization(supplier, agents);
        pkg["originatedBy"] = json!([supplier_id]);
        pkg["suppliedBy"] = json!(supplier_id);
    }
    pkg
}

/// The deployable file of `component`, where BSI TR-03183-2 maps its name, SHA-512 and the
/// executable, archive and structured properties. `None` without a file name, because SPDX 3.0.1
/// requires one.
fn file_value(document: &SbomDocument, component: &Component, file_id: &str) -> Option<Value> {
    let props = bsi_properties(document, component);
    let filename = props.get(FILENAME_PROP).filter(|n| !n.trim().is_empty())?;
    let value = |name: &str| props.get(&format!("bsi:component:{name}"));
    let is = |name: &str, yes: &str| value(name).map(|v| v == yes);
    let (executable, archive, structured) = (
        is("executable", "executable"),
        is("archive", "archive"),
        is("structured", "structured"),
    );
    let mut purposes = Vec::new();
    if executable == Some(true) {
        purposes.push("executable");
    }
    if archive == Some(true) {
        purposes.push("archive");
    }
    // With one of these two, leaving out the ones above says that the file is not that.
    if let (Some(_), Some(_), Some(structured)) = (executable, archive, structured) {
        purposes.push(if structured { "container" } else { "firmware" });
    }
    let mut file = json!({
        "type": "software_File",
        "spdxId": file_id,
        "creationInfo": CREATION_INFO,
        "name": filename,
    });
    let mut comments = Vec::new();
    if !purposes.is_empty() {
        file["software_additionalPurpose"] = json!(purposes);
        comments.push(PURPOSE_COMMENT.to_string());
    }
    if let Some(inferred) = props.get(BSI_INFERRED_PROP) {
        comments.push(format!("{INFERRED_COMMENT}{inferred}"));
    }
    if !comments.is_empty() {
        file["comment"] = json!(comments.join("\n"));
    }
    // NuGet records the hash of the package content without its signature, not of the file.
    let is_nuget = component
        .purl
        .as_deref()
        .is_some_and(|p| p.starts_with("pkg:nuget/"));
    if let Some(sha512) = valid_hash(component, "SHA-512").filter(|_| !is_nuget) {
        file["verifiedUsing"] =
            json!([{ "type": "Hash", "algorithm": "sha512", "hashValue": sha512 }]);
    }
    Some(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn component(name: &str, version: &str, deps: &[&str]) -> Component {
        serde_json::from_value(json!({
            "name": name,
            "version": version,
            "purl": format!("pkg:cargo/{name}@{version}"),
            "licenses": ["MIT"],
            "hashes": { "SHA-512": "a".repeat(128) },
            "dependencies": deps,
        }))
        .expect("component")
    }

    #[test]
    fn graph_has_creation_info_document_packages_and_relationships() {
        let mut doc = SbomDocument {
            serial_number: "urn:uuid:11111111-2222-3333-4444-555555555555".into(),
            ..SbomDocument::default()
        };
        doc.metadata.name = Some("app".into());
        doc.metadata.version = Some("1.0.0".into());
        doc.components = vec![
            component("a", "1.0.0", &["pkg:cargo/b@1.0.0"]),
            component("b", "1.0.0", &[]),
        ];
        doc.root_dependencies = vec!["pkg:cargo/a@1.0.0".into()];
        doc.root_completeness = Some(Completeness::Complete);
        doc.dependency_completeness
            .insert("pkg:cargo/a@1.0.0".into(), Completeness::Complete);
        let out = serialize_spdx3(&doc);
        assert_eq!(out["@context"], CONTEXT);
        let graph = out["@graph"].as_array().expect("graph");
        let of_type = |t: &str| graph.iter().filter(|e| e["type"] == t).count();
        assert_eq!(of_type("CreationInfo"), 1);
        assert_eq!(of_type("SpdxDocument"), 1);
        assert_eq!(of_type("software_Package"), 3); // root + 2
        // One shared MIT expression plus the CC0 data license.
        assert_eq!(of_type("simplelicensing_LicenseExpression"), 2);
        let depends: Vec<_> = graph
            .iter()
            .filter(|e| e["relationshipType"] == "dependsOn")
            .collect();
        // root -> a, a -> b, and b, whose dependencies nobody stated.
        assert_eq!(depends.len(), 3);
        assert_eq!(depends[0]["completeness"], "complete");
        assert_eq!(depends[1]["completeness"], "complete");
        assert_eq!(depends[2]["completeness"], "noAssertion");
        assert_eq!(depends[2]["to"], json!([NO_ASSERTION_ELEMENT]));
        let a = graph
            .iter()
            .find(|e| e["name"] == "a" && e["type"] == "software_Package")
            .expect("a");
        assert_eq!(a["verifiedUsing"][0]["algorithm"], "sha512");
        assert_eq!(a["software_packageUrl"], "pkg:cargo/a@1.0.0");
    }

    #[test]
    fn free_text_licenses_become_a_comment_not_an_expression() {
        let mut item = component("a", "1.0.0", &["pkg:cargo/a@1.0.0", "pkg:cargo/a@1.0.0"]);
        item.licenses = vec!["MIT/X11".into(), "SEE LICENSE IN LICENSE".into()];
        let out = serialize_spdx3(&SbomDocument {
            components: vec![item],
            ..SbomDocument::default()
        });
        let graph = out["@graph"].as_array().expect("graph");
        let expressions: Vec<_> = graph
            .iter()
            .filter_map(|e| e["simplelicensing_licenseExpression"].as_str())
            .collect();
        assert_eq!(expressions, ["MIT OR X11", "CC0-1.0"]);
        let a = graph.iter().find(|e| e["name"] == "a").expect("a");
        let comment = a["comment"].as_str().expect("comment");
        assert!(comment.contains("SEE LICENSE IN LICENSE"));
        let edge = graph
            .iter()
            .find(|e| e["from"] == a["spdxId"] && e["relationshipType"] == "dependsOn");
        assert_eq!(edge.expect("edge")["to"].as_array().map(Vec::len), Some(1));
    }
}
