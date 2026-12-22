//! SPDX 3.0.1 JSON-LD serialization (Core, Software and SimpleLicensing profiles).
//!
//! BSI TR-03183-2 v2.1.0 accepts SPDX 3.0.1 or later (or CycloneDX 1.6+). The graph keeps the
//! same facts as the SPDX 2.3 export: packages with PURL, hashes, supplier and declared
//! licenses, plus `dependsOn` relationships built from the dependency graph.

use std::collections::{BTreeMap, HashMap, HashSet};

use jiff::Timestamp;
use serde_json::{Value, json};

use crate::models::{Component, SbomDocument};
use crate::sbom::cyclonedx::{
    component_ref, effective_root_dependencies, infer_component_supplier, is_unknown_license,
    is_valid_hash, spdx_license_expression,
};

const CONTEXT: &str = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld";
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
    let mut organization = |name: &str, email: Option<&str>, agents: &mut Vec<Value>| {
        let key = format!("{name}|{}", email.unwrap_or(""));
        if let Some(existing) = agent_ids.get(&key) {
            return existing.clone();
        }
        let agent_id = id("agent", next_agent);
        next_agent += 1;
        let mut org = json!({
            "type": "Organization",
            "spdxId": agent_id,
            "creationInfo": CREATION_INFO,
            "name": name,
        });
        if let Some(email) = email {
            org["externalIdentifier"] = json!([{
                "type": "ExternalIdentifier",
                "externalIdentifierType": "email",
                "identifier": email,
            }]);
        }
        agents.push(org);
        agent_ids.insert(key, agent_id.clone());
        agent_id
    };
    if let Some(author) = &document.metadata.author {
        let author_id = organization(&author.name, author.email.as_deref(), &mut agents);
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
    if let Some(supplier) = &document.metadata.supplier {
        let supplier_id = organization(&supplier.name, supplier.email.as_deref(), &mut agents);
        root["suppliedBy"] = json!(supplier_id);
    }
    packages.push(root);

    let mut ref_to_id: HashMap<String, String> = HashMap::new();
    let mut license_ids: BTreeMap<String, String> = BTreeMap::new();
    let mut license_elements: Vec<Value> = Vec::new();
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
        if !free_text.is_empty() {
            package["comment"] = json!(format!(
                "Declared license is not an SPDX expression: {}",
                free_text.join("; ")
            ));
        }
        packages.push(package);
    }

    // Dependency graph, one `dependsOn` relationship per source element.
    let targets = |refs: &[String]| -> Vec<String> {
        let mut seen = HashSet::new();
        refs.iter()
            .filter_map(|d| ref_to_id.get(d))
            .filter(|id| seen.insert(*id))
            .cloned()
            .collect()
    };
    let root_deps = targets(&effective_root_dependencies(document));
    if !root_deps.is_empty() {
        relationships.push(json!({
            "type": "Relationship",
            "spdxId": id("relationship", next_rel()),
            "creationInfo": CREATION_INFO,
            "from": root_id,
            "relationshipType": "dependsOn",
            "to": root_deps,
        }));
    }
    for (idx, component) in document.components.iter().enumerate() {
        let from = id("package", idx + 1);
        let to = targets(&component.dependencies);
        if !to.is_empty() {
            relationships.push(json!({
                "type": "Relationship",
                "spdxId": id("relationship", next_rel()),
                "creationInfo": CREATION_INFO,
                "from": from,
                "relationshipType": "dependsOn",
                "to": to,
            }));
        }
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
            .filter_map(|l| l["spdxId"].as_str().map(ToString::to_string)),
    );
    all_elements.extend(
        relationships
            .iter()
            .filter_map(|r| r["spdxId"].as_str().map(ToString::to_string)),
    );

    graph.push(json!({
        "type": "SpdxDocument",
        "spdxId": ns,
        "creationInfo": CREATION_INFO,
        "name": document.metadata.name.clone().unwrap_or_else(|| ns.clone()),
        "profileConformance": ["core", "software", "simpleLicensing"],
        "dataLicense": data_license_id,
        "rootElement": [root_id],
        "element": all_elements,
    }));
    graph.extend(packages);
    graph.extend(license_elements);
    graph.extend(relationships);

    json!({ "@context": CONTEXT, "@graph": graph })
}

fn package_value(
    component: &Component,
    pkg_id: &str,
    organization: &mut impl FnMut(&str, Option<&str>, &mut Vec<Value>) -> String,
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
    let supplier = infer_component_supplier(component);
    let supplier_id = organization(&supplier.name, supplier.email.as_deref(), agents);
    pkg["suppliedBy"] = json!(supplier_id);
    pkg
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
        assert_eq!(depends.len(), 2); // root -> a, a -> b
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
