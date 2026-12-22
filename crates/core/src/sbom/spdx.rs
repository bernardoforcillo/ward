//! SPDX 2.3 JSON conversion with `checksums`, multi-license expressions, and `relationships`.
//!
//! Note: For BSI TR-03183-2 (Germany), CycloneDX 1.6 is recommended because TR-03183-2
//! requires CycloneDX >= 1.6 or SPDX >= 3.0.1.

use std::collections::{BTreeSet, HashMap, HashSet};

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::models::{Component, SbomDocument};
use crate::sbom::cyclonedx::{
    component_ref, effective_root_dependencies, infer_component_supplier, is_unknown_license,
    is_valid_hash, spdx_license_expression,
};
use crate::sbom::native::util::encode_hex;

fn spdx_id(name: &str, version: Option<&str>) -> String {
    let base = format!("{name}-{}", version.unwrap_or("unknown"));
    base.chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '-' })
        .collect()
}

/// One document-unique `SPDXID` per component, in order.
///
/// Components whose name and version give the same id (`uuid 1.0.0` from npm and from crates.io)
/// all get a suffix derived from their PURL, so an id does not depend on the component order.
fn spdx_ids(components: &[Component]) -> Vec<String> {
    let base: Vec<String> = components
        .iter()
        .map(|c| format!("SPDXRef-{}", spdx_id(&c.name, c.version.as_deref())))
        .collect();
    let mut count: HashMap<&str, usize> = HashMap::new();
    for id in &base {
        *count.entry(id).or_default() += 1;
    }
    let mut used: HashSet<String> = HashSet::new();
    let mut ids = Vec::with_capacity(components.len());
    for (component, plain) in components.iter().zip(&base) {
        let mut id = plain.clone();
        if count.get(plain.as_str()).is_some_and(|n| *n > 1) {
            let key = component.purl.clone();
            let key = key.unwrap_or_else(|| component_ref(component));
            let digest = encode_hex(&Sha256::digest(key.as_bytes()));
            id = format!("{plain}-{}", &digest[..12]);
        }
        // The same package listed twice still needs two ids.
        let unique = id.clone();
        let mut n = 2;
        while !used.insert(id.clone()) {
            id = format!("{unique}-{n}");
            n += 1;
        }
        ids.push(id);
    }
    ids
}

/// The declared licenses as one valid SPDX expression, or the ones that are not SPDX expressions.
pub(crate) fn combined_license(licenses: &[String]) -> Result<Option<String>, String> {
    let declared: Vec<&str> = licenses
        .iter()
        .map(|l| l.trim())
        .filter(|l| !is_unknown_license(l))
        .collect();
    let mut expressions: Vec<String> = Vec::new();
    let mut invalid = Vec::new();
    for license in declared {
        match spdx_license_expression(license) {
            Some(expr) if !expressions.contains(&expr) => expressions.push(expr),
            Some(_) => {}
            None => invalid.push(license),
        }
    }
    if !invalid.is_empty() {
        return Err(format!(
            "Declared license is not an SPDX expression: {}",
            licenses.join("; ")
        ));
    }
    if expressions.len() > 1 {
        for expr in &mut expressions {
            if expr.contains(" OR ") {
                *expr = format!("({expr})");
            }
        }
    }
    Ok((!expressions.is_empty()).then(|| expressions.join(" AND ")))
}

fn spdx_checksum_algorithm(alg: &str) -> Option<&'static str> {
    match alg.to_ascii_uppercase().as_str() {
        "SHA-256" | "SHA256" => Some("SHA256"),
        "SHA-512" | "SHA512" => Some("SHA512"),
        "SHA-384" | "SHA384" => Some("SHA384"),
        "SHA-1" | "SHA1" => Some("SHA1"),
        "MD5" => Some("MD5"),
        _ => None,
    }
}

/// Convert a normalized [`SbomDocument`] into an SPDX 2.3 JSON object including
/// root `DESCRIBES` and package `DEPENDS_ON` relationships, `checksums`, and full license expressions.
pub fn cyclonedx_to_spdx(document: &SbomDocument) -> Value {
    let root_name = document
        .metadata
        .name
        .as_deref()
        .unwrap_or(&document.serial_number);
    let root_spdx_id = "SPDXRef-Root".to_string();

    let mut packages = Vec::with_capacity(document.components.len() + 1);
    let mut root_pkg = Map::new();
    root_pkg.insert("name".to_string(), json!(root_name));
    root_pkg.insert("SPDXID".to_string(), json!(root_spdx_id));
    root_pkg.insert("downloadLocation".to_string(), json!("NOASSERTION"));
    root_pkg.insert("filesAnalyzed".to_string(), json!(false));
    if let Some(ver) = &document.metadata.version {
        root_pkg.insert("versionInfo".to_string(), json!(ver));
    }
    packages.push(Value::Object(root_pkg));

    let ids = spdx_ids(&document.components);
    let mut ref_to_spdx_id: HashMap<String, &str> = HashMap::new();
    let mut custom_licenses: BTreeSet<String> = BTreeSet::new();
    for (component, comp_spdx_id) in document.components.iter().zip(&ids) {
        ref_to_spdx_id
            .entry(component_ref(component))
            .or_insert(comp_spdx_id);
        if let Some(purl) = &component.purl {
            ref_to_spdx_id.entry(purl.clone()).or_insert(comp_spdx_id);
        }

        let mut pkg = Map::new();
        pkg.insert("name".to_string(), json!(component.name));
        pkg.insert("SPDXID".to_string(), json!(comp_spdx_id));
        pkg.insert("downloadLocation".to_string(), json!("NOASSERTION"));
        pkg.insert("filesAnalyzed".to_string(), json!(false));
        if let Some(version) = &component.version {
            pkg.insert("versionInfo".to_string(), json!(version));
        }
        if let Some(purl) = &component.purl {
            pkg.insert(
                "externalRefs".to_string(),
                json!([
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": purl,
                    }
                ]),
            );
        }
        let checksums: Vec<Value> = component
            .hashes
            .iter()
            .filter(|(alg, val)| is_valid_hash(alg, val))
            .filter_map(|(alg, val)| {
                spdx_checksum_algorithm(alg).map(|spdx_alg| {
                    json!({
                        "algorithm": spdx_alg,
                        "checksumValue": val,
                    })
                })
            })
            .collect();
        if !checksums.is_empty() {
            pkg.insert("checksums".to_string(), Value::Array(checksums));
        }
        let supplier = infer_component_supplier(component);
        let supplier_str = match &supplier.email {
            Some(email) => format!("Organization: {} ({email})", supplier.name),
            None => format!("Organization: {}", supplier.name),
        };
        pkg.insert("supplier".to_string(), json!(supplier_str));
        let license_expr = match combined_license(&component.licenses) {
            Ok(Some(expression)) => {
                custom_licenses.extend(
                    expression
                        .split([' ', '(', ')'])
                        .filter(|t| t.starts_with("LicenseRef-"))
                        .map(ToString::to_string),
                );
                expression
            }
            Ok(None) => "NOASSERTION".to_string(),
            Err(comment) => {
                pkg.insert("licenseComments".to_string(), json!(comment));
                "NOASSERTION".to_string()
            }
        };
        pkg.insert("licenseConcluded".to_string(), json!(license_expr));
        packages.push(Value::Object(pkg));
    }

    let mut relationships: Vec<Value> = vec![json!({
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": root_spdx_id,
    })];

    let mut edges: Vec<(&str, &str)> = Vec::new();
    for root_dep in effective_root_dependencies(document) {
        if let Some(target_id) = ref_to_spdx_id.get(&root_dep) {
            edges.push((&root_spdx_id, target_id));
        }
    }
    for (component, from_id) in document.components.iter().zip(&ids) {
        for dep_ref in &component.dependencies {
            if let Some(to_id) = ref_to_spdx_id.get(dep_ref) {
                edges.push((from_id, to_id));
            }
        }
    }
    let mut seen = HashSet::new();
    for (from, to) in edges {
        if seen.insert((from, to)) {
            relationships.push(json!({
                "spdxElementId": from,
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": to,
            }));
        }
    }

    let created = document
        .metadata
        .timestamp
        .unwrap_or_else(Timestamp::now)
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string();

    let mut creators = vec![format!("Tool: ward-{}", env!("CARGO_PKG_VERSION"))];
    if let Some(author) = &document.metadata.author {
        let entry = match &author.email {
            Some(email) => format!("Organization: {} ({email})", author.name),
            None => format!("Organization: {}", author.name),
        };
        creators.push(entry);
    }

    let mut out = json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": root_name,
        "documentNamespace": document.serial_number,
        "creationInfo": {
            "created": created,
            "creators": creators,
        },
        "packages": packages,
        "relationships": relationships,
    });
    if !custom_licenses.is_empty() {
        // SPDX 2.3 requires every `LicenseRef-` to be defined in the document.
        out["hasExtractedLicensingInfos"] = custom_licenses
            .iter()
            .map(|id| {
                json!({
                    "licenseId": id,
                    "extractedText": "License text not collected by Ward.",
                })
            })
            .collect();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn component(purl: &str, licenses: &[&str], dependencies: &[&str]) -> Component {
        serde_json::from_value(json!({
            "name": "uuid", "version": "1.0.0", "purl": purl, "bom_ref": purl,
            "licenses": licenses, "dependencies": dependencies,
        }))
        .expect("component")
    }

    fn document(components: Vec<Component>) -> SbomDocument {
        SbomDocument {
            components,
            ..SbomDocument::default()
        }
    }

    fn strings<'a>(value: &'a Value, list: &str, key: &str) -> Vec<&'a str> {
        let list = value[list].as_array().expect("array");
        list.iter().filter_map(|v| v[key].as_str()).collect()
    }

    #[test]
    fn same_name_and_version_in_two_ecosystems_get_distinct_stable_ids() {
        let npm = component("pkg:npm/uuid@1.0.0", &[], &["pkg:cargo/uuid@1.0.0"]);
        let cargo = component("pkg:cargo/uuid@1.0.0", &[], &[]);
        let ids = spdx_ids(&[npm.clone(), cargo.clone()]);
        assert_ne!(ids[0], ids[1]);
        let reversed = spdx_ids(&[cargo.clone(), npm.clone()]);
        assert_eq!([&ids[0], &ids[1]], [&reversed[1], &reversed[0]]);
        // Without a collision the id stays readable, and exact duplicates still differ.
        assert_eq!(spdx_ids(std::slice::from_ref(&npm)), ["SPDXRef-uuid-1-0-0"]);
        let twice = spdx_ids(&[npm.clone(), npm.clone()]);
        assert_ne!(twice[0], twice[1]);

        let mut doc = document(vec![npm, cargo]);
        doc.root_dependencies = vec!["pkg:npm/uuid@1.0.0".into(), "pkg:npm/uuid@1.0.0".into()];
        let out = cyclonedx_to_spdx(&doc);
        let packages = strings(&out, "packages", "SPDXID");
        assert_eq!(packages.iter().collect::<HashSet<_>>().len(), 3);
        // DESCRIBES, root -> npm (once), npm -> cargo.
        let targets = strings(&out, "relationships", "relatedSpdxElement");
        assert_eq!(targets, ["SPDXRef-Root", ids[0].as_str(), ids[1].as_str()]);
    }

    #[test]
    fn license_concluded_is_always_a_valid_expression() {
        for (licenses, expected) in [
            (&["MIT/X11"][..], "MIT OR X11"),
            (
                &["MIT OR Apache-2.0", "BSD-3-Clause", "MIT/Apache-2.0"],
                "(MIT OR Apache-2.0) AND BSD-3-Clause",
            ),
            (&["SEE LICENSE IN LICENSE"], "NOASSERTION"),
            (&["MIT", "Custom EULA"], "NOASSERTION"),
            (&["NOASSERTION"], "NOASSERTION"),
            (&[], "NOASSERTION"),
        ] {
            let doc = document(vec![component("pkg:npm/uuid@1.0.0", licenses, &[])]);
            let out = cyclonedx_to_spdx(&doc);
            assert_eq!(out["packages"][1]["licenseConcluded"], expected);
        }
        let doc = document(vec![component("pkg:npm/uuid@1.0.0", &["Custom EULA"], &[])]);
        let out = cyclonedx_to_spdx(&doc);
        let comment = out["packages"][1]["licenseComments"].as_str();
        assert!(comment.is_some_and(|c| c.contains("Custom EULA")));
        let doc = document(vec![component(
            "pkg:npm/uuid@1.0.0",
            &["LicenseRef-Acme"],
            &[],
        )]);
        let out = cyclonedx_to_spdx(&doc);
        assert_eq!(
            out["hasExtractedLicensingInfos"][0]["licenseId"],
            "LicenseRef-Acme"
        );
    }
}
