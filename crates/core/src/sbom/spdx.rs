//! SPDX 2.3 JSON conversion with `checksums`, multi-license expressions, and `relationships`.
//!
//! Note: For BSI TR-03183-2 (Germany), CycloneDX 1.6 is recommended because TR-03183-2
//! requires CycloneDX >= 1.6 or SPDX >= 3.0.1.

use std::collections::{BTreeSet, HashMap, HashSet};

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::models::{Completeness, Component, NOT_LOOKED_UP, SbomDocument, SbomEntity};
use crate::sbom::cyclonedx::{
    archive_url, bsi_properties, component_ref, is_left_out, is_unknown_license, is_valid_hash,
    spdx_license_expression, stated_completeness, stated_root_completeness, written_completeness,
};
use crate::sbom::native::rpm::LICENSE_PROP;
use crate::sbom::native::util::{FILENAME_PROP, encode_hex};
use crate::sbom::occurrences::component_key;
use crate::sbom::spdx_parse::SCOPE_COMMENT;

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

/// Starts the last line of the comment on a package that keeps its [`LICENSE_PROP`].
pub(crate) const RPM_LICENSE_COMMENT: &str = "License as the RPM package states it: ";

/// The comment on a package: `text`, and the license an RPM package states, which SPDX has no field
/// for when the declared license is its SPDX form.
pub(crate) fn license_comment(text: Option<String>, component: &Component) -> Option<String> {
    let stated = component.properties.get(LICENSE_PROP).map(|license| {
        let line = license.split_whitespace().collect::<Vec<_>>().join(" ");
        format!("{RPM_LICENSE_COMMENT}{line}")
    });
    let lines: Vec<String> = text.into_iter().chain(stated).collect();
    (!lines.is_empty()).then(|| lines.join("\n"))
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

/// `Organization: ACME (a@b.c)`, or SPDX's way to say that nobody is known.
fn spdx_supplier(entity: Option<&SbomEntity>) -> String {
    match entity {
        Some(SbomEntity {
            name,
            email: Some(email),
            ..
        }) => format!("Organization: {name} ({email})"),
        Some(entity) => format!("Organization: {}", entity.name),
        None => "NOASSERTION".to_string(),
    }
}

fn purl_reference(purl: &str) -> Value {
    json!([{
        "referenceCategory": "PACKAGE-MANAGER",
        "referenceType": "purl",
        "referenceLocator": purl,
    }])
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
    root_pkg.insert(
        "supplier".to_string(),
        json!(spdx_supplier(document.metadata.supplier.as_ref())),
    );
    if let Some(image) = &document.metadata.image {
        if let Some(purl) = image.purl() {
            root_pkg.insert("externalRefs".to_string(), purl_reference(&purl));
        }
        let hash = image.manifest_hash();
        if let Some((algorithm, value)) =
            hash.and_then(|(alg, value)| Some((spdx_checksum_algorithm(alg)?, value)))
        {
            root_pkg.insert(
                "checksums".to_string(),
                json!([{ "algorithm": algorithm, "checksumValue": value }]),
            );
        }
        root_pkg.insert("comment".to_string(), json!(image.comment()));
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
        let location = archive_url(component).unwrap_or_else(|| "NOASSERTION".to_string());
        pkg.insert("downloadLocation".to_string(), json!(location));
        if let Some(filename) = bsi_properties(document, component).get(FILENAME_PROP) {
            pkg.insert("packageFileName".to_string(), json!(filename));
        }
        pkg.insert("filesAnalyzed".to_string(), json!(false));
        if let Some(version) = &component.version {
            pkg.insert("versionInfo".to_string(), json!(version));
        }
        if let Some(purl) = &component.purl {
            pkg.insert("externalRefs".to_string(), purl_reference(purl));
        }
        if let Some(found) = document.occurrences.get(&component_key(component)) {
            pkg.insert("sourceInfo".to_string(), json!(found.text()));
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
        pkg.insert(
            "supplier".to_string(),
            json!(spdx_supplier(component.supplier.as_ref())),
        );
        let mut comment = None;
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
            Err(problem) => {
                comment = Some(problem);
                "NOASSERTION".to_string()
            }
        };
        if let Some(comment) = license_comment(comment, component) {
            pkg.insert("licenseComments".to_string(), json!(comment));
        }
        pkg.insert("licenseConcluded".to_string(), json!(license_expr));
        if let Some(scope) = component.dependency_scope() {
            let comment = format!("{SCOPE_COMMENT}{}", scope.as_str());
            pkg.insert("comment".to_string(), json!(comment));
        }
        packages.push(Value::Object(pkg));
    }

    let mut relationships: Vec<Value> = vec![json!({
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": root_spdx_id,
    })];

    // A dependency of the product that the source names but does not list must not get lost: the
    // edge leads nowhere here, too.
    let missing: Vec<String> = document
        .root_dependencies
        .iter()
        .filter(|r| !ref_to_spdx_id.contains_key(*r) && !is_left_out(document, r))
        .map(|r| {
            let digest = encode_hex(&Sha256::digest(r.as_bytes()));
            let mut id = format!("SPDXRef-missing-{}", &digest[..12]);
            while ids.contains(&id) {
                id.push('-');
            }
            id
        })
        .collect();
    let mut edges: Vec<(&str, &str)> = missing
        .iter()
        .map(|to| (root_spdx_id.as_str(), to.as_str()))
        .collect();
    let root = (
        root_spdx_id.as_str(),
        &document.root_dependencies,
        stated_root_completeness(document),
    );
    let own = document.components.iter().zip(&ids).map(|(component, id)| {
        (
            id.as_str(),
            &component.dependencies,
            stated_completeness(document, component),
        )
    });
    for (from, refs, completeness) in std::iter::once(root).chain(own) {
        let known: Vec<&str> = refs
            .iter()
            .filter_map(|r| ref_to_spdx_id.get(r).copied())
            .collect();
        let is_known = |r: &str| ref_to_spdx_id.contains_key(r);
        let completeness = written_completeness(document, refs, completeness, is_known);
        // SPDX 2.3 has no field for completeness, but these two values say what is not listed.
        let statement = match completeness {
            Some(Completeness::Complete) => known.is_empty().then_some("NONE"),
            Some(Completeness::Incomplete | Completeness::Unknown) => Some("NOASSERTION"),
            None => None,
        };
        edges.extend(known.into_iter().chain(statement).map(|to| (from, to)));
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
        creators.push(spdx_supplier(Some(author)));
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
    if document.not_looked_up {
        out["creationInfo"]["comment"] = json!(NOT_LOOKED_UP);
    }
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
        // DESCRIBES, root -> npm (once), npm -> cargo; each list may lack something.
        let targets = strings(&out, "relationships", "relatedSpdxElement");
        assert_eq!(
            targets,
            [
                "SPDXRef-Root",
                ids[0].as_str(),
                "NOASSERTION",
                ids[1].as_str(),
                "NOASSERTION",
                "NOASSERTION"
            ]
        );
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
