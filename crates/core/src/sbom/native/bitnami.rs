//! The SPDX files in which Bitnami lists what it put into the folder of an application.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use crate::models::Component;
use crate::sbom::cyclonedx::spdx_license_expression;
use crate::sbom::native::installed::mark_installed;
use crate::sbom::native::license_names;
use crate::sbom::native::util::{EdgeBudget, TOO_MANY_IMPLIED};
use crate::sbom::purl::{normalize_purl, percent_decode};
use crate::sbom::spdx_parse::parse_spdx_target;

/// Folder with the applications.
pub(super) const FOLDER: &str = "opt/bitnami/";

/// Whether Bitnami made the package, and not only put it into a program.
fn is_own(component: &Component) -> bool {
    let purl = component.purl.as_deref();
    purl.is_some_and(|purl| purl.starts_with("pkg:bitnami/"))
}

/// Whether the file at `path` is one, such as `opt/bitnami/nginx/.spdx-nginx.spdx`. Next to it is one
/// with the ending `.json`. Either of the two can be a link to the other.
pub(super) fn is_spdx_file(path: &str) -> bool {
    let Some((dirs, file)) = path.rsplit_once('/') else {
        return false;
    };
    dirs.starts_with(FOLDER) && {
        let name = file.strip_prefix(".spdx-");
        name.is_some_and(|name| name.ends_with(".spdx") || name.ends_with(".json"))
    }
}

/// What the document `payload` says about each `LicenseRef` it defines: the SPDX expression that its
/// name stands for, or else the name or the text. A long text is no name.
fn defined_licenses(payload: &Value) -> HashMap<&str, String> {
    let infos = payload["hasExtractedLicensingInfos"].as_array();
    let defined = infos.into_iter().flatten().filter_map(|info| {
        let id = info["licenseId"].as_str()?;
        let texts = ["name", "extractedText"].map(|key| info[key].as_str().unwrap_or_default());
        let is_name = |text: &&str| {
            !text.is_empty()
                && text.len() <= 80
                && !text.contains(char::is_control)
                && !matches!(*text, "NOASSERTION" | "NONE")
                && *text != id
        };
        let name = texts.into_iter().map(str::trim).find(is_name)?;
        let license = license_names::to_spdx(name).unwrap_or_else(|| name.to_string());
        Some((id, license))
    });
    defined.collect()
}

/// Replace each `LicenseRef` in `licenses`, which means nothing outside the file, by what the file
/// `defined` it as. One that it says nothing about is left out when it stands alone.
fn resolve_licenses(licenses: &mut Vec<String>, defined: &HashMap<&str, String>) {
    /// Longest expression in which names are replaced. Real ones have a few names.
    const MAX_EXPRESSION: usize = 4096;
    let mut names: Vec<String> = Vec::new();
    for license in std::mem::take(licenses) {
        if license.starts_with("LicenseRef-") && !license.contains(' ') {
            names.extend(defined.get(license.as_str()).cloned());
            continue;
        }
        if license.len() > MAX_EXPRESSION || !license.contains("LicenseRef-") {
            names.push(license);
            continue;
        }
        let spaced = license.replace('(', " ( ").replace(')', " ) ");
        let mut unnamed: Vec<String> = Vec::new();
        let tokens: Vec<String> = spaced
            .split_whitespace()
            .map(|token| match defined.get(token) {
                Some(name) if spdx_license_expression(name).is_some() => match name.contains(' ') {
                    true => format!("({name})"),
                    false => name.clone(),
                },
                // It cannot be part of an expression, so it stands next to it.
                Some(name) => {
                    unnamed.push(name.clone());
                    token.to_string()
                }
                None => token.to_string(),
            })
            .collect();
        let resolved = spdx_license_expression(&tokens.join(" "));
        names.push(resolved.unwrap_or(license));
        names.append(&mut unnamed);
    }
    let mut known = HashSet::new();
    names.retain(|name| known.insert(name.clone()));
    *licenses = names;
}

/// `purl` of an npm package with a scope as Ward writes it, `pkg:npm/@scope/name`, and its name.
fn scoped_npm(purl: &str) -> Option<(String, String)> {
    let rest = purl.strip_prefix("pkg:npm/")?;
    let rest = rest
        .strip_prefix("%40")
        .or_else(|| rest.strip_prefix('@'))?;
    let (name, version) = rest.split_at(rest.find(['@', '?', '#']).unwrap_or(rest.len()));
    let name = format!("@{}", percent_decode(name));
    Some((format!("pkg:npm/{name}{version}"), name))
}

/// `purl` of a Go module with the path as in `name`. The PURL has it in lower case, but Go and the
/// advisories distinguish `github.com/Azure` from `github.com/azure`.
fn as_named(purl: &str, name: &str) -> String {
    let path = purl.strip_prefix("pkg:golang/").unwrap_or(purl);
    match path.get(..name.len()) {
        Some(start)
            if start.eq_ignore_ascii_case(name)
                && path[name.len()..].starts_with(['@', '?', '#']) =>
        {
            format!("pkg:golang/{name}{}", &path[name.len()..])
        }
        _ => purl.to_string(),
    }
}

/// The packages in the file, with what each one contains or needs. `None` when it is no SPDX document
/// about packages. Also why it was not read in full, when what they need does not fit into `edges`.
pub(super) fn parse(text: &str, edges: &EdgeBudget) -> Option<(Vec<Component>, Option<String>)> {
    let payload: Value = serde_json::from_str(text).ok()?;
    let (document, root) = parse_spdx_target(payload.as_object()?)?;
    let mut components = document.components;
    let defined = defined_licenses(&payload);
    if let Some(mut root) = root {
        // Also what it contains, unless the file names dependencies.
        root.dependencies = document.root_dependencies;
        components.insert(0, root);
    }
    if components.is_empty() {
        return None;
    }
    let mut refs: HashMap<String, String> = HashMap::new();
    for comp in &mut components {
        resolve_licenses(&mut comp.licenses, &defined);
        // As Ward writes what it finds in the program itself.
        let mut purl = comp.purl.take();
        if let Some((own, name)) = purl.as_deref().and_then(scoped_npm) {
            purl = Some(own);
            comp.name = name;
        }
        if purl.as_ref().is_some_and(|p| p.starts_with("pkg:golang/")) {
            purl = purl.map(|p| as_named(&p.replace("%2B", "+"), &comp.name));
        }
        // Go has a `v` before the version of a module, but not before that of its library.
        let library = purl
            .as_deref()
            .and_then(|p| p.strip_prefix("pkg:golang/stdlib@v"));
        if let Some(version) = library.map(|version| format!("pkg:golang/stdlib@{version}")) {
            purl = Some(version);
            let version = comp.version.take();
            comp.version = version.map(|v| v.trim_start_matches('v').to_string());
        }
        comp.purl = normalize_purl(purl.as_deref());
        if !is_own(comp) {
            // The file names Bitnami as supplier of everything, but it did not make these.
            comp.supplier = None;
        }
        let id = match &comp.purl {
            Some(purl) => purl.clone(),
            None => {
                let reason = "package without a package URL in the SPDX file of Bitnami";
                comp.skipped_reason = Some(reason.to_string());
                let version = comp.version.as_deref().unwrap_or_default();
                format!("bitnami:{}@{version}", comp.name)
            }
        };
        if let Some(own) = comp.bom_ref.replace(id.clone()) {
            refs.insert(own, id);
        }
        mark_installed(comp);
    }
    let mut problem = None;
    for comp in &mut components {
        for target in std::mem::take(&mut comp.dependencies) {
            let Some(target) = refs.get(&target) else {
                continue;
            };
            if edges.take(target) {
                comp.dependencies.push(target.clone());
            } else {
                problem = Some(TOO_MANY_IMPLIED.to_string());
            }
        }
    }
    Some((components, problem))
}

/// Name and version of a package that Bitnami made.
pub(super) fn name_and_version(component: &Component) -> Option<(String, String)> {
    let path = component.purl.as_deref()?.strip_prefix("pkg:bitnami/")?;
    let (name, version) = path.split(['?', '#']).next()?.rsplit_once('@')?;
    Some((name.to_string(), percent_decode(version)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sbom::native::util::EdgeBudget;
    use serde_json::json;

    fn package(name: &str, version: &str, purl: Option<&str>) -> Value {
        let refs: Vec<Value> = purl
            .iter()
            .map(|purl| {
                json!({"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                       "referenceLocator": purl})
            })
            .collect();
        json!({"SPDXID": format!("SPDXRef-{name}"), "name": name, "versionInfo": version,
               "supplier": "Organization: Bitnami", "licenseConcluded": "MIT",
               "externalRefs": refs})
    }

    #[test]
    fn packages_keep_what_contains_them() {
        let nginx = "pkg:bitnami/nginx@1.31.11-0?arch=amd64&distro=photon-5";
        let text = json!({
            "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "nginx",
            "packages": [
                package("nginx", "1.31.11-0", Some(nginx)),
                package("geoip", "1.6.12", Some("pkg:bitnami/geoip@1.6.12")),
                package("raymond", "v2.0.2+incompatible",
                    Some("pkg:golang/github.com/aymerick/raymond@v2.0.2%2Bincompatible")),
                package("stdlib", "v1.26.11", Some("pkg:golang/stdlib@v1.26.11")),
                package("other", "1", None),
            ],
            "relationships": [
                {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                 "relatedSpdxElement": "SPDXRef-nginx"},
                {"spdxElementId": "SPDXRef-nginx", "relationshipType": "CONTAINS",
                 "relatedSpdxElement": "SPDXRef-geoip"},
            ],
        })
        .to_string();
        let (found, problem) = parse(&text, &EdgeBudget::new(1 << 20)).expect("spdx");
        assert_eq!(problem, None);
        let purls: Vec<Option<&str>> = found.iter().map(|c| c.purl.as_deref()).collect();
        assert_eq!(
            purls,
            [
                Some(nginx),
                Some("pkg:bitnami/geoip@1.6.12"),
                Some("pkg:golang/github.com/aymerick/raymond@v2.0.2+incompatible"),
                Some("pkg:golang/stdlib@1.26.11"),
                None,
            ]
        );
        assert_eq!(found[0].dependencies, ["pkg:bitnami/geoip@1.6.12"]);
        assert_eq!(found[0].licenses, ["MIT"]);
        assert!(found[0].supplier.is_some() && found[2].supplier.is_none());
        assert_eq!(found[3].version.as_deref(), Some("1.26.11"));
        assert!(found[4].skipped_reason.is_some());
        let own: Vec<(String, String)> = found.iter().filter_map(name_and_version).collect();
        let own: Vec<(&str, &str)> = own.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
        assert_eq!(own, [("nginx", "1.31.11-0"), ("geoip", "1.6.12")]);

        let (found, problem) = parse(&text, &EdgeBudget::new(3)).expect("spdx");
        assert!(found[0].dependencies.is_empty() && problem.is_some());
        for text in ["{}", "[]", "{\"spdxVersion\":\"SPDX-2.3\"}", "\u{1}"] {
            assert!(parse(text, &EdgeBudget::new(3)).is_none(), "{text}");
        }
    }

    #[test]
    fn licenses_of_the_file_are_read_by_what_it_defines_them_as() {
        let licensed = |name: &str, license: &str| {
            let mut package = package(name, "1", Some(&format!("pkg:npm/{name}@1")));
            package["licenseConcluded"] = json!(license);
            package
        };
        let blue_oak = "LicenseRef-fe0ac82b688c4615";
        let text = json!({
            "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "node",
            "packages": [
                licensed("chownr", blue_oak),
                licensed("own", "LicenseRef-own"),
                licensed("text", "LicenseRef-text"),
                licensed("both", &format!("MIT AND ({blue_oak} OR LicenseRef-own)")),
                licensed("choice", &format!("MIT OR {blue_oak}")),
                licensed("unknown", "LicenseRef-gone"),
                licensed("distlib", "LicenseRef-920c4f77f417c952"),
            ],
            "hasExtractedLicensingInfos": [
                {"licenseId": blue_oak, "name": "BlueOak-1.0.0",
                 "extractedText": "This component is licensed under \"BlueOak-1.0.0\""},
                {"licenseId": "LicenseRef-own", "name": "GPL with changes", "extractedText": "x"},
                {"licenseId": "LicenseRef-text", "name": "NOASSERTION",
                 "extractedText": "Proprietary"},
                {"licenseId": "LicenseRef-920c4f77f417c952",
                 "name": "Python-Software-Foundation-License"},
                {"licenseId": 1},
            ],
        })
        .to_string();
        let (found, _) = parse(&text, &EdgeBudget::new(1 << 20)).expect("spdx");
        let licenses: Vec<&[String]> = found.iter().map(|c| c.licenses.as_slice()).collect();
        assert_eq!(licenses[0], ["BlueOak-1.0.0"]);
        assert_eq!(licenses[1], ["GPL with changes"]);
        assert_eq!(licenses[2], ["Proprietary"]);
        assert_eq!(
            licenses[3],
            [
                "MIT AND (BlueOak-1.0.0 OR LicenseRef-own)",
                "GPL with changes"
            ]
        );
        assert_eq!(licenses[4], ["MIT OR BlueOak-1.0.0"]);
        assert!(licenses[5].is_empty());
        assert_eq!(licenses[6], ["PSF-2.0"]);
    }

    #[test]
    fn go_modules_have_the_spelling_of_their_name() {
        let named = |purl| as_named(purl, "github.com/Azure/sdk");
        assert_eq!(
            named("pkg:golang/github.com/azure/sdk@v1.5.0"),
            "pkg:golang/github.com/Azure/sdk@v1.5.0"
        );
        for other in ["pkg:golang/github.com/azure/sdk2@v1", "pkg:golang/x@v1"] {
            assert_eq!(named(other), other);
        }
    }

    #[test]
    fn only_the_files_of_bitnami_are_read() {
        assert!(is_spdx_file("opt/bitnami/nginx/.spdx-nginx.spdx"));
        assert!(is_spdx_file("opt/bitnami/go/.spdx-golang.json"));
        assert!(!is_spdx_file("opt/bitnami/nginx/nginx.spdx"));
        assert!(!is_spdx_file("srv/.spdx-nginx.spdx"));
    }
}
