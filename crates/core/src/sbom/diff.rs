//! Comparison of the packages two SBOM files list, by package identity.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::mem::take;
use std::path::Path;

use serde::Serialize;
use serde_json::{Map, Value};

use crate::error::{Result, WardError};
use crate::models::{Component, SbomDocument};
use crate::sanitize::without_credentials;
use crate::sbom::cyclonedx::{
    is_unknown_license, normalize_component, parse_cyclonedx, raw_components,
    spdx_license_expression,
};
use crate::sbom::native::inputs::read_text;
use crate::sbom::native::python::normalize_pypi_name;
use crate::sbom::normalize_purl;
use crate::sbom::purl::percent_decode;
use crate::sbom::spdx_parse::parse_spdx;

/// PURL qualifiers that tell apart packages of the same name and version. The others describe where
/// a package comes from.
const IDENTITY_QUALIFIERS: [&str; 4] = ["arch", "classifier", "platform", "type"];

/// An SBOM file read for a comparison.
#[derive(Debug)]
pub struct SbomFile {
    document: SbomDocument,
    unread: usize,
}

impl SbomFile {
    /// Read a CycloneDX, SPDX 2.x or SPDX 3.0.1 JSON file.
    pub fn load(path: &Path) -> Result<Self> {
        let name = path.display();
        if !path.is_file() {
            return Err(WardError::Config(format!("'{name}' is not a file.")));
        }
        let text =
            read_text(path).map_err(|e| WardError::Config(format!("cannot read '{name}': {e}")))?;
        let payload: Map<String, Value> = serde_json::from_str(&text)
            .map_err(|e| WardError::Config(format!("'{name}' is not a JSON SBOM: {e}")))?;
        Self::parse(&payload).ok_or_else(|| {
            WardError::Config(format!(
                "'{name}' is not a CycloneDX, SPDX 2.x or SPDX 3 JSON file."
            ))
        })
    }

    /// Read a parsed document; `None` when it is neither CycloneDX nor SPDX.
    pub fn parse(payload: &Map<String, Value>) -> Option<Self> {
        let is_cyclonedx = payload
            .get("bomFormat")
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("cyclonedx"));
        let (mut document, mut unread) = if is_cyclonedx {
            let root = payload.get("metadata").and_then(|m| m.get("component"));
            let unread = unread_components(payload.get("components"))
                + unread_components(root.and_then(|c| c.get("components")));
            let mut document = parse_cyclonedx(payload);
            name_groups(&mut document.components, payload);
            (document, unread)
        } else {
            (parse_spdx(payload)?, unread_packages(payload))
        };
        // Nothing identifies these, so they would all be taken for the same package.
        let listed = document.components.len();
        document
            .components
            .retain(|c| !c.name.trim().is_empty() || normalize_purl(c.purl.as_deref()).is_some());
        unread += listed - document.components.len();
        Some(Self { document, unread })
    }

    fn summary(&self) -> SbomSummary {
        let doc = &self.document;
        let shown = |text: &Option<String>| {
            let stated = text.as_deref().filter(|t| !t.trim().is_empty());
            stated.map(without_credentials)
        };
        SbomSummary {
            format: without_credentials(&format!("{} {}", doc.bom_format, doc.spec_version)),
            product_name: shown(&doc.metadata.name),
            product_version: shown(&doc.metadata.version),
            product_supplier: doc
                .metadata
                .supplier
                .as_ref()
                .map(|s| without_credentials(&s.name)),
            created_at: doc.metadata.timestamp,
            components: doc.components.len(),
            unread_components: self.unread,
            other_elements: doc.other_refs.len(),
        }
    }
}

/// Put the CycloneDX group before the name of the components that only their name identifies.
fn name_groups(components: &mut [Component], payload: &Map<String, Value>) {
    // The parser keeps the order, and leaves out the entries without a name.
    let read = raw_components(payload)
        .into_iter()
        .filter(|raw| normalize_component(raw).is_some());
    for (component, raw) in components.iter_mut().zip(read) {
        let group = raw.get("group").and_then(Value::as_str).map(str::trim);
        if let Some(group) = group.filter(|g| !g.is_empty())
            && component.purl.is_none()
            && !component.name.trim().is_empty()
        {
            component.name = format!("{group}/{}", component.name);
        }
    }
}

/// Entries of a CycloneDX component list, nested ones included, that the parser leaves out.
fn unread_components(list: Option<&Value>) -> usize {
    match list {
        None | Some(Value::Null) => 0,
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| match item.as_object() {
                Some(raw) => {
                    usize::from(normalize_component(raw).is_none())
                        + unread_components(raw.get("components"))
                }
                None => 1,
            })
            .sum(),
        Some(_) => 1,
    }
}

/// SPDX packages that the parser leaves out.
fn unread_packages(payload: &Map<String, Value>) -> usize {
    let has = |item: &Value, key: &str| item.get(key).is_some_and(Value::is_string);
    if let Some(graph) = payload.get("@graph").and_then(Value::as_array) {
        let is_package = |e: &&Value| e["type"] == "software_Package";
        let packages = graph.iter().filter(is_package);
        return packages
            .filter(|p| !(has(p, "name") && has(p, "spdxId")))
            .count();
    }
    match payload.get("packages") {
        None | Some(Value::Null) => 0,
        Some(Value::Array(items)) => items
            .iter()
            .filter(|p| !(has(p, "name") && has(p, "SPDXID")))
            .count(),
        Some(_) => 1,
    }
}

/// What one of the compared files is.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SbomSummary {
    /// Format and version, such as `CycloneDX 1.6`.
    pub format: String,
    /// Name of the described product.
    pub product_name: Option<String>,
    /// Version of the described product.
    pub product_version: Option<String>,
    /// Supplier of the described product.
    pub product_supplier: Option<String>,
    /// When the SBOM says it was created.
    pub created_at: Option<jiff::Timestamp>,
    /// Number of listed components, without the product.
    pub components: usize,
    /// Entries that could not be read, because they have no name or are damaged. The comparison is
    /// incomplete when there are any.
    pub unread_components: usize,
    /// Services, AI packages and dataset packages, which are not compared.
    pub other_elements: usize,
}

/// A package version that only one of the files lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ListedPackage {
    /// Package URL without version, decoded. Without a package URL the name, after the CycloneDX
    /// group and `/` when there is one.
    pub package: String,
    /// Version, when stated.
    pub version: Option<String>,
    /// Stated licenses.
    pub licenses: Vec<String>,
    /// Names of the stated suppliers.
    pub suppliers: Vec<String>,
}

/// Values before and after. An empty list means that the file states none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    /// Values in the old file.
    pub old: Vec<String>,
    /// Values in the new file.
    pub new: Vec<String>,
}

/// A package both files list, with something that differs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangedPackage {
    /// Package, as in [`ListedPackage::package`].
    pub package: String,
    /// Versions only the old file lists, or the version both list. `None` is one it does not state.
    pub old_versions: Vec<Option<String>>,
    /// Versions only the new file lists, or the version both list.
    pub new_versions: Vec<Option<String>>,
    /// License, when it differs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub licenses: Option<Change>,
    /// Supplier name, when it differs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suppliers: Option<Change>,
    /// Hashes that differ for the same version and algorithm.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hashes: Option<Change>,
}

/// Difference between two SBOM files.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SbomDiff {
    /// The old file.
    pub old: SbomSummary,
    /// The new file.
    pub new: SbomSummary,
    /// Package versions only the new file lists.
    pub added: Vec<ListedPackage>,
    /// Package versions only the old file lists.
    pub removed: Vec<ListedPackage>,
    /// Packages in both files with another version, license, supplier or hash.
    pub changed: Vec<ChangedPackage>,
    /// Package versions in both files without a difference in what was compared.
    pub unchanged: usize,
    /// Package versions in both files that have no hash algorithm in common, so that nothing shows
    /// whether their content is the same.
    pub hashes_not_compared: usize,
}

impl SbomDiff {
    /// Whether an entry of either file could not be read.
    pub fn is_incomplete(&self) -> bool {
        self.old.unread_components + self.new.unread_components > 0
    }

    /// Whether the name, version or supplier of the product differs.
    pub fn product_changed(&self) -> bool {
        let product = |s: &SbomSummary| {
            (
                s.product_name.clone(),
                s.product_version.clone(),
                s.product_supplier.clone(),
            )
        };
        product(&self.old) != product(&self.new)
    }
}

/// How deeply nested an expression may be to be sorted. Real ones have a few levels.
const MAX_LICENSE_DEPTH: usize = 32;

/// A license expression as alternatives, each a set of licenses that apply together.
type Alternatives = BTreeSet<BTreeSet<String>>;

fn alternatives_text(alternatives: &Alternatives) -> String {
    let texts: Vec<String> = alternatives
        .iter()
        .map(|all| all.iter().cloned().collect::<Vec<_>>().join(" AND "))
        .collect();
    texts.join(" OR ")
}

/// The operands of an `AND` as one expression.
fn joined(mut operands: Vec<Alternatives>) -> Alternatives {
    if operands.len() == 1 {
        return operands.pop().unwrap_or_default();
    }
    let mut all = BTreeSet::new();
    for operand in operands {
        if operand.len() > 1 {
            all.insert(format!("({})", alternatives_text(&operand)));
        } else {
            all.extend(operand.into_iter().flatten());
        }
    }
    BTreeSet::from([all])
}

/// A valid SPDX `expression` with the operands of `AND` and `OR` in alphabetical order, because
/// their order has no meaning. One nested too deeply is returned as it is.
fn sorted_expression(expression: &str) -> String {
    // No license identifier has an underscore.
    let spaced = expression
        .replace(" WITH ", "_WITH_")
        .replace('(', " ( ")
        .replace(')', " ) ");
    // The alternatives read so far, and the operands of the one being read, for each open level.
    let mut outer: Vec<(Alternatives, Vec<Alternatives>)> = Vec::new();
    let mut alternatives = Alternatives::new();
    let mut operands: Vec<Alternatives> = Vec::new();
    for token in spaced.split_whitespace() {
        match token {
            "(" if outer.len() == MAX_LICENSE_DEPTH => return expression.to_string(),
            "(" => outer.push((take(&mut alternatives), take(&mut operands))),
            ")" => {
                alternatives.extend(joined(take(&mut operands)));
                let inner = take(&mut alternatives);
                (alternatives, operands) = outer.pop().unwrap_or_default();
                operands.push(inner);
            }
            "OR" => alternatives.extend(joined(take(&mut operands))),
            "AND" => {}
            license => operands.push(BTreeSet::from([BTreeSet::from([license.to_string()])])),
        }
    }
    alternatives.extend(joined(operands));
    alternatives_text(&alternatives).replace("_WITH_", " WITH ")
}

/// The stated licenses in one spelling, whatever their order and whether a format has one
/// expression or a list.
fn license_text(licenses: &[String]) -> Option<String> {
    let mut all_valid = true;
    let stated: BTreeSet<String> = licenses
        .iter()
        .filter(|l| !is_unknown_license(l))
        .map(|license| match spdx_license_expression(license) {
            Some(expression) => sorted_expression(&expression),
            None => {
                all_valid = false;
                license.trim().to_string()
            }
        })
        .collect();
    let stated: Vec<String> = stated.into_iter().collect();
    match &stated[..] {
        [] => None,
        [one] => Some(one.clone()),
        _ if all_valid => Some(sorted_expression(&format!("({})", stated.join(") AND (")))),
        _ => Some(stated.join("; ")),
    }
}

/// What one file states about a version of a package. Entries that repeat it are taken together.
#[derive(Default)]
struct Facts {
    licenses: BTreeSet<String>,
    suppliers: BTreeSet<String>,
    hashes: BTreeMap<String, BTreeSet<String>>,
}

impl Facts {
    fn add(&mut self, component: &Component) {
        self.licenses
            .extend(license_text(&component.licenses).map(|l| without_credentials(&l)));
        if let Some(supplier) = &component.supplier {
            self.suppliers
                .insert(without_credentials(supplier.name.trim()));
        }
        for (algorithm, value) in &component.hashes {
            self.hashes
                .entry(algorithm.to_ascii_uppercase().replace('-', ""))
                .or_default()
                .insert(value.to_ascii_lowercase());
        }
    }

    fn merge(all: Vec<(Option<String>, Self)>) -> (Vec<Option<String>>, Self) {
        let mut merged = Self::default();
        let mut versions = Vec::new();
        for (version, facts) in all {
            versions.push(version);
            merged.licenses.extend(facts.licenses);
            merged.suppliers.extend(facts.suppliers);
        }
        (versions, merged)
    }
}

fn change(old: &BTreeSet<String>, new: &BTreeSet<String>) -> Option<Change> {
    (old != new).then(|| Change {
        old: old.iter().cloned().collect(),
        new: new.iter().cloned().collect(),
    })
}

/// The algorithms both state with different values, and whether there is a common one at all.
fn hash_change(old: &Facts, new: &Facts) -> (Option<Change>, bool) {
    let common: Vec<&String> = old
        .hashes
        .keys()
        .filter(|algorithm| new.hashes.contains_key(*algorithm))
        .collect();
    let of = |facts: &Facts| -> BTreeSet<String> {
        common
            .iter()
            .filter(|a| old.hashes[**a] != new.hashes[**a])
            .flat_map(|a| facts.hashes[*a].iter().map(move |v| format!("{a}:{v}")))
            .map(|text| without_credentials(&text))
            .collect()
    };
    (change(&of(old), &of(new)), !common.is_empty())
}

/// Identity of a component, and its version. As in a scan, the version of the PURL counts. A version
/// field that says something else is shown with it, so that a change of either is one.
fn identify(component: &Component) -> (String, Option<String>) {
    // The SPDX reader keeps PURLs as written.
    let purl = normalize_purl(component.purl.as_deref());
    let stated = component.version.as_deref().map(str::trim);
    let stated = stated.filter(|v| !v.is_empty());
    let shown = |version: Option<String>| version.map(|v| without_credentials(&v));
    let Some(purl) = purl else {
        let stated = stated.map(ToString::to_string);
        return (without_credentials(&component.name), shown(stated));
    };
    let (rest, subpath) = purl.split_once('#').unwrap_or((&purl, ""));
    let (rest, qualifiers) = rest.split_once('?').unwrap_or((rest, ""));
    // A scoped npm name can start with `@`, so only one after the last `/` starts the version.
    let name_at = rest.rfind('/').map_or(0, |at| at + 1);
    let (path, version) = match rest[name_at..].rfind('@') {
        Some(at) if at > 0 => (
            &rest[..name_at + at],
            Some(percent_decode(&rest[name_at + at + 1..])),
        ),
        _ => (rest, None),
    };
    let mut package = percent_decode(path);
    // Tools, and older versions of Ward, spell the same PyPI name differently.
    if let Some(name) = package.strip_prefix("pkg:pypi/") {
        package = format!("pkg:pypi/{}", normalize_pypi_name(name));
    }
    let kept: Vec<String> = qualifiers
        .split('&')
        .filter(|q| {
            q.split_once('=')
                .is_some_and(|(key, _)| IDENTITY_QUALIFIERS.contains(&key))
        })
        .map(percent_decode)
        .collect();
    if !kept.is_empty() {
        package.push_str(&format!("?{}", kept.join("&")));
    }
    if !subpath.is_empty() {
        package.push_str(&format!("#{}", percent_decode(subpath)));
    }
    let version = match (version, stated) {
        (Some(version), Some(stated)) => {
            // RPM keeps the epoch apart, and tools write Go versions with and without the `v`.
            let epoch = qualifiers.split('&').find_map(|q| q.strip_prefix("epoch="));
            let full = match epoch.filter(|epoch| *epoch != "0") {
                Some(epoch) => format!("{epoch}:{version}"),
                None => version.clone(),
            };
            let plain = |text: &str| {
                let text = text.strip_prefix("0:").unwrap_or(text);
                text.strip_prefix('v').unwrap_or(text).to_string()
            };
            let is_same = [&full, &version].iter().any(|v| plain(v) == plain(stated));
            Some(match is_same {
                true => full,
                false => format!("{full} (version field: {stated})"),
            })
        }
        (version, stated) => version.or_else(|| stated.map(ToString::to_string)),
    };
    // Go modules are tagged with a `v`, which some tools leave out.
    let version = version.map(|version| {
        let lacks_v =
            package.starts_with("pkg:golang/") && version.starts_with(|c: char| c.is_ascii_digit());
        if lacks_v {
            format!("v{version}")
        } else {
            version
        }
    });
    (without_credentials(&package), shown(version))
}

type Packages = BTreeMap<String, BTreeMap<Option<String>, Facts>>;

fn packages(document: &SbomDocument) -> Packages {
    let mut out = Packages::new();
    for component in &document.components {
        let (package, version) = identify(component);
        out.entry(package)
            .or_default()
            .entry(version)
            .or_default()
            .add(component);
    }
    out
}

fn listed(package: &str, versions: Vec<(Option<String>, Facts)>) -> Vec<ListedPackage> {
    versions
        .into_iter()
        .map(|(version, facts)| ListedPackage {
            package: package.to_string(),
            version,
            licenses: facts.licenses.into_iter().collect(),
            suppliers: facts.suppliers.into_iter().collect(),
        })
        .collect()
}

/// Compare the packages of two SBOM files.
///
/// Packages are matched by package URL without version, or by group and name when they have none. Of a package
/// with several versions, those in both files are compared with each other; the remaining versions of
/// the two files are one change, because nothing says which of them replaced which.
pub fn diff_sboms(old: &SbomFile, new: &SbomFile) -> SbomDiff {
    let mut out = SbomDiff {
        old: old.summary(),
        new: new.summary(),
        added: Vec::new(),
        removed: Vec::new(),
        changed: Vec::new(),
        unchanged: 0,
        hashes_not_compared: 0,
    };
    let mut after = packages(&new.document);
    for (package, versions) in packages(&old.document) {
        let mut now = after.remove(&package).unwrap_or_default();
        let mut gone = Vec::new();
        for (version, before) in versions {
            let Entry::Occupied(same) = now.entry(version.clone()) else {
                gone.push((version, before));
                continue;
            };
            let facts = same.remove();
            let (hashes, compared) = hash_change(&before, &facts);
            out.hashes_not_compared += usize::from(!compared);
            let row = ChangedPackage {
                package: package.clone(),
                old_versions: vec![version.clone()],
                new_versions: vec![version],
                licenses: change(&before.licenses, &facts.licenses),
                suppliers: change(&before.suppliers, &facts.suppliers),
                hashes,
            };
            if row.licenses.is_some() || row.suppliers.is_some() || row.hashes.is_some() {
                out.changed.push(row);
            } else {
                out.unchanged += 1;
            }
        }
        let came: Vec<_> = now.into_iter().collect();
        if gone.is_empty() || came.is_empty() {
            out.removed.extend(listed(&package, gone));
            out.added.extend(listed(&package, came));
        } else {
            let (old_versions, before) = Facts::merge(gone);
            let (new_versions, facts) = Facts::merge(came);
            out.changed.push(ChangedPackage {
                package,
                old_versions,
                new_versions,
                licenses: change(&before.licenses, &facts.licenses),
                suppliers: change(&before.suppliers, &facts.suppliers),
                hashes: None,
            });
        }
    }
    for (package, versions) in after {
        out.added
            .extend(listed(&package, versions.into_iter().collect()));
    }
    out.added
        .sort_by(|a, b| (&a.package, &a.version).cmp(&(&b.package, &b.version)));
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::sbom::{cyclonedx_to_spdx, serialize_cyclonedx, serialize_spdx3};

    fn file(value: Value) -> SbomFile {
        SbomFile::parse(value.as_object().expect("object")).expect("sbom")
    }

    fn cdx(components: Value) -> SbomFile {
        file(json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": components}))
    }

    fn names(rows: &[ListedPackage]) -> Vec<String> {
        rows.iter()
            .map(|r| {
                format!(
                    "{} {}",
                    r.package,
                    r.version.as_deref().unwrap_or("not stated")
                )
            })
            .collect()
    }

    #[test]
    fn packages_are_matched_by_identity_and_versions_are_never_paired_by_guess() {
        let row = |purl: &str| json!({"name": "x", "purl": purl});
        let old = cdx(json!([
            row("pkg:npm/%40s/a@1.0.0"),
            row("pkg:npm/b@1.0.0"),
            row("pkg:npm/b@2.0.0"),
            row("pkg:npm/gone@1.0.0"),
            row("pkg:npm/many@1.0.0"),
            row("pkg:npm/many@2.0.0"),
            row("pkg:pypi/zope.interface@6.0"),
            row("pkg:deb/debian/libc6@2.36?arch=amd64&distro=debian-12"),
            {"name": "local", "version": "1"},
        ]));
        let new = cdx(json!([
            row("pkg:npm/@s/a@1.1.0"),
            row("pkg:npm/b@2.0.0"),
            row("pkg:npm/many@3.0.0"),
            row("pkg:pypi/zope-interface@6.0"),
            row("pkg:deb/debian/libc6@2.36?distro=debian-13&arch=amd64"),
            row("pkg:deb/debian/libc6@2.36?arch=i386"),
            {"name": "local", "version": "2"},
        ]));
        let diff = diff_sboms(&old, &new);
        assert_eq!(names(&diff.added), ["pkg:deb/debian/libc6?arch=i386 2.36"]);
        assert_eq!(
            names(&diff.removed),
            ["pkg:npm/b 1.0.0", "pkg:npm/gone 1.0.0"]
        );
        let changed: Vec<_> = diff
            .changed
            .iter()
            .map(|c| {
                (
                    c.package.as_str(),
                    c.old_versions.len(),
                    c.new_versions.len(),
                )
            })
            .collect();
        assert_eq!(
            changed,
            [
                ("local", 1, 1),
                ("pkg:npm/@s/a", 1, 1),
                ("pkg:npm/many", 2, 1)
            ]
        );
        assert_eq!(diff.unchanged, 3);
        assert_eq!(diff.hashes_not_compared, 3);
    }

    #[test]
    fn another_license_supplier_or_hash_of_the_same_version_is_a_change() {
        let row = |license: &str, supplier: &str, hash: &str| {
            json!([{"name": "a", "purl": "pkg:npm/a@1.0.0", "supplier": {"name": supplier},
                "licenses": [{"license": {"name": license}}],
                "hashes": [{"alg": "SHA-256", "content": hash.repeat(64)}]}])
        };
        let old = cdx(row("MIT", "One", "a"));
        assert_eq!(
            diff_sboms(&old, &cdx(row("MIT", "One", "A"))).changed,
            vec![]
        );
        let diff = diff_sboms(&old, &cdx(row("ISC", "Two", "b")));
        let [changed] = &diff.changed[..] else {
            panic!("one change: {diff:?}");
        };
        assert_eq!(changed.old_versions, changed.new_versions);
        assert_eq!(changed.licenses.as_ref().expect("license").new, ["ISC"]);
        assert_eq!(changed.suppliers.as_ref().expect("supplier").old, ["One"]);
        let hashes = changed.hashes.as_ref().expect("hash");
        assert_eq!(hashes.new, [format!("SHA256:{}", "b".repeat(64))]);
        assert_eq!((diff.unchanged, diff.hashes_not_compared), (0, 0));
    }

    #[test]
    fn the_same_sbom_in_another_format_has_no_differences() {
        let doc = parse_cyclonedx(
            json!({"bomFormat": "CycloneDX", "specVersion": "1.6",
            "metadata": {"component": {"type": "application", "name": "app", "version": "1"}},
            "components": [
                {"name": "a", "version": "1.0.0", "purl": "pkg:npm/%40s/a@1.0.0",
                 "supplier": {"name": "One"},
                 "licenses": [{"license": {"id": "MIT"}}, {"expression": "ISC OR Apache-2.0"}],
                 "hashes": [{"alg": "SHA-512", "content": "a".repeat(128)}]},
                {"name": "b", "version": "2+x", "purl": "pkg:cargo/b@2%2Bx",
                 "licenses": [{"license": {"name": "see LICENSE"}}]},
            ]})
            .as_object()
            .expect("object"),
        );
        let formats = [
            serialize_cyclonedx(&doc),
            cyclonedx_to_spdx(&doc),
            serialize_spdx3(&doc),
        ];
        for old in &formats {
            for new in &formats {
                let diff = diff_sboms(&file(old.clone()), &file(new.clone()));
                assert_eq!(
                    (diff.changed.len(), diff.added.len(), diff.removed.len()),
                    (0, 0, 0),
                    "{diff:?}"
                );
                assert_eq!(diff.unchanged, 2);
                assert!(!diff.is_incomplete() && !diff.product_changed());
            }
        }
    }

    #[test]
    fn packages_without_a_purl_are_told_apart_by_their_group() {
        let row = |group: &str| json!({"group": group, "name": "core", "version": "1"});
        let old = cdx(json!([row("com.a"), {"version": "1"}, row("com.b")]));
        let diff = diff_sboms(&old, &cdx(json!([row("com.a")])));
        assert_eq!(names(&diff.removed), ["com.b/core 1"]);
        assert_eq!(diff.unchanged, 1);
        // A nested component, and one whose package URL already has the group.
        let new = cdx(json!([
            {"name": "app", "components": [row("com.evil")]},
            {"group": "com.a", "name": "core", "purl": "pkg:maven/com.a/core@1"},
            {"group": " ", "name": "core", "version": "1"},
        ]));
        let diff = diff_sboms(&old, &new);
        assert_eq!(
            names(&diff.added),
            [
                "app not stated",
                "com.evil/core 1",
                "core 1",
                "pkg:maven/com.a/core 1"
            ]
        );
        assert_eq!(names(&diff.removed), ["com.a/core 1", "com.b/core 1"]);
    }

    #[test]
    fn the_order_of_licenses_is_no_change() {
        let with = |licenses: &[&str]| {
            let licenses: Vec<Value> = licenses
                .iter()
                .map(|l| json!({"license": {"name": l}}))
                .collect();
            cdx(json!([{"name": "a", "purl": "pkg:npm/a@1", "licenses": licenses}]))
        };
        let deep = format!("{}MIT{}", "(".repeat(100_000), ")".repeat(100_000));
        for (old, new, same) in [
            (&["MIT", "Apache-2.0"][..], &["Apache-2.0", "MIT"][..], true),
            (&["MIT OR Apache-2.0"], &["Apache-2.0 OR MIT"], true),
            (&["MIT/Apache-2.0"], &["Apache-2.0 OR MIT"], true),
            (&["custom", "MIT"], &["MIT", "custom"], true),
            (&["MIT OR ISC", "0BSD"], &["0BSD AND (ISC OR MIT)"], true),
            (
                &["(MIT AND ISC) OR GPL-2.0-only WITH Classpath-exception-2.0"],
                &["GPL-2.0-only WITH Classpath-exception-2.0 OR ISC AND MIT"],
                true,
            ),
            (&["MIT", "Apache-2.0"], &["MIT OR Apache-2.0"], false),
            (&["(MIT OR ISC) AND 0BSD"], &["MIT OR ISC AND 0BSD"], false),
            (&["GPL-2.0-only"], &["GPL-2.0-only OR MIT"], false),
            (&[&deep], &["ISC"], false),
        ] {
            let diff = diff_sboms(&with(old), &with(new));
            assert_eq!(diff.changed.is_empty(), same, "{:?}", diff.changed.first());
        }
    }

    #[test]
    fn entries_that_cannot_be_read_make_the_comparison_incomplete() {
        let good = json!({"name": "a", "purl": "pkg:npm/a@1.0.0"});
        for (components, unread) in [
            (json!([good]), 0),
            (json!([good, {"version": "1"}, "x"]), 2),
            (
                json!([{"name": "a", "components": [{"purl": "pkg:npm/b@1"}]}]),
                1,
            ),
            (json!({"name": "a"}), 1),
            (
                json!([good, {"name": ""}, {"name": " ", "version": "1"}]),
                2,
            ),
        ] {
            let diff = diff_sboms(&cdx(components.clone()), &cdx(json!([good])));
            assert_eq!(diff.old.unread_components, unread, "{components}");
            assert_eq!(diff.is_incomplete(), unread > 0);
        }
        let spdx = |packages: Value| json!({"spdxVersion": "SPDX-2.3", "packages": packages});
        assert_eq!(file(spdx(json!([{"name": "a"}]))).unread, 1);
        assert_eq!(file(spdx(json!("x"))).unread, 1);
        let nameless = file(spdx(json!([
            {"SPDXID": "a", "name": ""},
            {"SPDXID": "b", "name": " ", "versionInfo": "1"},
            {"SPDXID": "c", "name": "", "externalRefs": [
                {"referenceType": "purl", "referenceLocator": "pkg:npm/c@1"}]},
        ])));
        let diff = diff_sboms(&nameless, &file(spdx(json!([]))));
        assert_eq!(diff.old.unread_components, 2);
        assert_eq!(names(&diff.removed), ["pkg:npm/c 1"]);
        let nameless = json!({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
            "@graph": [{"type": "software_Package", "spdxId": "urn:a", "name": ""}]});
        assert_eq!(file(nameless).unread, 1);
        let graph = json!({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
            "@graph": [{"type": "software_Package", "spdxId": "urn:a"}]});
        assert_eq!(file(graph).unread, 1);
        assert!(SbomFile::parse(json!({"target": "."}).as_object().expect("object")).is_none());
    }

    #[test]
    fn credentials_in_an_sbom_are_not_repeated() {
        let row = |version: &str, name: &str| {
            json!({"name": name, "version": version,
                "supplier": {"name": "https://u:SECRET@h/x"},
                "licenses": [{"license": {"name": "see https://u:SECRET@h/license"}}]})
        };
        let old = cdx(json!([row("https://u:SECRET@h/a.tgz", "a")]));
        let new = cdx(json!([
            row("https://SECRET@h/b.tgz", "a"),
            row("1", "git+https://u:SECRET@h/b"),
            {"name": "c", "purl": "pkg:generic/c%3A%2F%2Fu:SECRET%40h@1?arch=x%3A%2F%2FSECRET%40h"},
        ]));
        let text = serde_json::to_string(&diff_sboms(&old, &new)).expect("json");
        assert!(!text.contains("SECRET"), "{text}");
        assert!(text.contains("https://h/b.tgz"), "{text}");
    }

    #[test]
    fn go_versions_with_and_without_v_are_the_same() {
        let module = |version: &str, purl: &str| {
            let purl = format!("pkg:golang/x/j@{purl}");
            cdx(json!([{ "name": "x/j", "version": version, "purl": purl }]))
        };
        let old = module("v2.0.0+incompatible", "2.0.0%2Bincompatible");
        let new = module("v2.0.0+incompatible", "v2.0.0%2Bincompatible");
        assert_eq!(diff_sboms(&old, &new).unchanged, 1);
        let newer = module("2.0.1", "2.0.1");
        assert_eq!(diff_sboms(&old, &newer).unchanged, 0);
    }

    #[test]
    fn a_version_only_in_the_purl_or_only_in_the_field_is_compared() {
        let row = |version: &str, purl: &str| {
            cdx(json!([{"name": "n", "version": version, "purl": purl}]))
        };
        let changed = |old: (&str, &str), new: (&str, &str)| {
            let diff = diff_sboms(&row(old.0, old.1), &row(new.0, new.1));
            assert_eq!(diff.changed.len() + diff.unchanged, 1, "{old:?} {new:?}");
            let change = diff.changed.into_iter().next();
            change.map(|c| (c.old_versions[0].clone(), c.new_versions[0].clone()))
        };
        let text = |s: &str| Some(s.to_string());
        let base = ("1.0.0", "pkg:npm/a@1.0.0");
        assert_eq!(changed(base, base), None);
        assert_eq!(
            changed(base, ("1.0.0", "pkg:npm/a@2.0.0")),
            Some((text("1.0.0"), text("2.0.0 (version field: 1.0.0)")))
        );
        assert_eq!(
            changed(base, ("2.0.0", "pkg:npm/a@1.0.0")),
            Some((text("1.0.0"), text("1.0.0 (version field: 2.0.0)")))
        );
        // Tools write the same version in several ways.
        let rpm = "pkg:rpm/redhat/a@1-1.el8?arch=x86_64";
        let epoch = format!("{rpm}&epoch=2");
        assert_eq!(changed(("1-1.el8", &epoch), ("2:1-1.el8", &epoch)), None);
        assert_eq!(changed(("1-1.el8", rpm), ("0:1-1.el8", rpm)), None);
        assert_eq!(
            changed(("1-1.el8", rpm), ("1-1.el8", &epoch)),
            Some((text("1-1.el8"), text("2:1-1.el8")))
        );
        let go = "pkg:golang/example.com/a@v1.2.3";
        assert_eq!(changed(("v1.2.3", go), ("1.2.3", go)), None);
    }
}
