//! Atomic SBOM compliance checks composed into national/regional profiles.
//!
//! Each [`Check`] verifies exactly one requirement. A [`Profile`] is only a named list of checks,
//! so supporting another jurisdiction means adding a profile, not new check logic.

use std::collections::HashSet;

use crate::models::{Completeness, Component, SbomDocument, SbomEntity};
use crate::sbom::cyclonedx::{
    BSI_INFERRED_PROP, bsi_properties, component_ref, distribution_hashes, is_generated,
    is_spdx_license_expression, is_unknown_license, is_valid_hash, raw_components,
    spdx_license_expression, stated_completeness, stated_root_completeness, valid_hash,
};
use crate::sbom::native::util::FILENAME_PROP;

/// A single, independent SBOM requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// Every component declares a known license.
    ComponentLicense,
    /// Every declared license is an SPDX identifier, expression or `LicenseRef-`.
    SpdxLicence,
    /// Every component has an explicit creator/supplier (not a registry fallback).
    ComponentSupplier,
    /// Every component's creator has an email address or a URL.
    ComponentCreatorContact,
    /// Every component carries at least one well-formed cryptographic hash.
    ComponentHash,
    /// Every component carries a well-formed SHA-512 hash (BSI TR-03183-2 requires SHA-512 of the
    /// deployable component).
    ComponentSha512,
    /// The SBOM does not embed vulnerability data (BSI TR-03183-2: vulnerabilities belong in a
    /// separate VEX/CSAF document).
    NoEmbeddedVulnerabilities,
    /// Every component's supplier/manufacturer has a URL.
    ComponentSupplierUrl,
    /// The SBOM records the tool that generated it (name).
    DocumentTool,
    /// The SBOM states its generation context (CycloneDX lifecycle phase).
    DocumentLifecycle,
    /// The SBOM carries a digital signature (CycloneDX `signature`).
    DocumentSignature,
    /// Every component has a version.
    ComponentVersion,
    /// Every component has a Package URL identifier.
    ComponentPurl,
    /// Every component states the file name of the deployable component.
    ComponentFilename,
    /// Every component has the BSI executable, archive and structured properties, once each and
    /// with a value the BSI allows.
    BsiProperties,
    /// The SBOM says for the product and every component how complete its dependencies are.
    DependencyCompleteness,
    /// The SBOM names its author/creator.
    DocumentAuthor,
    /// The SBOM's author has an email address or a URL.
    DocumentAuthorContact,
    /// The described product's creator has an email address or a URL.
    ProductCreatorContact,
    /// The SBOM is CycloneDX 1.6 or later, or SPDX 3.0.1 or later.
    FormatVersion,
    /// The SBOM carries a generation timestamp.
    DocumentTimestamp,
    /// The SBOM names the described product and its version.
    DocumentProduct,
    /// The root product lists its top-level (direct) dependencies.
    TopLevelDependencies,
    /// Components list their own dependencies (transitive depth beyond the top level).
    TransitiveDependencies,
}

/// A national or regional SBOM requirement set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// EU Cyber Resilience Act, Annex I Part II (minimum: top-level dependencies).
    Cra,
    /// German BSI TR-03183-2.
    Bsi,
    /// US NTIA minimum elements for an SBOM (2021).
    Ntia,
    /// 2026 Minimum Elements for an SBOM, co-signed by CISA, NSA, ANSSI, BSI, CERT-In, ACN,
    /// METI, ASD and others.
    Cisa,
    /// India CERT-In Technical Guidelines on SBOM v2.0 (fields Ward can express).
    CertIn,
    /// Italy ACN procurement guideline (Law 90/2024, art. 14) minimum BOM fields.
    Acn,
}

impl Profile {
    /// Human-readable profile label used as a warning prefix.
    pub fn label(self) -> &'static str {
        match self {
            Self::Cra => "EU CRA",
            Self::Bsi => "BSI TR-03183-2 v2.1.0",
            Self::Ntia => "NTIA minimum elements",
            Self::Cisa => "CISA 2026 minimum elements",
            Self::CertIn => "CERT-In SBOM guidelines",
            Self::Acn => "ACN procurement guideline",
        }
    }

    /// The atomic checks that make up this profile.
    pub fn checks(self) -> &'static [Check] {
        match self {
            Self::Cra => &[Check::DocumentProduct, Check::TopLevelDependencies],
            Self::Bsi => &[
                Check::ComponentLicense,
                Check::SpdxLicence,
                Check::ComponentCreatorContact,
                Check::ComponentSha512,
                Check::NoEmbeddedVulnerabilities,
                Check::ComponentVersion,
                Check::ComponentFilename,
                Check::BsiProperties,
                Check::DependencyCompleteness,
                Check::TransitiveDependencies,
                Check::DocumentAuthorContact,
                Check::DocumentTimestamp,
                Check::DocumentProduct,
                Check::ProductCreatorContact,
                Check::FormatVersion,
            ],
            Self::Ntia => &[
                Check::ComponentSupplier,
                Check::ComponentVersion,
                Check::ComponentPurl,
                Check::TopLevelDependencies,
                Check::DocumentAuthor,
                Check::DocumentTimestamp,
            ],
            Self::Cisa => &[
                Check::ComponentSupplier,
                Check::ComponentVersion,
                Check::ComponentPurl,
                Check::ComponentHash,
                Check::ComponentLicense,
                Check::TransitiveDependencies,
                Check::DocumentAuthor,
                Check::DocumentTimestamp,
                Check::DocumentTool,
                Check::DocumentLifecycle,
                Check::DocumentSignature,
            ],
            Self::CertIn => &[
                Check::ComponentVersion,
                Check::ComponentSupplier,
                Check::ComponentLicense,
                Check::ComponentHash,
                Check::ComponentPurl,
                Check::TransitiveDependencies,
                Check::DocumentAuthor,
                Check::DocumentTimestamp,
            ],
            Self::Acn => &[
                Check::ComponentVersion,
                Check::ComponentSupplier,
                Check::ComponentSupplierUrl,
                Check::DocumentProduct,
            ],
        }
    }
}

/// Result of one atomic check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The requirement is met.
    Passed,
    /// The requirement is not met, for this reason.
    Failed(String),
    /// The document does not hold what it takes to decide, for this reason.
    NotEvaluated(String),
}

impl Outcome {
    fn fail_if(failed: bool, message: &str) -> Self {
        match failed {
            true => Self::Failed(message.to_string()),
            false => Self::Passed,
        }
    }
}

const NO_COMPONENTS: &str = "the SBOM lists no components.";

/// Run one atomic check, returning a message when it fails.
pub fn run_check(check: Check, document: &SbomDocument) -> Option<String> {
    match evaluate(check, document) {
        Outcome::Failed(message) => Some(message),
        Outcome::Passed | Outcome::NotEvaluated(_) => None,
    }
}

/// Run one atomic check.
pub fn evaluate(check: Check, document: &SbomDocument) -> Outcome {
    let total = document.components.len();
    let per_component = |fails: &dyn Fn(&Component) -> bool, what: &str| {
        let failing = document.components.iter().filter(|c| fails(c)).count();
        if total == 0 {
            Outcome::NotEvaluated(NO_COMPONENTS.to_string())
        } else {
            Outcome::fail_if(
                failing > 0,
                &format!("{failing} of {total} component(s) {what}"),
            )
        }
    };
    let has_contact = |e: &Option<SbomEntity>| e.as_ref().is_some_and(SbomEntity::has_contact);
    let metadata = &document.metadata;

    match check {
        Check::ComponentLicense => per_component(
            &|c| c.licenses.iter().all(|l| is_unknown_license(l)),
            "have no known license (omitted from CycloneDX `licenses`).",
        ),
        Check::SpdxLicence => per_component(
            // Ward still corrects what it writes itself; a value in a file counts as it stands.
            &|c| {
                let is_valid = |l: &str| match is_generated(document) {
                    true => spdx_license_expression(l).is_some(),
                    false => is_spdx_license_expression(l),
                };
                c.licenses
                    .iter()
                    .any(|l| !is_unknown_license(l) && !is_valid(l))
            },
            "declare a license that is not an SPDX identifier or expression.",
        ),
        Check::ComponentSupplier => per_component(
            &|c| c.supplier.is_none(),
            "have no explicit creator/author metadata; their supplier is not known.",
        ),
        Check::ComponentCreatorContact => per_component(
            &|c| !has_contact(&c.supplier),
            "have no creator with an email address or URL.",
        ),
        Check::ComponentHash => per_component(
            &|c| {
                !c.hashes
                    .iter()
                    .any(|(alg, value)| is_valid_hash(alg, value))
            },
            "have no valid cryptographic hash.",
        ),
        Check::ComponentSha512 => per_component(
            &|c| valid_hash(c, "SHA-512").is_none(),
            "have no valid SHA-512 hash (BSI TR-03183-2 requires SHA-512 of the deployable component).",
        ),
        Check::NoEmbeddedVulnerabilities => Outcome::fail_if(
            document
                .raw
                .get("vulnerabilities")
                .and_then(|v| v.as_array())
                .is_some_and(|v| !v.is_empty()),
            "SBOM embeds vulnerability data; BSI TR-03183-2 requires it in a separate \
             VEX/CSAF document (use --format vex).",
        ),
        Check::ComponentVersion => per_component(
            &|c| c.version.as_deref().is_none_or(|v| v.trim().is_empty()),
            "have no version.",
        ),
        Check::ComponentSupplierUrl => per_component(
            &|c| c.supplier.as_ref().is_none_or(|s| s.url.is_none()),
            "have no supplier/manufacturer URL.",
        ),
        Check::ComponentPurl => {
            per_component(&|c| c.purl.is_none(), "have no Package URL identifier.")
        }
        Check::ComponentFilename => per_component(
            &|c| {
                bsi_properties(document, c)
                    .get(FILENAME_PROP)
                    .is_none_or(|name| name.trim().is_empty())
            },
            "do not state the file name of the deployable component (`bsi:component:filename`).",
        ),
        Check::BsiProperties => per_component(
            &|c| {
                let props = bsi_properties(document, c);
                [
                    ("executable", ["executable", "non-executable"]),
                    ("archive", ["archive", "no archive"]),
                    ("structured", ["structured", "unstructured"]),
                ]
                .iter()
                .any(|(name, allowed)| {
                    props
                        .get(&format!("bsi:component:{name}"))
                        .is_none_or(|value| !allowed.contains(&value.as_str()))
                })
            },
            "do not state each of `bsi:component:executable`, `archive` and `structured` once with an allowed value.",
        ),
        Check::DependencyCompleteness => {
            let missing = document
                .components
                .iter()
                .filter(|c| stated_completeness(document, c).is_none())
                .count()
                + usize::from(stated_root_completeness(document).is_none());
            Outcome::fail_if(
                missing > 0,
                &format!(
                    "the completeness of the dependencies is not stated for {missing} of {} \
                     component(s), the product included.",
                    total + 1
                ),
            )
        }
        Check::DocumentTool => Outcome::fail_if(
            metadata.tools.is_empty(),
            "SBOM generation tool (name/version) is not recorded.",
        ),
        Check::DocumentLifecycle => Outcome::fail_if(
            metadata.lifecycle.is_none(),
            "SBOM generation context (lifecycle phase: pre-build/build/post-build) is not stated.",
        ),
        Check::DocumentSignature => Outcome::fail_if(
            !document.raw.contains_key("signature"),
            "SBOM is not digitally signed (use --sign-key, or sign the file externally, \
             e.g. with cosign).",
        ),
        Check::DocumentAuthor => Outcome::fail_if(
            metadata.author.is_none(),
            "SBOM author is not set (use --author).",
        ),
        Check::DocumentAuthorContact => Outcome::fail_if(
            !has_contact(&metadata.author),
            "SBOM author has no email address or URL (use --author-email).",
        ),
        Check::ProductCreatorContact => Outcome::fail_if(
            !has_contact(&metadata.supplier),
            "the described product has no creator with an email address or URL (use --supplier-url).",
        ),
        Check::DocumentTimestamp => Outcome::fail_if(
            metadata.timestamp.is_none(),
            "SBOM generation timestamp is missing.",
        ),
        Check::DocumentProduct => Outcome::fail_if(
            [&metadata.name, &metadata.version]
                .iter()
                .any(|v| v.as_deref().is_none_or(|v| v.trim().is_empty())),
            "described product name or version is missing.",
        ),
        Check::FormatVersion => {
            let is_cyclonedx = document.bom_format == "CycloneDX";
            let minimum: &[u32] = if is_cyclonedx { &[1, 6] } else { &[3, 0, 1] };
            let version: Option<Vec<u32>> = document
                .spec_version
                .split('.')
                .map(|part| part.parse().ok())
                .collect();
            Outcome::fail_if(
                version.is_none_or(|v| v.as_slice() < minimum),
                &format!(
                    "the format is {} {}; BSI TR-03183-2 requires CycloneDX 1.6 or later, or \
                     SPDX 3.0.1 or later.",
                    document.bom_format, document.spec_version
                ),
            )
        }
        Check::TopLevelDependencies => top_level_dependencies(document),
        Check::TransitiveDependencies if total == 0 => {
            Outcome::NotEvaluated(NO_COMPONENTS.to_string())
        }
        Check::TransitiveDependencies => Outcome::fail_if(
            total > 1
                && !lists_dependencies(document)
                // That no component has dependencies must be said of each of them.
                && document
                    .components
                    .iter()
                    .any(|c| stated_completeness(document, c) != Some(Completeness::Complete)),
            "no component lists its own dependencies; the SBOM is not transitive (top-level only).",
        ),
    }
}

/// Whether some component names a dependency that is in the SBOM and not just a file.
fn lists_dependencies(document: &SbomDocument) -> bool {
    let components = document.components.iter();
    let refs: HashSet<String> = components
        .clone()
        .map(component_ref)
        .chain(components.clone().filter_map(|c| c.purl.clone()))
        .collect();
    components
        .flat_map(|c| &c.dependencies)
        .any(|r| refs.contains(r) || document.other_refs.contains(r))
}

fn top_level_dependencies(document: &SbomDocument) -> Outcome {
    let refs: HashSet<String> = document.components.iter().map(component_ref).collect();
    let roots = &document.root_dependencies;
    let dangling = roots
        .iter()
        .filter(|r| {
            let others = [&document.other_refs, &document.file_refs];
            !refs.contains(*r) && !others.iter().any(|o| o.contains(*r))
        })
        .count();
    if dangling > 0 {
        return Outcome::Failed(format!(
            "{dangling} of {} top-level dependencies of the root product are not in the SBOM.",
            roots.len()
        ));
    }
    match stated_root_completeness(document) {
        // A product may have no dependencies, if the SBOM says so.
        Some(Completeness::Complete) => Outcome::Passed,
        _ if refs.is_empty() => Outcome::NotEvaluated(NO_COMPONENTS.to_string()),
        Some(Completeness::Incomplete | Completeness::Unknown) => Outcome::NotEvaluated(
            "the SBOM does not show which components are the top-level dependencies, or not all of \
             them; check them against the project's manifest."
                .to_string(),
        ),
        None => Outcome::fail_if(
            roots.iter().all(|r| document.file_refs.contains(r)),
            "root product lists no top-level dependencies.",
        ),
    }
}

/// What the BSI profile cannot decide, or accepts although the TR maps the field elsewhere.
fn bsi_notes(document: &SbomDocument) -> Vec<String> {
    let mut notes = Vec::new();
    let total = document.components.len();
    if total == 0 {
        return notes;
    }
    let mut note = |count: usize, what: &str| {
        if count > 0 {
            notes.push(format!("{count} of {total} component(s) {what}"));
        }
    };
    let count =
        |pred: &dyn Fn(&Component) -> bool| document.components.iter().filter(|c| pred(c)).count();
    note(
        count(&|c| c.purl.is_none()),
        "have no Package URL, which the TR wants only if it exists.",
    );
    note(
        count(&|c| bsi_properties(document, c).contains_key(BSI_INFERRED_PROP)),
        "have `bsi:component:*` values Ward derived from the package type or name \
         (`ward:bsi:inferred`); check them against the actual files.",
    );
    if document.raw.contains_key("bomFormat") {
        let raw = raw_components(&document.raw);
        note(
            raw.iter()
                .filter(|c| {
                    let has_sha512 = |alg: &String| {
                        alg.eq_ignore_ascii_case("SHA-512") || alg.eq_ignore_ascii_case("SHA512")
                    };
                    c.contains_key("hashes") && !distribution_hashes(c).keys().any(has_sha512)
                })
                .count(),
            "have hashes only in `hashes`; the TR maps the SHA-512 to the `distribution` reference.",
        );
        note(
            raw.iter()
                .filter(|c| c.contains_key("supplier") && !c.contains_key("manufacturer"))
                .count(),
            "name only a `supplier`; the TR maps the creator to `manufacturer`.",
        );
        note(
            raw.iter()
                .filter(|c| {
                    let licenses = c.get("licenses").and_then(|l| l.as_array());
                    licenses.into_iter().flatten().any(|item| {
                        let license = item.get("license").unwrap_or(item);
                        license.get("acknowledgement").and_then(|a| a.as_str()) != Some("concluded")
                    })
                })
                .count(),
            "have a license not marked `concluded`, as the TR maps the distribution license.",
        );
        let metadata = document.raw.get("metadata");
        if document.metadata.author.is_some()
            && metadata.is_some_and(|m| m.get("manufacturer").is_none())
        {
            notes.push(
                "the SBOM author is only in `authors`; the TR maps it to `metadata.manufacturer`."
                    .to_string(),
            );
        }
    }
    notes.push(
        "logical and only identified components need fewer fields; Ward cannot recognise them \
         and checks all fields."
            .to_string(),
    );
    notes.push(
        "the product itself is checked only for name, version, creator and dependencies."
            .to_string(),
    );
    notes
}

impl Profile {
    /// Every supported profile, in a stable order.
    pub const ALL: [Profile; 6] = [
        Profile::Cra,
        Profile::Bsi,
        Profile::Ntia,
        Profile::Cisa,
        Profile::CertIn,
        Profile::Acn,
    ];

    /// Short identifier matching the `--profile` value.
    pub fn key(self) -> &'static str {
        match self {
            Self::Cra => "cra",
            Self::Bsi => "bsi",
            Self::Ntia => "ntia",
            Self::Cisa => "cisa",
            Self::CertIn => "certin",
            Self::Acn => "acn",
        }
    }
}

/// Outcome of running one profile against a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileReport {
    /// The profile that was evaluated.
    pub profile: Profile,
    /// Number of checks that passed.
    pub passed: usize,
    /// Number of checks that could be evaluated.
    pub total: usize,
    /// Messages of the failed checks.
    pub failures: Vec<String>,
    /// Checks that could not be evaluated, and remarks that do not change the score.
    pub notes: Vec<String>,
}

impl ProfileReport {
    /// Percentage of checks passed (`100` for an empty profile).
    pub fn score(&self) -> u32 {
        (self.passed * 100)
            .checked_div(self.total)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(100)
    }
}

/// Evaluate each profile independently and report passed/total checks.
pub fn profile_reports(document: &SbomDocument, profiles: &[Profile]) -> Vec<ProfileReport> {
    profiles
        .iter()
        .map(|profile| {
            let mut report = ProfileReport {
                profile: *profile,
                passed: 0,
                total: 0,
                failures: Vec::new(),
                notes: Vec::new(),
            };
            let mut skipped: Vec<(String, usize)> = Vec::new();
            for check in profile.checks() {
                match evaluate(*check, document) {
                    Outcome::Passed => report.passed += 1,
                    Outcome::Failed(message) => report.failures.push(message),
                    Outcome::NotEvaluated(reason) => {
                        match skipped.iter_mut().find(|(known, _)| *known == reason) {
                            Some((_, count)) => *count += 1,
                            None => skipped.push((reason, 1)),
                        }
                    }
                }
            }
            report.total = report.passed + report.failures.len();
            report.notes = skipped
                .into_iter()
                .map(|(reason, count)| format!("{count} check(s) not evaluated: {reason}"))
                .collect();
            if *profile == Profile::Bsi {
                report.notes.extend(bsi_notes(document));
            }
            report
        })
        .collect()
}

/// Run every check of the given profiles, prefixing messages with the profile label. Checks that
/// cannot be evaluated are reported too, unless the document has no components.
pub fn compliance_warnings(document: &SbomDocument, profiles: &[Profile]) -> Vec<String> {
    let mut out = Vec::new();
    for profile in profiles {
        for check in profile.checks() {
            match evaluate(*check, document) {
                Outcome::Failed(msg) => out.push(format!("{}: {msg}", profile.label())),
                Outcome::NotEvaluated(msg) if !document.components.is_empty() => {
                    out.push(format!("{}: not evaluated: {msg}", profile.label()));
                }
                Outcome::Passed | Outcome::NotEvaluated(_) => {}
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Component;

    fn component(name: &str) -> Component {
        serde_json::from_value(serde_json::json!({ "name": name })).expect("component")
    }

    fn doc_with(components: Vec<Component>) -> SbomDocument {
        let mut doc: SbomDocument = serde_json::from_value(serde_json::json!({})).expect("doc");
        doc.components = components;
        doc
    }

    #[test]
    fn hash_check_flags_only_components_without_hashes() {
        let mut hashed = component("a");
        hashed.hashes.insert("SHA-256".into(), "ab".repeat(32));
        let doc = doc_with(vec![hashed, component("b")]);
        let msg = run_check(Check::ComponentHash, &doc).expect("should fail");
        assert!(msg.starts_with("1 of 2 component(s)"));
    }

    #[test]
    fn component_checks_ignore_empty_documents() {
        let doc = doc_with(vec![]);
        assert!(run_check(Check::ComponentHash, &doc).is_none());
        assert!(run_check(Check::TopLevelDependencies, &doc).is_none());
    }

    #[test]
    fn transitive_check_requires_some_component_dependencies() {
        let flat = doc_with(vec![component("a"), component("b")]);
        assert!(run_check(Check::TransitiveDependencies, &flat).is_some());
        let mut a = component("a");
        a.dependencies.push("b@unknown".into());
        let deep = doc_with(vec![a, component("b")]);
        assert!(run_check(Check::TransitiveDependencies, &deep).is_none());
    }

    #[test]
    fn profiles_prefix_messages_and_cra_is_shallowest() {
        let doc = doc_with(vec![component("a")]);
        let cra = compliance_warnings(&doc, &[Profile::Cra]);
        let bsi = compliance_warnings(&doc, &[Profile::Bsi]);
        assert!(cra.iter().all(|w| w.starts_with("EU CRA: ")));
        assert!(bsi.iter().all(|w| w.starts_with("BSI TR-03183-2 v2.1.0: ")));
        assert!(bsi.len() > cra.len());
    }
}

#[cfg(test)]
mod profile_tests {
    use super::*;

    #[test]
    fn every_profile_has_checks_and_unique_labels() {
        let all = [
            Profile::Cra,
            Profile::Bsi,
            Profile::Ntia,
            Profile::Cisa,
            Profile::CertIn,
            Profile::Acn,
        ];
        let labels: std::collections::HashSet<_> = all.iter().map(|p| p.label()).collect();
        assert_eq!(labels.len(), all.len());
        assert!(all.iter().all(|p| !p.checks().is_empty()));
    }
}

#[cfg(test)]
mod lifecycle_signature_tests {
    use super::*;

    #[test]
    fn lifecycle_and_signature_checks() {
        let mut doc = SbomDocument::default();
        assert!(run_check(Check::DocumentLifecycle, &doc).is_some());
        assert!(run_check(Check::DocumentSignature, &doc).is_some());
        doc.metadata.lifecycle = Some("pre-build".into());
        doc.raw.insert(
            "signature".into(),
            serde_json::json!({ "algorithm": "Ed25519" }),
        );
        assert!(run_check(Check::DocumentLifecycle, &doc).is_none());
        assert!(run_check(Check::DocumentSignature, &doc).is_none());
    }

    #[test]
    fn lifecycle_round_trips_through_cyclonedx() {
        let mut doc = SbomDocument::default();
        doc.metadata.lifecycle = Some("post-build".into());
        let json = crate::sbom::serialize_cyclonedx(&doc);
        assert_eq!(json["metadata"]["lifecycles"][0]["phase"], "post-build");
        let parsed = crate::sbom::parse_cyclonedx(json.as_object().expect("object"));
        assert_eq!(parsed.metadata.lifecycle.as_deref(), Some("post-build"));
    }
}

#[cfg(test)]
mod report_tests {
    use super::*;

    #[test]
    fn profile_report_scores_passed_checks() {
        let doc = SbomDocument::default();
        let reports = profile_reports(&doc, &Profile::ALL);
        assert_eq!(reports.len(), Profile::ALL.len());
        for r in &reports {
            assert_eq!(r.passed + r.failures.len(), r.total);
            assert!(r.score() <= 100);
        }
        // An empty document still fails the document-level checks.
        assert!(reports.iter().any(|r| r.score() < 100));
    }

    #[test]
    fn keys_are_unique() {
        let keys: std::collections::HashSet<_> = Profile::ALL.iter().map(|p| p.key()).collect();
        assert_eq!(keys.len(), Profile::ALL.len());
    }
}

#[cfg(test)]
mod bsi_strict_tests {
    use super::*;
    use crate::models::Component;

    fn component(name: &str) -> Component {
        serde_json::from_value(serde_json::json!({ "name": name })).expect("component")
    }

    #[test]
    fn sha512_check_rejects_sha256_only_components() {
        let mut a = component("a");
        a.hashes.insert("SHA-256".into(), "ab".repeat(32));
        let mut b = component("b");
        b.hashes.insert("SHA-512".into(), "cd".repeat(64));
        let doc = SbomDocument {
            components: vec![a, b],
            ..SbomDocument::default()
        };
        let msg = run_check(Check::ComponentSha512, &doc).expect("a lacks sha-512");
        assert!(msg.starts_with("1 of 2 component(s)"));
    }

    #[test]
    fn embedded_vulnerabilities_are_flagged() {
        let mut doc = SbomDocument::default();
        assert!(run_check(Check::NoEmbeddedVulnerabilities, &doc).is_none());
        doc.raw.insert(
            "vulnerabilities".into(),
            serde_json::json!([{ "id": "CVE-1" }]),
        );
        assert!(run_check(Check::NoEmbeddedVulnerabilities, &doc).is_some());
        doc.raw
            .insert("vulnerabilities".into(), serde_json::json!([]));
        assert!(run_check(Check::NoEmbeddedVulnerabilities, &doc).is_none());
    }
}
