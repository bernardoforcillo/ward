//! Composable scan pipeline orchestrating SBOM, advisory, threat-intel, and enricher stages.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use jiff::Timestamp;

use crate::distribution::Handover;
use crate::error::Result;
use crate::matcher;
use crate::models::{Component, NOT_LOOKED_UP, SbomDocument, ScanResult};
use crate::providers::{
    AdvisoryBatchResult, AdvisoryProvider, MatchEnricher, SbomProvider, ThreatIntelProvider,
};
use crate::sbom::native::coverage::list_files;
use crate::sbom::native::github_actions::STATED_VERSION_PROP;
use crate::sbom::native::util::is_own_package;
use crate::sbom::purl::{
    LOOKED_UP_IN_PART, bitnami_plan, github_purl_as_named, is_github_without_version, rpm_plan,
    source_epochs, with_source_epoch,
};

/// Epochs of the source packages of an SBOM. A PURL gives the version of a source package without it.
fn epochs_of(document: &SbomDocument) -> HashMap<String, u32> {
    source_epochs(document.components.iter().filter_map(|c| c.purl.as_deref()))
}

const GITHUB_REFERENCE: &str =
    "commit, branch or short tag of a GitHub repository, which does not prove a version";

/// PURLs of `component` to query, and why its advisories may be missing.
fn lookup_plan(
    component: &Component,
    scanned_by_ward: bool,
    epochs: &HashMap<String, u32>,
) -> (Vec<String>, Option<String>) {
    let Some(purl) = &component.purl else {
        return (Vec::new(), None);
    };
    if let Some((lookups, gap)) = bitnami_plan(purl) {
        return (lookups, Some(gap));
    }
    let vendor = component.supplier.as_ref().map(|s| s.name.as_str());
    if is_github_without_version(purl) {
        let stated = component.properties.get(STATED_VERSION_PROP);
        let comment = stated.map(|version| format!(" (its comment says {version}, unverified)"));
        let gap = format!("{GITHUB_REFERENCE}{}", comment.unwrap_or_default());
        return (Vec::new(), Some(gap));
    }
    let completed = with_source_epoch(purl, epochs);
    match rpm_plan(completed.as_ref().unwrap_or(purl), vendor, scanned_by_ward) {
        Some(plan) => (plan.purls, plan.gap),
        None => {
            let named = github_purl_as_named(purl, &component.name);
            ([purl.clone()].into_iter().chain(named).collect(), None)
        }
    }
}

/// Deduplicated PURLs to look up for the components of an SBOM, and the components that cannot be
/// looked up or only in part. Those are RPM packages whose advisories are not all in OSV, programs
/// without a package and packages of Bitnami.
/// Workspace members and other packages of the scanned project itself are in neither list.
pub fn partition_components(document: &SbomDocument) -> (Vec<String>, Vec<Component>) {
    let mut skipped = Vec::new();
    let mut valid_purls = BTreeSet::new();
    let epochs = epochs_of(document);
    for component in &document.components {
        if component.purl.is_none() {
            if !is_own_package(component) {
                skipped.push(component.clone());
            }
            continue;
        }
        let (purls, gap) = lookup_plan(component, document.scanned_by_ward, &epochs);
        valid_purls.extend(purls);
        if gap.is_some() {
            skipped.push(Component {
                skipped_reason: gap,
                ..component.clone()
            });
        }
    }
    (valid_purls.into_iter().collect(), skipped)
}

/// Give a component that was looked up by other PURLs than its own the answers for all of them.
fn collect_answers(document: &SbomDocument, batch: &mut AdvisoryBatchResult) {
    let mut unverified: HashSet<String> = batch.unverified_purls.iter().cloned().collect();
    let mut done: HashSet<&str> = HashSet::new();
    let epochs = epochs_of(document);
    for component in &document.components {
        let Some(own) = component.purl.as_ref().filter(|purl| done.insert(purl)) else {
            continue;
        };
        let (purls, _) = lookup_plan(component, document.scanned_by_ward, &epochs);
        for purl in purls.iter().filter(|purl| *purl != own) {
            if let Some(found) = batch
                .advisories
                .get(purl)
                .filter(|f| !f.is_empty())
                .cloned()
            {
                batch
                    .advisories
                    .entry(own.clone())
                    .or_default()
                    .extend(found);
            }
            if unverified.contains(purl) && unverified.insert(own.clone()) {
                batch.unverified_purls.push(own.clone());
            }
        }
    }
}

/// Warnings that name `skipped` components by cause: those that were not looked up, and those that
/// were in part.
fn skipped_warnings(skipped: &[Component]) -> Vec<String> {
    let (partly, not): (Vec<_>, Vec<_>) = skipped.iter().partition(|c| c.is_looked_up_in_part());
    [
        (not, "could not be looked up for vulnerabilities"),
        (
            partly,
            "were looked up, but some of their advisories may be missing",
        ),
    ]
    .into_iter()
    .filter(|(components, _)| !components.is_empty())
    .map(|(components, what)| {
        let causes = causes(&components);
        format!("{} component(s) {what}. {causes}.", components.len())
    })
    .collect()
}

fn causes(skipped: &[&Component]) -> String {
    let mut causes: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for comp in skipped {
        let reason = comp.skipped_reason.as_deref().unwrap_or("no PURL");
        let reason = reason.strip_prefix(LOOKED_UP_IN_PART).unwrap_or(reason);
        // Reasons may quote a detail of the one component: "version not pinned (`>=2.0`)".
        let cause = reason.split(" (").next().unwrap_or(reason);
        let cause = cause.split(" `").next().unwrap_or(cause);
        let name = match &comp.version {
            Some(version) => format!("{}@{version}", comp.name),
            None => comp.name.clone(),
        };
        causes.entry(cause).or_default().push(name);
    }
    let causes: Vec<String> = causes
        .into_iter()
        .map(|(cause, names)| format!("{cause}: {}", list_files(&names)))
        .collect();
    causes.join("; ")
}

/// Take only the inventory of `target`: no vulnerability data is asked for.
///
/// Every component with a PURL counts as unverified, so that also a reader that does not know
/// [`SbomDocument::not_looked_up`] cannot take the result for a clean one.
pub fn inventory(sbom: &dyn SbomProvider, target: &str) -> Result<ScanResult> {
    let mut document = sbom.load_sbom(target)?;
    document.not_looked_up = true;
    let mut warnings = vec![NOT_LOOKED_UP.to_string()];
    warnings.append(&mut document.warnings);
    let components = document.components.iter().cloned();
    let (unverified_components, others): (Vec<_>, Vec<_>) =
        components.partition(|c| c.purl.is_some());
    Ok(ScanResult {
        target: target.to_string(),
        scanned_at: Timestamp::now(),
        sbom: document,
        matches: Vec::new(),
        triaged: Vec::new(),
        skipped_components: others.into_iter().filter(|c| !is_own_package(c)).collect(),
        unverified_components,
        warnings,
        kev_catalog: None,
    })
}

/// Composable dependency vulnerability scanning pipeline.
pub struct ScanPipeline<'a> {
    sbom: &'a dyn SbomProvider,
    advisories: &'a dyn AdvisoryProvider,
    threat_intel: &'a dyn ThreatIntelProvider,
    enrichers: Vec<&'a dyn MatchEnricher>,
}

impl<'a> ScanPipeline<'a> {
    /// Create a pipeline from its three required stage providers.
    pub fn new(
        sbom: &'a dyn SbomProvider,
        advisories: &'a dyn AdvisoryProvider,
        threat_intel: &'a dyn ThreatIntelProvider,
    ) -> Self {
        Self {
            sbom,
            advisories,
            threat_intel,
            enrichers: Vec::new(),
        }
    }

    /// Append a [`MatchEnricher`] stage to run after vulnerability matching.
    pub fn with_enricher(mut self, enricher: &'a dyn MatchEnricher) -> Self {
        self.enrichers.push(enricher);
        self
    }

    /// Execute the configured pipeline against `target` and return a normalized [`ScanResult`].
    pub fn execute(&self, target: &str) -> Result<ScanResult> {
        let mut document = self.sbom.load_sbom(target)?;
        let (valid_purls, skipped_components) = partition_components(&document);

        let mut warnings = std::mem::take(&mut document.warnings);
        warnings.extend(skipped_warnings(&skipped_components));

        let kev = self.threat_intel.load_kev()?;
        warnings.extend(kev.warnings);
        let mut batch = self.advisories.query_purls(&valid_purls)?;
        collect_answers(&document, &mut batch);
        warnings.extend(batch.warnings);

        let unverified_purls: HashSet<&str> =
            batch.unverified_purls.iter().map(String::as_str).collect();
        let unverified_components: Vec<Component> = document
            .components
            .iter()
            .filter(|c| {
                c.purl
                    .as_deref()
                    .map(|p| unverified_purls.contains(p))
                    .unwrap_or(false)
            })
            .cloned()
            .collect();

        let mut matches =
            matcher::merge_matches(&document.components, &batch.advisories, &kev.entries);
        warnings.extend(self.advisories.rate_unscored(&mut matches)?);

        let epochs = epochs_of(&document);
        let scanned_by_ward = document.scanned_by_ward;
        let is_looked_up = |component: &Component| {
            let own = component.purl.as_deref();
            own.is_some_and(|purl| !unverified_purls.contains(purl))
                && !lookup_plan(component, scanned_by_ward, &epochs)
                    .0
                    .is_empty()
        };
        let query = |purls: &[String]| self.advisories.query_purls(purls);
        let (handover, notes) = Handover::of_fixed(&document, &mut matches, is_looked_up, query)?;
        warnings.extend(notes);

        for enricher in &self.enrichers {
            warnings.extend(enricher.enrich_with_warnings(&mut matches));
        }
        warnings.extend(handover.finish(&mut document, &mut matches));

        Ok(ScanResult {
            target: target.to_string(),
            scanned_at: Timestamp::now(),
            sbom: document,
            matches,
            triaged: Vec::new(),
            skipped_components,
            unverified_components,
            warnings,
            kev_catalog: kev.status,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sbom::NativeSbomScanner;
    use crate::sbom::native::util::make_library_component;

    struct File(SbomDocument);
    impl SbomProvider for File {
        fn load_sbom(&self, _: &str) -> Result<SbomDocument> {
            Ok(self.0.clone())
        }
    }

    struct Kev;
    impl ThreatIntelProvider for Kev {
        fn load_kev_index(
            &self,
        ) -> Result<std::collections::HashMap<String, crate::models::KevEntry>> {
            Ok(Default::default())
        }
    }

    fn skipped(files: &[(&str, &str)]) -> (usize, Vec<Component>) {
        let dir = tempfile::tempdir().expect("tempdir");
        for (name, content) in files {
            std::fs::write(dir.path().join(name), content).expect("write");
        }
        let scanner = NativeSbomScanner::with_default_parsers();
        let document = scanner.scan_path(dir.path()).expect("scan");
        let (_, skipped) = partition_components(&document);
        (document.components.len(), skipped)
    }

    #[test]
    fn programs_without_a_package_are_looked_up_in_part_and_the_reason_is_named() {
        let purl = "pkg:generic/node@22.24.0";
        let document = SbomDocument {
            components: vec![make_library_component("node", "22.24.0", purl)],
            ..SbomDocument::default()
        };
        let (purls, skipped) = partition_components(&document);
        assert_eq!(purls, ["pkg:bitnami/node@22.24.0"]);
        assert_eq!(
            skipped_warnings(&skipped),
            [
                "1 component(s) were looked up, but some of their advisories may be missing. \
                 program without a package, compared with the advisories that Bitnami publishes \
                 for releases of the same project: node@22.24.0."
            ]
        );
    }

    #[test]
    fn packages_of_the_project_itself_are_not_reported_as_skipped() {
        let (components, skipped) = skipped(&[
            (
                "Cargo.lock",
                "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n",
            ),
            (
                "package-lock.json",
                r#"{"packages": {"packages/ui": {"name": "ui", "version": "1.0.0"}}}"#,
            ),
            (
                "pnpm-lock.yaml",
                "lockfileVersion: '6.0'\npackages:\n  file:packages/b:\n    name: b\n",
            ),
            (
                "uv.lock",
                "[[package]]\nname = \"svc\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n",
            ),
            (
                "Gemfile.lock",
                "PATH\n  remote: .\n  specs:\n    engine (1.0.0)\n",
            ),
        ]);
        assert_eq!(components, 5);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert!(skipped_warnings(&skipped).is_empty());
    }

    #[test]
    fn an_action_is_one_component_and_also_looked_up_as_it_is_spelled() {
        let dir = tempfile::tempdir().expect("tempdir");
        let steps = "runs:\n  steps:\n    - uses: New/Name@v1.2.3\n    - uses: new/name@v1.2.3\n";
        std::fs::write(dir.path().join("action.yml"), steps).expect("write");
        let scanner = NativeSbomScanner::with_default_parsers().with_github_actions(true);
        let document = scanner.scan_path(dir.path()).expect("scan");
        assert_eq!(document.components.len(), 1);
        let (own, spelled) = ("pkg:github/new/name@v1.2.3", "pkg:github/New/Name@v1.2.3");
        assert_eq!(document.components[0].purl.as_deref(), Some(own));
        assert_eq!(partition_components(&document).0, [spelled, own]);
        let mut batch = AdvisoryBatchResult::default();
        let advisory = std::sync::Arc::new(serde_json::json!({"id": "GHSA-x"}));
        batch.advisories.insert(spelled.to_string(), vec![advisory]);
        collect_answers(&document, &mut batch);
        assert_eq!(batch.advisories[own].len(), 1);
    }

    #[test]
    fn dependencies_that_cannot_be_looked_up_are_named_by_cause() {
        let (_, skipped) = skipped(&[
            (
                "Cargo.lock",
                "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n[[package]]\n\
                 name = \"fork\"\nversion = \"2.0.0\"\n\
                 source = \"git+https://github.com/o/fork#abc\"\n",
            ),
            (
                "package-lock.json",
                r#"{"packages": {"node_modules/packed": {
                    "version": "1.0.0", "resolved": "file:vendor/packed-1.0.0.tgz"
                }}}"#,
            ),
            (
                "requirements.txt",
                "a>=1\nb>=2\nc>=3\nd>=4\ne>=5\nf~=6.0\nx @ https://example.com/x.zip\n",
            ),
        ]);
        assert_eq!(
            skipped_warnings(&skipped),
            [
                "9 component(s) could not be looked up for vulnerabilities. \
                 installed from Git, not from crates.io: fork@2.0.0; \
                 installed from a path or URL, not from PyPI: x; \
                 local archive, not an npm registry release: packed@1.0.0; \
                 version not pinned: a, b, c, d, e and 1 more."
            ]
        );
    }

    #[test]
    fn the_epoch_of_a_source_package_is_taken_from_another_package_of_the_sbom() {
        let errno = "pkg:rpm/rocky/perl-Errno@1.30-484.el9_8?distro=rocky-9.8&upstream=perl-5.32.1-484.el9_8.src.rpm";
        let libs = "pkg:rpm/rocky/perl-libs@5.32.1-484.el9_8?distro=rocky-9.8&epoch=4&upstream=perl-5.32.1-484.el9_8.src.rpm";
        let asked = "pkg:rpm/rocky/perl-Errno@1.30-484.el9_8?distro=rocky-9.8&upstream=perl%404%3A5.32.1-484.el9_8";
        let document = |purls: &[&str]| SbomDocument {
            components: purls
                .iter()
                .map(|purl| {
                    serde_json::from_value(serde_json::json!({"name": "x", "purl": purl}))
                        .expect("component")
                })
                .collect(),
            ..SbomDocument::default()
        };
        let both = document(&[errno, libs]);
        assert_eq!(partition_components(&both).0, [asked, libs]);
        assert_eq!(partition_components(&document(&[errno])).0, [errno]);

        // The answer is still that of the package as the SBOM names it.
        let found = vec![serde_json::json!({"id": "RLSA-1"}).into()];
        let mut batch = AdvisoryBatchResult {
            advisories: [(asked.to_string(), found.clone())].into(),
            unverified_purls: vec![asked.to_string()],
            warnings: Vec::new(),
        };
        collect_answers(&both, &mut batch);
        assert_eq!(batch.advisories.get(errno), Some(&found));
        assert!(batch.unverified_purls.contains(&errno.to_string()));
    }

    #[test]
    fn rpm_packages_of_an_sbom_file_keep_their_answers_and_the_note_that_some_may_be_missing() {
        struct Osv;
        impl AdvisoryProvider for Osv {
            fn query_purls(&self, purls: &[String]) -> Result<AdvisoryBatchResult> {
                let bare = "pkg:rpm/redhat/glibc@2.28-225.el8".to_string();
                assert!(purls.contains(&bare), "{purls:?}");
                let advisory = serde_json::json!({
                    "id": "RHSA-2023:5455", "upstream": ["CVE-2023-4911"],
                });
                Ok(AdvisoryBatchResult {
                    advisories: [(bare.clone(), vec![advisory.into()])].into(),
                    unverified_purls: vec![bare],
                    warnings: Vec::new(),
                })
            }
        }
        let purl = "pkg:rpm/redhat/glibc@2.28-225.el8?arch=x86_64&distro=rhel-8.8";
        let component = serde_json::from_value(serde_json::json!({
            "name": "glibc", "version": "2.28-225.el8", "purl": purl,
        }))
        .expect("component");
        let file = File(SbomDocument {
            components: vec![component],
            ..SbomDocument::default()
        });
        let result = ScanPipeline::new(&file, &Osv, &Kev)
            .execute("x")
            .expect("scan");
        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].purl, purl);
        assert_eq!(result.unverified_components.len(), 1);
        assert_eq!(result.skipped_components.len(), 1);
        assert!(result.warnings[0].starts_with(
            "1 component(s) were looked up, but some of their advisories may be missing. OSV files"
        ));
        assert_eq!(
            result.unchecked_rpm().as_deref(),
            Some("advisories for 1 RPM package(s) may be missing")
        );
    }

    #[test]
    fn a_build_of_bitnami_keeps_the_findings_of_its_own_version_and_of_its_release() {
        /// Answers as OSV gives them.
        struct Osv;
        impl AdvisoryProvider for Osv {
            fn query_purls(&self, purls: &[String]) -> Result<AdvisoryBatchResult> {
                let answer = |purl: &String| {
                    let ids: &[&str] = match purl.strip_prefix("pkg:bitnami/java@")? {
                        "1.8.432-7-1" | "1.8.432" => {
                            &["BIT-java-2026-114820", "BIT-java-2026-91403"]
                        }
                        "8.0.432" => &["BIT-java-2026-101516"],
                        "11.0.33-30-0" => &["BIT-java-2026-101516", "BIT-java-2026-114820"],
                        _ => &[],
                    };
                    let records = ids.iter().map(|id| matcher::real_record(id).into());
                    Some((purl.clone(), records.collect()))
                };
                Ok(AdvisoryBatchResult {
                    advisories: purls.iter().filter_map(answer).collect(),
                    ..AdvisoryBatchResult::default()
                })
            }
        }
        for (purl, expected) in [
            (
                "pkg:bitnami/java@1.8.432-7-1",
                &["101516", "114820", "91403"][..],
            ),
            ("pkg:generic/java@1.8.0_432", &["101516", "114820", "91403"]),
            // 11.0.33 has the fix of the other one that OSV answers.
            ("pkg:bitnami/java@11.0.33-30-0", &["114820"]),
            ("pkg:bitnami/java@11.0.33", &[]),
        ] {
            let version = purl.rsplit('@').next().expect("version");
            let file = File(SbomDocument {
                components: vec![make_library_component("java", version, purl)],
                ..SbomDocument::default()
            });
            let result = ScanPipeline::new(&file, &Osv, &Kev).execute("x");
            let result = result.expect("scan");
            let ids = result.matches.iter().filter_map(|m| m.osv_id.as_deref());
            let mut ids: Vec<&str> = ids.filter_map(|id| id.rsplit('-').next()).collect();
            ids.sort_unstable();
            assert_eq!(ids, expected, "{purl}");
            assert!(result.matches.iter().all(|m| m.purl == purl));
            assert_eq!(result.skipped_components.len(), 1, "{purl}");
        }
    }

    #[test]
    fn the_reason_for_an_unknown_net_version_is_in_the_warning() {
        let long = "1".repeat(2000);
        let (_, skipped) = skipped(&[(
            "a.csproj",
            &format!(
                "<Project><ItemGroup><PackageReference Include='A' Version='$(V)'/>\
                 <PackageReference Include='B' Version='{long}'/></ItemGroup></Project>"
            ),
        )]);
        assert_eq!(
            skipped_warnings(&skipped),
            [
                "2 component(s) could not be looked up for vulnerabilities. \
                 version depends on a property Ward cannot resolve: A; version is too long: B."
            ]
        );
    }

    #[test]
    fn an_action_without_a_full_version_is_listed_as_not_looked_up() {
        let dir = tempfile::tempdir().expect("tempdir");
        let workflows = dir.path().join(".github/workflows");
        std::fs::create_dir_all(&workflows).expect("mkdir");
        let commit = "9426d40962ed5378910ee2e21d5f8c6fcbf2dd96";
        let workflow = format!(
            "jobs:\n  a:\n    steps:\n    - uses: a/exact@v1.2.3\n    - uses: a/moving@v1\n    \
             - uses: a/pinned@{commit} # v4.5.6\n"
        );
        std::fs::write(workflows.join("ci.yml"), workflow).expect("write");
        let scanner = NativeSbomScanner::with_default_parsers().with_github_actions(true);
        let document = scanner.scan_path(dir.path()).expect("scan");
        assert!(document.warnings.is_empty(), "{:?}", document.warnings);
        assert_eq!(document.components.len(), 3);
        let (asked, skipped) = partition_components(&document);
        assert_eq!(asked, ["pkg:github/a/exact@v1.2.3"]);
        let pinned = skipped
            .iter()
            .find(|c| c.name == "a/pinned")
            .expect("pinned");
        let reason = pinned.skipped_reason.as_deref().unwrap_or_default();
        assert!(
            reason.ends_with("(its comment says v4.5.6, unverified)"),
            "{reason}"
        );
        let warning = skipped_warnings(&skipped).join("");
        assert!(
            warning.starts_with("2 component(s) could not be looked up"),
            "{warning}"
        );
        assert!(
            warning.contains(&format!("a version: a/moving@v1, a/pinned@{commit}.")),
            "{warning}"
        );
    }
}
