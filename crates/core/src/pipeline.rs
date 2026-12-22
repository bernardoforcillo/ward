//! Composable scan pipeline orchestrating SBOM, advisory, threat-intel, and enricher stages.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use jiff::Timestamp;

use crate::error::Result;
use crate::matcher;
use crate::models::{Component, ScanResult};
use crate::providers::{AdvisoryProvider, MatchEnricher, SbomProvider, ThreatIntelProvider};
use crate::sbom::native::coverage::list_files;
use crate::sbom::native::util::is_own_package;

/// Extract deduplicated valid PURLs and skipped components from an SBOM component slice.
/// Workspace members and other packages of the scanned project itself are in neither list.
pub fn partition_components(components: &[Component]) -> (Vec<String>, Vec<Component>) {
    let skipped = components
        .iter()
        .filter(|c| c.purl.is_none() && !is_own_package(c))
        .cloned()
        .collect();
    let valid_purls = components
        .iter()
        .filter_map(|c| c.purl.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    (valid_purls, skipped)
}

/// Warning that names `skipped` components by cause, or `None` when there are none.
fn skipped_warning(skipped: &[Component]) -> Option<String> {
    let mut causes: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for comp in skipped {
        let reason = comp.skipped_reason.as_deref().unwrap_or("no PURL");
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
    (!causes.is_empty()).then(|| {
        format!(
            "{} component(s) could not be looked up for vulnerabilities. {}.",
            skipped.len(),
            causes.join("; ")
        )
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
        let (valid_purls, skipped_components) = partition_components(&document.components);

        let mut warnings = std::mem::take(&mut document.warnings);
        warnings.extend(skipped_warning(&skipped_components));

        let kev = self.threat_intel.load_kev()?;
        warnings.extend(kev.warnings);
        let batch = self.advisories.query_purls(&valid_purls)?;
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

        for enricher in &self.enrichers {
            warnings.extend(enricher.enrich_with_warnings(&mut matches));
        }

        Ok(ScanResult {
            target: target.to_string(),
            scanned_at: Timestamp::now(),
            sbom: document,
            matches,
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

    fn skipped(files: &[(&str, &str)]) -> (usize, Vec<Component>) {
        let dir = tempfile::tempdir().expect("tempdir");
        for (name, content) in files {
            std::fs::write(dir.path().join(name), content).expect("write");
        }
        let scanner = NativeSbomScanner::with_default_parsers();
        let document = scanner.scan_path(dir.path()).expect("scan");
        let (_, skipped) = partition_components(&document.components);
        (document.components.len(), skipped)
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
        assert_eq!(skipped_warning(&skipped), None);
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
            skipped_warning(&skipped).as_deref(),
            Some(
                "9 component(s) could not be looked up for vulnerabilities. \
                 installed from Git, not from crates.io: fork@2.0.0; \
                 installed from a path or URL, not from PyPI: x; \
                 local archive, not an npm registry release: packed@1.0.0; \
                 version not pinned: a, b, c, d, e and 1 more."
            )
        );
    }
}
