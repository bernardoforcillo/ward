//! Shared logic for dependency vulnerability scanning in the `ward` workspace.

pub mod bundle;
pub mod cache;
mod distribution;
pub mod epss;
pub mod error;
pub mod euvd;
mod fixes;
pub mod hashfetch;
pub mod http;
pub mod kev;
pub mod licenses;
pub mod matcher;
mod merge;
pub mod models;
pub mod nvd;
pub mod osv;
pub mod paths;
pub mod pipeline;
pub mod providers;
pub mod report;
pub mod review;
mod rpm_advisory;
pub mod sanitize;
pub mod sbom;
pub mod scope;
pub mod vexfile;
pub mod workspace;

use crate::cache::Cache;
use crate::error::Result;
use crate::models::{EnrichProvider, SbomEntity, ScanResult};
use crate::pipeline::ScanPipeline;
use crate::providers::{
    CisaKevProvider, EpssEnricher, EuvdEnricher, MatchEnricher, NativeSbomProvider, NvdEnricher,
    OsvAdvisoryProvider, SbomProvider,
};

/// Configuration options for executing a scan via [`run_scan`].
#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Target directory, lockfile, or CycloneDX/SPDX JSON file.
    pub target: String,
    /// Vulnerability enrichment providers to run (any subset; empty = OSV + CISA KEV only).
    pub enrich: Vec<EnrichProvider>,
    /// Optional SBOM creator/author metadata (BSI TR-03183-2).
    pub sbom_author: Option<SbomEntity>,
    /// Optional SBOM supplier/manufacturer metadata (BSI TR-03183-2).
    pub sbom_supplier: Option<SbomEntity>,
    /// Download registry archives to compute missing SHA-512 hashes (crates.io, Go proxy).
    pub hash_download: bool,
    /// Look up missing licenses on deps.dev.
    pub license_lookup: bool,
    /// Only take the inventory. Nothing is looked up, so the enrichment options above have no effect.
    pub sbom_only: bool,
    /// Exclusions and project selection inside the target directory.
    pub scope: scope::Scope,
    /// Gets what the user should know while the scan runs, such as how long a lookup takes.
    pub notice: Option<fn(&str)>,
}

impl ScanOptions {
    /// The requested enrichers of findings, in a fixed order. NVD comes before EUVD: the score of
    /// EUVD can be lower, and NVD is only asked for findings without a score.
    pub(crate) fn enrichers<'a>(&self, cache: &'a Cache) -> Vec<Box<dyn MatchEnricher + 'a>> {
        let mut enrichers: Vec<Box<dyn MatchEnricher + 'a>> = Vec::new();
        if self.enrich.contains(&EnrichProvider::Epss) {
            enrichers.push(Box::new(EpssEnricher::default()));
        }
        if self.enrich.contains(&EnrichProvider::Nvd) {
            enrichers.push(Box::new(NvdEnricher::new(cache, self.notice)));
        }
        if self.enrich.contains(&EnrichProvider::Euvd) {
            enrichers.push(Box::new(EuvdEnricher::new(cache)));
        }
        enrichers
    }
}

/// Fill missing licenses from deps.dev when `--enrich licenses` is on.
pub(crate) fn apply_license_lookup(result: &mut ScanResult, opts: &ScanOptions, cache: &Cache) {
    if !opts.license_lookup {
        return;
    }
    let report = licenses::enrich_licenses(&mut result.sbom.components, cache);
    if report.unreachable > 0 {
        result.warnings.push(format!(
            "deps.dev was unreachable for {} component(s); their licenses stay unknown.",
            report.unreachable
        ));
    }
}

/// Compute missing SHA-512 hashes when `--enrich hashes` is on, recording problems as warnings.
pub(crate) fn apply_hash_download(result: &mut ScanResult, opts: &ScanOptions, cache: &Cache) {
    if !opts.hash_download {
        return;
    }
    let report =
        hashfetch::enrich_sha512(&mut result.sbom.components, cache, hashfetch::max_bytes());
    if !report.failed.is_empty() {
        result.warnings.push(format!(
            "SHA-512 download failed for {} component(s), e.g. {}",
            report.failed.len(),
            report.failed[0]
        ));
    }
    if !report.mismatched.is_empty() {
        result.warnings.push(format!(
            "{} crate archive(s) did not match the lockfile SHA-256 and were not hashed, e.g. {}",
            report.mismatched.len(),
            report.mismatched[0]
        ));
    }
}

/// Run a full native SBOM -> OSV -> CISA KEV scan using the default [`ScanPipeline`].
pub fn run_scan(opts: &ScanOptions, cache: &Cache) -> Result<ScanResult> {
    let excluded = opts.scope.excluded_dirs(&paths::expand_tilde(&opts.target));
    let sbom_provider = NativeSbomProvider::new()
        .with_excluded_dirs(excluded)
        .with_github_actions(opts.scope.github_actions);
    let advisory_provider = OsvAdvisoryProvider::new(cache);
    let kev_provider = CisaKevProvider::new(cache, false);
    let enrichers = opts.enrichers(cache);

    let mut pipeline = ScanPipeline::new(&sbom_provider, &advisory_provider, &kev_provider);
    for enricher in &enrichers {
        pipeline = pipeline.with_enricher(enricher.as_ref());
    }

    scan_target(&pipeline, &sbom_provider, &opts.target, opts, cache)
}

/// Scan `target` with `pipeline`, or only take its inventory from `sbom`, as `opts` say.
pub(crate) fn scan_target(
    pipeline: &ScanPipeline,
    sbom: &dyn SbomProvider,
    target: &str,
    opts: &ScanOptions,
    cache: &Cache,
) -> Result<ScanResult> {
    let mut result = if opts.sbom_only {
        pipeline::inventory(sbom, target)?
    } else {
        let mut result = pipeline.execute(target)?;
        apply_hash_download(&mut result, opts, cache);
        apply_license_lookup(&mut result, opts, cache);
        result
    };
    if opts.sbom_author.is_some() {
        result.sbom.metadata.author = opts.sbom_author.clone();
    }
    if opts.sbom_supplier.is_some() {
        result.sbom.metadata.supplier = opts.sbom_supplier.clone();
    }
    Ok(result)
}
