//! Workspace scan runner orchestrating multi-language monorepo scans.

use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use jiff::Timestamp;

use crate::ScanOptions;
use crate::cache::Cache;
use crate::error::Result;
use crate::models::{EnrichProvider, SbomDocument, UnreadInput};
use crate::paths::expand_tilde;
use crate::pipeline::{ScanPipeline, partition_components};
use crate::providers::{
    CisaKevProvider, EpssEnricher, EuvdEnricher, NvdEnricher, OsvAdvisoryProvider, SbomProvider,
};
use crate::sbom::NativeSbomScanner;
use crate::sbom::native::{ScanContext, input_label};
use crate::workspace::discover::discover_workspace_scoped;
use crate::workspace::{
    ProjectScanResult, WorkspaceProject, WorkspaceScanResult, WorkspaceSummary,
};
use crate::{http, osv};

/// Serves an SBOM that was already built during the parallel discovery phase.
struct PrecomputedSbomProvider {
    document: SbomDocument,
}

impl SbomProvider for PrecomputedSbomProvider {
    fn load_sbom(&self, _target: &str) -> Result<SbomDocument> {
        Ok(self.document.clone())
    }
}

/// Discover and scan all projects in a (multi-language) monorepo workspace.
pub fn run_workspace_scan(opts: &ScanOptions, cache: &Cache) -> Result<WorkspaceScanResult> {
    let projects = discover_workspace_scoped(&expand_tilde(&opts.target), &opts.scope)?;
    scan_projects(opts, cache, projects)
}

/// Scan the projects that [`discover_workspace_scoped`] found for the target and scope of `opts`.
pub fn scan_projects(
    opts: &ScanOptions,
    cache: &Cache,
    discovered: Vec<WorkspaceProject>,
) -> Result<WorkspaceScanResult> {
    let root = expand_tilde(&opts.target);
    let scope_excluded = opts.scope.excluded_dirs(&root);

    let all_project_dirs: Vec<PathBuf> = discovered.iter().map(|p| p.path.clone()).collect();
    let advisory_provider = OsvAdvisoryProvider::new(cache);
    // One instance each for all projects: they remember what was loaded or looked up.
    let kev_provider = CisaKevProvider::new(cache, false);
    let nvd_enricher = NvdEnricher::default();
    let epss_enricher = EpssEnricher::default();
    let euvd_enricher = EuvdEnricher::new(cache);

    // Phase 1: read every project's lockfiles in parallel. Lockfiles are attributed to their
    // owning project by excluding nested project directories, so nothing is counted twice.
    let excluded_per_project: Vec<HashSet<PathBuf>> = discovered
        .iter()
        .map(|project| {
            all_project_dirs
                .iter()
                .filter(|other| *other != &project.path && other.starts_with(&project.path))
                .cloned()
                .chain(scope_excluded.iter().cloned())
                .collect()
        })
        .collect();
    let jobs: Vec<(&PathBuf, &HashSet<PathBuf>)> = discovered
        .iter()
        .map(|p| &p.path)
        .zip(&excluded_per_project)
        .collect();
    let context = ScanContext::default();
    let scanned = http::parallel_map(&jobs, |(path, excluded)| {
        let scanner = NativeSbomScanner::with_default_parsers();
        let (document, _) = scanner.scan_project(&root, path, excluded, &context)?;
        Ok(document)
    });
    let documents: Vec<SbomDocument> = scanned.into_iter().collect::<Result<_>>()?;

    // Look for what the projects leave out over the whole tree, so a member finds the lockfile of
    // its root and a directory without lockfile is seen although it is no project. With a project
    // selection only the selected directories are in scope.
    let in_scope: Vec<&Path> = if opts.scope.projects.is_empty() {
        vec![&root]
    } else {
        all_project_dirs.iter().map(PathBuf::as_path).collect()
    };
    let gaps = NativeSbomScanner::with_default_parsers().find_gaps(
        &root,
        &in_scope,
        &scope_excluded,
        &context,
    );
    let unread_inputs: Vec<UnreadInput> = gaps
        .unreadable_dirs
        .iter()
        // The project scans report the ones inside a project.
        .filter(|(dir, _)| !all_project_dirs.iter().any(|p| dir.starts_with(p)))
        .map(|(dir, reason)| UnreadInput::new(&input_label(&root, dir), reason))
        .collect();

    // Phase 2: query OSV once for the union of all PURLs. Shared dependencies are resolved a
    // single time and batches are full. Results land in the cache, so each project's pipeline
    // below finds them there; a failed warm-up simply falls back to per-project queries.
    let mut warm: BTreeSet<String> = BTreeSet::new();
    for document in &documents {
        warm.extend(partition_components(document).0);
    }
    let warm: Vec<String> = warm.into_iter().collect();
    let _ = osv::query_batch(&warm, cache);

    let mut project_results = Vec::with_capacity(discovered.len());
    let mut all_ecosystems = BTreeSet::new();
    let mut total_components = 0usize;
    let mut total_matches = 0usize;
    let mut total_kev_hits = 0usize;
    let mut total_unverified = 0usize;

    for (project, document) in discovered.into_iter().zip(documents) {
        let sbom_provider = PrecomputedSbomProvider { document };

        let mut pipeline = ScanPipeline::new(&sbom_provider, &advisory_provider, &kev_provider);
        for provider in [
            EnrichProvider::Epss,
            EnrichProvider::Euvd,
            EnrichProvider::Nvd,
        ] {
            if opts.enrich.contains(&provider) {
                pipeline = match provider {
                    EnrichProvider::Epss => pipeline.with_enricher(&epss_enricher),
                    EnrichProvider::Euvd => pipeline.with_enricher(&euvd_enricher),
                    EnrichProvider::Nvd => pipeline.with_enricher(&nvd_enricher),
                };
            }
        }

        let target_str = project.path.to_string_lossy().to_string();
        let mut result = pipeline.execute(&target_str)?;
        crate::apply_hash_download(&mut result, opts, cache);
        crate::apply_license_lookup(&mut result, opts, cache);
        if opts.sbom_author.is_some() {
            result.sbom.metadata.author = opts.sbom_author.clone();
        }
        if opts.sbom_supplier.is_some() {
            result.sbom.metadata.supplier = opts.sbom_supplier.clone();
        }

        for eco in &project.ecosystems {
            all_ecosystems.insert(eco.clone());
        }
        total_components += result.sbom.components.len();
        total_matches += result.matches.len();
        total_kev_hits += result.kev_hits().len();
        total_unverified += result.unverified_components.len();

        project_results.push(ProjectScanResult {
            name: project.name,
            relative_path: project.relative_path,
            ecosystems: project.ecosystems,
            result,
        });
    }

    let summary = WorkspaceSummary {
        project_count: project_results.len(),
        ecosystems: all_ecosystems.into_iter().collect(),
        total_components,
        total_matches,
        total_kev_hits,
        total_unverified,
    };

    Ok(WorkspaceScanResult {
        root: opts.target.clone(),
        scanned_at: Timestamp::now(),
        summary,
        projects: project_results,
        warnings: gaps.warnings,
        unread_inputs,
    })
}
