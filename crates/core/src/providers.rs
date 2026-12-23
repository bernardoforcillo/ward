//! Composable provider traits and default implementations for scanning pipelines.
//!
//! Implement these traits to plug in custom SBOM generators, advisory feeds,
//! threat-intelligence catalogs, or vulnerability enrichers without modifying
//! the core scan pipeline.

use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use crate::cache::Cache;
use crate::error::{Result, WardError};
use crate::models::{Completeness, Component, KevEntry, SbomDocument, VulnMatch};
use crate::osv::OsvBatchResult;
use crate::paths::expand_tilde;
use crate::sbom::cyclonedx::parse_cyclonedx_target;
use crate::sbom::native::container::{ImageReference, is_tar_archive_path, parse_image_reference};
use crate::sbom::native::inputs;
use crate::sbom::spdx_parse::parse_spdx_target;
use crate::sbom::{NativeSbomScanner, normalize_purl};
use crate::{epss, euvd, http, kev, matcher, nvd, osv};

/// Batch result returned by an [`AdvisoryProvider`].
pub type AdvisoryBatchResult = OsvBatchResult;

/// Generates or loads a normalized [`SbomDocument`] for a scan target.
pub trait SbomProvider {
    /// Load or generate an SBOM for `target`.
    fn load_sbom(&self, target: &str) -> Result<SbomDocument>;
}

/// Queries vulnerability advisories for a batch of validated Package URLs.
pub trait AdvisoryProvider {
    /// Return advisories keyed by PURL along with any unverified PURLs and warnings.
    fn query_purls(&self, purls: &[String]) -> Result<AdvisoryBatchResult>;
}

/// Loads a CVE-keyed threat-intelligence index (such as CISA KEV).
pub trait ThreatIntelProvider {
    /// Return uppercase CVE-IDs mapped to [`KevEntry`] records.
    fn load_kev_index(&self) -> Result<HashMap<String, KevEntry>>;

    /// Return the index with the catalog age and warnings about a failed refresh.
    ///
    /// The default wraps [`Self::load_kev_index`] and reports neither.
    fn load_kev(&self) -> Result<kev::KevIndex> {
        Ok(kev::KevIndex {
            entries: Arc::new(self.load_kev_index()?),
            ..kev::KevIndex::default()
        })
    }
}

/// Post-processes matched vulnerabilities (for example, adding CVSS or EPSS scores).
pub trait MatchEnricher {
    /// Enrich `matches` in place.
    fn enrich(&self, matches: &mut [VulnMatch]);

    /// Enrich `matches` in place and return warnings about failed lookups.
    ///
    /// The default calls [`Self::enrich`] and reports nothing.
    fn enrich_with_warnings(&self, matches: &mut [VulnMatch]) -> Vec<String> {
        self.enrich(matches);
        Vec::new()
    }
}

/// PURL types OSV holds no packages for. They usually name the scanned product, such as the
/// repository in an SBOM exported by GitHub.
const PRODUCT_PURLS: [&str; 5] = [
    "pkg:github/",
    "pkg:bitbucket/",
    "pkg:oci/",
    "pkg:docker/",
    "pkg:generic/",
];

/// Decide whether the package an SBOM describes is checked too.
///
/// With dependencies in the document it is the product: looking up the name of a private project
/// could find an unrelated public package. Without any, the document may be a plain list that
/// describes its first package, so that package is checked, unless `is_product` is known.
fn place_root(document: &mut SbomDocument, root: Component, is_product: bool) {
    if let Some(purl) = root.purl.as_deref()
        && (PRODUCT_PURLS.iter().any(|prefix| purl.starts_with(prefix))
            || document
                .components
                .iter()
                .any(|c| c.purl.as_deref() == Some(purl)))
    {
        return;
    }
    // A statement that the list of dependencies is complete, or that some are missing from it, is
    // one about a product; a plain list says nothing.
    let states_dependencies = matches!(
        document.root_completeness,
        Some(Completeness::Complete | Completeness::Incomplete)
    );
    let has_dependencies = is_product
        || states_dependencies
        || document.components.iter().any(|c| {
            [&c.bom_ref, &c.purl]
                .into_iter()
                .flatten()
                .any(|id| root.dependencies.contains(id))
        });
    if has_dependencies {
        document.warnings.push(format!(
            "The SBOM describes {} as the product, so that package itself was not checked.",
            root.purl.as_deref().unwrap_or(&root.name)
        ));
    } else {
        document.components.push(root);
    }
}

/// Read `path` as a CycloneDX or SPDX JSON document. `None` when it is something else, or a damaged
/// lockfile the scanner reports itself; a damaged JSON file nothing else claims is an error.
fn load_sbom_file(path: &Path, scanner: &NativeSbomScanner) -> Result<Option<SbomDocument>> {
    if !path.is_file() || is_tar_archive_path(path) || scanner.recognizes(path) {
        return Ok(None);
    }
    // Look at the start first: the target may be a large binary.
    let mut head = Vec::new();
    std::fs::File::open(path)?.take(64).read_to_end(&mut head)?;
    // Skip whitespace and the bytes of a byte order mark (UTF-16 also has NUL bytes).
    let skipped =
        |c: &u8| c.is_ascii_whitespace() || matches!(c, 0 | 0xEF | 0xBB | 0xBF | 0xFE | 0xFF);
    if head.iter().find(|c| !skipped(c)) != Some(&b'{') {
        return Ok(None);
    }
    let payload: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(&inputs::read_text(path)?).map_err(|e| {
            WardError::Config(format!(
                "Cannot scan '{}': invalid JSON: {e}.",
                path.display()
            ))
        })?;
    let is_cyclonedx = payload
        .get("bomFormat")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("cyclonedx"));
    let (mut document, mut root) = if is_cyclonedx {
        parse_cyclonedx_target(&payload)
    } else {
        let Some(parsed) = parse_spdx_target(&payload) else {
            return Ok(None);
        };
        parsed
    };
    if !is_cyclonedx {
        // The SPDX reader keeps PURLs as written; lookups need them validated.
        for component in document.components.iter_mut().chain(&mut root) {
            component.purl = normalize_purl(component.purl.as_deref());
            if component.purl.is_none() {
                component.skipped_reason = Some("invalid or missing PURL".to_string());
            }
        }
    }
    if let Some(root) = root {
        // An entry without dependencies says that there are none. SPDX cannot tell this from a plain
        // list, but `npm sbom` always describes the project.
        let has_entry = is_cyclonedx
            && payload
                .get("dependencies")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|d| d["ref"].as_str())
                .any(|id| {
                    [&root.bom_ref, &root.purl]
                        .into_iter()
                        .flatten()
                        .any(|r| r == id)
                });
        let from_npm = payload
            .get("creationInfo")
            .and_then(|info| info["creators"].as_array())
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
            .any(|creator| creator.starts_with("Tool: npm/cli-"));
        place_root(&mut document, root, has_entry || from_npm);
    }
    Ok(Some(document))
}

/// Pure-Rust [`SbomProvider`] supporting CycloneDX and SPDX JSON files, local directories/lockfiles,
/// compiled binaries, Docker/OCI tarballs, OCI layouts, and remote OCI registries.
#[derive(Default)]
pub struct NativeSbomProvider {
    scanner: NativeSbomScanner,
    excluded_dirs: std::collections::HashSet<std::path::PathBuf>,
}

impl NativeSbomProvider {
    /// Create a native provider with all default parsers.
    pub fn new() -> Self {
        Self {
            scanner: NativeSbomScanner::with_default_parsers(),
            excluded_dirs: std::collections::HashSet::new(),
        }
    }

    /// Skip these directories when scanning a directory target (see [`crate::scope::Scope`]).
    pub fn with_excluded_dirs(
        mut self,
        dirs: std::collections::HashSet<std::path::PathBuf>,
    ) -> Self {
        self.excluded_dirs = dirs;
        self
    }

    /// Wrap a custom [`NativeSbomScanner`].
    pub fn with_scanner(scanner: NativeSbomScanner) -> Self {
        Self {
            scanner,
            excluded_dirs: std::collections::HashSet::new(),
        }
    }
}

/// File name endings that mark a target as a local file. A missing one is a typo, not an image.
const FILE_SUFFIXES: &[&str] = &[
    ".json", ".jsonl", ".lock", ".lockb", ".toml", ".yaml", ".yml", ".xml", ".txt", ".mod", ".sum",
    ".gradle", ".kts", ".cfg", ".ini", ".csproj", ".props", ".tar", ".gz", ".tgz", ".zip", ".jar",
    ".war", ".whl", ".exe", ".dll", ".so", ".bin", ".elf",
];

fn has_image_scheme(target: &str) -> bool {
    let target = target.trim();
    target.starts_with("oci://") || target.starts_with("docker://")
}

/// The remote image a scan of `target` would pull, or `None` when `target` is a local path.
///
/// An existing path always wins. A missing one counts as an image only if it follows the OCI
/// reference grammar and is not named like a file (`missing.json`); `oci://` or `docker://` in
/// front forces the image reading.
pub fn remote_image_target(target: &str) -> Option<ImageReference> {
    if expand_tilde(target).exists() {
        return None;
    }
    let looks_like_file = FILE_SUFFIXES
        .iter()
        .any(|suffix| target.trim().ends_with(suffix));
    if looks_like_file && !has_image_scheme(target) {
        return None;
    }
    parse_image_reference(target)
}

impl SbomProvider for NativeSbomProvider {
    fn load_sbom(&self, target: &str) -> Result<SbomDocument> {
        let path = expand_tilde(target);
        // Image archives can be many gigabytes: do not load one to see whether it is an SBOM.
        if !is_tar_archive_path(&path)
            && let Some(document) = load_sbom_file(&path, &self.scanner)?
        {
            return Ok(document);
        }
        if path.exists() {
            return self.scanner.scan_path_excluding(&path, &self.excluded_dirs);
        }
        if let Some(image) = remote_image_target(target) {
            return self.scanner.scan_remote_image(target).map_err(|err| {
                if has_image_scheme(target) {
                    return err;
                }
                WardError::Config(format!(
                    "'{target}' is not a local path; tried it as the image {}/{}:{}. {err}",
                    image.registry, image.repository, image.reference
                ))
            });
        }
        Err(WardError::Config(format!(
            "Scan target does not exist: {target}"
        )))
    }
}

/// Default [`AdvisoryProvider`] backed by the OSV API and local SQLite cache.
pub struct OsvAdvisoryProvider<'a> {
    cache: &'a Cache,
}

impl<'a> OsvAdvisoryProvider<'a> {
    /// Create an OSV advisory provider using `cache`.
    pub fn new(cache: &'a Cache) -> Self {
        Self { cache }
    }
}

impl AdvisoryProvider for OsvAdvisoryProvider<'_> {
    fn query_purls(&self, purls: &[String]) -> Result<AdvisoryBatchResult> {
        osv::query_batch(purls, self.cache)
    }
}

/// Default [`ThreatIntelProvider`] backed by the CISA KEV catalog and local SQLite cache.
///
/// The catalog is loaded, and refreshed when needed, once per provider. Share one provider between
/// the projects of a scan, so that a failing download is not attempted again for each of them.
pub struct CisaKevProvider<'a> {
    cache: &'a Cache,
    force_refresh: bool,
    loaded: OnceCell<kev::KevIndex>,
}

impl<'a> CisaKevProvider<'a> {
    /// Create a CISA KEV provider using `cache`.
    pub fn new(cache: &'a Cache, force_refresh: bool) -> Self {
        Self {
            cache,
            force_refresh,
            loaded: OnceCell::new(),
        }
    }

    fn load_with(&self, refresh: impl FnOnce(&Cache) -> Result<()>) -> Result<kev::KevIndex> {
        if let Some(index) = self.loaded.get() {
            return Ok(index.clone());
        }
        let index = kev::load_catalog_with(self.cache, self.force_refresh, refresh)?;
        Ok(self.loaded.get_or_init(|| index).clone())
    }
}

impl ThreatIntelProvider for CisaKevProvider<'_> {
    fn load_kev_index(&self) -> Result<HashMap<String, KevEntry>> {
        self.load_kev()
            .map(|index| Arc::unwrap_or_clone(index.entries))
    }

    fn load_kev(&self) -> Result<kev::KevIndex> {
        self.load_with(kev::refresh_only)
    }
}

/// No-op [`MatchEnricher`] that leaves matches unchanged.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopEnricher;

impl MatchEnricher for NoopEnricher {
    fn enrich(&self, _matches: &mut [VulnMatch]) {}
}

/// Warning for `failed` lookups at an enrichment source, if any.
fn lookup_warning(source: &str, failed: usize, effect: &str) -> Vec<String> {
    if failed == 0 {
        return Vec::new();
    }
    vec![format!(
        "{source} lookup failed for {failed} CVE(s); {effect}."
    )]
}

/// What a source answered for one CVE.
#[derive(Debug, Clone)]
struct Answer<T> {
    /// The answer, or `None` when the source knows nothing about the CVE.
    value: Option<T>,
    /// Whether the lookup failed. `value` may then be older cached data.
    failed: bool,
}

/// Answers of one source, kept for a whole run: a CVE that several projects of a workspace share
/// is looked up once, whether or not the lookup succeeds.
#[derive(Debug)]
struct Answers<T>(RefCell<HashMap<String, Answer<T>>>);

impl<T> Default for Answers<T> {
    fn default() -> Self {
        Self(RefCell::default())
    }
}

impl<T: Clone> Answers<T> {
    /// Return what is known about `cves` and how many of them could not be looked up. `fetch` gets
    /// the CVEs not asked before, and returns one answer for each in the same order.
    fn resolve(
        &self,
        mut cves: Vec<String>,
        fetch: impl FnOnce(&[String]) -> Vec<Answer<T>>,
    ) -> (HashMap<String, T>, usize) {
        cves.sort();
        cves.dedup();
        let mut known = self.0.borrow_mut();
        let pending: Vec<String> = cves
            .iter()
            .filter(|cve| !known.contains_key(*cve))
            .cloned()
            .collect();
        if !pending.is_empty() {
            let answers = fetch(&pending);
            known.extend(pending.into_iter().zip(answers));
        }
        let failed = cves
            .iter()
            .filter(|cve| known.get(*cve).is_none_or(|answer| answer.failed))
            .count();
        let found = cves
            .into_iter()
            .filter_map(|cve| {
                let value = known.get(&cve)?.value.clone()?;
                Some((cve, value))
            })
            .collect();
        (found, failed)
    }
}

/// Whether enrichment should look for CVSS scores: the advisory has none, or an earlier source did
/// not score every CVE.
fn needs_cvss(m: &VulnMatch) -> bool {
    m.cvss_v3.is_none() || m.score_incomplete
}

/// Fill in the highest of `scores`, one per CVE the match covers, and raise the severity when that
/// score calls for a higher one. A CVE without a score leaves the match marked as incomplete, unless
/// it is the only one and the advisory states a severity.
fn apply_scores(m: &mut VulnMatch, scores: &[Option<f64>]) {
    let valid = |score: &f64| (0.0..=10.0).contains(score);
    let fill = needs_cvss(m);
    let derive = m.severity.is_none() || m.score_incomplete;
    if fill {
        let found = scores.iter().flatten().copied().filter(valid);
        m.cvss_v3 = found.chain(m.cvss_v3).reduce(f64::max);
    }
    let Some(from_score) = m.max_cvss().map(matcher::severity_from_cvss) else {
        return;
    };
    // Never understate: a severity the advisory states only stays when it is at least as high.
    let raise = m.severity.as_deref().is_none_or(|label| {
        matcher::severity_rank(&from_score) > matcher::severity_rank(&label.to_ascii_uppercase())
    });
    if raise {
        m.severity = Some(from_score);
        m.distributor_rating = None;
    }
    if fill && (derive || raise || scores.len() > 1) {
        m.score_incomplete = scores.iter().any(|s| !s.as_ref().is_some_and(valid));
    }
}

pub(crate) fn set_euvd_id(m: &mut VulnMatch, euvd_id: &str) {
    if !m.aliases.iter().any(|a| a.eq_ignore_ascii_case(euvd_id)) {
        m.aliases.push(euvd_id.to_string());
    }
    m.euvd_id = Some(euvd_id.to_string());
}

/// Apply an ENISA EUVD record to a [`VulnMatch`], backfilling missing `epss`, `cvss_v3`,
/// and qualitative `severity` derived from `cvss_v3`.
pub fn apply_euvd_record(m: &mut VulnMatch, rec: euvd::EuvdRecord) {
    set_euvd_id(m, &rec.euvd_id);
    m.in_euvd_kev = rec.exploited;
    if m.epss.is_none() {
        m.epss = rec.epss;
    }
    apply_scores(m, &[rec.base_score]);
}

/// [`MatchEnricher`] that fills missing CVSS v3 scores (and derived severity) from the NVD 2.0 API.
///
/// A match gets the highest score of the CVEs it covers. Each CVE is looked up once per enricher.
#[derive(Debug, Default)]
pub struct NvdEnricher {
    answers: Answers<f64>,
}

impl NvdEnricher {
    fn enrich_via(
        &self,
        matches: &mut [VulnMatch],
        fetch: impl FnOnce(&[String]) -> Vec<Answer<f64>>,
    ) -> Vec<String> {
        let cves = matches
            .iter()
            .filter(|m| needs_cvss(m))
            .flat_map(match_cves)
            .collect();
        let (scores, failed) = self.answers.resolve(cves, fetch);
        for m in matches {
            let found: Vec<Option<f64>> = match_cves(m)
                .iter()
                .map(|cve| scores.get(cve).copied())
                .collect();
            apply_scores(m, &found);
        }
        lookup_warning("NVD", failed, "their CVSS scores may be missing")
    }
}

impl MatchEnricher for NvdEnricher {
    fn enrich(&self, matches: &mut [VulnMatch]) {
        self.enrich_with_warnings(matches);
    }

    fn enrich_with_warnings(&self, matches: &mut [VulnMatch]) -> Vec<String> {
        self.enrich_via(matches, |cves| {
            let agent = http::build_agent(http::HTTP_TIMEOUT);
            cves.iter()
                .map(|cve| {
                    let payload = nvd::enrich_cve_with(&agent, cve);
                    Answer {
                        failed: payload.is_none(),
                        value: payload.as_ref().and_then(nvd::cvss_from_nvd),
                    }
                })
                .collect()
        })
    }
}

/// [`MatchEnricher`] that populates EPSS probability and percentile scores from FIRST.org.
///
/// A match gets the highest score of the CVEs it covers. Each CVE is looked up once per enricher.
#[derive(Debug, Default)]
pub struct EpssEnricher {
    answers: Answers<epss::EpssScore>,
}

impl EpssEnricher {
    fn enrich_via(
        &self,
        matches: &mut [VulnMatch],
        fetch: impl FnOnce(&[String]) -> Vec<Answer<epss::EpssScore>>,
    ) -> Vec<String> {
        let cves = matches.iter().flat_map(match_cves).collect();
        let (scores, failed) = self.answers.resolve(cves, fetch);
        for m in matches {
            let highest = match_cves(m)
                .iter()
                .filter_map(|cve| scores.get(cve))
                .copied()
                .max_by(|a, b| a.epss.total_cmp(&b.epss));
            if let Some(score) = highest {
                m.epss = Some(score.epss);
                m.epss_percentile = Some(score.percentile);
            }
        }
        lookup_warning("FIRST EPSS", failed, "their EPSS scores may be missing")
    }
}

impl MatchEnricher for EpssEnricher {
    fn enrich(&self, matches: &mut [VulnMatch]) {
        self.enrich_with_warnings(matches);
    }

    fn enrich_with_warnings(&self, matches: &mut [VulnMatch]) -> Vec<String> {
        self.enrich_via(matches, |cves| {
            let (scores, failed) = epss::fetch_epss_batch_reporting(cves);
            cves.iter()
                .map(|cve| Answer {
                    value: scores.get(cve).copied(),
                    failed: failed.contains(cve),
                })
                .collect()
        })
    }
}

/// [`MatchEnricher`] that enriches CVE matches with ENISA EUVD identifiers,
/// EU exploitation status, and fallback EPSS/CVSS scores, backed by the local SQLite [`Cache`].
///
/// Each CVE is looked up once per enricher.
pub struct EuvdEnricher<'a> {
    cache: Option<&'a Cache>,
    answers: Answers<euvd::EuvdRecord>,
}

impl<'a> EuvdEnricher<'a> {
    /// Create a SQLite-cached ENISA EUVD enricher.
    pub fn new(cache: &'a Cache) -> Self {
        Self {
            cache: Some(cache),
            answers: Answers::default(),
        }
    }

    /// Create an uncached ENISA EUVD enricher (for callers without a [`Cache`]).
    pub fn uncached() -> Self {
        Self {
            cache: None,
            answers: Answers::default(),
        }
    }

    /// Answer `cves` from the cache, and the others from the network in parallel. The SQLite cache
    /// is only touched from this thread.
    fn lookup(&self, cves: &[String]) -> Vec<Answer<euvd::EuvdRecord>> {
        let cached: Vec<Option<Option<euvd::EuvdRecord>>> = cves
            .iter()
            .map(|cve| self.cache?.get_euvd(cve).ok()?)
            .collect();
        let pending: Vec<&String> = cves
            .iter()
            .zip(&cached)
            .filter_map(|(cve, hit)| hit.is_none().then_some(cve))
            .collect();
        let fetched = if pending.is_empty() {
            Vec::new()
        } else {
            let agent = http::build_agent(http::HTTP_TIMEOUT);
            http::parallel_map(&pending, |cve| euvd::fetch_cve_with(&agent, cve))
        };
        let mut fetched = fetched.into_iter();
        cves.iter()
            .zip(cached)
            .map(|(cve, hit)| {
                let fresh = match hit {
                    Some(value) => Some(value),
                    None => match fetched.next() {
                        Some(Ok(value)) => {
                            if let Some(db) = self.cache {
                                let _ = db.save_euvd(cve, value.as_ref());
                            }
                            Some(value)
                        }
                        _ => None,
                    },
                };
                let failed = fresh.is_none();
                let stale = || self.cache?.get_euvd_with_meta(cve, true).ok()??.value;
                Answer {
                    value: fresh.unwrap_or_else(stale),
                    failed,
                }
            })
            .collect()
    }
}

impl MatchEnricher for EuvdEnricher<'_> {
    fn enrich(&self, matches: &mut [VulnMatch]) {
        self.enrich_with_warnings(matches);
    }

    fn enrich_with_warnings(&self, matches: &mut [VulnMatch]) -> Vec<String> {
        let cves = matches.iter().flat_map(match_cves).collect();
        let (records, failed) = self.answers.resolve(cves, |cves| self.lookup(cves));
        for m in matches {
            let found: Vec<Option<&euvd::EuvdRecord>> =
                match_cves(m).iter().map(|cve| records.get(cve)).collect();
            // The first CVE is the one the match reports, so only its record names the match.
            if let Some(Some(reported)) = found.first() {
                set_euvd_id(m, &reported.euvd_id);
            }
            m.in_euvd_kev |= found.iter().flatten().any(|rec| rec.exploited);
            for status in &mut m.cves {
                if let Some(rec) = records.get(&status.cve_id) {
                    status.euvd_id = Some(rec.euvd_id.clone());
                    status.in_euvd_kev = rec.exploited;
                }
            }
            if m.epss.is_none() {
                m.epss = found
                    .iter()
                    .flatten()
                    .filter_map(|r| r.epss)
                    .reduce(f64::max);
            }
            let scores: Vec<Option<f64>> =
                found.iter().map(|rec| rec.as_ref()?.base_score).collect();
            apply_scores(m, &scores);
        }
        lookup_warning(
            "ENISA EUVD",
            failed,
            "cached data was used where available, and EU exploitation flags may be missing",
        )
    }
}

/// CVEs a match covers, in uppercase: the reported one first, then the others of an advisory that
/// covers several, as those of distributions do.
pub(crate) fn match_cves(m: &VulnMatch) -> Vec<String> {
    let ids: Vec<String> = m
        .cve_id
        .iter()
        .chain(&m.osv_id)
        .chain(&m.aliases)
        .chain(&m.upstream)
        .cloned()
        .collect();
    kev::extract_cves(&ids, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_and_file_names_are_not_images() {
        for path in [
            "./nope",
            "../nope",
            "/no/such",
            "~/nope",
            "~",
            "..",
            "my dir",
            "My-App",
            "C:\\app",
            "missing.json",
            "packages/Cargo.lock",
            "image.tar",
            "a//b",
            "app/",
            "-x",
            "app:",
            "app:bad tag",
            "app@sha256",
            "",
        ] {
            assert_eq!(remote_image_target(path), None, "{path}");
        }
        for (image, registry, repository, reference) in [
            (
                "redis-missing",
                "registry-1.docker.io",
                "library/redis-missing",
                "latest",
            ),
            (
                "org/a__b--c.d:v1",
                "registry-1.docker.io",
                "org/a__b--c.d",
                "v1",
            ),
            ("localhost:5000/app", "localhost:5000", "app", "latest"),
            ("ghcr.io/o/a:1@sha256:abc", "ghcr.io", "o/a", "sha256:abc"),
            (
                "app.tar:v1",
                "registry-1.docker.io",
                "library/app.tar",
                "v1",
            ),
            ("oci://ghcr.io/o/a.json", "ghcr.io", "o/a.json", "latest"),
        ] {
            let parsed = remote_image_target(image).expect(image);
            assert_eq!(parsed.registry, registry, "{image}");
            assert_eq!(parsed.repository, repository, "{image}");
            assert_eq!(parsed.reference, reference, "{image}");
        }
    }

    #[test]
    fn a_missing_path_is_reported_without_a_network_request() {
        let err = NativeSbomProvider::new()
            .load_sbom("./no-such-dir")
            .unwrap_err();
        assert_eq!(err.to_string(), "Scan target does not exist: ./no-such-dir");
    }

    /// A distribution advisory without a severity of its own that covers `cves`.
    fn advisory(cves: &[&str]) -> VulnMatch {
        serde_json::from_value(serde_json::json!({
            "purl": "pkg:deb/debian/libssl3@3.0.11-1", "osv_id": "DSA-1-1",
            "cve_id": cves[0], "upstream": cves,
        }))
        .unwrap()
    }

    fn answer<T>(value: Option<T>) -> Answer<T> {
        Answer {
            value,
            failed: false,
        }
    }

    #[test]
    fn an_advisory_gets_the_highest_nvd_score_of_its_cves() {
        let mut matches = [
            advisory(&["CVE-2024-0011", "CVE-2024-0012"]),
            advisory(&["CVE-2024-0011", "CVE-2024-0013"]),
            advisory(&["CVE-2024-0014", "CVE-2024-0013"]),
        ];
        let warnings = NvdEnricher::default().enrich_via(&mut matches, |cves| {
            cves.iter()
                .map(|cve| match cve.as_str() {
                    "CVE-2024-0011" => answer(Some(3.1)),
                    "CVE-2024-0012" => answer(Some(9.8)),
                    "CVE-2024-0013" => answer(None),
                    _ => Answer {
                        value: None,
                        failed: true,
                    },
                })
                .collect()
        });
        assert_eq!(matches[0].cvss_v3, Some(9.8));
        assert_eq!(matches[0].severity.as_deref(), Some("CRITICAL"));
        assert!(!matches[0].score_incomplete);
        // The second CVE has no score: the low score of the first one must not look final.
        assert_eq!(matches[1].severity.as_deref(), Some("LOW"));
        assert!(matches[1].score_incomplete);
        assert!(matches[2].is_unscored());
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("1 CVE(s)"), "{warnings:?}");
    }

    #[test]
    fn a_severity_stated_by_the_advisory_is_kept() {
        let mut stated = advisory(&["CVE-2024-0011", "CVE-2024-0012"]);
        stated.severity = Some("HIGH".to_string());
        apply_scores(&mut stated, &[Some(3.1), None]);
        assert_eq!(stated.severity.as_deref(), Some("HIGH"));
        // The next source is asked for the missing score, which may be higher.
        assert!(stated.score_incomplete);
        apply_scores(&mut stated, &[Some(3.1), Some(9.8)]);
        assert_eq!(stated.severity.as_deref(), Some("CRITICAL"));
        assert!(!stated.score_incomplete);

        let mut single = advisory(&["CVE-2024-0011"]);
        single.severity = Some("HIGH".to_string());
        apply_scores(&mut single, &[None]);
        assert!(!single.score_incomplete);
    }

    #[test]
    fn an_enriched_score_raises_a_lower_severity_of_the_advisory() {
        let mut stated = advisory(&["CVE-2024-0011"]);
        stated.severity = Some("HIGH".to_string());
        stated.cvss_v4 = Some(8.7);
        apply_scores(&mut stated, &[Some(9.8)]);
        assert_eq!(stated.severity.as_deref(), Some("CRITICAL"));
        assert!(!stated.score_incomplete);

        let mut partly = advisory(&["CVE-2024-0011", "CVE-2024-0012"]);
        partly.severity = Some("LOW".to_string());
        apply_scores(&mut partly, &[Some(7.5), None]);
        assert_eq!(partly.severity.as_deref(), Some("HIGH"));
        assert!(partly.score_incomplete);
    }

    #[test]
    fn euvd_scores_every_cve_and_nvd_completes_what_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::open(dir.path().join("cache.db")).unwrap();
        let record = |id: &str, score, epss| euvd::EuvdRecord {
            euvd_id: id.to_string(),
            exploited: false,
            epss: Some(epss),
            base_score: score,
        };
        let save = |cve: &str, rec| cache.save_euvd(cve, Some(&rec)).unwrap();
        save("CVE-2024-0011", record("EUVD-1", Some(3.1), 0.1));
        save("CVE-2024-0012", record("EUVD-2", Some(9.8), 0.7));
        save("CVE-2024-0013", record("EUVD-3", None, 0.2));
        let mut matches = [
            advisory(&["CVE-2024-0011", "CVE-2024-0012"]),
            advisory(&["CVE-2024-0011", "CVE-2024-0013"]),
        ];
        EuvdEnricher::new(&cache).enrich(&mut matches);
        assert_eq!(matches[0].cvss_v3, Some(9.8));
        assert_eq!(matches[0].severity.as_deref(), Some("CRITICAL"));
        assert_eq!(matches[0].epss, Some(0.7));
        assert_eq!(matches[0].euvd_id.as_deref(), Some("EUVD-1"));
        assert_eq!(matches[1].severity.as_deref(), Some("LOW"));
        assert!(matches[1].score_incomplete);

        NvdEnricher::default().enrich_via(&mut matches, |cves| {
            assert_eq!(cves, ["CVE-2024-0011", "CVE-2024-0013"]);
            vec![answer(Some(3.1)), answer(Some(7.5))]
        });
        assert_eq!(matches[1].severity.as_deref(), Some("HIGH"));
        assert!(!matches[1].score_incomplete);
    }

    #[test]
    fn projects_share_the_answers_and_epss_takes_the_highest() {
        let enricher = EpssEnricher::default();
        let mut asked = Vec::new();
        let score = |epss| epss::EpssScore {
            epss,
            percentile: epss,
        };
        for cves in [
            ["CVE-2024-0011", "CVE-2024-0012"],
            ["CVE-2024-0012", "CVE-2024-0013"],
            ["CVE-2024-0013", "CVE-2024-0011"],
        ] {
            let mut project = [advisory(&cves)];
            let warnings = enricher.enrich_via(&mut project, |pending| {
                asked.extend(pending.to_vec());
                pending
                    .iter()
                    .map(|cve| match cve.as_str() {
                        "CVE-2024-0011" => answer(Some(score(0.1))),
                        "CVE-2024-0012" => answer(Some(score(0.9))),
                        _ => Answer {
                            value: None,
                            failed: true,
                        },
                    })
                    .collect()
            });
            let expected = if cves.contains(&"CVE-2024-0012") {
                0.9
            } else {
                0.1
            };
            assert_eq!(project[0].epss, Some(expected));
            // A failed lookup is not repeated, but every affected project reports it.
            assert_eq!(warnings.len(), usize::from(cves.contains(&"CVE-2024-0013")));
        }
        assert_eq!(asked, ["CVE-2024-0011", "CVE-2024-0012", "CVE-2024-0013"]);
    }

    #[test]
    fn a_failing_kev_refresh_is_attempted_once_per_provider() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::open(dir.path().join("cache.db")).unwrap();
        cache
            .save_kev_catalog_at(
                &serde_json::json!({"vulnerabilities": [{"cveID": "CVE-2020-0001"}]}),
                jiff::Timestamp::now() - jiff::SignedDuration::from_hours(48),
            )
            .unwrap();
        let provider = CisaKevProvider::new(&cache, false);
        let mut attempts = 0;
        for _project in 0..3 {
            let index = provider
                .load_with(|_| {
                    attempts += 1;
                    Err(WardError::Kev("offline".to_string()))
                })
                .unwrap();
            assert_eq!(index.entries.len(), 1);
            assert_eq!(index.warnings.len(), 1);
        }
        assert_eq!(attempts, 1);
    }
}
