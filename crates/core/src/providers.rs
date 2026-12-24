//! Composable provider traits and default implementations for scanning pipelines.
//!
//! Implement these traits to plug in custom SBOM generators, advisory feeds,
//! threat-intelligence catalogs, or vulnerability enrichers without modifying
//! the core scan pipeline.

use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeSet, HashMap};
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use jiff::Timestamp;

use crate::cache::Cache;
use crate::error::{Result, WardError};
use crate::models::{Completeness, Component, KevEntry, SbomDocument, VulnMatch};
use crate::nvd::CvssScores;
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

    /// Look for a severity of the findings that have none, and return warnings about failed lookups.
    ///
    /// The default leaves them without one.
    fn rate_unscored(&self, _matches: &mut [VulnMatch]) -> Result<Vec<String>> {
        Ok(Vec::new())
    }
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

    /// Whether to list the GitHub Actions that workflows use (see [`crate::scope::Scope`]).
    pub fn with_github_actions(mut self, wanted: bool) -> Self {
        self.scanner = self.scanner.with_github_actions(wanted);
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
///
/// Share one provider between the projects of a scan: once OSV cannot be reached, it stops asking.
/// What it was not asked for stays unverified.
pub struct OsvAdvisoryProvider<'a> {
    cache: &'a Cache,
    connection: osv::Connection,
}

impl<'a> OsvAdvisoryProvider<'a> {
    /// Create an OSV advisory provider using `cache`.
    pub fn new(cache: &'a Cache) -> Self {
        Self {
            cache,
            connection: osv::Connection::default(),
        }
    }
}

impl AdvisoryProvider for OsvAdvisoryProvider<'_> {
    fn query_purls(&self, purls: &[String]) -> Result<AdvisoryBatchResult> {
        osv::query_batch_over(purls, self.cache, &self.connection)
    }

    fn rate_unscored(&self, matches: &mut [VulnMatch]) -> Result<Vec<String>> {
        osv::rate_unscored(matches, self.cache, &self.connection)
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
        let index = match kev::load_catalog_with(self.cache, self.force_refresh, refresh) {
            // The inventory and the advisories are still worth reporting. The status keeps the scan
            // from passing.
            Err(WardError::Kev(reason)) => kev::KevIndex::unavailable(&reason),
            index => index?,
        };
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

/// How many CVEs a warning names. A report comment, for example, has a limited size.
const NAMED_CVES: usize = 100;

/// Warning for `failed` lookups at an enrichment source, if any.
fn lookup_warning(source: &str, failed: &BTreeSet<String>, effect: &str) -> Vec<String> {
    if failed.is_empty() {
        return Vec::new();
    }
    let named: Vec<&str> = failed.iter().take(NAMED_CVES).map(String::as_str).collect();
    let more = match failed.len() - named.len() {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    vec![format!(
        "{source} lookup failed for {} CVE(s); {effect}. Not looked up: {}{more}.",
        failed.len(),
        named.join(", ")
    )]
}

/// What is known about the CVEs asked for.
struct Resolved<T> {
    found: HashMap<String, T>,
    /// CVEs that could not be looked up. `found` may have older data for them.
    failed: BTreeSet<String>,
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
    /// Return what is known about `cves` and which of them could not be looked up. `fetch` gets
    /// the CVEs not asked before, and returns one answer for each in the same order.
    fn resolve(
        &self,
        mut cves: Vec<String>,
        fetch: impl FnOnce(&[String]) -> Vec<Answer<T>>,
    ) -> Resolved<T> {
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
            .cloned()
            .collect();
        let found = cves
            .into_iter()
            .filter_map(|cve| {
                let value = known.get(&cve)?.value.clone()?;
                Some((cve, value))
            })
            .collect();
        Resolved { found, failed }
    }
}

/// Whether enrichment should look for CVSS scores: an advisory has none, or an earlier source did
/// not score every CVE. The OSV record of a CVE does not replace a source the user asked for, which may
/// have a higher score.
fn needs_cvss(m: &VulnMatch) -> bool {
    m.cvss_v3.is_none() || m.score_incomplete || m.score_missing || m.severity_source.is_some()
}

/// Add `scores`, one for each CVE the match covers, and raise the severity when they call for a
/// higher one. Where sources disagree the highest score stays. A CVE without a v3 or v4 score leaves
/// the match marked as incomplete, unless it is the only one and the advisory states a severity.
fn apply_scores(m: &mut VulnMatch, scores: &[CvssScores]) {
    let fill = needs_cvss(m);
    let derive = m.severity.is_none() || m.score_incomplete;
    let scored_before = m.severity_source.is_some() && !m.score_incomplete;
    let before = (m.cvss_v3, m.cvss_v4);
    // Older scores count as long as an advisory or a CVE has no v3 score, also next to a v4 score.
    // The score of another OSV record does not replace that of a source the user asked for.
    let takes_v2 =
        scores.len() > 1 || m.cvss_v3.is_none() || m.score_missing || m.severity_source.is_some();
    let highest = |known: Option<f64>, of: fn(&CvssScores) -> Option<f64>| {
        scores.iter().filter_map(of).chain(known).reduce(f64::max)
    };
    m.cvss_v3 = highest(m.cvss_v3, |s| s.v3);
    m.cvss_v4 = highest(m.cvss_v4, |s| s.v4);
    if (m.cvss_v3, m.cvss_v4) != before {
        m.severity_source = None;
    }
    if takes_v2 {
        m.cvss_v2 = highest(m.cvss_v2, |s| s.v2.filter(|_| s.v3.is_none()));
    }
    m.score_missing &= !scores.iter().all(CvssScores::is_current);
    let from_score = m
        .max_cvss()
        .map(matcher::severity_from_cvss)
        .into_iter()
        .chain(
            m.cvss_v2
                .map(|s| matcher::severity_from_cvss_v2(s).to_string()),
        )
        .max_by_key(|label| matcher::severity_rank(label));
    let Some(from_score) = from_score else {
        return;
    };
    // Never understate: a severity the advisory states only stays when it is at least as high.
    let raise = m.severity.as_deref().is_none_or(|label| {
        matcher::severity_rank(&from_score) > matcher::severity_rank(&label.to_ascii_uppercase())
    });
    if raise {
        m.severity = Some(from_score);
        m.distributor_rating = None;
        m.severity_source = None;
    }
    if fill && !scored_before && (derive || raise || scores.len() > 1) {
        m.score_incomplete = m.score_lookup_failed || !scores.iter().all(CvssScores::is_current);
    }
}

/// [`apply_scores`] with what a source answered for `cves`, those of the match. A failed lookup
/// leaves the match marked, because the missing score may be higher.
fn apply_answers(m: &mut VulnMatch, answers: &Resolved<CvssScores>, cves: &[String]) {
    let failed = needs_cvss(m) && cves.iter().any(|cve| answers.failed.contains(cve));
    m.score_lookup_failed |= failed;
    let scores: Vec<CvssScores> = cves
        .iter()
        .map(|cve| answers.found.get(cve).copied().unwrap_or_default())
        .collect();
    apply_scores(m, &scores);
    // Without any score the match counts as unscored instead.
    m.score_incomplete |= failed && !m.is_unscored();
}

pub(crate) fn set_euvd_id(m: &mut VulnMatch, euvd_id: &str) {
    if !m.aliases.iter().any(|a| a.eq_ignore_ascii_case(euvd_id)) {
        m.aliases.push(euvd_id.to_string());
    }
    m.euvd_id = Some(euvd_id.to_string());
}

/// Apply an ENISA EUVD record to a [`VulnMatch`]: identifier, exploitation, missing `epss`, CVSS
/// scores, and the severity they call for.
pub fn apply_euvd_record(m: &mut VulnMatch, rec: euvd::EuvdRecord) {
    set_euvd_id(m, &rec.euvd_id);
    m.in_euvd_kev = rec.exploited;
    m.euvd_exploited_since = rec.exploited_since;
    if m.epss.is_none() {
        m.epss = rec.epss;
    }
    apply_scores(m, &[rec.scores]);
}

/// [`MatchEnricher`] that adds CVSS scores (and derived severity) from the NVD 2.0 API to matches
/// without a v3 score, backed by the local SQLite [`Cache`].
///
/// A match gets the highest score of the CVEs it covers. Each CVE is looked up once per enricher,
/// one after the other within the request limits of NVD and a time limit for all of them.
#[derive(Default)]
pub struct NvdEnricher<'a> {
    cache: Option<&'a Cache>,
    notice: Option<fn(&str)>,
    answers: Answers<CvssScores>,
    client: RefCell<nvd::NvdClient>,
}

impl<'a> NvdEnricher<'a> {
    /// Create an enricher that stores the answers in `cache`. `notice` gets the expected duration
    /// before a long lookup starts. [`Default`] has neither.
    pub fn new(cache: &'a Cache, notice: Option<fn(&str)>) -> Self {
        Self {
            cache: Some(cache),
            notice,
            ..Self::default()
        }
    }

    /// Answer `cves` from the cache, and the others with `ask`. Those that were never answered come
    /// first, then the oldest answers, so that repeated scans complete the scores even when the time
    /// limit cuts each of them short.
    fn lookup(
        &self,
        cves: &[String],
        mut ask: impl FnMut(&str) -> Option<CvssScores>,
    ) -> Vec<Answer<CvssScores>> {
        let cached: Vec<_> = cves
            .iter()
            .map(|cve| self.cache?.get_nvd(cve).ok()?)
            .collect();
        let mut pending: Vec<usize> = (0..cves.len())
            .filter(|&n| cached[n].as_ref().is_none_or(|entry| entry.stale))
            .collect();
        pending.sort_by_key(|&n| cached[n].as_ref().map(|entry| entry.fetched_at));
        if let Some(notice) = self.notice
            && let Some(text) = self.client.borrow().expectation(pending.len())
        {
            notice(&text);
        }
        let mut answers: Vec<Answer<CvssScores>> = cached
            .iter()
            .map(|entry| Answer {
                value: entry.as_ref().map(|entry| entry.value),
                failed: false,
            })
            .collect();
        for n in pending {
            match ask(&cves[n]) {
                Some(scores) => {
                    if let Some(cache) = self.cache {
                        // Without the cache only the next scan has to ask again.
                        let _ = cache.save_nvd_at(&cves[n], &scores, Timestamp::now());
                    }
                    answers[n].value = Some(scores);
                }
                None => answers[n].failed = true,
            }
        }
        answers
    }

    fn enrich_via(
        &self,
        matches: &mut [VulnMatch],
        fetch: impl FnOnce(&[String]) -> Vec<Answer<CvssScores>>,
    ) -> Vec<String> {
        let mut unscored: Vec<(&mut VulnMatch, Vec<String>)> = matches
            .iter_mut()
            .filter(|m| needs_cvss(m))
            .map(|m| {
                let cves = match_cves(m);
                (m, cves)
            })
            .collect();
        let cves = unscored.iter().flat_map(|(_, cves)| cves.clone()).collect();
        let answers = self.answers.resolve(cves, fetch);
        for (m, cves) in &mut unscored {
            apply_answers(m, &answers, cves);
        }
        let client = self.client.borrow();
        let effect =
            "older cached scores were used where available, and a higher score may be missing";
        let effect = match client.stopped() {
            Some(reason) => format!("{reason}; {effect}"),
            None => effect.to_string(),
        };
        lookup_warning("NVD", &answers.failed, &effect)
    }
}

impl MatchEnricher for NvdEnricher<'_> {
    fn enrich(&self, matches: &mut [VulnMatch]) {
        self.enrich_with_warnings(matches);
    }

    fn enrich_with_warnings(&self, matches: &mut [VulnMatch]) -> Vec<String> {
        self.enrich_via(matches, |cves| {
            self.lookup(cves, |cve| self.client.borrow_mut().lookup(cve))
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
        let Resolved {
            found: scores,
            failed,
        } = self.answers.resolve(cves, fetch);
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
        lookup_warning("FIRST EPSS", &failed, "their EPSS scores may be missing")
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
        let Resolved {
            found: records,
            failed,
        } = self.answers.resolve(cves, |cves| self.lookup(cves));
        let scores = Resolved {
            found: records
                .iter()
                .map(|(cve, record)| (cve.clone(), record.scores))
                .collect(),
            failed,
        };
        for m in matches {
            let cves = match_cves(m);
            let found: Vec<Option<&euvd::EuvdRecord>> =
                cves.iter().map(|cve| records.get(cve)).collect();
            // The first CVE is the one the match reports, so only its record names the match.
            if let Some(Some(reported)) = found.first() {
                set_euvd_id(m, &reported.euvd_id);
            }
            m.in_euvd_kev |= found.iter().flatten().any(|rec| rec.exploited);
            let dates = found.iter().flatten().filter_map(|r| r.exploited_since);
            m.euvd_exploited_since = dates.chain(m.euvd_exploited_since).min();
            for status in &mut m.cves {
                if let Some(rec) = records.get(&status.cve_id) {
                    status.euvd_id = Some(rec.euvd_id.clone());
                    status.in_euvd_kev = rec.exploited;
                    status.euvd_exploited_since = rec.exploited_since;
                }
            }
            if m.epss.is_none() {
                m.epss = found
                    .iter()
                    .flatten()
                    .filter_map(|r| r.epss)
                    .reduce(f64::max);
            }
            apply_answers(m, &scores, &cves);
        }
        lookup_warning(
            "ENISA EUVD",
            &scores.failed,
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

    fn v3(score: f64) -> CvssScores {
        CvssScores {
            v3: Some(score),
            ..CvssScores::default()
        }
    }

    fn record(id: &str, scores: CvssScores) -> euvd::EuvdRecord {
        euvd::EuvdRecord {
            euvd_id: id.to_string(),
            exploited: false,
            exploited_since: None,
            epss: None,
            scores,
        }
    }

    fn temp_cache() -> (tempfile::TempDir, Cache) {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::open(dir.path().join("cache.db")).unwrap();
        (dir, cache)
    }

    #[test]
    fn a_lower_score_of_euvd_never_replaces_the_one_of_nvd() {
        // CVE-2026-34480 has 6.9 by CVSS 4.0, which is all that EUVD states, and 7.5 by v3.1.
        let v4 = CvssScores {
            v4: Some(6.9),
            ..CvssScores::default()
        };
        // For CVE-2024-23334 EUVD has the 5.9 of the vendor and NVD 7.5.
        for (euvd_scores, nvd_scores, expected_v4) in [
            (
                v4,
                CvssScores {
                    v3: Some(7.5),
                    ..v4
                },
                Some(6.9),
            ),
            (v3(5.9), v3(7.5), None),
        ] {
            let (_dir, cache) = temp_cache();
            let cve = "CVE-2024-0011";
            let now = Timestamp::now();
            cache
                .save_euvd(cve, Some(&record("EUVD-1", euvd_scores)))
                .unwrap();
            cache.save_nvd_at(cve, &nvd_scores, now).unwrap();
            let opts = crate::ScanOptions {
                target: String::new(),
                enrich: vec![
                    crate::models::EnrichProvider::Euvd,
                    crate::models::EnrichProvider::Nvd,
                ],
                sbom_author: None,
                sbom_supplier: None,
                hash_download: false,
                license_lookup: false,
                sbom_only: false,
                scope: crate::scope::Scope::default(),
                notice: None,
            };
            let mut matches = [advisory(&[cve])];
            for enricher in opts.enrichers(&cache) {
                assert!(enricher.enrich_with_warnings(&mut matches).is_empty());
            }
            let [m] = &matches;
            assert_eq!((m.cvss_v3, m.cvss_v4), (Some(7.5), expected_v4));
            assert_eq!(m.severity.as_deref(), Some("HIGH"));
            assert!(!m.score_incomplete);
        }
    }

    #[test]
    fn a_v4_or_v2_score_is_kept_apart_from_v3() {
        let mut only_v4 = advisory(&["CVE-2026-59881"]);
        let scores = CvssScores {
            v4: Some(6.9),
            ..CvssScores::default()
        };
        apply_scores(&mut only_v4, &[scores]);
        assert_eq!((only_v4.cvss_v3, only_v4.cvss_v4), (None, Some(6.9)));
        assert_eq!(only_v4.severity.as_deref(), Some("MEDIUM"));
        assert!(!only_v4.score_incomplete);

        // The v2 scale has no critical level, so the match must not look finally rated.
        let mut only_v2 = advisory(&["CVE-2014-0474"]);
        let scores = CvssScores {
            v2: Some(10.0),
            ..CvssScores::default()
        };
        apply_scores(&mut only_v2, &[scores]);
        assert_eq!((only_v2.cvss_v3, only_v2.cvss_v2), (None, Some(10.0)));
        assert_eq!(only_v2.severity.as_deref(), Some("HIGH"));
        assert!(only_v2.score_incomplete && !only_v2.is_unscored());
        apply_scores(&mut only_v2, &[v3(9.8)]);
        assert_eq!(only_v2.severity.as_deref(), Some("CRITICAL"));
        assert!(!only_v2.score_incomplete);
    }

    #[test]
    fn a_v2_score_counts_next_to_a_v4_score_of_the_advisory() {
        // CVE-2015-1814 in jenkins-core 1.595.
        let mut m = advisory(&["CVE-2015-1814"]);
        m.severity = Some("MEDIUM".to_string());
        m.cvss_v4 = Some(6.9);
        let only_v2 = CvssScores {
            v2: Some(7.5),
            ..CvssScores::default()
        };
        apply_scores(&mut m, &[only_v2]);
        assert_eq!(m.severity.as_deref(), Some("HIGH"));
        assert_eq!((m.cvss_v2, m.cvss_v4), (Some(7.5), Some(6.9)));
        assert!(m.score_incomplete);

        // The same when the v4 score is from NVD too, or the v3 score from another OSV record.
        let mut m = advisory(&["CVE-2015-1814"]);
        apply_scores(
            &mut m,
            &[CvssScores {
                v4: Some(6.9),
                ..only_v2
            }],
        );
        assert_eq!(m.severity.as_deref(), Some("HIGH"));
        let mut m = advisory(&["CVE-2015-1814"]);
        m.severity = Some("MEDIUM".to_string());
        m.cvss_v3 = Some(5.3);
        m.severity_source = Some("OSV record of CVE-2015-1814".to_string());
        apply_scores(&mut m, &[only_v2]);
        assert_eq!(
            (m.severity.as_deref(), m.cvss_v2),
            (Some("HIGH"), Some(7.5))
        );
    }

    #[test]
    fn merging_does_not_hide_the_higher_score_of_another_source() {
        // CVE-2023-45288 in golang.org/x/net: GHSA states 5.3, Go nothing, and NVD and EUVD 7.5.
        let records = || {
            vec![
                serde_json::json!({"id": "GHSA-4v7x-pqxf-cx7m", "aliases": ["CVE-2023-45288"],
                    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"}]}),
                serde_json::json!({"id": "GO-2024-2687", "aliases": ["CVE-2023-45288"]}),
            ]
        };
        let rows = || matcher::findings("pkg:golang/golang.org/x/net@v0.17.0", records());
        assert_eq!((rows().len(), rows()[0].cvss_v3), (1, Some(5.3)));
        let only_v2 = CvssScores {
            v2: Some(7.5),
            ..CvssScores::default()
        };
        for (scores, v3, v2) in [
            (self::v3(7.5), Some(7.5), None),
            (only_v2, Some(5.3), Some(7.5)),
        ] {
            let mut rows = rows();
            NvdEnricher::default().enrich_via(&mut rows, |cves| {
                assert_eq!(cves, ["CVE-2023-45288"]);
                vec![answer(Some(scores))]
            });
            assert_eq!(rows[0].severity.as_deref(), Some("HIGH"));
            assert_eq!((rows[0].cvss_v3, rows[0].cvss_v2), (v3, v2));
        }
        let mut failed = rows();
        NvdEnricher::default().enrich_via(&mut failed, |_| {
            vec![Answer {
                value: None,
                failed: true,
            }]
        });
        assert!(failed[0].score_incomplete);
        // Both advisories have a score, so NVD is not asked.
        let mut rated = records();
        rated[1]["severity"] = rated[0]["severity"].clone();
        let mut rated = matcher::findings("pkg:golang/golang.org/x/net@v0.17.0", rated);
        NvdEnricher::default().enrich_via(&mut rated, |cves| {
            assert!(cves.is_empty(), "{cves:?}");
            Vec::new()
        });
    }

    #[test]
    fn nvd_answers_are_cached_and_missing_ones_are_named() {
        let (_dir, cache) = temp_cache();
        let cves = ["CVE-2024-0011", "CVE-2024-0012", "CVE-2024-0013"].map(String::from);
        let days_ago = |days: i64| Timestamp::now() - jiff::SignedDuration::from_hours(24 * days);
        cache.save_nvd_at(&cves[0], &v3(5.0), days_ago(2)).unwrap();
        cache.save_nvd_at(&cves[1], &v3(6.0), days_ago(3)).unwrap();
        let enricher = NvdEnricher::new(&cache, None);
        // The unknown one first, then the oldest; the time is up after two.
        let mut asked = Vec::new();
        let answers = enricher.lookup(&cves, |cve| {
            asked.push(cve.to_string());
            (asked.len() < 3).then(|| v3(8.0))
        });
        assert_eq!(asked, [&cves[2][..], &cves[1], &cves[0]]);
        let summary = |answers: &[Answer<CvssScores>]| -> Vec<_> {
            answers
                .iter()
                .map(|a| (a.value.and_then(|s| s.v3), a.failed))
                .collect()
        };
        let expected = [(Some(5.0), true), (Some(8.0), false), (Some(8.0), false)];
        assert_eq!(summary(&answers), expected);
        // The next scan asks only for the rest. No score is an answer too.
        let answers = enricher.lookup(&cves, |cve| {
            assert_eq!(cve, cves[0]);
            Some(CvssScores::default())
        });
        assert_eq!(summary(&answers)[0], (None, false));
        enricher.lookup(&cves, |cve| panic!("{cve} is cached"));

        let mut matches = [advisory(&["CVE-2024-0011"]), advisory(&["CVE-2024-0014"])];
        matches[0].severity = Some("LOW".to_string());
        let warnings = enricher.enrich_via(&mut matches, |cves| {
            let failed = Answer {
                value: None,
                failed: true,
            };
            vec![failed; cves.len()]
        });
        assert!(
            warnings[0].ends_with("Not looked up: CVE-2024-0011, CVE-2024-0014."),
            "{warnings:?}"
        );
        assert!(matches[0].score_incomplete && !matches[1].score_incomplete);
        assert!(matches[1].is_unscored());
        // The score of another source does not make up for the failed lookup.
        apply_scores(&mut matches[1], &[v3(3.0)]);
        assert!(matches[1].score_incomplete);

        let many: BTreeSet<String> = (0..150).map(|n| format!("CVE-2024-{n:04}")).collect();
        let text = lookup_warning("NVD", &many, "x").remove(0);
        assert!(text.contains("CVE-2024-0099 and 50 more."), "{text}");
    }

    #[test]
    fn the_exploitation_date_of_euvd_reaches_the_match_and_its_cves() {
        let (_dir, cache) = temp_cache();
        let since = |day: &str| format!("{day}T00:00:00Z").parse::<Timestamp>().ok();
        let exploited = |id: &str, day: &str| euvd::EuvdRecord {
            exploited: true,
            exploited_since: since(day),
            ..record(id, CvssScores::default())
        };
        for (cve, rec) in [
            ("CVE-2024-0011", record("EUVD-1", CvssScores::default())),
            ("CVE-2024-0012", exploited("EUVD-2", "2026-10-10")),
            ("CVE-2024-0013", exploited("EUVD-3", "2025-10-10")),
        ] {
            cache.save_euvd(cve, Some(&rec)).unwrap();
        }
        let cves = ["CVE-2024-0011", "CVE-2024-0012", "CVE-2024-0013"];
        let mut matches = [advisory(&cves)];
        matches[0].cves = cves
            .iter()
            .map(|cve| crate::models::CveStatus {
                cve_id: cve.to_string(),
                ..Default::default()
            })
            .collect();
        EuvdEnricher::new(&cache).enrich(&mut matches);
        let [m] = &matches;
        assert!(m.in_euvd_kev && m.is_exploited());
        assert_eq!(m.euvd_exploited_since, since("2025-10-10"));
        let dates: Vec<_> = m
            .for_each_cve(cves, 3)
            .map(|one| (one.in_euvd_kev, one.euvd_exploited_since))
            .collect();
        let expected = [
            (false, None),
            (true, since("2026-10-10")),
            (true, since("2025-10-10")),
        ];
        assert_eq!(dates, expected);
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
                    "CVE-2024-0011" => answer(Some(v3(3.1))),
                    "CVE-2024-0012" => answer(Some(v3(9.8))),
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
        apply_scores(&mut stated, &[v3(3.1), CvssScores::default()]);
        assert_eq!(stated.severity.as_deref(), Some("HIGH"));
        // The next source is asked for the missing score, which may be higher.
        assert!(stated.score_incomplete);
        apply_scores(&mut stated, &[v3(3.1), v3(9.8)]);
        assert_eq!(stated.severity.as_deref(), Some("CRITICAL"));
        assert!(!stated.score_incomplete);

        let mut single = advisory(&["CVE-2024-0011"]);
        single.severity = Some("HIGH".to_string());
        apply_scores(&mut single, &[CvssScores::default()]);
        assert!(!single.score_incomplete);
    }

    #[test]
    fn an_enriched_score_raises_a_lower_severity_of_the_advisory() {
        let mut stated = advisory(&["CVE-2024-0011"]);
        stated.severity = Some("HIGH".to_string());
        stated.cvss_v4 = Some(8.7);
        apply_scores(&mut stated, &[v3(9.8)]);
        assert_eq!(stated.severity.as_deref(), Some("CRITICAL"));
        assert!(!stated.score_incomplete);

        let mut partly = advisory(&["CVE-2024-0011", "CVE-2024-0012"]);
        partly.severity = Some("LOW".to_string());
        apply_scores(&mut partly, &[v3(7.5), CvssScores::default()]);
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
            exploited_since: None,
            epss: Some(epss),
            scores: score,
        };
        let save = |cve: &str, rec| cache.save_euvd(cve, Some(&rec)).unwrap();
        save("CVE-2024-0011", record("EUVD-1", v3(3.1), 0.1));
        save("CVE-2024-0012", record("EUVD-2", v3(9.8), 0.7));
        save(
            "CVE-2024-0013",
            record("EUVD-3", CvssScores::default(), 0.2),
        );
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
            vec![answer(Some(v3(3.1))), answer(Some(v3(7.5)))]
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

    #[test]
    fn an_asked_source_still_counts_for_a_severity_from_another_osv_record() {
        let row = || -> VulnMatch {
            serde_json::from_value(serde_json::json!({
                "purl": "pkg:golang/stdlib@1.21.0", "cve_id": "CVE-2024-1", "severity": "MEDIUM",
                "cvss_v3": 5.0, "severity_source": "OSV record of CVE-2024-1",
            }))
            .expect("row")
        };
        let after = |score: Option<f64>| {
            let mut m = row();
            assert!(needs_cvss(&m));
            let v3 = score;
            apply_scores(
                &mut m,
                &[CvssScores {
                    v3,
                    ..Default::default()
                }],
            );
            assert!(!m.score_incomplete);
            (m.severity.unwrap(), m.cvss_v3, m.severity_source.is_some())
        };
        assert_eq!(after(Some(9.8)), ("CRITICAL".into(), Some(9.8), false));
        assert_eq!(after(Some(6.0)), ("MEDIUM".into(), Some(6.0), false));
        assert_eq!(after(Some(3.0)), ("MEDIUM".into(), Some(5.0), true));
        assert_eq!(after(None), ("MEDIUM".into(), Some(5.0), true));
    }
}
