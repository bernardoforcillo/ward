//! Canonical scan, SBOM, and KEV data models.

use std::collections::{BTreeMap, HashMap, HashSet};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::sbom::image::ImageIdentity;
use crate::sbom::occurrences::Occurrences;
use crate::sbom::purl::LOOKED_UP_IN_PART;

/// Supported CLI output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    /// Human-readable terminal table.
    Table,
    /// Normalized scan result JSON.
    Json,
    /// CycloneDX JSON SBOM.
    Cyclonedx,
    /// SPDX 2.3 JSON SBOM.
    Spdx,
    /// SPDX 3.0.1 JSON-LD SBOM.
    Spdx3,
    /// CycloneDX 1.6 VEX document (vulnerabilities only, linked to the SBOM).
    Vex,
    /// OpenVEX v0.2.0 document.
    Openvex,
    /// CSAF 2.0 `csaf_vex` advisory document.
    CsafVex,
    /// SARIF 2.1.0 JSON for GitHub Code Scanning and GitLab Security.
    Sarif,
    /// Markdown report suitable for PR/MR comments.
    Markdown,
}

impl OutputFormat {
    /// Every format, in documentation order.
    pub const ALL: [OutputFormat; 10] = [
        Self::Table,
        Self::Json,
        Self::Cyclonedx,
        Self::Spdx,
        Self::Spdx3,
        Self::Vex,
        Self::Openvex,
        Self::CsafVex,
        Self::Sarif,
        Self::Markdown,
    ];

    /// File-name suffixes used to infer a format from `--output`. Order matters: the first
    /// matching suffix wins, so specific suffixes (`.vex.json`) precede the generic `.json`.
    pub const SUFFIXES: &'static [(&'static str, OutputFormat)] = &[
        (".sarif.json", Self::Sarif),
        (".sarif", Self::Sarif),
        (".md", Self::Markdown),
        (".markdown", Self::Markdown),
        (".csaf.json", Self::CsafVex),
        (".openvex.json", Self::Openvex),
        (".vex.json", Self::Vex),
        (".cdx.json", Self::Cyclonedx),
        (".spdx3.json", Self::Spdx3),
        (".spdx.json", Self::Spdx),
        (".json", Self::Json),
    ];

    /// Formats that can be written to a file (everything except the terminal table).
    pub fn file_formats() -> impl Iterator<Item = OutputFormat> {
        Self::ALL.into_iter().filter(|f| *f != Self::Table)
    }

    /// `json,cyclonedx,…` list of file formats, for error messages.
    pub fn file_format_list() -> String {
        Self::file_formats()
            .map(|f| f.as_str())
            .collect::<Vec<_>>()
            .join(",")
    }

    /// Lowercase string identifier for this format.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Table => "table",
            Self::Json => "json",
            Self::Cyclonedx => "cyclonedx",
            Self::Spdx => "spdx",
            Self::Spdx3 => "spdx3",
            Self::Vex => "vex",
            Self::Openvex => "openvex",
            Self::CsafVex => "csaf-vex",
            Self::Sarif => "sarif",
            Self::Markdown => "markdown",
        }
    }
}

/// Failure threshold for `--fail-on`. Known malicious packages fail all of them except `none`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FailOn {
    /// Never fail based on vulnerability findings.
    None,
    /// Fail when any match is listed in CISA KEV.
    Kev,
    /// Fail when any match is in CISA KEV and its federal remediation due date has passed.
    #[serde(rename = "kev-overdue")]
    KevOverdue,
    /// Fail when any match has CRITICAL severity.
    Critical,
    /// Fail when any match has HIGH or CRITICAL severity.
    High,
}

impl FailOn {
    /// Lowercase string identifier for this threshold.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Kev => "kev",
            Self::KevOverdue => "kev-overdue",
            Self::Critical => "critical",
            Self::High => "high",
        }
    }
}

/// Optional vulnerability enrichment provider (a scan may enable any subset).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnrichProvider {
    /// Enrich missing CVSS scores via NVD 2.0 API.
    Nvd,
    /// Enrich CVE matches with FIRST.org EPSS exploit probability scores.
    Epss,
    /// Enrich CVE matches with ENISA EUVD identifiers and exploitation flags.
    Euvd,
}

/// Organizational or individual entity (SBOM creator or component supplier, BSI TR-03183-2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomEntity {
    /// Entity or organization name.
    pub name: String,
    /// Optional contact email address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Optional contact or homepage URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// Tool entry recorded in SBOM metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomTool {
    /// Tool name.
    pub name: String,
    /// Optional tool version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// Metadata associated with an SBOM document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomMetadata {
    /// Generation timestamp in UTC.
    #[serde(default)]
    pub timestamp: Option<Timestamp>,
    /// Top-level component name.
    #[serde(default)]
    pub name: Option<String>,
    /// Top-level component version.
    #[serde(default)]
    pub version: Option<String>,
    /// Top-level component type (defaults to `"application"`).
    #[serde(default = "default_component_type")]
    pub component_type: String,
    /// Creator/author of the SBOM document (BSI TR-03183-2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<SbomEntity>,
    /// Supplier/manufacturer of the described product (BSI TR-03183-2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supplier: Option<SbomEntity>,
    /// Tools used to generate the SBOM.
    #[serde(default)]
    pub tools: Vec<SbomTool>,
    /// CycloneDX lifecycle phase the SBOM was generated in (CISA 2026 "generation context"),
    /// e.g. `pre-build`, `build`, `post-build`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<String>,
    /// What identifies the image, when the SBOM is that of a container image Ward read itself. Name
    /// and version above stay what the document calls the product.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<ImageIdentity>,
}

fn default_component_type() -> String {
    "application".to_string()
}

impl Default for SbomMetadata {
    fn default() -> Self {
        Self {
            timestamp: None,
            name: None,
            version: None,
            component_type: default_component_type(),
            author: None,
            supplier: None,
            tools: Vec::new(),
            lifecycle: None,
            image: None,
        }
    }
}

/// Property with the state a lockfile gives a package: `deprecated` (npm, pnpm) or `abandoned`
/// (Composer).
pub const LIFECYCLE_STATUS_PROP: &str = "ward:lifecycle:status";
/// Property with the message or the suggested replacement that the lockfile gives with it.
pub const LIFECYCLE_NOTE_PROP: &str = "ward:lifecycle:note";

/// Property with the [`DependencyScope`] that the lockfiles state for a package.
pub const DEPENDENCY_SCOPE_PROP: &str = "ward:dependency:scope";

/// What a package is used for, as the lockfile or manifest that lists it states. Many formats do not
/// say it, and then it is unknown: a package without a scope must not be taken for either.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DependencyScope {
    /// Only needed for tests.
    Test,
    /// Only needed to develop or build the product.
    Development,
    /// Needed by the product itself, whatever else uses it.
    Runtime,
}

impl DependencyScope {
    /// The value of [`DEPENDENCY_SCOPE_PROP`].
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Test => "test",
            Self::Development => "development",
            Self::Runtime => "runtime",
        }
    }

    pub(crate) fn parse(value: &str) -> Option<Self> {
        [Self::Test, Self::Development, Self::Runtime]
            .into_iter()
            .find(|scope| scope.as_str() == value)
    }

    /// The scope of a package that two places use. A use at runtime wins, and an unknown one may be
    /// at runtime.
    pub(crate) fn merge(a: Option<Self>, b: Option<Self>) -> Option<Self> {
        match (a, b) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(Self::Runtime), None) | (None, Some(Self::Runtime)) => Some(Self::Runtime),
            _ => None,
        }
    }
}

/// Property with the PURL of the distribution package whose file list names the file that a language
/// package was found by, or several PURLs with spaces between them, for as many copies.
pub const DISTRIBUTION_PACKAGE_PROP: &str = "ward:distribution:package";
/// Property with the vulnerabilities that were found for the version of a language package, but are
/// left to the advisories of the distribution package that installed it.
pub const DISTRIBUTION_ANSWERED_PROP: &str = "ward:distribution:answered";

/// Normalized software component from an SBOM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Component {
    /// Component type (e.g., `"library"`, `"application"`).
    #[serde(rename = "type", default = "default_library_type")]
    pub component_type: String,
    /// Stable CycloneDX `bom-ref` identifier (defaults to PURL when serialized).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bom_ref: Option<String>,
    /// Component name.
    pub name: String,
    /// Optional component version.
    #[serde(default)]
    pub version: Option<String>,
    /// Normalized Package URL (PURL), if available.
    #[serde(default)]
    pub purl: Option<String>,
    /// Component supplier/author metadata (BSI TR-03183-2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supplier: Option<SbomEntity>,
    /// Declared licenses.
    #[serde(default)]
    pub licenses: Vec<String>,
    /// Cryptographic hashes keyed by algorithm name (e.g. `SHA-256`, `SHA-512`, `SHA-1`).
    #[serde(default)]
    pub hashes: BTreeMap<String, String>,
    /// Direct dependency references (PURLs or `bom-ref`s) of this component.
    #[serde(default)]
    pub dependencies: Vec<String>,
    /// Component properties (including `bsi:component:*` properties for BSI TR-03183-2).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, String>,
    /// Reason this component was skipped from vulnerability lookup, if any.
    #[serde(default)]
    pub skipped_reason: Option<String>,
}

impl Component {
    /// `deprecated` or `abandoned`, and why, when the lockfile or SBOM the component was read from
    /// says so. Without it, nothing is known: most formats do not record it.
    pub fn lifecycle(&self) -> Option<(&str, Option<&str>)> {
        let status = self.properties.get(LIFECYCLE_STATUS_PROP)?.as_str();
        let note = self.properties.get(LIFECYCLE_NOTE_PROP);
        matches!(status, "deprecated" | "abandoned").then_some((status, note.map(String::as_str)))
    }

    /// What the lockfiles say the package is used for. `None` when they do not say it.
    pub fn dependency_scope(&self) -> Option<DependencyScope> {
        DependencyScope::parse(self.properties.get(DEPENDENCY_SCOPE_PROP)?)
    }

    pub(crate) fn set_dependency_scope(&mut self, scope: Option<DependencyScope>) {
        match scope {
            Some(scope) => self.properties.insert(
                DEPENDENCY_SCOPE_PROP.to_string(),
                scope.as_str().to_string(),
            ),
            None => self.properties.remove(DEPENDENCY_SCOPE_PROP),
        };
    }

    /// Take over the use of the same package in another place, see [`DependencyScope::merge`].
    pub(crate) fn merge_dependency_scope(&mut self, other: Option<DependencyScope>) {
        self.set_dependency_scope(DependencyScope::merge(self.dependency_scope(), other));
    }

    /// Whether the component was looked up, but its advisories may be incomplete.
    pub(crate) fn is_looked_up_in_part(&self) -> bool {
        let reason = self.skipped_reason.as_deref();
        reason.is_some_and(|reason| reason.starts_with(LOOKED_UP_IN_PART))
    }
}

fn default_library_type() -> String {
    "library".to_string()
}

/// What an applied VEX statement says besides its status.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Triage {
    /// Justification code as given: an OpenVEX or CycloneDX value, or other text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub justification: Option<String>,
    /// Why or how the product is affected or not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impact_statement: Option<String>,
    /// What users of the product should do.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_statement: Option<String>,
    /// Other notes on the status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// When the statement was made, if it says so in a readable way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<Timestamp>,
}

/// Exploitation status of one CVE of an advisory that covers several.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CveStatus {
    /// Uppercase CVE identifier.
    pub cve_id: String,
    /// ENISA EUVD identifier, when enrichment found one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub euvd_id: Option<String>,
    /// Whether ENISA EUVD marks this CVE as actively exploited.
    #[serde(default)]
    pub in_euvd_kev: bool,
    /// Since when, as EUVD states it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub euvd_exploited_since: Option<Timestamp>,
    /// Whether this CVE appears in the CISA KEV catalog.
    #[serde(default)]
    pub in_kev: bool,
    /// CISA KEV federal remediation due date, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kev_due_date: Option<Timestamp>,
    /// Date added to CISA KEV, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kev_added_at: Option<Timestamp>,
    /// CISA KEV known ransomware campaign use indicator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kev_ransomware: Option<String>,
    /// VEX status of this CVE, from an applied VEX statement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vex_status: Option<String>,
    /// Details of that VEX statement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triage: Option<Triage>,
}

/// Severity rating that a distributor states for its advisory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistributorRating {
    /// Distribution whose advisory it is, e.g. `AlmaLinux`.
    pub distributor: String,
    /// The word it uses, e.g. `Important`.
    pub rating: String,
}

/// Another advisory about the problem of a finding, which has no row of its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergedAdvisory {
    /// OSV advisory identifier.
    pub id: String,
    /// Severity this advisory states.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// Fixed releases this advisory states.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixed_versions: Vec<String>,
    /// Its summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Whether it is about several CVEs, of which that of the finding is only one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub covers_others: bool,
}

/// A matched vulnerability for a component, enriched with CISA KEV status.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VulnMatch {
    /// Fixed releases that the OSV records of the finding state for this package and version, and for
    /// this release of a distribution. Several when they differ or the branch is not certain.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixed_versions: Vec<String>,
    /// Component Package URL.
    pub purl: String,
    /// Component name.
    #[serde(default)]
    pub component_name: Option<String>,
    /// Component version.
    #[serde(default)]
    pub component_version: Option<String>,
    /// What the lockfiles say the package is used for, [`Component::dependency_scope`]. `None` when
    /// they do not say it, or for reports of older versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependency_scope: Option<DependencyScope>,
    /// OSV advisory identifier.
    #[serde(default)]
    pub osv_id: Option<String>,
    /// The other advisories for this package about the same problem. One that covers several CVEs is
    /// in the row of each.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub merged_advisories: Vec<MergedAdvisory>,
    /// Primary CVE identifier, if present.
    #[serde(default)]
    pub cve_id: Option<String>,
    /// Normalized severity label (e.g., `"CRITICAL"`, `"HIGH"`).
    #[serde(default)]
    pub severity: Option<String>,
    /// Set when [`Self::severity`] is only the word the distributor uses for the advisory, because the
    /// advisory has no score.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distributor_rating: Option<DistributorRating>,
    /// Where [`Self::severity`] and the scores come from when an advisory of the finding states none
    /// and the others none that is as high, e.g. `OSV record of CVE-2024-24790`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity_source: Option<String>,
    /// CVSS v3 base score, if available.
    #[serde(default)]
    pub cvss_v3: Option<f64>,
    /// CVSS v4.0 base score, if the advisory carries a `CVSS:4.0/…` vector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss_v4: Option<f64>,
    /// CVSS v2.0 base score of a CVE for which enrichment found no newer one. Its scale has no
    /// critical level.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss_v2: Option<f64>,
    /// Whether some of the CVEs this match covers have no known v3 or v4 score, or the lookup of one
    /// failed, so the real severity may be higher than the one shown.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub score_incomplete: bool,
    /// Whether a score lookup failed, so that the scores of other sources do not make the match
    /// complete. Only needed while enriching.
    #[serde(skip)]
    pub score_lookup_failed: bool,
    /// Whether one of the advisories merged into this match has no v3 score, although the match has
    /// that of another. Only needed while enriching, which then still looks for a higher one.
    #[serde(skip)]
    pub score_missing: bool,
    /// Optional EPSS exploit probability (`0.0..=1.0`).
    #[serde(default)]
    pub epss: Option<f64>,
    /// Optional EPSS percentile (`0.0..=1.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss_percentile: Option<f64>,
    /// Optional ENISA EUVD identifier (e.g. `EUVD-2025-11154`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub euvd_id: Option<String>,
    /// Whether ENISA EUVD marks this vulnerability as actively exploited.
    #[serde(default)]
    pub in_euvd_kev: bool,
    /// Since when, as EUVD states it: the earliest date of the CVEs this match covers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub euvd_exploited_since: Option<Timestamp>,
    /// Whether this CVE appears in the CISA KEV catalog.
    #[serde(default)]
    pub in_kev: bool,
    /// CISA KEV federal remediation due date, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kev_due_date: Option<Timestamp>,
    /// Date added to CISA KEV, if applicable.
    #[serde(default)]
    pub kev_added_at: Option<Timestamp>,
    /// CISA KEV known ransomware campaign use indicator.
    #[serde(default)]
    pub kev_ransomware: Option<String>,
    /// Advisory aliases (e.g., CVE IDs, GHSA IDs).
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Upstream vulnerabilities covered by a distribution advisory (OSV `upstream`). One
    /// advisory may cover several CVEs, so these are not aliases of each other.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstream: Vec<String>,
    /// Status of each CVE when the advisory covers several, without those a VEX file rules out.
    /// Empty for a single CVE, whose status is that of the match.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cves: Vec<CveStatus>,
    /// Number of CVEs the advisory covers when this entry stands for only one of them. Severity and
    /// scores are those of the whole advisory then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory_cves: Option<usize>,
    /// Whether the package itself is reported as malicious (OSV `MAL-*` advisories).
    /// Read it with [`VulnMatch::is_malicious`], which also covers older reports.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub malicious: bool,
    /// Triage status (defaults to `"open"`).
    #[serde(default = "default_status")]
    pub status: String,
    /// Status an applied VEX statement gives, such as `affected` or `not_affected`. When an
    /// advisory covers several CVEs with different statuses, only [`Self::cves`] has them.
    #[serde(default)]
    pub vex_status: Option<String>,
    /// Details of the VEX statement behind [`Self::vex_status`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triage: Option<Triage>,
    /// Short advisory summary.
    #[serde(default)]
    pub summary: Option<String>,
}

impl VulnMatch {
    /// Whether the lockfiles state that the package is only used for development, builds or tests,
    /// and it is not known to be malicious: such a package does its harm where it is installed.
    pub fn is_development_only(&self) -> bool {
        let scope = self.dependency_scope;
        scope.is_some_and(|scope| scope != DependencyScope::Runtime) && !self.is_malicious()
    }

    /// Whether this finding alone triggers `threshold` at the time `now`.
    pub fn meets(&self, threshold: FailOn, now: Timestamp) -> bool {
        match threshold {
            FailOn::None => false,
            _ if self.is_malicious() => true,
            FailOn::Kev => self.is_exploited(),
            FailOn::KevOverdue => self.is_kev_overdue(now),
            FailOn::Critical => self.severity_rank() >= 4,
            FailOn::High => self.severity_rank() >= 3,
        }
    }

    /// Take the reported CVE and the CISA KEV fields from the most urgent of [`Self::cves`]: the
    /// exploited one with the earliest due date, else the first.
    pub(crate) fn report_most_urgent_cve(&mut self) {
        let kev = self
            .cves
            .iter()
            .filter(|c| c.in_kev)
            .min_by_key(|c| (c.kev_due_date.is_none(), c.kev_due_date));
        let Some(reported) = kev.or(self.cves.first()).cloned() else {
            return;
        };
        self.cve_id = Some(reported.cve_id);
        self.in_kev = reported.in_kev;
        self.kev_due_date = reported.kev_due_date;
        self.kev_added_at = reported.kev_added_at;
        self.kev_ransomware = reported.kev_ransomware;
    }

    /// This finding once for each of `ids`, CVEs of an advisory that covers `covered` of them.
    /// Severity and scores stay those of the whole advisory. The entries do not name its other CVEs,
    /// of which there may be hundreds; [`Self::advisory_cves`] says how many the advisory has.
    pub(crate) fn for_each_cve<'a>(
        &'a self,
        ids: impl IntoIterator<Item = &'a str>,
        covered: usize,
    ) -> impl Iterator<Item = Self> {
        let statuses: HashMap<String, &CveStatus> = self
            .cves
            .iter()
            .map(|c| (c.cve_id.to_ascii_uppercase(), c))
            .collect();
        // A flag of an enricher that does not say which CVE it is about stays.
        let euvd_explained = self.cves.iter().any(|c| c.in_euvd_kev);
        let mut common = self.clone();
        // Aliases of the advisory name the other CVEs too, which are other vulnerabilities.
        common.aliases.clear();
        common.upstream.clear();
        common.cves.clear();
        common.euvd_id = None;
        common.advisory_cves = Some(covered);
        ids.into_iter().map(move |cve| {
            let mut one = common.clone();
            one.cve_id = Some(cve.to_string());
            let reported = self.cve_id.as_deref();
            if reported.is_some_and(|id| id.eq_ignore_ascii_case(cve)) {
                one.euvd_id.clone_from(&self.euvd_id);
            }
            if let Some(status) = statuses.get(&cve.to_ascii_uppercase()) {
                one.in_kev = status.in_kev;
                one.kev_due_date = status.kev_due_date;
                one.kev_added_at = status.kev_added_at;
                one.kev_ransomware.clone_from(&status.kev_ransomware);
                if euvd_explained {
                    one.in_euvd_kev = status.in_euvd_kev;
                    one.euvd_exploited_since = status.euvd_exploited_since;
                }
                if status.vex_status.is_some() {
                    one.vex_status.clone_from(&status.vex_status);
                    one.triage.clone_from(&status.triage);
                }
                if status.euvd_id.is_some() {
                    one.euvd_id.clone_from(&status.euvd_id);
                }
            }
            one.aliases.extend(one.euvd_id.clone());
            one
        })
    }

    /// Return `true` when this vulnerability is flagged as actively exploited
    /// in either CISA KEV or ENISA EUVD.
    pub fn is_exploited(&self) -> bool {
        self.in_kev || self.in_euvd_kev
    }

    /// Whether the CISA due date has passed at `now`. It is a day (in UTC), and still allows for a
    /// remediation on that day.
    pub fn is_kev_overdue(&self, now: Timestamp) -> bool {
        let day = |time: Timestamp| time.to_zoned_datetime(jiff::tz::TimeZone::UTC).date();
        self.in_kev && self.kev_due_date.is_some_and(|due| day(due) < day(now))
    }

    /// Return `true` when the package is known malware (a `MAL-*` advisory) rather than
    /// software with a vulnerability.
    pub fn is_malicious(&self) -> bool {
        self.malicious
            || self
                .osv_id
                .iter()
                .chain(&self.aliases)
                .any(|id| is_malware_id(id))
    }

    /// Return `true` when neither a severity nor a CVSS score is known, so severity
    /// thresholds cannot judge this match.
    pub fn is_unscored(&self) -> bool {
        self.severity_rank() == 0
            && self.max_cvss().is_none()
            && !self
                .severity
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("NONE"))
    }

    /// IDs of the advisories behind this finding, the shown one first.
    pub fn advisory_ids(&self) -> impl Iterator<Item = &str> {
        let merged = self.merged_advisories.iter().map(|other| other.id.as_str());
        self.osv_id.as_deref().into_iter().chain(merged)
    }

    /// Severity from 4 (critical) to 1 (low), or 0 when unknown or none.
    pub fn severity_rank(&self) -> u8 {
        match self
            .severity
            .as_deref()
            .map(str::to_ascii_uppercase)
            .as_deref()
        {
            Some("CRITICAL") => 4,
            Some("HIGH") => 3,
            Some("MEDIUM" | "MODERATE") => 2,
            Some("LOW") => 1,
            _ => match self.max_cvss() {
                Some(s) if s >= 9.0 => 4,
                Some(s) if s >= 7.0 => 3,
                Some(s) if s >= 4.0 => 2,
                Some(s) if s > 0.0 => 1,
                _ => 0,
            },
        }
    }

    /// Highest known CVSS base score across v3 and v4.0, if any.
    pub fn max_cvss(&self) -> Option<f64> {
        match (self.cvss_v3, self.cvss_v4) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        }
    }
}

/// Whether an advisory ID belongs to the OpenSSF malicious-packages database.
fn is_malware_id(id: &str) -> bool {
    id.get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("MAL-"))
}

fn default_status() -> String {
    "open".to_string()
}

/// A file or directory in scope that could not be read, or whose content is damaged. Its
/// dependencies may be missing from the scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnreadInput {
    /// Path relative to the scan target, `/`-separated.
    pub path: String,
    /// Why it could not be read.
    #[serde(default)]
    pub reason: String,
}

impl UnreadInput {
    /// Record `path` with a `reason`. Paths come from the scanned tree and end up on terminals and
    /// in reports, so control characters are replaced.
    pub fn new(path: &str, reason: &str) -> Self {
        let clean = |text: &str| text.replace(char::is_control, "\u{FFFD}");
        Self {
            path: clean(path),
            reason: clean(reason),
        }
    }
}

/// How completely the direct dependencies of a component are known.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Completeness {
    /// The source does not record them, or does not say whether the list is complete.
    #[default]
    Unknown,
    /// Some are missing from the list.
    Incomplete,
    /// The source lists all of them.
    Complete,
}

impl Completeness {
    /// Combine what two sources say about the same component: one that knows nothing changes
    /// nothing, otherwise the weaker statement holds.
    pub fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unknown, known) | (known, Self::Unknown) => known,
            (a, b) => a.min(b),
        }
    }
}

/// Normalized CycloneDX SBOM document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SbomDocument {
    /// SBOM format string (defaults to `"CycloneDX"`).
    #[serde(default = "default_bom_format")]
    pub bom_format: String,
    /// CycloneDX specification version (defaults to `"1.6"`).
    #[serde(default = "default_spec_version")]
    pub spec_version: String,
    /// Unique serial number URN.
    #[serde(default = "default_serial_number")]
    pub serial_number: String,
    /// Document version counter.
    #[serde(default = "default_doc_version")]
    pub version: u32,
    /// Document metadata.
    #[serde(default)]
    pub metadata: SbomMetadata,
    /// Normalized components.
    #[serde(default)]
    pub components: Vec<Component>,
    /// Direct first-level dependency refs of the root application component.
    #[serde(default)]
    pub root_dependencies: Vec<String>,
    /// Whether [`Self::root_dependencies`] lists every direct dependency. `None` when an SBOM read
    /// from a file does not say; reports of older versions have none either.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_completeness: Option<Completeness>,
    /// Completeness of [`Component::dependencies`] by component ref. A component Ward scanned
    /// itself and that has no entry is [`Completeness::Unknown`].
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub dependency_completeness: std::collections::BTreeMap<String, Completeness>,
    /// Refs of what an SBOM file lists besides its components and that can be depended on too:
    /// CycloneDX services, SPDX 3 AI and dataset packages.
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub other_refs: std::collections::BTreeSet<String>,
    /// Refs of the files and snippets in an SPDX file. A package may depend on them, but they do
    /// not show which packages it needs.
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub file_refs: std::collections::BTreeSet<String>,
    /// File declaring each component (by PURL), relative to the scanned directory.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub sources: std::collections::BTreeMap<String, String>,
    /// Every file a component was found in, by PURL or else by component ref. An SBOM read from a
    /// file and the packages of an image have none.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub occurrences: std::collections::BTreeMap<String, Occurrences>,
    /// Whether the scan only took the inventory (`--sbom-only`): no vulnerability data was asked for,
    /// so a report without findings says nothing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub not_looked_up: bool,
    /// Inputs that could not be read: the component list may be incomplete.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unread_inputs: Vec<UnreadInput>,
    /// Lists of the RPM packages of an image that Ward does not read, so that the packages were not
    /// checked. Older versions name every RPM database here. Unlike `unread_inputs` they do not make a scan incomplete, but it must not be called clean.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unread_rpm_databases: Vec<String>,
    /// Whether Ward found the components itself, in lockfiles, images or directories, rather than in
    /// an SBOM file.
    #[serde(skip)]
    pub scanned_by_ward: bool,
    /// Notes on what the SBOM does not cover. A scan moves them to [`ScanResult::warnings`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// Original raw JSON payload, when parsed from an existing CycloneDX document.
    #[serde(default)]
    pub raw: serde_json::Map<String, serde_json::Value>,
}

fn default_bom_format() -> String {
    "CycloneDX".to_string()
}

fn default_spec_version() -> String {
    "1.6".to_string()
}

fn default_serial_number() -> String {
    format!("urn:uuid:{}", Uuid::new_v4())
}

fn default_doc_version() -> u32 {
    1
}

impl Default for SbomDocument {
    fn default() -> Self {
        Self {
            bom_format: default_bom_format(),
            spec_version: default_spec_version(),
            serial_number: default_serial_number(),
            version: default_doc_version(),
            metadata: SbomMetadata::default(),
            components: Vec::new(),
            root_dependencies: Vec::new(),
            root_completeness: None,
            dependency_completeness: std::collections::BTreeMap::new(),
            other_refs: std::collections::BTreeSet::new(),
            file_refs: std::collections::BTreeSet::new(),
            sources: std::collections::BTreeMap::new(),
            occurrences: std::collections::BTreeMap::new(),
            not_looked_up: false,
            unread_inputs: Vec::new(),
            unread_rpm_databases: Vec::new(),
            scanned_by_ward: false,
            warnings: Vec::new(),
            raw: serde_json::Map::new(),
        }
    }
}

/// Age of the CISA KEV catalog a scan used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KevCatalogStatus {
    /// When the catalog was downloaded, if known.
    #[serde(default)]
    pub fetched_at: Option<Timestamp>,
    /// Whether the catalog could not be refreshed and is too old to rely on.
    #[serde(default)]
    pub outdated: bool,
    /// Whether there was no catalog at all, so that no finding could be compared with it. `outdated`
    /// is set too, for readers that do not know this field.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unavailable: bool,
}

/// Said wherever a scan with `--sbom-only` is shown.
pub const NOT_LOOKED_UP: &str = "Inventory only (--sbom-only): no component was looked up for \
known vulnerabilities, so this says nothing about them.";

/// Which RPM packages `results` did not check, or not completely: those of an image with an unread
/// list, and packages whose advisories are not or not all in OSV.
pub(crate) fn unchecked_rpm<'a>(
    results: impl IntoIterator<Item = &'a ScanResult>,
) -> Option<String> {
    let (mut unread, mut skipped, mut partly) = (false, 0, 0);
    for result in results {
        unread |= !result.sbom.unread_rpm_databases.is_empty();
        for component in &result.skipped_components {
            let purl = component.purl.as_deref().unwrap_or_default();
            if component.is_looked_up_in_part() {
                partly += 1;
            } else if purl.starts_with("pkg:rpm/") {
                skipped += 1;
            }
        }
    }
    let mut gaps = Vec::new();
    if unread {
        gaps.push("the RPM packages of the image were not checked".to_string());
    } else if skipped > 0 {
        gaps.push(format!("{skipped} RPM package(s) were not checked"));
    }
    if partly > 0 {
        gaps.push(format!(
            "advisories for {partly} RPM package(s) may be missing"
        ));
    }
    (!gaps.is_empty()).then(|| gaps.join(" and "))
}

/// What a scan checked, and what it left open. Every output takes its numbers from here, so that
/// what nobody checked never reads as clean.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Coverage {
    /// Whether the scan only took the inventory (`--sbom-only`).
    pub not_looked_up: bool,
    /// Components that were looked up, answered or not.
    pub looked_up: usize,
    /// Components without an answer.
    pub unverified: usize,
    /// Inputs that could not be read.
    pub unread: usize,
    /// Which RPM packages were not checked. They do not make a scan incomplete.
    pub rpm: Option<String>,
    /// Whether there was no CISA KEV catalog.
    pub kev_unavailable: bool,
    /// Whether there was one that is too old to rely on.
    pub kev_outdated: bool,
    /// When the catalog was downloaded: the oldest one of a workspace.
    pub kev_fetched_at: Option<Timestamp>,
}

impl Coverage {
    /// The coverage of `results` together, with `unread` more inputs outside of them.
    pub(crate) fn of<'a>(
        results: impl Iterator<Item = &'a ScanResult> + Clone,
        unread: usize,
    ) -> Self {
        let catalogs = results.clone().filter_map(|r| r.kev_catalog.as_ref());
        let kev_unavailable = catalogs.clone().any(|c| c.unavailable);
        Self {
            not_looked_up: results.clone().any(|r| r.sbom.not_looked_up),
            looked_up: results.clone().map(ScanResult::looked_up).sum(),
            unverified: results.clone().map(|r| r.unverified_components.len()).sum(),
            unread: unread
                + results
                    .clone()
                    .map(|r| r.sbom.unread_inputs.len())
                    .sum::<usize>(),
            rpm: unchecked_rpm(results),
            kev_unavailable,
            // `outdated` is also set when there was none.
            kev_outdated: !kev_unavailable && catalogs.clone().any(|c| c.outdated),
            kev_fetched_at: catalogs.filter_map(|c| c.fetched_at).min(),
        }
    }

    /// Whether there was something to look up, every such component has an answer and every input was
    /// read.
    pub fn is_complete(&self) -> bool {
        !self.not_looked_up && self.looked_up > 0 && self.unverified == 0 && self.unread == 0
    }

    /// Whether findings could be compared with a CISA KEV catalog that is recent enough.
    pub fn has_current_kev(&self) -> bool {
        !self.kev_unavailable && !self.kev_outdated
    }

    /// Whether the scan asked for its components, but got an answer for none.
    pub fn nothing_answered(&self) -> bool {
        !self.not_looked_up && self.unverified > 0 && self.unverified >= self.looked_up
    }

    /// Whether the scan had no component that could be looked up, such as for a wrong target.
    pub fn nothing_to_check(&self) -> bool {
        !self.not_looked_up && self.looked_up == 0
    }

    /// A number of findings, or `None` for a zero that only means that not everything was checked.
    pub fn findings(&self, count: usize) -> Option<usize> {
        (count > 0 || self.is_complete()).then_some(count)
    }

    /// The same for a number of exploited findings, which also needs a current KEV catalog.
    pub fn exploited(&self, count: usize) -> Option<usize> {
        (count > 0 || self.is_complete() && self.has_current_kev()).then_some(count)
    }

    /// Whether a finding is in the CISA KEV catalog, or `None` when it is not marked and there was no
    /// current catalog.
    pub fn in_kev(&self, m: &VulnMatch) -> Option<bool> {
        (m.in_kev || self.has_current_kev()).then_some(m.in_kev)
    }

    /// What was not checked, one text for each cause.
    pub fn gaps(&self) -> Vec<String> {
        let mut gaps = Vec::new();
        if self.unverified > 0 {
            gaps.push(format!(
                "{} component(s) could not be verified",
                self.unverified
            ));
        }
        if self.unread > 0 {
            gaps.push(format!("{} input(s) could not be read", self.unread));
        }
        gaps.extend(self.rpm.clone());
        if self.kev_unavailable {
            gaps.push("there was no CISA KEV catalog".to_string());
        } else if self.kev_outdated {
            gaps.push("the CISA KEV catalog is outdated".to_string());
        }
        gaps
    }

    /// Said in a document about findings when the scan has gaps.
    pub(crate) fn note(&self) -> Option<String> {
        let mut gaps = self.gaps();
        if self.nothing_to_check() {
            gaps.insert(0, "no component could be looked up".to_string());
        }
        (!gaps.is_empty()).then(|| {
            format!(
                "Not everything was checked: {}. A finding that is missing here, or not marked as exploited, may still exist.",
                gaps.join(" and ")
            )
        })
    }
}

/// Complete output of a scan run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanResult {
    /// Target string passed to `ward scan`.
    pub target: String,
    /// Timestamp when the scan completed.
    pub scanned_at: Timestamp,
    /// Normalized SBOM document.
    pub sbom: SbomDocument,
    /// Open vulnerability matches across all components.
    #[serde(default)]
    pub matches: Vec<VulnMatch>,
    /// Matches an applied VEX statement rules out, one for each CVE. They are no open findings:
    /// `--fail-on` and the counts do not consider them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub triaged: Vec<VulnMatch>,
    /// Dependencies that could not be looked up, or only in part, for the cause in `skipped_reason`.
    /// Those looked up in part may have matches. Packages of
    /// the scanned project itself have no PURL either and are only in `sbom`.
    #[serde(default)]
    pub skipped_components: Vec<Component>,
    /// Components that could not be verified (e.g. OSV network failure or hydration error).
    #[serde(default)]
    pub unverified_components: Vec<Component>,
    /// Non-fatal warnings emitted during scanning.
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Age of the CISA KEV catalog used. Absent in reports of older versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kev_catalog: Option<KevCatalogStatus>,
}

impl ScanResult {
    /// What the scan checked, and what not.
    pub fn coverage(&self) -> Coverage {
        Coverage::of(std::iter::once(self), 0)
    }

    /// Return `true` when the KEV catalog was too old to rely on, which makes the scan partial.
    pub fn kev_outdated(&self) -> bool {
        self.kev_catalog.as_ref().is_some_and(|c| c.outdated)
    }

    /// Return `true` when there was no KEV catalog, so that exploited findings are not marked.
    pub fn kev_unavailable(&self) -> bool {
        self.kev_catalog.as_ref().is_some_and(|c| c.unavailable)
    }

    /// Return `true` when one or more components could not be verified against OSV, or an input
    /// could not be read.
    pub fn has_unverified(&self) -> bool {
        !self.unverified_components.is_empty() || !self.sbom.unread_inputs.is_empty()
    }

    /// How many components were looked up for vulnerabilities, answered or not. Without any, a scan
    /// checked nothing and must not be called clean.
    pub fn looked_up(&self) -> usize {
        if self.sbom.not_looked_up {
            return 0;
        }
        let has_purl = |c: &&Component| c.purl.is_some();
        let skipped = self.skipped_components.iter().filter(has_purl);
        let skipped = skipped.filter(|c| !c.is_looked_up_in_part()).count();
        let all = self.sbom.components.iter().filter(has_purl).count();
        all.saturating_sub(skipped)
    }

    /// Which RPM packages were not checked, or `None`. A scan with some must not be called clean.
    pub fn unchecked_rpm(&self) -> Option<String> {
        unchecked_rpm([self])
    }

    /// The open matches and those that a VEX statement rules out.
    pub fn all_findings(&self) -> impl Iterator<Item = &VulnMatch> {
        self.matches.iter().chain(&self.triaged)
    }

    /// Return all open matches flagged as actively exploited (CISA KEV or ENISA EUVD).
    pub fn kev_hits(&self) -> Vec<&VulnMatch> {
        self.matches.iter().filter(|m| m.is_exploited()).collect()
    }

    /// Each package known to be malicious once, with its first advisory.
    pub fn malicious_packages(&self) -> Vec<&VulnMatch> {
        let mut seen = HashSet::new();
        let malicious = self.matches.iter().filter(|m| m.is_malicious());
        malicious.filter(|m| seen.insert(&m.purl)).collect()
    }

    /// Evaluate whether this scan result triggers the configured `--fail-on` threshold.
    ///
    /// A known malicious package fails every threshold except [`FailOn::None`].
    pub fn fails(&self, threshold: FailOn) -> bool {
        self.fails_where(threshold, |_| true)
    }

    /// Like [`Self::fails`], with only the open findings that `counts` holds for.
    pub fn fails_where(&self, threshold: FailOn, counts: impl Fn(&VulnMatch) -> bool) -> bool {
        let now = Timestamp::now();
        let mut counted = self.matches.iter().filter(|m| counts(m));
        counted.any(|m| m.meets(threshold, now))
    }
}

/// An entry in the CISA Known Exploited Vulnerabilities (KEV) catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KevEntry {
    /// Uppercase CVE identifier (e.g., `"CVE-2021-44228"`).
    pub cve_id: String,
    /// Vendor or project name.
    #[serde(default)]
    pub vendor: Option<String>,
    /// Affected product name.
    #[serde(default)]
    pub product: Option<String>,
    /// Vulnerability display name.
    #[serde(default)]
    pub vulnerability_name: Option<String>,
    /// Date added to CISA KEV.
    #[serde(default)]
    pub date_added: Option<Timestamp>,
    /// Short description of the vulnerability.
    #[serde(default)]
    pub short_description: Option<String>,
    /// Recommended remediation action.
    #[serde(default)]
    pub required_action: Option<String>,
    /// Federal remediation due date.
    #[serde(default)]
    pub due_date: Option<Timestamp>,
    /// Known ransomware campaign use field (`"Known"` / `"Unknown"`).
    #[serde(default)]
    pub known_ransomware: Option<String>,
    /// Additional notes.
    #[serde(default)]
    pub notes: Option<String>,
}

#[cfg(test)]
mod kev_overdue_tests {
    use super::*;

    fn result_with(due: Option<Timestamp>, in_kev: bool) -> ScanResult {
        let m: VulnMatch = serde_json::from_value(serde_json::json!({
            "purl": "pkg:cargo/a@1.0.0",
            "in_kev": in_kev,
            "kev_due_date": due,
            "status": "open",
        }))
        .expect("match");
        ScanResult {
            target: ".".into(),
            scanned_at: Timestamp::now(),
            sbom: SbomDocument::default(),
            matches: vec![m],
            triaged: vec![],
            skipped_components: vec![],
            unverified_components: vec![],
            warnings: vec![],
            kev_catalog: None,
        }
    }

    #[test]
    fn kev_overdue_fails_only_when_due_date_has_passed() {
        let past = Timestamp::now() - jiff::SignedDuration::from_hours(3 * 24);
        let future = Timestamp::now() + jiff::SignedDuration::from_hours(3 * 24);
        assert!(result_with(Some(past), true).fails(FailOn::KevOverdue));
        assert!(!result_with(Some(future), true).fails(FailOn::KevOverdue));
        assert!(!result_with(None, true).fails(FailOn::KevOverdue));
        assert!(!result_with(Some(past), false).fails(FailOn::KevOverdue));
        // The day itself, which the catalog states without a time, is not past.
        let due = Some("2026-12-23T00:00:00Z".parse().unwrap());
        let overdue =
            |now: &str| result_with(due, true).matches[0].is_kev_overdue(now.parse().unwrap());
        assert!(!overdue("2026-12-22T23:59:59Z"));
        assert!(!overdue("2026-12-23T07:00:00Z"));
        assert!(!overdue("2026-12-23T23:59:59Z"));
        assert!(overdue("2026-12-24T00:00:00Z"));
        // Plain `kev` still fails on a not-yet-due finding.
        assert!(result_with(Some(future), true).fails(FailOn::Kev));
    }
}

#[cfg(test)]
mod format_registry_tests {
    use super::OutputFormat;
    use std::collections::HashSet;

    #[test]
    fn every_file_format_has_a_unique_name_and_an_inferable_suffix() {
        let names: HashSet<_> = OutputFormat::ALL.iter().map(|f| f.as_str()).collect();
        assert_eq!(names.len(), OutputFormat::ALL.len(), "duplicate as_str");
        for format in OutputFormat::file_formats() {
            assert!(
                OutputFormat::SUFFIXES.iter().any(|(_, f)| *f == format),
                "{} cannot be inferred from any file suffix",
                format.as_str()
            );
        }
    }

    #[test]
    fn specific_suffixes_precede_the_generic_json_suffix() {
        let pos = |s: &str| {
            OutputFormat::SUFFIXES
                .iter()
                .position(|(x, _)| *x == s)
                .unwrap()
        };
        for specific in [
            ".vex.json",
            ".cdx.json",
            ".spdx.json",
            ".spdx3.json",
            ".csaf.json",
        ] {
            assert!(
                pos(specific) < pos(".json"),
                "{specific} must precede .json"
            );
        }
    }
}

#[cfg(test)]
mod malicious_tests {
    use super::*;

    fn scan(vuln: serde_json::Value) -> ScanResult {
        serde_json::from_value(serde_json::json!({
            "target": ".", "scanned_at": "2026-01-01T00:00:00Z", "sbom": {}, "matches": [vuln],
        }))
        .expect("reports without the newer fields still load")
    }

    #[test]
    fn malware_fails_every_threshold_except_none() {
        for vuln in [
            serde_json::json!({"purl": "pkg:npm/evil@1.0.0", "osv_id": "MAL-2024-1"}),
            serde_json::json!({"purl": "pkg:npm/evil@1.0.0", "osv_id": "GHSA-1", "aliases": ["MAL-2024-1"]}),
            serde_json::json!({"purl": "pkg:npm/evil@1.0.0", "osv_id": "X-1", "malicious": true}),
        ] {
            let result = scan(vuln);
            for level in [
                FailOn::Kev,
                FailOn::KevOverdue,
                FailOn::Critical,
                FailOn::High,
            ] {
                assert!(result.fails(level), "{level:?}");
            }
            assert!(!result.fails(FailOn::None));
            assert_eq!(result.malicious_packages().len(), 1);
        }
        let mut twice = scan(serde_json::json!({"purl": "pkg:npm/a@1.0.0", "osv_id": "MAL-1"}));
        twice.matches.extend(twice.matches.clone());
        assert_eq!(twice.malicious_packages().len(), 1);
    }

    #[test]
    fn unscored_matches_are_told_apart_from_harmless_ones() {
        let unscored = |extra: serde_json::Value| {
            let mut vuln = serde_json::json!({"purl": "pkg:npm/a@1.0.0", "osv_id": "OSV-1"});
            vuln.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            scan(vuln).matches[0].is_unscored()
        };
        assert!(unscored(serde_json::json!({})));
        assert!(!unscored(serde_json::json!({"severity": "NONE"})));
        assert!(!unscored(serde_json::json!({"severity": "LOW"})));
        assert!(!unscored(serde_json::json!({"cvss_v3": 0.0})));
    }
}
