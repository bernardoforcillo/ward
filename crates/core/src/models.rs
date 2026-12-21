//! Canonical scan, SBOM, and KEV data models.

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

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

/// Failure threshold for `--fail-on`.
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
        }
    }
}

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

fn default_library_type() -> String {
    "library".to_string()
}

/// A matched vulnerability for a component, enriched with CISA KEV status.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VulnMatch {
    /// Fixed releases reported by OSV for the matching package and SemVer interval.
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
    /// OSV advisory identifier.
    #[serde(default)]
    pub osv_id: Option<String>,
    /// Primary CVE identifier, if present.
    #[serde(default)]
    pub cve_id: Option<String>,
    /// Normalized severity label (e.g., `"CRITICAL"`, `"HIGH"`).
    #[serde(default)]
    pub severity: Option<String>,
    /// CVSS v3 base score, if available.
    #[serde(default)]
    pub cvss_v3: Option<f64>,
    /// CVSS v4.0 base score, if the advisory carries a `CVSS:4.0/…` vector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss_v4: Option<f64>,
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
    /// Triage status (defaults to `"open"`).
    #[serde(default = "default_status")]
    pub status: String,
    /// Optional VEX status.
    #[serde(default)]
    pub vex_status: Option<String>,
    /// Short advisory summary.
    #[serde(default)]
    pub summary: Option<String>,
}

impl VulnMatch {
    /// Return `true` when this vulnerability is flagged as actively exploited
    /// in either CISA KEV or ENISA EUVD.
    pub fn is_exploited(&self) -> bool {
        self.in_kev || self.in_euvd_kev
    }

    /// Highest known CVSS base score across v3 and v4.0, if any.
    pub fn max_cvss(&self) -> Option<f64> {
        match (self.cvss_v3, self.cvss_v4) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        }
    }
}

fn default_status() -> String {
    "open".to_string()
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
    /// File declaring each component (by PURL), relative to the scanned directory.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub sources: std::collections::BTreeMap<String, String>,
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
            sources: std::collections::BTreeMap::new(),
            raw: serde_json::Map::new(),
        }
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
    /// Vulnerability matches across all components.
    #[serde(default)]
    pub matches: Vec<VulnMatch>,
    /// Components skipped due to missing or invalid PURLs.
    #[serde(default)]
    pub skipped_components: Vec<Component>,
    /// Components that could not be verified (e.g. OSV network failure or hydration error).
    #[serde(default)]
    pub unverified_components: Vec<Component>,
    /// Non-fatal warnings emitted during scanning.
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl ScanResult {
    /// Return `true` when one or more components could not be verified against OSV.
    pub fn has_unverified(&self) -> bool {
        !self.unverified_components.is_empty()
    }
    /// Return all matches flagged as actively exploited (CISA KEV or ENISA EUVD).
    pub fn kev_hits(&self) -> Vec<&VulnMatch> {
        self.matches.iter().filter(|m| m.is_exploited()).collect()
    }

    /// Evaluate whether this scan result triggers the configured `--fail-on` threshold.
    pub fn fails(&self, threshold: FailOn) -> bool {
        match threshold {
            FailOn::None => false,
            FailOn::Kev => self.matches.iter().any(VulnMatch::is_exploited),
            FailOn::KevOverdue => {
                let now = Timestamp::now();
                self.matches
                    .iter()
                    .any(|m| m.in_kev && m.kev_due_date.is_some_and(|due| due < now))
            }
            FailOn::Critical | FailOn::High => {
                let cutoff = if threshold == FailOn::Critical { 4 } else { 3 };
                self.matches.iter().any(|m| {
                    let rank = match m
                        .severity
                        .as_deref()
                        .map(str::to_ascii_uppercase)
                        .as_deref()
                    {
                        Some("CRITICAL") => 4,
                        Some("HIGH") => 3,
                        Some("MEDIUM" | "MODERATE") => 2,
                        Some("LOW") => 1,
                        _ => match m.max_cvss() {
                            Some(s) if s >= 9.0 => 4,
                            Some(s) if s >= 7.0 => 3,
                            Some(s) if s >= 4.0 => 2,
                            Some(s) if s > 0.0 => 1,
                            _ => 0,
                        },
                    };
                    rank >= cutoff
                })
            }
        }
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
            skipped_components: vec![],
            unverified_components: vec![],
            warnings: vec![],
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
