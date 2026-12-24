//! Command-line argument definitions for `ward`.

use std::path::PathBuf;

use clap::builder::PossibleValuesParser;
use clap::{Args, Parser, Subcommand, ValueEnum};
use ward_core::models::{EnrichProvider, FailOn, OutputFormat};
use ward_core::sbom::Profile;
use ward_core::vexfile::decisions::{JUSTIFICATIONS, STATUSES};

use crate::guide;

/// CycloneDX specification version for `cyclonedx` and `vex` output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CdxVersionArg {
    /// CycloneDX 1.6 (default).
    #[value(name = "1.6")]
    V16,
    /// CycloneDX 1.7 (ECMA-424 2nd edition).
    #[value(name = "1.7")]
    V17,
}

impl CdxVersionArg {
    /// The `specVersion` string for this version.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V16 => "1.6",
            Self::V17 => "1.7",
        }
    }
}

/// CLI output format flag values.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum FormatArg {
    Table,
    Json,
    Cyclonedx,
    Spdx,
    Spdx3,
    Vex,
    Openvex,
    CsafVex,
    Sarif,
    Markdown,
}

impl From<FormatArg> for OutputFormat {
    fn from(value: FormatArg) -> Self {
        match value {
            FormatArg::Table => Self::Table,
            FormatArg::Json => Self::Json,
            FormatArg::Cyclonedx => Self::Cyclonedx,
            FormatArg::Spdx => Self::Spdx,
            FormatArg::Spdx3 => Self::Spdx3,
            FormatArg::Vex => Self::Vex,
            FormatArg::Openvex => Self::Openvex,
            FormatArg::CsafVex => Self::CsafVex,
            FormatArg::Sarif => Self::Sarif,
            FormatArg::Markdown => Self::Markdown,
        }
    }
}

/// CLI `--fail-on` threshold flag values.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum FailOnArg {
    None,
    Kev,
    /// Fail only when a KEV finding is past its CISA remediation due date.
    KevOverdue,
    Critical,
    High,
}

impl From<FailOnArg> for FailOn {
    fn from(value: FailOnArg) -> Self {
        match value {
            FailOnArg::None => Self::None,
            FailOnArg::Kev => Self::Kev,
            FailOnArg::KevOverdue => Self::KevOverdue,
            FailOnArg::Critical => Self::Critical,
            FailOnArg::High => Self::High,
        }
    }
}

/// CLI `--profile` compliance profile values.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ProfileArg {
    Cra,
    Bsi,
    Ntia,
    Cisa,
    Certin,
    Acn,
}

impl From<ProfileArg> for Profile {
    fn from(value: ProfileArg) -> Self {
        match value {
            ProfileArg::Cra => Self::Cra,
            ProfileArg::Bsi => Self::Bsi,
            ProfileArg::Ntia => Self::Ntia,
            ProfileArg::Cisa => Self::Cisa,
            ProfileArg::Certin => Self::CertIn,
            ProfileArg::Acn => Self::Acn,
        }
    }
}

/// CLI `--enrich` values (comma-separated or repeated): vulnerability providers plus the two
/// data lookups that fill gaps in the SBOM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum EnrichArg {
    /// NVD 2.0 CVSS scores.
    Nvd,
    /// FIRST.org EPSS exploit probability.
    Epss,
    /// ENISA EUVD identifiers and exploitation flags.
    Euvd,
    /// Missing component licenses from deps.dev.
    Licenses,
    /// SHA-512 hashes computed from crates.io / Go proxy archives (downloads packages).
    Hashes,
    /// Every provider above except `hashes` (which downloads packages).
    All,
}

/// Root CLI parser.
#[derive(Debug, Parser)]
#[command(
    name = "ward",
    version,
    about = "Ward: continuous dependency vulnerability scanning in support of EU CRA security processes.",
    after_help = guide::USAGE_EPILOG,
    arg_required_else_help = true
)]
pub struct Cli {
    #[command(flatten)]
    pub log: LogArgs,

    #[command(subcommand)]
    pub command: Commands,
}

/// Logging flags, accepted by every command.
#[derive(Debug, Clone, Copy, Args)]
pub struct LogArgs {
    /// Suppress non-essential output.
    #[arg(long, global = true, help_heading = "Logging")]
    pub quiet: bool,

    /// Enable verbose diagnostic messages on stderr.
    #[arg(long, global = true, help_heading = "Logging")]
    pub verbose: bool,
}

/// Top-level subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Generate or ingest an SBOM and match components against OSV + CISA KEV.
    Scan(Box<ScanArgs>),
    /// Summarize Ward JSON and optionally compare it with a previous scan offline.
    Review(ReviewArgs),
    /// Set the baseline for stored checks from a stored check or a Ward JSON report.
    SetBaseline {
        /// Check ID from `ward history`, or path of a report written by `ward scan --format json`.
        #[arg(value_name = "CHECK_ID|REPORT")]
        report: PathBuf,
    },
    /// Compare two stored check IDs from ward history.
    CompareChecks {
        /// Older check ID (`history/<time>-ward-check-<suffix>.json`).
        #[arg(value_name = "BASELINE_ID")]
        baseline: String,
        /// Newer check ID.
        #[arg(value_name = "CURRENT_ID")]
        current: String,
    },
    /// Summarize recent stored checks as a time series.
    History {
        /// Number of checks to read, newest last (1 to 50).
        #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u32).range(1..=50))]
        limit: u32,
    },
    /// Serve a selected Ward report over MCP stdio.
    Mcp(McpArgs),
    /// Check native SBOM scanner, local cache, and OSV reachability.
    Doctor,
    /// Refresh locally cached vulnerability data (the CISA KEV catalog).
    Update,
    /// Re-render the most recent cached scan.
    Report(ReportArgs),
    /// Work with existing SBOM files: `lint` against compliance profiles, `verify` signatures, `diff` two files.
    #[command(subcommand)]
    Sbom(SbomCommand),
    /// Record triage decisions in the `ward.openvex.json` that `ward scan` applies, and list them.
    #[command(subcommand)]
    Vex(VexCommand),
    /// Work with evidence bundles written by `ward scan --bundle`.
    #[command(subcommand)]
    Bundle(BundleCommand),
}

/// `ward vex <command>`: decisions in the OpenVEX file of a directory.
#[derive(Debug, Subcommand)]
pub enum VexCommand {
    /// Add a decision on a vulnerability to `ward.openvex.json`. Earlier ones stay in the file; the
    /// newest counts.
    Add(VexAddArgs),
    /// Show the decisions, and whether each is still about a finding of the last scan.
    List(VexListArgs),
}

/// Which file and which report the `ward vex` commands use.
#[derive(Debug, Args)]
pub struct VexSourceArgs {
    /// Directory with the `ward.openvex.json`: the one `ward scan` is run on. For a monorepo that is
    /// its root, not the directory of a project.
    #[arg(long, value_name = "PATH", default_value = ".")]
    pub dir: PathBuf,

    /// Ward JSON report to compare with (`ward scan --format json`) instead of the last scan.
    #[arg(long, value_name = "FILE")]
    pub report: Option<PathBuf>,
}

/// Arguments for `ward vex add`.
#[derive(Debug, Args)]
pub struct VexAddArgs {
    /// CVE or advisory ID of a finding in the report.
    pub id: String,

    /// What was decided.
    #[arg(long, value_parser = PossibleValuesParser::new(STATUSES))]
    pub status: String,

    /// Why the packages are not affected; required for `not_affected`.
    #[arg(long, value_parser = PossibleValuesParser::new(JUSTIFICATIONS))]
    pub justification: Option<String>,

    /// Explanation of the justification, for `not_affected`.
    #[arg(long, value_name = "TEXT")]
    pub impact: Option<String>,

    /// What to do about the vulnerability; required for `affected`.
    #[arg(long, value_name = "TEXT")]
    pub action: Option<String>,

    /// How the decision was made.
    #[arg(long, value_name = "TEXT")]
    pub notes: Option<String>,

    /// Package the decision is about (repeatable). Default: every package the report has the
    /// vulnerability for, in all projects.
    #[arg(long = "product", value_name = "PURL")]
    pub products: Vec<String>,

    /// Author of a new file: the person or organization that decides.
    #[arg(long, value_name = "NAME")]
    pub author: Option<String>,

    /// Accept an ID or a product that the report does not have.
    #[arg(long)]
    pub force: bool,

    #[command(flatten)]
    pub source: VexSourceArgs,
}

/// Arguments for `ward vex list`.
#[derive(Debug, Args)]
pub struct VexListArgs {
    #[command(flatten)]
    pub source: VexSourceArgs,
}

/// `ward bundle <command>`: operations on an evidence bundle.
#[derive(Debug, Subcommand)]
pub enum BundleCommand {
    /// Check a bundle: every listed file is present and unchanged, nothing was added, and the
    /// signatures are valid. Exits 1 when a check fails.
    Verify(BundleVerifyArgs),
}

/// Arguments for `ward bundle verify`.
#[derive(Debug, Args)]
pub struct BundleVerifyArgs {
    /// Bundle directory that holds `manifest.json`.
    pub dir: PathBuf,

    /// Trusted Ed25519 public key (SPKI PEM). The manifest must be signed by this key.
    #[arg(long = "public-key")]
    pub public_key: Option<PathBuf>,
}

/// `ward sbom <command>`: operations on SBOM files that are not scans.
#[derive(Debug, Subcommand)]
pub enum SbomCommand {
    /// Score an existing CycloneDX or SPDX SBOM against the compliance profiles.
    Lint(LintArgs),
    /// Verify the Ed25519 signature of a file: embedded (CycloneDX) or in `<file>.sig`.
    Verify(VerifyArgs),
    /// Compare the packages of two CycloneDX or SPDX files: version, license, supplier and hashes.
    /// Exits 0 also when they differ, and 2 when a file or an entry of it cannot be read.
    Diff(DiffArgs),
}

/// One `--output` destination: a path, optionally prefixed with the format (`FORMAT=PATH`).
#[derive(Debug, Clone)]
pub struct OutputSpec {
    /// Explicit format; `None` means "infer from the file extension".
    pub format: Option<FormatArg>,
    pub path: PathBuf,
}

fn parse_output_spec(raw: &str) -> Result<OutputSpec, String> {
    if let Some((name, path)) = raw.split_once('=')
        && let Ok(format) = <FormatArg as ValueEnum>::from_str(name, true)
    {
        if path.is_empty() {
            return Err(format!("`{raw}`: missing path after `{name}=`"));
        }
        return Ok(OutputSpec {
            format: Some(format),
            path: PathBuf::from(path),
        });
    }
    if raw.is_empty() {
        return Err("empty output path".to_string());
    }
    Ok(OutputSpec {
        format: None,
        path: PathBuf::from(raw),
    })
}

/// Arguments for `ward scan`. Flags are grouped by concern (see `--help` headings); each group is a
/// reusable struct, so a new feature adds a flag to one group instead of growing a flat list.
#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Local directory, lockfile, CycloneDX or SPDX JSON file, compiled binary, image tarball or OCI layout;
    /// otherwise a remote image such as `alpine:3.20`. A path starting with `./` or `/` is never
    /// taken for an image, one starting with `oci://` always is.
    #[arg(default_value = ".")]
    pub target: String,

    /// Scan a directory as a single project even when it contains several (by default a directory
    /// with more than one project is scanned as a monorepo workspace).
    #[arg(long = "no-workspace", help_heading = "Input")]
    pub no_workspace: bool,

    /// Apply VEX statements (OpenVEX or CycloneDX VEX; repeatable). Findings marked
    /// `not_affected` for the exact component PURL are no longer open: they do not count for
    /// `--fail-on`, and reports and VEX files list them apart with the reason. A `ward.openvex.json` in the
    /// scanned directory itself is applied without this option, with a notice.
    #[arg(long, help_heading = "Input")]
    pub vex: Vec<PathBuf>,

    /// Do not apply the `ward.openvex.json` of the scanned directory. Files given with `--vex`
    /// still apply.
    #[arg(long = "no-vex", help_heading = "Input")]
    pub no_vex: bool,

    /// Only take the inventory: write the SBOM without asking any vulnerability service, and without
    /// network access unless the target is a remote image. The result says that nothing was looked
    /// up. Formats, gates and options about findings are refused.
    #[arg(
        long = "sbom-only",
        help_heading = "Input",
        conflicts_with_all = [
            "vex", "enrich", "bundle", "save_check", "fail_on", "fail_on_ignore_dev", "license_deny"
        ]
    )]
    pub sbom_only: bool,

    #[command(flatten)]
    pub scope: ScopeArgs,

    #[command(flatten)]
    pub output: OutputArgs,

    #[command(flatten)]
    pub sign: SignArgs,

    #[command(flatten)]
    pub metadata: MetadataArgs,

    #[command(flatten)]
    pub enrichment: EnrichmentArgs,

    #[command(flatten)]
    pub policy: PolicyArgs,
}

/// What part of the context takes part in the scan (like a Docker build context).
#[derive(Debug, Args)]
pub struct ScopeArgs {
    /// Context directory: the root all scope rules are relative to. A relative `TARGET` is
    /// resolved inside it, and `.` (the default) means the directory itself.
    #[arg(long, value_name = "PATH", help_heading = "Scope")]
    pub dir: Option<PathBuf>,

    /// Scan only these projects of a monorepo, by name or root-relative path (repeatable).
    #[arg(long, value_name = "NAME|PATH", help_heading = "Scope")]
    pub project: Vec<String>,

    /// Skip directories matching this glob (repeatable; `*`, `?`, `**`). A pattern without `/`
    /// matches at any depth, one with `/` is anchored at the root. A `.wardignore` file at the
    /// root adds one pattern per line.
    #[arg(long, value_name = "GLOB", help_heading = "Scope")]
    pub exclude: Vec<String>,

    /// Also list the GitHub Actions that workflows (`.github/workflows`) and composite actions
    /// (`action.yml`) of the directory use, marked as development only. Those with a full version
    /// tag (`v4.2.2`) are looked up; a commit, a branch or a short tag does not prove a version, so
    /// these are listed as not looked up. Off by default, because actions build the product and are
    /// not part of it.
    #[arg(long = "github-actions", help_heading = "Scope")]
    pub github_actions: bool,
}

/// Where and how results are written.
#[derive(Debug, Args)]
pub struct OutputArgs {
    /// Format printed to stdout (default `table`; nothing is printed when only `--output` is given).
    #[arg(long, value_enum, help_heading = "Output")]
    pub format: Option<FormatArg>,

    /// Write a file; repeatable, so one scan can produce an SBOM, a VEX and a SARIF report.
    /// `PATH` infers the format from its extension, `FORMAT=PATH` sets it explicitly.
    #[arg(
        short = 'o',
        long = "output",
        value_name = "[FORMAT=]PATH",
        value_parser = parse_output_spec,
        help_heading = "Output"
    )]
    pub outputs: Vec<OutputSpec>,

    /// Write an evidence bundle to DIR: SBOM (CycloneDX and SPDX 3.0.1), VEX (CycloneDX and, when
    /// there are findings, CSAF), the Ward JSON result, copies of the `--vex` files and a
    /// `manifest.json` with the SHA-256 of each file. Check it later with `ward bundle verify`. With a key set, CycloneDX files are signed and the CSAF file and manifest get a `.sig` file.
    #[arg(long, help_heading = "Output")]
    pub bundle: Option<PathBuf>,
    /// Save this verified scan in the configured check history and print its check ID on stderr.
    #[arg(long, help_heading = "Output")]
    pub save_check: bool,
}

/// Signing and CycloneDX version (shared by `scan` and `report`).
#[derive(Debug, Args)]
pub struct SignArgs {
    /// Sign with this Ed25519 PKCS#8 PEM private key: CycloneDX/VEX files embed a JSF signature;
    /// OpenVEX and CSAF files get a detached `<file>.sig`.
    /// Alternatively set `WARD_SBOM_SIGN_KEY` to the PEM contents.
    #[arg(long = "sign-key", help_heading = "Signing")]
    pub sign_key: Option<PathBuf>,

    /// CycloneDX `specVersion` for `cyclonedx` and `vex` output (default 1.6).
    #[arg(long = "spec-version", value_enum, default_value_t = CdxVersionArg::V16, help_heading = "Signing")]
    pub spec_version: CdxVersionArg,
}

/// SBOM authorship and supplier metadata (BSI TR-03183-2); each also reads a `WARD_SBOM_*` variable.
#[derive(Debug, Args)]
pub struct MetadataArgs {
    /// SBOM creator/author name (or `WARD_SBOM_AUTHOR`).
    #[arg(long, help_heading = "SBOM metadata")]
    pub author: Option<String>,

    /// SBOM creator/author contact email (or `WARD_SBOM_AUTHOR_EMAIL`).
    #[arg(long = "author-email", help_heading = "SBOM metadata")]
    pub author_email: Option<String>,

    /// Product supplier/manufacturer name (or `WARD_SBOM_SUPPLIER`).
    #[arg(long, help_heading = "SBOM metadata")]
    pub supplier: Option<String>,

    /// Product supplier contact URL (or `WARD_SBOM_SUPPLIER_URL`).
    #[arg(long = "supplier-url", help_heading = "SBOM metadata")]
    pub supplier_url: Option<String>,
}

/// Optional network enrichment of the scan data.
#[derive(Debug, Args)]
pub struct EnrichmentArgs {
    /// Extra data to fetch, comma-separated or repeated: `nvd`, `epss`, `euvd`, `licenses`,
    /// `hashes`, or `all` (everything except `hashes`, which downloads packages). Size cap for
    /// `hashes`: `WARD_HASH_MAX_BYTES` (default 64 MiB).
    #[arg(long, value_enum, value_delimiter = ',', help_heading = "Enrichment")]
    pub enrich: Vec<EnrichArg>,
}

impl EnrichmentArgs {
    fn has(&self, wanted: EnrichArg) -> bool {
        self.enrich
            .iter()
            .any(|e| *e == wanted || *e == EnrichArg::All && wanted != EnrichArg::Hashes)
    }

    /// Vulnerability providers selected by `--enrich`.
    pub fn providers(&self) -> Vec<EnrichProvider> {
        [
            (EnrichArg::Nvd, EnrichProvider::Nvd),
            (EnrichArg::Epss, EnrichProvider::Epss),
            (EnrichArg::Euvd, EnrichProvider::Euvd),
        ]
        .into_iter()
        .filter(|(arg, _)| self.has(*arg))
        .map(|(_, provider)| provider)
        .collect()
    }

    /// Whether missing licenses should be looked up on deps.dev.
    pub fn licenses(&self) -> bool {
        self.has(EnrichArg::Licenses)
    }

    /// Whether SHA-512 hashes should be computed from registry archives.
    pub fn hashes(&self) -> bool {
        self.has(EnrichArg::Hashes)
    }
}

/// What makes the run fail (exit code) or warn.
#[derive(Debug, Args)]
pub struct PolicyArgs {
    /// Exit 1 when threshold is met. Known malicious packages meet every threshold but `none`.
    #[arg(long = "fail-on", value_enum, default_value_t = FailOnArg::Kev, help_heading = "Policy")]
    pub fail_on: FailOnArg,

    /// Do not let findings in packages that the lockfiles list only for development or tests meet
    /// --fail-on. Their number is always printed. Known malicious packages still count, and so do
    /// packages whose use is not stated.
    #[arg(long = "fail-on-ignore-dev", help_heading = "Policy")]
    pub fail_on_ignore_dev: bool,

    /// Exit 1 when a component's license is denied (comma-separated SPDX ids, case-insensitive;
    /// a trailing `*` is a prefix, e.g. `GPL-*,AGPL-*`). `OR` alternatives need all to be denied.
    /// Pair with `--enrich licenses` to cover components without license data.
    #[arg(long = "license-deny", value_delimiter = ',', help_heading = "Policy")]
    pub license_deny: Vec<String>,

    /// Allow exit 0/1 even when some components could not be verified (e.g. OSV errors), some
    /// files could not be read, or the CISA KEV catalog is over 7 days old and cannot be
    /// refreshed. Without any catalog the exit code stays 2.
    #[arg(long = "allow-partial", help_heading = "Policy")]
    pub allow_partial: bool,

    /// Check the SBOM against a compliance profile (repeatable; warnings only).
    /// Without it, only the legacy BSI license/supplier warnings are shown.
    #[arg(long, value_enum, help_heading = "Policy")]
    pub profile: Vec<ProfileArg>,
}

/// Arguments for `ward report`.
#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Output format.
    #[arg(long, value_enum, default_value_t = FormatArg::Table)]
    pub format: FormatArg,

    #[command(flatten)]
    pub sign: SignArgs,
}

/// Arguments for `ward sbom lint`.
#[derive(Debug, Args)]
pub struct LintArgs {
    /// CycloneDX, SPDX 2.3 or SPDX 3.0.1 JSON SBOM to evaluate.
    pub file: PathBuf,

    /// Profile to evaluate (repeatable; default: all profiles).
    #[arg(long, value_enum)]
    pub profile: Vec<ProfileArg>,

    /// Exit 1 when any evaluated check fails.
    #[arg(long)]
    pub strict: bool,
}

/// Arguments for `ward sbom verify`.
#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// Signed file: CycloneDX SBOM/VEX, or any file with a `.sig` companion.
    pub file: PathBuf,

    /// Trusted Ed25519 public key (SPKI PEM). Without it only integrity is checked.
    #[arg(long = "public-key")]
    pub public_key: Option<PathBuf>,
}

/// Output of `ward sbom diff`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DiffFormatArg {
    Table,
    Json,
    Markdown,
}

/// Arguments for `ward sbom diff`.
#[derive(Debug, Args)]
pub struct DiffArgs {
    /// Older CycloneDX, SPDX 2.3 or SPDX 3.0.1 JSON SBOM.
    pub old: PathBuf,

    /// Newer SBOM, in any of these formats.
    pub new: PathBuf,

    /// Output format.
    #[arg(long, value_enum, default_value_t = DiffFormatArg::Table)]
    pub format: DiffFormatArg,
}

/// Arguments for offline review.
#[derive(Debug, Args)]
pub struct ReviewArgs {
    /// Current Ward JSON scan. Defaults to the latest stored check.
    pub current: Option<PathBuf>,
    /// Previous Ward JSON scan for the same scope.
    #[arg(long)]
    pub baseline: Option<PathBuf>,
    /// Emit structured JSON instead of Markdown.
    #[arg(long)]
    pub json: bool,
    /// Append numeric metrics to the GitHub Actions output file.
    #[arg(long)]
    pub github_output: Option<PathBuf>,
}

/// Arguments for the local MCP server.
#[derive(Debug, Args)]
pub struct McpArgs {
    /// Current Ward JSON scan. Defaults to the latest stored check.
    pub current: Option<PathBuf>,
    /// Optional previous scan for the same scope.
    #[arg(long)]
    pub baseline: Option<PathBuf>,
}
