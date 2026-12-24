//! Payload formatters (JSON, CycloneDX, SPDX, SARIF, Markdown) and report export.

pub mod csaf;
pub mod markdown;
pub mod openvex;
pub mod sarif;
pub(crate) mod triage;
pub mod vex;

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{Result, WardError};
use crate::models::{
    Component, Coverage, DependencyScope, OutputFormat, SbomDocument, ScanResult, VulnMatch,
};
use crate::sbom::{cyclonedx_to_spdx, serialize_cyclonedx, serialize_spdx3};
use crate::workspace::WorkspaceScanResult;

pub use csaf::{render_csaf, render_workspace_csaf};
pub use markdown::{render_markdown, render_workspace_markdown};
pub use openvex::{render_openvex, render_workspace_openvex};
pub use sarif::{render_sarif, render_workspace_sarif};
pub use triage::{TriagedRow, cves_with_status, open_vex_status, triaged_rows, vex_summary};
pub use vex::{render_vex, render_workspace_vex};

/// CRA Article 14 readiness notice included in human-facing reports.
pub const DISCLAIMER: &str = "\
CRA Art. 14 notice: Exploited (KEV/EUVD) matches are triage candidates, not legal awareness — \
notification deadlines begin only after human assessment.";

/// Whether `fmt` can only be written when there is a finding, open or triaged: the OpenVEX and CSAF
/// schemas require at least one statement, so a scan without findings has no valid document.
pub fn requires_findings(fmt: OutputFormat) -> bool {
    matches!(fmt, OutputFormat::Openvex | OutputFormat::CsafVex)
}

/// Whether `fmt` is about findings, so that it would read as a clean result after a scan that only
/// took the inventory.
pub fn states_findings(fmt: OutputFormat) -> bool {
    matches!(
        fmt,
        OutputFormat::Vex | OutputFormat::Sarif | OutputFormat::Markdown
    ) || requires_findings(fmt)
}

/// Refuse `fmt` for a scan that only took the inventory, when it [`states_findings`].
pub fn check_looked_up(fmt: OutputFormat, not_looked_up: bool) -> Result<()> {
    if not_looked_up && states_findings(fmt) {
        return Err(WardError::Config(format!(
            "the {} format states findings, but the scan only took the inventory (--sbom-only). Use cyclonedx, spdx, spdx3, json or table, or scan without --sbom-only",
            fmt.as_str()
        )));
    }
    Ok(())
}

/// Verdict of a scan without open findings. `clean` is only for one that checked something and has no
/// gaps, which the second value says.
pub fn no_matches(clean: &str, coverage: &Coverage) -> (String, bool) {
    let gaps = coverage.gaps();
    if !gaps.is_empty() {
        let scope = if coverage.unverified > 0 {
            " among verified components"
        } else if coverage.unread > 0 || coverage.rpm.is_some() {
            " in what was read"
        } else {
            ""
        };
        let text = format!("No vulnerability matches{scope}; {}.", gaps.join(" and "));
        (text, false)
    } else if coverage.looked_up == 0 {
        (NOTHING_CHECKED.to_string(), false)
    } else {
        (clean.to_string(), true)
    }
}

/// Shown instead of "clean" when there was nothing to look up.
const NOTHING_CHECKED: &str = "Nothing was checked: no supported dependency files were found, or none of their packages could be looked up.";

/// Text for a number that [`Coverage::findings`] does not know.
pub const UNKNOWN: &str = "unknown";

/// Text for a number that [`Coverage::exploited`] does not know.
pub fn unknown_exploited(coverage: &Coverage) -> &'static str {
    if coverage.kev_unavailable {
        "unknown, no KEV catalog"
    } else if coverage.kev_outdated {
        "unknown, outdated KEV catalog"
    } else {
        UNKNOWN
    }
}

/// Why there is no `fmt` document for a scan, if so: with `open` findings, `all` with the triaged
/// ones, among `components`.
///
/// Besides the formats that [`requires_findings`] holds for, these are SARIF and CycloneDX VEX when the
/// scan is incomplete. An empty document would say that there is nothing, and code scanning closes
/// every alert that an uploaded SARIF file does not have.
fn no_document(
    fmt: OutputFormat,
    coverage: &Coverage,
    components: usize,
    open: usize,
    all: usize,
) -> Option<String> {
    let shown = if fmt == OutputFormat::Sarif {
        open
    } else {
        all
    };
    let reads_as_clean =
        matches!(fmt, OutputFormat::Sarif | OutputFormat::Vex) && !coverage.is_complete();
    if shown > 0 || !(requires_findings(fmt) || reads_as_clean) {
        return None;
    }
    // Name what was not checked, so that this does not pass for a clean result either.
    let mut text = "no findings".to_string();
    if coverage.unverified > 0 {
        text.push_str(&format!(
            ", {} component(s) unverified",
            coverage.unverified
        ));
    }
    if coverage.unread > 0 {
        text.push_str(&format!(", {} input(s) not read", coverage.unread));
    }
    if components == 0 {
        text.push_str(", no components checked");
    } else if coverage.nothing_to_check() {
        text.push_str(", no component could be looked up");
    }
    let name = fmt.as_str();
    Some(match reads_as_clean {
        true => format!("{text}: an empty {name} document would read as a clean result"),
        false => format!("{text}: there is no {name} statement to write"),
    })
}

/// Why [`format_payload`] has no `fmt` document for this scan, if it has none for lack of findings.
pub fn missing_document(result: &ScanResult, fmt: OutputFormat) -> Option<String> {
    no_document(
        fmt,
        &result.coverage(),
        result.sbom.components.len(),
        result.matches.len(),
        result.all_findings().count(),
    )
}

/// Like [`missing_document`], for [`format_workspace_payload`].
pub fn missing_workspace_document(
    result: &WorkspaceScanResult,
    fmt: OutputFormat,
) -> Option<String> {
    no_document(
        fmt,
        &result.coverage(),
        result.summary.total_components,
        result.projects.iter().map(|p| p.result.matches.len()).sum(),
        result.all_findings().count(),
    )
}

fn check_document(missing: Option<String>) -> Result<()> {
    missing.map_or(Ok(()), |reason| Err(WardError::Config(reason)))
}

/// The releases the advisory lists as fixed, or a note that Ward has none. Ward leaves out what it
/// cannot assign to the installed version, so a missing hint does not mean that no fix exists.
pub fn fixed_in(m: &VulnMatch) -> String {
    if m.fixed_versions.is_empty() {
        "fix unknown".to_string()
    } else {
        format!("fixed in {}", m.fixed_versions.join(", "))
    }
}

/// Severity of a finding, with the distributor's own word when that is all it is based on, or with the
/// other record it comes from. `None`
/// when no severity is known.
pub fn severity_text(m: &VulnMatch) -> Option<String> {
    let severity = m.severity.clone()?;
    Some(match (&m.distributor_rating, &m.severity_source) {
        (Some(stated), _) => format!("{severity} ({}: {})", stated.distributor, stated.rating),
        (None, Some(source)) => format!("{severity} ({source})"),
        (None, None) => severity,
    })
}

/// Mark for people on a finding in a package that the lockfiles list only for development or tests.
pub fn scope_note(m: &VulnMatch) -> Option<&'static str> {
    match m.dependency_scope? {
        DependencyScope::Development => Some("development only"),
        DependencyScope::Test => Some("test only"),
        DependencyScope::Runtime => None,
    }
}

/// How many of the open `findings` are in packages only for development or tests, if any. Known
/// malicious packages are not among them.
pub fn development_note<'a>(findings: impl IntoIterator<Item = &'a VulnMatch>) -> Option<String> {
    let findings = findings.into_iter();
    let count = findings.filter(|m| m.is_development_only()).count();
    (count > 0).then(|| {
        format!("{count} in packages that the lockfiles list only for development or tests")
    })
}

/// A package that its lockfile marks as deprecated or abandoned.
pub struct LifecycleRow<'a> {
    /// Path of the project, in a workspace.
    pub project: Option<&'a str>,
    /// The package.
    pub component: &'a Component,
    /// `deprecated` or `abandoned`, with the start of the message that the lockfile gives.
    pub text: String,
}

/// The packages in `sboms` that their lockfiles mark as deprecated or abandoned. This is
/// information: it is no finding, and no exit code depends on it.
pub fn lifecycle_rows<'a>(
    sboms: impl IntoIterator<Item = (Option<&'a str>, &'a SbomDocument)>,
) -> Vec<LifecycleRow<'a>> {
    const MAX_NOTE: usize = 200;
    let mut rows = Vec::new();
    for (project, sbom) in sboms {
        for component in &sbom.components {
            let Some((status, note)) = component.lifecycle() else {
                continue;
            };
            let mut text = status.to_string();
            if let Some(note) = note {
                text.push_str(": ");
                text.extend(note.chars().take(MAX_NOTE));
                if note.chars().nth(MAX_NOTE).is_some() {
                    text.push('…');
                }
            }
            rows.push(LifecycleRow {
                project,
                component,
                text,
            });
        }
    }
    rows
}

/// What the list of [`lifecycle_rows`] means.
pub const LIFECYCLE_NOTE: &str = "Stated by the lockfile (npm, pnpm, Composer) or SBOM. Information only: not counted as findings, no effect on the exit code. Other packages may be deprecated too.";

/// Infer an [`OutputFormat`] from an output file's extension.
///
/// The recognized suffixes are listed in [`OutputFormat::SUFFIXES`].
pub fn infer_format_from_path(path: &Path) -> Option<OutputFormat> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())?
        .to_ascii_lowercase();
    OutputFormat::SUFFIXES
        .iter()
        .find(|(suffix, _)| name.ends_with(suffix))
        .map(|(_, format)| *format)
}

/// Serialize a [`ScanResult`] into the requested output format.
///
/// Fails for a scan without findings when the format [`requires_findings`] or the scan is incomplete and
/// the document would read as clean, and for one that only took the inventory when it
/// [`states_findings`].
pub fn format_payload(result: &ScanResult, fmt: OutputFormat) -> Result<String> {
    check_looked_up(fmt, result.sbom.not_looked_up)?;
    check_document(missing_document(result, fmt))?;
    let text = match fmt {
        OutputFormat::Table => String::new(),
        OutputFormat::Json => serde_json::to_string_pretty(result)?,
        OutputFormat::Cyclonedx => {
            serde_json::to_string_pretty(&serialize_cyclonedx(&result.sbom))?
        }
        OutputFormat::Spdx => serde_json::to_string_pretty(&cyclonedx_to_spdx(&result.sbom))?,
        OutputFormat::Spdx3 => serde_json::to_string_pretty(&serialize_spdx3(&result.sbom))?,
        OutputFormat::Vex => serde_json::to_string_pretty(&render_vex(result))?,
        OutputFormat::Openvex => serde_json::to_string_pretty(&render_openvex(result))?,
        OutputFormat::CsafVex => serde_json::to_string_pretty(&render_csaf(result))?,
        OutputFormat::Sarif => serde_json::to_string_pretty(&render_sarif(result))?,
        OutputFormat::Markdown => render_markdown(result),
    };
    Ok(text)
}

/// Write a formatted payload to `path`.
pub fn write_output(result: &ScanResult, fmt: OutputFormat, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let payload = format_payload(result, fmt)?;
    fs::write(path, payload)?;
    Ok(())
}

/// Serialize a [`WorkspaceScanResult`] into JSON, unified CycloneDX, unified SPDX 2.3, SARIF 2.1.0, or Markdown.
///
/// Fails for a scan without findings when the format [`requires_findings`] or the scan is incomplete and
/// the document would read as clean, and for one that only took the inventory when it
/// [`states_findings`].
pub fn format_workspace_payload(result: &WorkspaceScanResult, fmt: OutputFormat) -> Result<String> {
    check_looked_up(fmt, result.not_looked_up())?;
    check_document(missing_workspace_document(result, fmt))?;
    let text = match fmt {
        OutputFormat::Table => String::new(),
        OutputFormat::Json => serde_json::to_string_pretty(result)?,
        OutputFormat::Cyclonedx => {
            serde_json::to_string_pretty(&serialize_cyclonedx(&result.merged_sbom()))?
        }
        OutputFormat::Spdx => {
            serde_json::to_string_pretty(&cyclonedx_to_spdx(&result.merged_sbom()))?
        }
        OutputFormat::Spdx3 => {
            serde_json::to_string_pretty(&serialize_spdx3(&result.merged_sbom()))?
        }
        OutputFormat::Vex => serde_json::to_string_pretty(&render_workspace_vex(result))?,
        OutputFormat::Openvex => serde_json::to_string_pretty(&render_workspace_openvex(result))?,
        OutputFormat::CsafVex => serde_json::to_string_pretty(&render_workspace_csaf(result))?,
        OutputFormat::Sarif => serde_json::to_string_pretty(&render_workspace_sarif(result))?,
        OutputFormat::Markdown => render_workspace_markdown(result),
    };
    Ok(text)
}

/// Write a formatted workspace scan payload to `path`.
pub fn write_workspace_output(
    result: &WorkspaceScanResult,
    fmt: OutputFormat,
    path: &Path,
) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let payload = format_workspace_payload(result, fmt)?;
    fs::write(path, payload)?;
    Ok(())
}

/// Export a Markdown report to `path` (appending `.md` if no Markdown extension is present).
pub fn export_report(result: &ScanResult, path: &Path) -> Result<PathBuf> {
    check_looked_up(OutputFormat::Markdown, result.sbom.not_looked_up)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let dest = if matches!(ext.as_deref(), Some("md" | "markdown")) {
        path.to_path_buf()
    } else {
        path.with_extension("md")
    };
    fs::write(&dest, render_markdown(result))?;
    Ok(dest)
}
