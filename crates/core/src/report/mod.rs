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
use crate::models::{Component, OutputFormat, SbomDocument, ScanResult, VulnMatch};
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

fn check_findings(fmt: OutputFormat, findings: usize) -> Result<()> {
    if requires_findings(fmt) && findings == 0 {
        return Err(WardError::Config(format!(
            "no findings, so there is no {} statement to write",
            fmt.as_str()
        )));
    }
    Ok(())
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
/// Fails for a scan without findings when the format [`requires_findings`].
pub fn format_payload(result: &ScanResult, fmt: OutputFormat) -> Result<String> {
    check_findings(fmt, result.all_findings().count())?;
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
/// Fails for a scan without findings when the format [`requires_findings`].
pub fn format_workspace_payload(result: &WorkspaceScanResult, fmt: OutputFormat) -> Result<String> {
    check_findings(fmt, result.all_findings().count())?;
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
