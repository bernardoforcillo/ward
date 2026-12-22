//! Offline reports for local use and GitHub Actions.
use crate::cli::ReviewArgs;
use std::{
    fmt::Display,
    fs,
    io::{self, Write},
    path::Path,
    process::ExitCode,
};
use ward_core::review::{Report, Review};
use ward_core::sanitize::markdown_code;

use super::checks::{Reports, in_file};

pub(super) fn load(path: &Path) -> io::Result<Report> {
    let bytes = fs::read(path).map_err(|e| in_file(&path.display(), &e))?;
    parse(&path.display(), &bytes)
}

/// Parse a Ward JSON report, naming the file or check it came from when it is something else.
pub(super) fn parse(name: &dyn Display, bytes: &[u8]) -> io::Result<Report> {
    serde_json::from_slice(bytes).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{name}: invalid Ward JSON ({e}). Expected the output of `ward scan --format json`."
            ),
        )
    })
}

// Never allow package metadata to create Markdown links, table rows or HTML.
fn cell(value: &str) -> String {
    markdown_code(&value.chars().take(160).collect::<String>())
}

fn markdown(r: &Review<'_>, reports: &Reports, mut out: impl Write) -> io::Result<()> {
    writeln!(out, "## Ward security review\n")?;
    // Say what is being reviewed, so a stale or foreign report cannot pass for the current scan.
    for (label, report) in [
        ("Report", Some(&reports.current)),
        ("Baseline", reports.baseline.as_ref()),
    ] {
        if let Some(loaded) = report {
            writeln!(
                out,
                "{label}: {} · target {} · scanned {}\n",
                cell(&loaded.name),
                cell(loaded.report.target()),
                loaded.report.scanned_at()
            )?;
        }
    }
    writeln!(
        out,
        "**{} components** · {} findings · {} known exploited · {} skipped · {} unverified · {} warnings\n",
        r.components, r.findings, r.exploited, r.skipped, r.unverified, r.warnings
    )?;
    if r.unverified + r.skipped + r.baseline_unverified + r.baseline_skipped > 0 {
        writeln!(
            out,
            "> **Incomplete coverage.** Check skipped and unverified components before relying on this report.\n"
        )?;
    }
    if let (Some(added), Some(removed)) = (r.added_components, r.removed_components) {
        writeln!(
            out,
            "Components +{added} / −{removed} · {} new findings · {} no longer observed · {} new license associations\n",
            r.changes.len(),
            r.removed.len(),
            r.added_licenses.len()
        )?;
        writeln!(
            out,
            "Baseline coverage gaps — {} skipped, {} unverified. A missing match does not prove a fix.\n",
            r.baseline_skipped, r.baseline_unverified
        )?;
    }
    if !r.changes.is_empty() {
        let label = if r.compared {
            "New findings"
        } else {
            "Current findings"
        };
        writeln!(
            out,
            "### {label} (showing up to 25)\n\nProject | Package | Advisory | Severity | Exploited | OSV fixed releases\n---|---|---|---|---|---"
        )?;
        for row in r.changes.iter().take(25) {
            let m = row.finding;
            let fixes = if m.fixed_versions.is_empty() {
                "—".to_string()
            } else {
                cell(&m.fixed_versions.join(", "))
            };
            writeln!(
                out,
                "{} | {} | {} | {} | {} | {}",
                cell(row.project),
                cell(&m.purl),
                cell(
                    m.cve_id
                        .as_deref()
                        .or(m.osv_id.as_deref())
                        .unwrap_or("unknown")
                ),
                cell(m.severity.as_deref().unwrap_or("unknown")),
                if m.is_exploited() { "Yes" } else { "—" },
                fixes
            )?;
        }
        writeln!(
            out,
            "\nVerify compatibility and rescan before adopting any suggested release.\n"
        )?;
    }
    for (project, package, license) in r.added_licenses.iter().take(10) {
        writeln!(
            out,
            "- New license association · {} · {} · {}",
            cell(project),
            cell(package),
            cell(license)
        )?;
    }
    Ok(())
}

fn execute(args: ReviewArgs) -> io::Result<()> {
    let reports = super::checks::reports(args.current.as_deref(), args.baseline.as_deref())?;
    let result = reports.review();
    let mut out = io::stdout().lock();
    if args.json {
        let mut value = serde_json::to_value(&result)?;
        reports.identify(&mut value);
        serde_json::to_writer_pretty(&mut out, &value)?;
        writeln!(out)?;
    } else {
        markdown(&result, &reports, &mut out)?;
    }
    if let Some(path) = args.github_output {
        let mut file = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&path)
            .map_err(|e| in_file(&path.display(), &e))?;
        writeln!(
            file,
            "components={}\nfindings={}\nexploited={}\nunverified={}\nskipped={}",
            result.components, result.findings, result.exploited, result.unverified, result.skipped
        )?;
        if result.compared {
            writeln!(
                file,
                "new-findings={}\nremoved-findings={}",
                result.changes.len(),
                result.removed.len()
            )?;
        }
    }
    Ok(())
}

pub fn run(args: ReviewArgs) -> ExitCode {
    match execute(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => super::exit_with(2, Some(&e.to_string())),
    }
}
