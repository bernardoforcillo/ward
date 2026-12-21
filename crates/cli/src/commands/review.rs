//! Offline reports for local use and GitHub Actions.
use crate::cli::ReviewArgs;
use std::{
    fs,
    io::{self, Write},
    path::Path,
    process::ExitCode,
};
use ward_core::review::{Report, Review, review};

pub(super) fn load(path: &Path) -> io::Result<Report> {
    serde_json::from_slice(&fs::read(path)?).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: invalid Ward JSON ({e})", path.display()),
        )
    })
}

// Never allow package metadata to create Markdown links, table rows or HTML.
fn cell(value: &str) -> String {
    let safe: String = value
        .chars()
        .take(160)
        .map(|c| {
            if c.is_alphanumeric() || " ._/@%+=:,-".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("`{safe}`")
}

fn markdown(r: &Review<'_>, mut out: impl Write) -> io::Result<()> {
    writeln!(out, "## Ward security review\n")?;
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
    let (current, base) =
        super::checks::reports(args.current.as_deref(), args.baseline.as_deref())?;
    let result = review(&current, base.as_ref());
    let mut out = io::stdout().lock();
    if args.json {
        serde_json::to_writer_pretty(&mut out, &result)?;
        writeln!(out)?;
    } else {
        markdown(&result, &mut out)?;
    }
    if let Some(path) = args.github_output {
        let mut file = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)?;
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
