//! Offline reports for local use and GitHub Actions.
use crate::cli::ReviewArgs;
use std::{
    fmt::Display,
    fs,
    io::{self, Write},
    path::Path,
    process::ExitCode,
};
use ward_core::models::NOT_LOOKED_UP;
use ward_core::report::{DISCLAIMER, open_vex_status, severity_text, triaged_rows, vex_summary};
use ward_core::review::{Finding, Report, Review};
use ward_core::sanitize::markdown_code;

use super::checks::{Reports, in_file};

/// Findings that a Markdown review lists, so that it fits into a comment.
const SHOWN: usize = 25;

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

/// An ID, with the status a VEX statement gives an open finding.
fn with_status(id: &str, status: Option<&str>) -> String {
    match status {
        Some(status) => format!("{} (VEX: {})", cell(id), cell(status)),
        None => cell(id),
    }
}

/// The advisory ID shown for an open finding.
fn advisory(row: &Finding<'_>) -> String {
    let m = row.finding;
    let id = m.cve_id.as_deref().or(m.osv_id.as_deref());
    with_status(id.unwrap_or("unknown"), open_vex_status(m).as_deref())
}

/// Findings whose exploitation status is new, with the catalogs that report it.
fn newly_exploited(rows: &[Finding<'_>], mut out: impl Write) -> io::Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    writeln!(
        out,
        "### Newly exploited since the baseline (showing up to 25)\n\nProject | Package | Advisory | Source | Added to KEV | Exploited since (EUVD)\n---|---|---|---|---|---"
    )?;
    // One line for each CVE of an advisory that covers several.
    let lines = rows.iter().flat_map(|row| {
        let m = row.finding;
        let mut lines: Vec<_> = row
            .newly_exploited_cves
            .iter()
            .map(|c| {
                (
                    row,
                    with_status(&c.cve_id, c.vex_status.as_deref()),
                    c.in_kev,
                    c.in_euvd_kev,
                    [c.kev_added_at, c.euvd_exploited_since],
                )
            })
            .collect();
        if lines.is_empty() {
            let dates = [m.kev_added_at, m.euvd_exploited_since];
            lines.push((row, advisory(row), m.in_kev, m.in_euvd_kev, dates));
        }
        lines
    });
    for (row, id, in_kev, in_euvd_kev, dates) in lines.take(25) {
        let source = match (in_kev, in_euvd_kev) {
            (true, true) => "CISA KEV, ENISA EUVD",
            (true, false) => "CISA KEV",
            _ => "ENISA EUVD",
        };
        let [added, since] = dates
            .map(|d| d.map_or_else(|| "—".to_string(), |t| t.strftime("%Y-%m-%d").to_string()));
        writeln!(
            out,
            "{} | {} | {id} | {source} | {added} | {since}",
            cell(row.project),
            cell(&row.finding.purl),
        )?;
    }
    writeln!(out, "\n> {DISCLAIMER}\n")
}

/// When a catalog was downloaded, if that is known.
fn downloaded(at: Option<jiff::Timestamp>) -> String {
    at.map_or_else(String::new, |at| {
        format!(" (downloaded {})", at.strftime("%Y-%m-%d"))
    })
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
    let found = match (r.findings, r.exploited) {
        (Some(findings), Some(exploited)) => {
            format!("{findings} findings · {exploited} known exploited")
        }
        (Some(findings), None) => format!("{findings} findings · exploited ones not known"),
        (None, _) if r.not_looked_up => "vulnerabilities not looked up".to_string(),
        (None, _) => "findings not known".to_string(),
    };
    writeln!(
        out,
        "**{} components** · {found} · {} skipped · {} unverified · {} warnings\n",
        r.components, r.skipped, r.unverified, r.warnings
    )?;
    if r.not_looked_up {
        writeln!(out, "> **{NOT_LOOKED_UP}**\n")?;
    }
    if r.nothing_answered {
        writeln!(
            out,
            "> **No component could be verified**, so this says nothing about vulnerabilities.\n"
        )?;
    }
    if r.nothing_to_check {
        writeln!(
            out,
            "> **No component could be looked up**, so this says nothing about vulnerabilities. Check the target of the scan.\n"
        )?;
    }
    if let Some(gap) = &r.unchecked_rpm {
        writeln!(out, "> **Not everything was checked:** {}.\n", cell(gap))?;
    }
    if r.kev_unavailable {
        writeln!(
            out,
            "> **There was no CISA KEV catalog**, so exploited findings may not be marked.\n"
        )?;
    }
    if r.kev_outdated {
        writeln!(
            out,
            "> **The CISA KEV catalog was outdated**{}, so findings exploited since then may not be marked.\n",
            downloaded(r.kev_fetched_at)
        )?;
    }
    let triaged = triaged_rows(r.triaged.iter().map(|row| (row.project, row.finding)));
    if !triaged.is_empty() {
        writeln!(
            out,
            "{} more triaged by VEX statements, not counted as findings\n",
            triaged.len()
        )?;
    }
    if r.unverified + r.skipped + r.baseline_unverified + r.baseline_skipped > 0 {
        writeln!(
            out,
            "> **Incomplete coverage.** Check skipped and unverified components before relying on this report.\n"
        )?;
    }
    if let Some(added) = r.added_components {
        let removed = r
            .removed_components
            .map_or_else(|| "not known".to_string(), |count| count.to_string());
        let totals = r.totals();
        let found = match r.not_looked_up {
            true => "findings not compared".to_string(),
            false => [
                (totals.newly_exploited, "newly exploited"),
                (totals.changes, "new findings"),
                (totals.removed, "no longer observed"),
            ]
            .map(|(count, what)| match count {
                Some(count) => format!("{count} {what}"),
                None => format!("{what}: not known"),
            })
            .join(" · "),
        };
        writeln!(
            out,
            "Components +{added} / −{removed} · {found} · {} new license associations\n",
            r.added_licenses.len()
        )?;
        if r.baseline_not_looked_up && !r.not_looked_up {
            writeln!(
                out,
                "> The baseline only took the inventory (--sbom-only), so every finding counts as new.\n"
            )?;
        }
        if r.baseline_kev_unavailable && !r.not_looked_up {
            writeln!(
                out,
                "> The baseline had no CISA KEV catalog, so what is listed as newly exploited may have been exploited before.\n"
            )?;
        }
        if r.baseline_kev_outdated && !r.not_looked_up {
            writeln!(
                out,
                "> The baseline had an outdated CISA KEV catalog{}, so what is listed as newly exploited may have been exploited before.\n",
                downloaded(r.baseline_kev_fetched_at)
            )?;
        }
        if r.not_checked_again > 0 {
            writeln!(
                out,
                "> {} finding(s) of the baseline were not checked again, because their packages could not be. They do not count as no longer observed.\n",
                r.not_checked_again
            )?;
        }
        writeln!(
            out,
            "Baseline coverage gaps — {} skipped, {} unverified. A missing match does not prove a fix.\n",
            r.baseline_skipped, r.baseline_unverified
        )?;
    }
    newly_exploited(&r.newly_exploited, &mut out)?;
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
        for row in r.changes.iter().take(SHOWN) {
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
                advisory(row),
                cell(&severity_text(m).unwrap_or_else(|| "unknown".to_string())),
                if m.is_exploited() {
                    "Yes"
                } else if r.kev_unavailable || r.kev_outdated {
                    "not known"
                } else {
                    "—"
                },
                fixes
            )?;
        }
        if let Some(rest) = r.changes.get(SHOWN..).filter(|rest| !rest.is_empty()) {
            let ranks = [
                (4, "critical"),
                (3, "high"),
                (2, "medium"),
                (1, "low"),
                (0, "unknown"),
            ];
            let counts = ranks.map(|(rank, name)| {
                let count = rest
                    .iter()
                    .filter(|r| r.finding.severity_rank() == rank)
                    .count();
                (count > 0).then(|| format!("{count} {name}"))
            });
            let counts: Vec<String> = counts.into_iter().flatten().collect();
            writeln!(
                out,
                "\n{} more not shown: {}. `ward review --json` lists all.",
                rest.len(),
                counts.join(", ")
            )?;
        }
        writeln!(
            out,
            "\nVerify compatibility and rescan before adopting any suggested release.\n"
        )?;
    }
    if !triaged.is_empty() {
        writeln!(
            out,
            "### Triaged by VEX (showing up to 25)\n\nProject | Package | Advisory | Exploited | VEX status\n---|---|---|---|---"
        )?;
        for row in triaged.iter().take(25) {
            let mut id = cell(row.id().unwrap_or("unknown"));
            if row.cves() > 1 {
                id.push_str(&format!(" ({} CVEs)", row.cves()));
            }
            let exploited = match (row.exploited(), row.exploited_cves()) {
                ((false, false), _) => "—".to_string(),
                (_, Some(cves)) => format!("Yes: {}", cell(&cves)),
                (_, None) => "Yes".to_string(),
            };
            writeln!(
                out,
                "{} | {} | {id} | {exploited} | {}",
                cell(row.project),
                cell(&row.finding().purl),
                cell(&vex_summary(row.finding()))
            )?;
        }
        writeln!(out)?;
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
    let written = if args.json {
        let mut value = serde_json::to_value(&result)?;
        value["totals"] = serde_json::json!(result.totals());
        reports.identify(&mut value);
        serde_json::to_writer_pretty(&mut out, &value)
            .map_err(io::Error::from)
            .and_then(|()| writeln!(out))
    } else {
        markdown(&result, &reports, &mut out)
    };
    super::unless_reader_left(written)?;
    if let Some(path) = args.github_output {
        // Empty instead of 0 for a number that is not known.
        let count = |count: Option<usize>| count.map_or_else(String::new, |n| n.to_string());
        let mut file = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&path)
            .map_err(|e| in_file(&path.display(), &e))?;
        writeln!(
            file,
            "components={}\nfindings={}\nexploited={}\nunverified={}\nskipped={}\nlooked-up={}",
            result.components,
            count(result.findings),
            count(result.exploited),
            result.unverified,
            result.skipped,
            !result.not_looked_up && !result.nothing_answered && !result.nothing_to_check
        )?;
        if result.compared {
            let totals = result.totals();
            writeln!(
                file,
                "newly-exploited={}\nnew-findings={}\nremoved-findings={}",
                count(totals.newly_exploited),
                count(totals.changes),
                count(totals.removed)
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
