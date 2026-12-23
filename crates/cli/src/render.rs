//! Terminal advisory card rendering, ANSI styling, and completion summaries.

use std::env;
use std::io::{self, IsTerminal, Write};

use ward_core::models::{ScanResult, UnreadInput, VulnMatch};
use ward_core::report::{DISCLAIMER, fixed_in};
use ward_core::sanitize::terminal;
use ward_core::workspace::WorkspaceScanResult;

/// Return `true` when ANSI styling should be emitted for `is_tty`.
/// Honors `NO_COLOR` (disables) and `FORCE_COLOR` (enables).
pub fn use_color(is_tty: bool) -> bool {
    if env::var_os("NO_COLOR").is_some() {
        return false;
    }
    if env::var_os("FORCE_COLOR").is_some() {
        return true;
    }
    is_tty
}

fn style(text: &str, code: &str, color: bool) -> String {
    if color {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

fn bold(text: &str, color: bool) -> String {
    style(text, "1", color)
}

fn dim(text: &str, color: bool) -> String {
    style(text, "2", color)
}

fn cyan(text: &str, color: bool) -> String {
    style(text, "36", color)
}

fn cyan_bold(text: &str, color: bool) -> String {
    style(text, "1;36", color)
}

fn green(text: &str, color: bool) -> String {
    style(text, "32", color)
}

fn yellow(text: &str, color: bool) -> String {
    style(text, "33", color)
}

fn red(text: &str, color: bool) -> String {
    style(text, "31", color)
}

fn red_bold(text: &str, color: bool) -> String {
    style(text, "1;31", color)
}

fn severity_rank(sev: Option<&str>) -> u8 {
    match sev.map(|s| s.to_ascii_uppercase()).as_deref() {
        Some("CRITICAL") => 0,
        Some("HIGH") => 1,
        Some("MEDIUM" | "MODERATE") => 2,
        Some("LOW") => 3,
        _ => 4,
    }
}

#[derive(Default)]
struct SeverityCounts {
    critical: usize,
    high: usize,
    medium: usize,
    low: usize,
    unknown: usize,
}

fn count_severities<'a>(matches: impl Iterator<Item = &'a VulnMatch>) -> SeverityCounts {
    let mut counts = SeverityCounts::default();
    for m in matches {
        match severity_rank(m.severity.as_deref()) {
            0 => counts.critical += 1,
            1 => counts.high += 1,
            2 => counts.medium += 1,
            3 => counts.low += 1,
            _ => counts.unknown += 1,
        }
    }
    counts
}

fn format_severity_strip(counts: &SeverityCounts, color: bool) -> String {
    let fmt_bucket = |label: &str, n: usize, paint_nonzero: fn(&str, bool) -> String| {
        let txt = format!("{label} {n}");
        if n > 0 {
            paint_nonzero(&txt, color)
        } else {
            dim(&txt, color)
        }
    };
    let sep = dim(" · ", color);
    [
        fmt_bucket("CRIT", counts.critical, red_bold),
        fmt_bucket("HIGH", counts.high, red),
        fmt_bucket("MED", counts.medium, yellow),
        fmt_bucket("LOW", counts.low, cyan),
        fmt_bucket("UNK", counts.unknown, bold),
    ]
    .join(&sep)
}

fn severity_badge_and_bar(sev: Option<&str>, color: bool) -> (String, String) {
    match sev.map(|s| s.to_ascii_uppercase()).as_deref() {
        Some("CRITICAL") => (red_bold("● CRITICAL", color), red_bold("│", color)),
        Some("HIGH") => (red("● HIGH    ", color), red("│", color)),
        Some("MEDIUM" | "MODERATE") => (yellow("● MEDIUM  ", color), yellow("│", color)),
        Some("LOW") => (cyan("● LOW     ", color), cyan("│", color)),
        _ => (dim("○ UNKNOWN ", color), dim("│", color)),
    }
}

fn exploited_tag(m: &VulnMatch) -> Option<&'static str> {
    match (m.in_kev, m.in_euvd_kev) {
        (true, true) => Some("EXPLOITED: KEV+EUVD"),
        (true, false) => Some("EXPLOITED: KEV"),
        (false, true) => Some("EXPLOITED: EUVD"),
        (false, false) => None,
    }
}

fn clean_summary(raw: Option<&str>) -> Option<String> {
    let text = raw.map(str::trim).filter(|s| !s.is_empty())?;
    Some(terminal(
        &text.split_whitespace().collect::<Vec<_>>().join(" "),
    ))
}

fn write_finding_card(
    out: &mut impl Write,
    m: &VulnMatch,
    project_prefix: Option<&str>,
    id_width: usize,
    color: bool,
) {
    let (badge, bar) = severity_badge_and_bar(m.severity.as_deref(), color);
    let ident = terminal(m.cve_id.as_deref().or(m.osv_id.as_deref()).unwrap_or("—"));
    let pkg = &terminal(m.component_name.as_deref().unwrap_or(&m.purl));
    let ver = &terminal(m.component_version.as_deref().unwrap_or(""));
    let project_prefix = project_prefix.map(terminal);

    let mut meta_tags: Vec<String> = Vec::new();
    if let Some(score) = m.cvss_v3 {
        meta_tags.push(dim(&format!("[CVSS {score:.1}]"), color));
    }
    if let Some(score) = m.cvss_v4 {
        meta_tags.push(dim(&format!("[CVSS 4.0 {score:.1}]"), color));
    }
    if m.in_kev
        && let Some(due) = m.kev_due_date
    {
        let overdue = if due < jiff::Timestamp::now() {
            " OVERDUE"
        } else {
            ""
        };
        meta_tags.push(dim(
            &format!("[KEV due {}{overdue}]", due.strftime("%Y-%m-%d")),
            color,
        ));
    }
    if let Some(epss) = m.epss {
        meta_tags.push(dim(&format!("[EPSS {:.1}%]", epss * 100.0), color));
    }
    if let Some(euvd) = m.euvd_id.as_deref() {
        meta_tags.push(cyan(&format!("[{}]", terminal(euvd)), color));
    }
    if let Some(exp) = exploited_tag(m) {
        meta_tags.push(red_bold(&format!("[{exp}]"), color));
    }
    let fix = format!("[{}]", terminal(&fixed_in(m)));
    meta_tags.push(if m.fixed_versions.is_empty() {
        dim(&fix, color)
    } else {
        green(&fix, color)
    });

    let target_label = match (project_prefix, ver.is_empty()) {
        (Some(proj), false) => format!(
            "{} {} {}",
            dim(&format!("[{proj}]"), color),
            bold(pkg, color),
            dim(ver, color)
        ),
        (Some(proj), true) => format!("{} {}", dim(&format!("[{proj}]"), color), bold(pkg, color)),
        (None, false) => format!("{} {}", bold(pkg, color), dim(ver, color)),
        (None, true) => bold(pkg, color),
    };

    let padded_id = format!("{ident:<id_width$}");
    let tags_suffix = if meta_tags.is_empty() {
        String::new()
    } else {
        format!("  {}", meta_tags.join(" "))
    };

    let _ = writeln!(
        out,
        "  {badge}  {}  {target_label}{tags_suffix}",
        bold(&padded_id, color)
    );
    if let Some(summary) = clean_summary(m.summary.as_deref()) {
        let _ = writeln!(out, "    {bar} {summary}");
    }
    if m.is_exploited() {
        let _ = writeln!(
            out,
            "    {bar} {}",
            red(
                "Action: CRA Art. 14 candidate — assess awareness before filing",
                color
            )
        );
    }
    let _ = writeln!(out);
}

/// Shown instead of "clean" when there was nothing to look up.
const NOTHING_CHECKED: &str =
    "Nothing was checked: no supported dependency files were found, or they list no packages.";

/// What a scan did not cover.
struct Gaps {
    unverified: usize,
    unread: usize,
    /// An image has RPM packages Ward could not read.
    rpm: bool,
    kev_outdated: bool,
}

/// Verdict of a scan without matches. Only a scan that checked something, read everything
/// and had a current KEV catalog is called clean.
fn write_no_matches(
    out: &mut impl Write,
    clean: &str,
    components: usize,
    missing: &Gaps,
    color: bool,
) {
    let &Gaps {
        unverified,
        unread,
        rpm,
        kev_outdated,
    } = missing;
    let mut gaps = Vec::new();
    if unverified > 0 {
        gaps.push(format!("{unverified} component(s) could not be verified"));
    }
    if unread > 0 {
        gaps.push(format!("{unread} input(s) could not be read"));
    }
    if rpm {
        gaps.push("the RPM packages of the image were not checked".to_string());
    }
    if kev_outdated {
        gaps.push("the CISA KEV catalog is outdated".to_string());
    }
    let _ = if !gaps.is_empty() {
        writeln!(
            out,
            "  {} No vulnerability matches{}; {}.",
            yellow("▲", color),
            if unverified > 0 || unread > 0 || rpm {
                " among verified components"
            } else {
                ""
            },
            gaps.join(" and ")
        )
    } else if components == 0 {
        writeln!(out, "  {} {NOTHING_CHECKED}", yellow("▲", color))
    } else {
        writeln!(out, "  {} {clean}", green("✓", color))
    };
}

fn write_unread(out: &mut impl Write, unread: &[UnreadInput], color: bool) {
    for input in unread {
        let _ = writeln!(
            out,
            "  {} {}: {}",
            red("▲ not read:", color),
            terminal(&input.path),
            terminal(&input.reason)
        );
    }
}

/// Format the one-line completion summary for a single-target scan.
pub fn format_completion_banner(result: &ScanResult) -> String {
    if result.sbom.components.is_empty() && result.matches.is_empty() {
        return "[!] Scan complete: no components were checked.".to_string();
    }
    let total = result.matches.len();
    let match_word = if total == 1 { "match" } else { "matches" };
    let critical = result
        .matches
        .iter()
        .filter(|m| {
            m.severity
                .as_deref()
                .map(|s| s.eq_ignore_ascii_case("CRITICAL"))
                .unwrap_or(false)
        })
        .count();
    let exploited_count = result.kev_hits().len();
    if exploited_count > 0 {
        format!(
            "[+] Scan complete: {total} {match_word}, {critical} critical ({exploited_count} exploited KEV/EUVD)."
        )
    } else {
        format!("[+] Scan complete: {total} {match_word}, {critical} critical.")
    }
}

/// Print the one-line completion summary.
///
/// Table output writes to stdout; machine-readable formats write to stderr so payloads stay parseable.
pub fn print_completion_banner(result: &ScanResult, to_stderr: bool) {
    let line = format_completion_banner(result);
    let is_tty = if to_stderr {
        io::stderr().is_terminal()
    } else {
        io::stdout().is_terminal()
    };
    let color = use_color(is_tty);
    let critical = result
        .matches
        .iter()
        .filter(|m| {
            m.severity
                .as_deref()
                .map(|s| s.eq_ignore_ascii_case("CRITICAL"))
                .unwrap_or(false)
        })
        .count();
    let styled = if !result.kev_hits().is_empty() || critical > 0 {
        red_bold(&line, color)
    } else if !result.matches.is_empty()
        || result.sbom.components.is_empty()
        || result.has_unverified()
        || !result.sbom.unread_rpm_databases.is_empty()
        || result.kev_outdated()
    {
        yellow(&line, color)
    } else {
        green(&line, color)
    };
    if to_stderr {
        eprintln!("{styled}");
    } else {
        println!("{styled}");
    }
}

/// Render a human-readable vulnerability report to stdout.
pub fn print_table(result: &ScanResult) {
    let color = use_color(io::stdout().is_terminal());
    let mut out = io::stdout().lock();

    let version = env!("CARGO_PKG_VERSION");
    let _ = writeln!(
        out,
        "\n  {} {}  {}  {}",
        cyan_bold("◆ ward", color),
        dim(&format!("v{version}"), color),
        dim("·", color),
        bold(&terminal(&result.target), color)
    );
    let _ = writeln!(
        out,
        "  {}",
        dim(
            "────────────────────────────────────────────────────────────────────────",
            color
        )
    );

    let comp_count = result.sbom.components.len();
    let match_count = result.matches.len();
    let exploited_count = result.kev_hits().len();
    let unverified_count = result.unverified_components.len();
    let sev_counts = count_severities(result.matches.iter());

    let match_str = if match_count > 0 {
        yellow(&match_count.to_string(), color)
    } else {
        green("0", color)
    };
    let exp_str = if exploited_count > 0 {
        red_bold(&exploited_count.to_string(), color)
    } else {
        green("0", color)
    };
    let unv_str = if unverified_count > 0 {
        yellow(&unverified_count.to_string(), color)
    } else {
        dim("0", color)
    };

    let _ = writeln!(
        out,
        "  {} {}   {} {}   {} {}   {} {}",
        dim("Components:", color),
        bold(&comp_count.to_string(), color),
        dim("Matches:", color),
        match_str,
        dim("Exploited (KEV/EUVD):", color),
        exp_str,
        dim("Unverified:", color),
        unv_str
    );
    if match_count > 0 {
        let _ = writeln!(
            out,
            "  {} {}",
            dim("Severity:  ", color),
            format_severity_strip(&sev_counts, color)
        );
    }

    for warning in &result.warnings {
        let _ = writeln!(out, "  {} {}", yellow("▲ warn:", color), terminal(warning));
    }
    write_unread(&mut out, &result.sbom.unread_inputs, color);
    let _ = writeln!(out);

    if result.matches.is_empty() {
        write_no_matches(
            &mut out,
            "Clean scan — no known vulnerability matches found.",
            comp_count,
            &Gaps {
                unverified: unverified_count,
                unread: result.sbom.unread_inputs.len(),
                rpm: !result.sbom.unread_rpm_databases.is_empty(),
                kev_outdated: result.kev_outdated(),
            },
            color,
        );
        let _ = writeln!(out, "\n  {}\n", dim(&format!("ⓘ {DISCLAIMER}"), color));
        return;
    }

    let mut rows: Vec<&VulnMatch> = result.matches.iter().collect();
    rows.sort_by(|a, b| {
        (!a.is_exploited())
            .cmp(&(!b.is_exploited()))
            .then_with(|| {
                severity_rank(a.severity.as_deref()).cmp(&severity_rank(b.severity.as_deref()))
            })
            .then_with(|| a.purl.cmp(&b.purl))
    });

    let id_width = rows
        .iter()
        .map(|m| {
            m.cve_id
                .as_deref()
                .or(m.osv_id.as_deref())
                .unwrap_or("—")
                .len()
        })
        .max()
        .unwrap_or(14)
        .min(22);

    for m in &rows {
        write_finding_card(&mut out, m, None, id_width, color);
    }

    let has_enrichment = rows.iter().any(|m| m.epss.is_some() || m.euvd_id.is_some());
    if !has_enrichment && exploited_count == 0 {
        let _ = writeln!(
            out,
            "  {}",
            dim(
                "Tip: use --enrich all for ENISA EUVD & EPSS scores, or --output sbom.cdx.json for a BSI TR-03183-2 SBOM.",
                color
            )
        );
    }
    let _ = writeln!(out, "  {}\n", dim(&format!("ⓘ {DISCLAIMER}"), color));
}

/// Format the one-line completion summary for a monorepo workspace scan.
pub fn format_workspace_completion_banner(result: &WorkspaceScanResult) -> String {
    let total = result.summary.total_matches;
    let match_word = if total == 1 { "match" } else { "matches" };
    let critical = result.total_critical();
    let exploited_count = result.summary.total_kev_hits;
    let projects = result.summary.project_count;
    if result.summary.total_components == 0 && total == 0 {
        return format!(
            "[!] Workspace scan complete ({projects} projects): no components were checked."
        );
    }
    if exploited_count > 0 {
        format!(
            "[+] Workspace scan complete ({projects} projects): {total} {match_word}, {critical} critical ({exploited_count} exploited KEV/EUVD)."
        )
    } else {
        format!(
            "[+] Workspace scan complete ({projects} projects): {total} {match_word}, {critical} critical."
        )
    }
}

/// Print the one-line completion summary for a monorepo workspace scan.
pub fn print_workspace_completion_banner(result: &WorkspaceScanResult, to_stderr: bool) {
    let line = format_workspace_completion_banner(result);
    let is_tty = if to_stderr {
        io::stderr().is_terminal()
    } else {
        io::stdout().is_terminal()
    };
    let color = use_color(is_tty);
    let styled = if result.summary.total_kev_hits > 0 || result.total_critical() > 0 {
        red_bold(&line, color)
    } else if result.summary.total_matches > 0
        || result.summary.total_components == 0
        || result.has_unverified()
        || result.has_unread_rpm()
        || result.kev_outdated()
    {
        yellow(&line, color)
    } else {
        green(&line, color)
    };
    if to_stderr {
        eprintln!("{styled}");
    } else {
        println!("{styled}");
    }
}

/// Render a human-readable multi-project workspace summary and findings cards to stdout.
pub fn print_workspace_table(result: &WorkspaceScanResult) {
    let color = use_color(io::stdout().is_terminal());
    let mut out = io::stdout().lock();

    let version = env!("CARGO_PKG_VERSION");
    let _ = writeln!(
        out,
        "\n  {} {}  {}  {} {}",
        cyan_bold("◆ ward", color),
        dim(&format!("v{version}"), color),
        dim("·", color),
        dim("workspace", color),
        bold(&terminal(&result.root), color)
    );
    let _ = writeln!(
        out,
        "  {}",
        dim(
            "────────────────────────────────────────────────────────────────────────",
            color
        )
    );

    let ecosystems = if result.summary.ecosystems.is_empty() {
        "none".to_string()
    } else {
        result.summary.ecosystems.join(", ")
    };
    let _ = writeln!(
        out,
        "  {} {}   {} {}   {} {}   {} {}   {} {}   {} {}",
        dim("Projects:", color),
        bold(&result.summary.project_count.to_string(), color),
        dim("Ecosystems:", color),
        bold(&ecosystems, color),
        dim("Components:", color),
        bold(&result.summary.total_components.to_string(), color),
        dim("Matches:", color),
        if result.summary.total_matches > 0 {
            yellow(&result.summary.total_matches.to_string(), color)
        } else {
            green("0", color)
        },
        dim("Exploited (KEV/EUVD):", color),
        if result.summary.total_kev_hits > 0 {
            red_bold(&result.summary.total_kev_hits.to_string(), color)
        } else {
            green("0", color)
        },
        dim("Unverified:", color),
        if result.summary.total_unverified > 0 {
            yellow(&result.summary.total_unverified.to_string(), color)
        } else {
            dim("0", color)
        }
    );
    if result.summary.total_matches > 0 {
        let sev_counts =
            count_severities(result.projects.iter().flat_map(|p| p.result.matches.iter()));
        let _ = writeln!(
            out,
            "  {} {}",
            dim("Severity:  ", color),
            format_severity_strip(&sev_counts, color)
        );
    }

    for p in &result.projects {
        for warning in &p.result.warnings {
            let _ = writeln!(
                out,
                "  {} [{}] {}",
                yellow("▲ warn:", color),
                terminal(&p.relative_path),
                terminal(warning)
            );
        }
    }
    for warning in &result.warnings {
        let _ = writeln!(out, "  {} {}", yellow("▲ warn:", color), terminal(warning));
    }
    let unread = result.all_unread_inputs();
    write_unread(&mut out, &unread, color);
    let _ = writeln!(out);

    let name_w = result
        .projects
        .iter()
        .map(|p| p.name.len())
        .max()
        .unwrap_or(8);
    let path_w = result
        .projects
        .iter()
        .map(|p| p.relative_path.len())
        .max()
        .unwrap_or(4);
    for p in &result.projects {
        let eco = if p.ecosystems.is_empty() {
            "—".to_string()
        } else {
            p.ecosystems.join(", ")
        };
        let m_cnt = p.result.matches.len();
        let e_cnt = p.result.kev_hits().len();
        let icon = if e_cnt > 0 {
            red_bold("●", color)
        } else if m_cnt > 0 {
            yellow("●", color)
        } else if p.result.has_unverified()
            || !p.result.sbom.unread_rpm_databases.is_empty()
            || p.result.kev_outdated()
        {
            yellow("▲", color)
        } else {
            green("✓", color)
        };
        let _ = writeln!(
            out,
            "  {icon} {}  {}  {}  ({} components, {} matches{})",
            bold(&format!("{:<name_w$}", terminal(&p.name)), color),
            dim(&format!("{:<path_w$}", terminal(&p.relative_path)), color),
            cyan(&eco, color),
            p.result.sbom.components.len(),
            m_cnt,
            if e_cnt > 0 {
                format!(", {} exploited", red_bold(&e_cnt.to_string(), color))
            } else {
                String::new()
            }
        );
    }

    let mut all_matches: Vec<(&str, &VulnMatch)> = result
        .projects
        .iter()
        .flat_map(|p| {
            p.result
                .matches
                .iter()
                .map(move |m| (p.relative_path.as_str(), m))
        })
        .collect();

    if all_matches.is_empty() {
        let _ = writeln!(out);
        write_no_matches(
            &mut out,
            "Clean workspace — no known vulnerability matches found.",
            result.summary.total_components,
            &Gaps {
                unverified: result.summary.total_unverified,
                unread: unread.len(),
                rpm: result.has_unread_rpm(),
                kev_outdated: result.kev_outdated(),
            },
            color,
        );
        let _ = writeln!(out, "\n  {}\n", dim(&format!("ⓘ {DISCLAIMER}"), color));
        return;
    }

    all_matches.sort_by(|(pa, a), (pb, b)| {
        (!a.is_exploited())
            .cmp(&(!b.is_exploited()))
            .then_with(|| {
                severity_rank(a.severity.as_deref()).cmp(&severity_rank(b.severity.as_deref()))
            })
            .then_with(|| pa.cmp(pb))
            .then_with(|| a.purl.cmp(&b.purl))
    });

    let id_width = all_matches
        .iter()
        .map(|(_, m)| {
            m.cve_id
                .as_deref()
                .or(m.osv_id.as_deref())
                .unwrap_or("—")
                .len()
        })
        .max()
        .unwrap_or(14)
        .min(22);

    let _ = writeln!(out);
    for (proj_path, m) in &all_matches {
        write_finding_card(&mut out, m, Some(proj_path), id_width, color);
    }

    let _ = writeln!(out, "  {}\n", dim(&format!("ⓘ {DISCLAIMER}"), color));
}
