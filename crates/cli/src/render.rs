//! Terminal advisory card rendering, ANSI styling, and completion summaries.

use std::env;
use std::io::{self, IsTerminal, Write};

use ward_core::models::{Coverage, NOT_LOOKED_UP, ScanResult, UnreadInput, VulnMatch};
use ward_core::report::{
    DISCLAIMER, LIFECYCLE_NOTE, LifecycleRow, UNKNOWN, development_note, fixed_in, lifecycle_rows,
    no_matches, open_vex_status, scope_note, triaged_rows, unknown_exploited, vex_summary,
};
use ward_core::sanitize::terminal;
use ward_core::workspace::WorkspaceScanResult;

use crate::commands::unless_reader_left;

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

fn exploited_tag(in_kev: bool, in_euvd_kev: bool) -> Option<&'static str> {
    match (in_kev, in_euvd_kev) {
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
    if let Some(stated) = &m.distributor_rating {
        let tag = format!("[rated {} by {}]", stated.rating, stated.distributor);
        meta_tags.push(dim(&terminal(&tag), color));
    }
    if let Some(score) = m.cvss_v4 {
        meta_tags.push(dim(&format!("[CVSS 4.0 {score:.1}]"), color));
    }
    if let Some(source) = &m.severity_source {
        meta_tags.push(dim(&terminal(&format!("[severity from {source}]")), color));
    }
    if let Some(score) = m.cvss_v2 {
        meta_tags.push(dim(&format!("[CVSS 2.0 {score:.1}]"), color));
    }
    if m.in_kev
        && let Some(due) = m.kev_due_date
    {
        let overdue = if m.is_kev_overdue(jiff::Timestamp::now()) {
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
    if let Some(note) = scope_note(m) {
        meta_tags.push(dim(&format!("[{note}]"), color));
    }
    if let Some(status) = open_vex_status(m) {
        meta_tags.push(dim(&format!("[VEX: {}]", terminal(&status)), color));
    }
    if let Some(exp) = exploited_tag(m.in_kev, m.in_euvd_kev) {
        meta_tags.push(red_bold(&format!("[{exp}]"), color));
    }
    if let Some(since) = m.euvd_exploited_since {
        let tag = format!("[EUVD: exploited since {}]", since.strftime("%Y-%m-%d"));
        meta_tags.push(dim(&tag, color));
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

/// The findings a VEX statement rules out, as [`triaged_rows`] lists them, with the project path in a workspace.
fn write_triaged(out: &mut impl Write, rows: &[(Option<&str>, &VulnMatch)], color: bool) {
    if rows.is_empty() {
        return;
    }
    let rows = triaged_rows(rows.iter().copied());
    let _ = writeln!(
        out,
        "  {} {}",
        bold(&format!("Triaged by VEX ({})", rows.len()), color),
        dim("not counted as open findings", color)
    );
    for row in &rows {
        let m = row.finding();
        let project = row
            .project
            .map_or_else(String::new, |p| format!("[{}] ", terminal(p)));
        let mut id = terminal(row.id().unwrap_or("—"));
        if row.cves() > 1 {
            id.push_str(&format!(" ({} CVEs)", row.cves()));
        }
        let (in_kev, in_euvd_kev) = row.exploited();
        let exploited = exploited_tag(in_kev, in_euvd_kev).map_or_else(String::new, |tag| {
            let cves = row
                .exploited_cves()
                .map_or_else(String::new, |cves| format!(", {}", terminal(&cves)));
            red(&format!("  [{tag}{cves}]"), color)
        });
        let _ = writeln!(
            out,
            "    {}{id}  {} {}  {}{exploited}",
            dim(&project, color),
            terminal(m.component_name.as_deref().unwrap_or(&m.purl)),
            terminal(m.component_version.as_deref().unwrap_or("")),
            terminal(&vex_summary(m)),
        );
    }
    let _ = writeln!(out);
}

/// Packages that their lockfiles mark as deprecated, with the project path in a workspace.
fn write_lifecycle(out: &mut impl Write, rows: &[LifecycleRow<'_>], color: bool) {
    const MAX_ROWS: usize = 20;
    if rows.is_empty() {
        return;
    }
    let _ = writeln!(
        out,
        "  {}\n    {}",
        bold(&format!("Deprecated packages ({})", rows.len()), color),
        dim(LIFECYCLE_NOTE, color)
    );
    for row in rows.iter().take(MAX_ROWS) {
        let project = row
            .project
            .map_or_else(String::new, |p| format!("[{}] ", terminal(p)));
        let _ = writeln!(
            out,
            "    {}{} {}  {}",
            dim(&project, color),
            terminal(&row.component.name),
            terminal(row.component.version.as_deref().unwrap_or("")),
            terminal(&row.text),
        );
    }
    if rows.len() > MAX_ROWS {
        let _ = writeln!(
            out,
            "    {} more in the JSON result and the CycloneDX SBOM.",
            rows.len() - MAX_ROWS
        );
    }
    let _ = writeln!(out);
}

/// End of a completion banner when VEX statements rule out findings.
fn triaged_note(triaged: &[(&str, &VulnMatch)]) -> String {
    let count = triaged_rows(triaged.iter().copied()).len();
    if count == 0 {
        String::new()
    } else {
        format!(" {count} triaged by VEX.")
    }
}

/// Verdict of a scan without matches.
fn write_no_matches(out: &mut impl Write, clean: &str, coverage: &Coverage, color: bool) {
    let (text, is_clean) = no_matches(clean, coverage);
    let mark = match is_clean {
        true => green("✓", color),
        false => yellow("▲", color),
    };
    let _ = writeln!(out, "  {mark} {text}");
}

/// Instead of a verdict, for a scan that only took the inventory.
fn write_not_looked_up(out: &mut Vec<u8>, color: bool) {
    let _ = writeln!(out, "  {} {NOT_LOOKED_UP}\n", yellow("▲", color));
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
    if result.sbom.not_looked_up {
        let components = result.sbom.components.len();
        return format!("[!] Inventory complete: {components} components. {NOT_LOOKED_UP}");
    }
    if result.looked_up() == 0 && result.matches.is_empty() {
        return "[!] Scan complete: no components were checked.".to_string();
    }
    let total = result.matches.len();
    let triaged = triaged_note(&result.triaged.iter().map(|m| ("", m)).collect::<Vec<_>>());
    if let Some(note) = incomplete_note("Scan", total, &result.coverage()) {
        return note + &triaged;
    }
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
    let malicious = malicious_note(&result.malicious_packages());
    if exploited_count > 0 {
        format!(
            "[+] Scan complete: {total} {match_word}, {critical} critical ({exploited_count} exploited KEV/EUVD).{malicious}{triaged}"
        )
    } else {
        format!("[+] Scan complete: {total} {match_word}, {critical} critical.{malicious}{triaged}")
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
        || result.looked_up() == 0
        || result.has_unverified()
        || result.unchecked_rpm().is_some()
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

/// Write a finished table to stdout. A reader that has left is no error.
fn print_all(table: &[u8]) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    unless_reader_left(stdout.write_all(table).and_then(|()| stdout.flush()))
}

/// Print a human-readable vulnerability report to stdout.
pub fn print_table(result: &ScanResult) -> io::Result<()> {
    let mut out = Vec::new();
    write_table(&mut out, result, use_color(io::stdout().is_terminal()));
    print_all(&out)
}

/// Print a human-readable multi-project workspace summary and findings cards to stdout.
pub fn print_workspace_table(result: &WorkspaceScanResult) -> io::Result<()> {
    let mut out = Vec::new();
    write_workspace_table(&mut out, result, use_color(io::stdout().is_terminal()));
    print_all(&out)
}

/// Known malicious packages: how many, and the first ones with their advisory.
pub fn malicious_text(packages: &[&VulnMatch]) -> Option<String> {
    const MAX_NAMES: usize = 5;
    if packages.is_empty() {
        return None;
    }
    let names: Vec<String> = packages
        .iter()
        .take(MAX_NAMES)
        .map(|m| {
            let name = m.component_name.as_deref().unwrap_or(&m.purl);
            let version = m.component_version.as_deref().unwrap_or_default();
            // The advisory about malware, which an alias may name.
            let ids = m.osv_id.iter().chain(&m.aliases);
            let id = ids.clone().find(|id| id.starts_with("MAL-"));
            let id = id.or(m.osv_id.as_ref()).map(|id| format!(", {id}"));
            format!("{name} {version}{}", id.unwrap_or_default())
        })
        .collect();
    let mut names = names.join("; ");
    if packages.len() > MAX_NAMES {
        names.push_str(&format!(" and {} more", packages.len() - MAX_NAMES));
    }
    let word = if packages.len() == 1 {
        "package"
    } else {
        "packages"
    };
    let count = packages.len();
    Some(terminal(&format!(
        "{count} known malicious {word} ({names})"
    )))
}

/// How many of the open findings are in packages that are only for development, if any.
fn write_development<'a>(
    out: &mut impl Write,
    findings: impl Iterator<Item = &'a VulnMatch>,
    color: bool,
) {
    if let Some(note) = development_note(findings) {
        let _ = writeln!(out, "  {} {note}", dim("Of these:  ", color));
    }
}

fn write_malicious(out: &mut impl Write, packages: &[&VulnMatch], color: bool) {
    if let Some(text) = malicious_text(packages) {
        let _ = writeln!(out, "  {}", red_bold(&format!("▲ {text}"), color));
    }
}

/// End of a completion banner when packages are known to be malicious.
fn malicious_note(packages: &[&VulnMatch]) -> String {
    malicious_text(packages).map_or_else(String::new, |text| format!(" {text}."))
}

/// A number of findings, or `unknown` when nobody knows it. Zero is only good news when it is known.
fn count_or_unknown(
    count: Option<usize>,
    unknown: &str,
    style: fn(&str, bool) -> String,
    color: bool,
) -> String {
    match count {
        None => yellow(unknown, color),
        Some(0) => green("0", color),
        Some(count) => style(&count.to_string(), color),
    }
}

/// The numbers of matches and of exploited ones, or why nobody knows them.
fn match_counts(
    matches: usize,
    exploited: usize,
    coverage: &Coverage,
    color: bool,
) -> (String, String) {
    let (no_matches, no_exploited) = match coverage.not_looked_up {
        true => ("not looked up", "not looked up"),
        false => (UNKNOWN, unknown_exploited(coverage)),
    };
    let (matches, exploited) = (coverage.findings(matches), coverage.exploited(exploited));
    (
        count_or_unknown(matches, no_matches, yellow, color),
        count_or_unknown(exploited, no_exploited, red_bold, color),
    )
}

/// The completion line of a scan that found nothing, but did not check everything it should have.
fn incomplete_note(what: &str, total: usize, coverage: &Coverage) -> Option<String> {
    let is_incomplete = coverage.not_looked_up || coverage.unverified > 0 || coverage.unread > 0;
    (total == 0 && is_incomplete).then(|| {
        format!(
            "[!] {what} incomplete: no matches found, but {}.",
            coverage.gaps().join(" and ")
        )
    })
}

fn write_table(out: &mut Vec<u8>, result: &ScanResult, color: bool) {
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

    let coverage = result.coverage();
    let (match_str, exp_str) = match_counts(match_count, exploited_count, &coverage, color);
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
        write_development(out, result.matches.iter(), color);
    }

    write_malicious(out, &result.malicious_packages(), color);
    for warning in &result.warnings {
        let _ = writeln!(out, "  {} {}", yellow("▲ warn:", color), terminal(warning));
    }
    write_unread(out, &result.sbom.unread_inputs, color);
    let _ = writeln!(out);

    let triaged: Vec<_> = result.triaged.iter().map(|m| (None, m)).collect();
    write_triaged(out, &triaged, color);
    write_lifecycle(out, &lifecycle_rows([(None, &result.sbom)]), color);

    if result.sbom.not_looked_up {
        return write_not_looked_up(out, color);
    }
    if result.matches.is_empty() {
        write_no_matches(
            out,
            if triaged.is_empty() {
                "Clean scan — no known vulnerability matches found."
            } else {
                "No open vulnerability matches."
            },
            &coverage,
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
        write_finding_card(out, m, None, id_width, color);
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
    if result.not_looked_up() {
        return format!(
            "[!] Workspace inventory complete ({} projects): {} components. {NOT_LOOKED_UP}",
            result.summary.project_count, result.summary.total_components
        );
    }
    let total = result.summary.total_matches.unwrap_or_default();
    let match_word = if total == 1 { "match" } else { "matches" };
    let critical = result.total_critical();
    let exploited_count = result.summary.total_kev_hits.unwrap_or_default();
    let projects = result.summary.project_count;
    let triaged: Vec<_> = result
        .projects
        .iter()
        .flat_map(|p| {
            let path = p.relative_path.as_str();
            p.result.triaged.iter().map(move |m| (path, m))
        })
        .collect();
    let triaged = triaged_note(&triaged);
    if result.looked_up() == 0 && total == 0 {
        return format!(
            "[!] Workspace scan complete ({projects} projects): no components were checked."
        );
    }
    let what = format!("Workspace scan ({projects} projects)");
    if let Some(note) = incomplete_note(&what, total, &result.coverage()) {
        return note + &triaged;
    }
    let malicious = malicious_note(&result.malicious_packages());
    if exploited_count > 0 {
        format!(
            "[+] Workspace scan complete ({projects} projects): {total} {match_word}, {critical} critical ({exploited_count} exploited KEV/EUVD).{malicious}{triaged}"
        )
    } else {
        format!(
            "[+] Workspace scan complete ({projects} projects): {total} {match_word}, {critical} critical.{malicious}{triaged}"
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
    let styled = if result.summary.total_kev_hits > Some(0) || result.total_critical() > 0 {
        red_bold(&line, color)
    } else if result.summary.total_matches > Some(0)
        || result.looked_up() == 0
        || result.has_unverified()
        || result.unchecked_rpm().is_some()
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

fn write_workspace_table(out: &mut Vec<u8>, result: &WorkspaceScanResult, color: bool) {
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

    let coverage = result.coverage();
    let (match_str, exp_str) = match_counts(
        result.summary.total_matches.unwrap_or_default(),
        result.summary.total_kev_hits.unwrap_or_default(),
        &coverage,
        color,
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
        match_str,
        dim("Exploited (KEV/EUVD):", color),
        exp_str,
        dim("Unverified:", color),
        if result.summary.total_unverified > 0 {
            yellow(&result.summary.total_unverified.to_string(), color)
        } else {
            dim("0", color)
        }
    );
    if result.summary.total_matches > Some(0) {
        let sev_counts =
            count_severities(result.projects.iter().flat_map(|p| p.result.matches.iter()));
        let _ = writeln!(
            out,
            "  {} {}",
            dim("Severity:  ", color),
            format_severity_strip(&sev_counts, color)
        );
        let findings = result.projects.iter().flat_map(|p| &p.result.matches);
        write_development(out, findings, color);
    }

    write_malicious(out, &result.malicious_packages(), color);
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
    write_unread(out, &unread, color);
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
        } else if p.result.sbom.not_looked_up
            || p.result.has_unverified()
            || p.result.unchecked_rpm().is_some()
            || p.result.kev_outdated()
        {
            yellow("▲", color)
        } else {
            green("✓", color)
        };
        let _ = writeln!(
            out,
            "  {icon} {}  {}  {}  ({} components, {}{})",
            bold(&format!("{:<name_w$}", terminal(&p.name)), color),
            dim(&format!("{:<path_w$}", terminal(&p.relative_path)), color),
            cyan(&eco, color),
            p.result.sbom.components.len(),
            match p.result.sbom.not_looked_up {
                true => "not looked up".to_string(),
                false => match p.result.coverage().findings(m_cnt) {
                    Some(count) => format!("{count} matches"),
                    None => "matches unknown".to_string(),
                },
            },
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

    let triaged: Vec<_> = result
        .projects
        .iter()
        .flat_map(|p| {
            let path = Some(p.relative_path.as_str());
            p.result.triaged.iter().map(move |m| (path, m))
        })
        .collect();
    let _ = writeln!(out);
    write_triaged(out, &triaged, color);
    let sboms = result.projects.iter();
    let sboms = sboms.map(|p| (Some(p.relative_path.as_str()), &p.result.sbom));
    write_lifecycle(out, &lifecycle_rows(sboms), color);

    if result.not_looked_up() {
        return write_not_looked_up(out, color);
    }
    if all_matches.is_empty() {
        write_no_matches(
            out,
            if triaged.is_empty() {
                "Clean workspace — no known vulnerability matches found."
            } else {
                "No open vulnerability matches."
            },
            &coverage,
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

    for (proj_path, m) in &all_matches {
        write_finding_card(out, m, Some(proj_path), id_width, color);
    }

    let _ = writeln!(out, "  {}\n", dim(&format!("ⓘ {DISCLAIMER}"), color));
}
