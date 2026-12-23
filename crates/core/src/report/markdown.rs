//! Markdown report rendering for single-target and workspace scans (PR/MR comments).

use crate::models::{ScanResult, UnreadInput};
use crate::report::{DISCLAIMER, fixed_in};
use crate::sanitize::markdown_code;
use crate::workspace::WorkspaceScanResult;

fn exploited_badge(in_kev: bool, in_euvd_kev: bool) -> &'static str {
    match (in_kev, in_euvd_kev) {
        (true, true) => "**KEV+EUVD**",
        (true, false) => "**KEV**",
        (false, true) => "**EUVD**",
        (false, false) => "",
    }
}

fn push_gaps(lines: &mut Vec<String>, warnings: &[String], unread: &[UnreadInput]) {
    if warnings.is_empty() && unread.is_empty() {
        return;
    }
    lines.extend(
        warnings
            .iter()
            .map(|w| format!("- **Warning:** {}", markdown_code(w))),
    );
    lines.extend(unread.iter().map(|u| {
        format!(
            "- **Not read:** {}: {}",
            markdown_code(&u.path),
            markdown_code(&u.reason)
        )
    }));
    lines.push(String::new());
}

/// What a scan did not cover.
struct Gaps {
    unverified: usize,
    /// Where the unverified components are, in a workspace report.
    place: &'static str,
    unread: usize,
    /// An image has RPM packages Ward could not read.
    rpm: bool,
    kev_outdated: bool,
}

/// Verdict when there are no matches. `clean` is only for a scan without gaps.
fn no_matches(clean: &str, components: usize, gaps: &Gaps) -> String {
    let mut missing = Vec::new();
    if gaps.unverified > 0 {
        missing.push(format!(
            "{} component(s){} could not be verified",
            gaps.unverified, gaps.place
        ));
    }
    if gaps.unread > 0 {
        missing.push(format!("{} input(s) could not be read", gaps.unread));
    }
    if gaps.rpm {
        missing.push("the RPM packages of the image were not checked".to_string());
    }
    if gaps.kev_outdated {
        missing.push("the CISA KEV catalog is outdated".to_string());
    }
    if !missing.is_empty() {
        let scope = if gaps.unverified > 0 {
            " among verified components"
        } else if gaps.unread > 0 || gaps.rpm {
            " in what was read"
        } else {
            ""
        };
        format!(
            "No vulnerability matches{scope}; {}.",
            missing.join(" and ")
        )
    } else if components == 0 {
        "Nothing was checked: no supported dependency files were found, or they list no packages."
            .to_string()
    } else {
        clean.to_string()
    }
}

/// Render a Markdown scan report for a single target.
pub fn render_markdown(result: &ScanResult) -> String {
    let mut lines = vec![
        "# Ward scan report".to_string(),
        String::new(),
        format!("Target: {}", markdown_code(&result.target)),
        format!("Scanned: {}", result.scanned_at.to_string()),
        String::new(),
        format!("> {DISCLAIMER}"),
        String::new(),
        format!(
            "Components: {} · Matches: {} · Exploited (KEV/EUVD): {} · Unverified: {}",
            result.sbom.components.len(),
            result.matches.len(),
            result.kev_hits().len(),
            result.unverified_components.len()
        ),
        String::new(),
    ];

    push_gaps(&mut lines, &result.warnings, &result.sbom.unread_inputs);

    if result.matches.is_empty() {
        lines.push(no_matches(
            "No vulnerability matches found.",
            result.sbom.components.len(),
            &Gaps {
                unverified: result.unverified_components.len(),
                place: "",
                unread: result.sbom.unread_inputs.len(),
                rpm: !result.sbom.unread_rpm_databases.is_empty(),
                kev_outdated: result.kev_outdated(),
            },
        ));
    } else {
        let has_enrichment = result
            .matches
            .iter()
            .any(|m| m.epss.is_some() || m.euvd_id.is_some());
        if has_enrichment {
            lines.push(
                "| Package | Version | ID | Severity | EPSS | EUVD | Exploited (KEV/EUVD) | Fix |"
                    .to_string(),
            );
            lines.push("|---|---|---|---|---|---|---|---|".to_string());
            for m in &result.matches {
                let pkg = markdown_code(m.component_name.as_deref().unwrap_or(&m.purl));
                let ver = markdown_code(m.component_version.as_deref().unwrap_or(""));
                let id = markdown_code(m.cve_id.as_deref().or(m.osv_id.as_deref()).unwrap_or(""));
                let sev = markdown_code(m.severity.as_deref().unwrap_or(""));
                let epss = m
                    .epss
                    .map(|e| format!("{:.1}%", e * 100.0))
                    .unwrap_or_default();
                let euvd = markdown_code(m.euvd_id.as_deref().unwrap_or(""));
                let exploited = exploited_badge(m.in_kev, m.in_euvd_kev);
                let fix = markdown_code(&fixed_in(m));
                lines.push(format!(
                    "| {pkg} | {ver} | {id} | {sev} | {epss} | {euvd} | {exploited} | {fix} |"
                ));
            }
        } else {
            lines.push(
                "| Package | Version | ID | Severity | Exploited (KEV/EUVD) | Fix |".to_string(),
            );
            lines.push("|---|---|---|---|---|---|".to_string());
            for m in &result.matches {
                let pkg = markdown_code(m.component_name.as_deref().unwrap_or(&m.purl));
                let ver = markdown_code(m.component_version.as_deref().unwrap_or(""));
                let id = markdown_code(m.cve_id.as_deref().or(m.osv_id.as_deref()).unwrap_or(""));
                let sev = markdown_code(m.severity.as_deref().unwrap_or(""));
                let exploited = exploited_badge(m.in_kev, m.in_euvd_kev);
                let fix = markdown_code(&fixed_in(m));
                lines.push(format!(
                    "| {pkg} | {ver} | {id} | {sev} | {exploited} | {fix} |"
                ));
            }
        }
    }

    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// Render a Markdown report for a monorepo workspace scan (suitable for PR/MR comments).
pub fn render_workspace_markdown(result: &WorkspaceScanResult) -> String {
    let ecosystems = if result.summary.ecosystems.is_empty() {
        "none".to_string()
    } else {
        result.summary.ecosystems.join(", ")
    };

    let mut lines = vec![
        "# Ward workspace scan report".to_string(),
        String::new(),
        format!("Root: {}", markdown_code(&result.root)),
        format!("Scanned: {}", result.scanned_at.to_string()),
        String::new(),
        format!("> {DISCLAIMER}"),
        String::new(),
        format!(
            "Projects: {} · Ecosystems: {} · Components: {} · Matches: {} · Exploited (KEV/EUVD): {} · Unverified: {}",
            result.summary.project_count,
            ecosystems,
            result.summary.total_components,
            result.summary.total_matches,
            result.summary.total_kev_hits,
            result.summary.total_unverified
        ),
        String::new(),
        "## Projects".to_string(),
        String::new(),
        "| Project | Path | Ecosystems | Components | Matches | Exploited (KEV/EUVD) |".to_string(),
        "|---|---|---|---:|---:|---:|".to_string(),
    ];

    for p in &result.projects {
        let eco = if p.ecosystems.is_empty() {
            "—".to_string()
        } else {
            p.ecosystems.join(", ")
        };
        lines.push(format!(
            "| {} | {} | {} | {} | {} | {} |",
            markdown_code(&p.name),
            markdown_code(&p.relative_path),
            eco,
            p.result.sbom.components.len(),
            p.result.matches.len(),
            p.result.kev_hits().len()
        ));
    }

    lines.push(String::new());
    let unread = result.all_unread_inputs();
    push_gaps(&mut lines, &result.warnings, &unread);
    lines.push("## Findings".to_string());
    lines.push(String::new());

    if result.summary.total_matches == 0 {
        lines.push(no_matches(
            "No vulnerability matches across workspace.",
            result.summary.total_components,
            &Gaps {
                unverified: result.summary.total_unverified,
                place: " across the workspace",
                unread: unread.len(),
                rpm: result.has_unread_rpm(),
                kev_outdated: result.kev_outdated(),
            },
        ));
    } else {
        lines.push(
            "| Project | Package | Version | ID | Severity | Exploited (KEV/EUVD) | Fix |"
                .to_string(),
        );
        lines.push("|---|---|---|---|---|---|---|".to_string());
        for p in &result.projects {
            for m in &p.result.matches {
                let pkg = markdown_code(m.component_name.as_deref().unwrap_or(&m.purl));
                let ver = markdown_code(m.component_version.as_deref().unwrap_or(""));
                let id = markdown_code(m.cve_id.as_deref().or(m.osv_id.as_deref()).unwrap_or(""));
                let sev = markdown_code(m.severity.as_deref().unwrap_or(""));
                let exploited = exploited_badge(m.in_kev, m.in_euvd_kev);
                let fix = markdown_code(&fixed_in(m));
                lines.push(format!(
                    "| {} | {pkg} | {ver} | {id} | {sev} | {exploited} | {fix} |",
                    markdown_code(&p.relative_path)
                ));
            }
        }
    }

    let mut out = lines.join("\n");
    out.push('\n');
    out
}
