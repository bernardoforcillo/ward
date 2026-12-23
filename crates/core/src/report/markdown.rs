//! Markdown report rendering for single-target and workspace scans (PR/MR comments).

use crate::models::{ScanResult, UnreadInput, VulnMatch};
use crate::report::{
    DISCLAIMER, LIFECYCLE_NOTE, LifecycleRow, fixed_in, lifecycle_rows, open_vex_status,
    severity_text, triaged_rows, vex_summary,
};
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

/// The advisory ID, with the status a VEX statement gives an open finding.
fn id_cell(m: &VulnMatch) -> String {
    let id = markdown_code(m.cve_id.as_deref().or(m.osv_id.as_deref()).unwrap_or(""));
    match open_vex_status(m) {
        Some(status) => format!("{id} (VEX: {})", markdown_code(&status)),
        None => id,
    }
}

/// The findings a VEX statement rules out, each with the path of its project in a workspace.
fn push_triaged(lines: &mut Vec<String>, rows: &[(Option<&str>, &VulnMatch)]) {
    if rows.is_empty() {
        return;
    }
    let workspace = rows.iter().any(|(project, _)| project.is_some());
    let (head, rule) = if workspace {
        ("| Project ", "|---")
    } else {
        ("", "")
    };
    lines.extend([
        String::new(),
        "## Triaged by VEX".to_string(),
        String::new(),
        "Not counted as open findings. The reasons are those of the applied VEX statements."
            .to_string(),
        String::new(),
        format!("{head}| Package | Version | ID | Exploited (KEV/EUVD) | VEX status |"),
        format!("{rule}|---|---|---|---|---|"),
    ]);
    for row in triaged_rows(rows.iter().copied()) {
        let m = row.finding();
        let project = row
            .project
            .map_or_else(String::new, |p| format!("| {} ", markdown_code(p)));
        let mut id = markdown_code(row.id().unwrap_or(""));
        if row.cves() > 1 {
            id.push_str(&format!(" ({} CVEs)", row.cves()));
        }
        let (in_kev, in_euvd_kev) = row.exploited();
        let mut exploited = exploited_badge(in_kev, in_euvd_kev).to_string();
        if let Some(cves) = row.exploited_cves() {
            exploited.push_str(&format!(" {}", markdown_code(&cves)));
        }
        lines.push(format!(
            "{project}| {} | {} | {id} | {exploited} | {} |",
            markdown_code(m.component_name.as_deref().unwrap_or(&m.purl)),
            markdown_code(m.component_version.as_deref().unwrap_or("")),
            markdown_code(&vex_summary(m)),
        ));
    }
}

/// End of the line with the counts when packages are known to be malicious.
fn malicious_count(packages: usize) -> String {
    match packages {
        0 => String::new(),
        packages => format!(" · **Malicious packages: {packages}**"),
    }
}

/// Packages that their lockfiles mark as deprecated, each with the path of its project in a workspace.
fn push_lifecycle(lines: &mut Vec<String>, rows: &[LifecycleRow<'_>]) {
    /// A comment on a pull request has a size limit, and the findings matter more.
    const MAX_ROWS: usize = 50;
    if rows.is_empty() {
        return;
    }
    let workspace = rows.iter().any(|row| row.project.is_some());
    let (head, rule) = if workspace {
        ("| Project ", "|---")
    } else {
        ("", "")
    };
    lines.extend([
        String::new(),
        "## Deprecated packages".to_string(),
        String::new(),
        LIFECYCLE_NOTE.to_string(),
        String::new(),
        format!("{head}| Package | Version | Status |"),
        format!("{rule}|---|---|---|"),
    ]);
    for row in rows.iter().take(MAX_ROWS) {
        let project = row
            .project
            .map_or_else(String::new, |p| format!("| {} ", markdown_code(p)));
        lines.push(format!(
            "{project}| {} | {} | {} |",
            markdown_code(&row.component.name),
            markdown_code(row.component.version.as_deref().unwrap_or("")),
            markdown_code(&row.text),
        ));
    }
    if rows.len() > MAX_ROWS {
        lines.extend([
            String::new(),
            format!(
                "{} more in the JSON result and the CycloneDX SBOM.",
                rows.len() - MAX_ROWS
            ),
        ]);
    }
}

/// What a scan did not cover.
struct Gaps {
    unverified: usize,
    /// Where the unverified components are, in a workspace report.
    place: &'static str,
    unread: usize,
    /// Which RPM packages were not checked.
    rpm: Option<String>,
    kev_outdated: bool,
}

/// Verdict when there are no matches. `clean` is only for a scan without gaps.
fn no_matches(clean: &str, looked_up: usize, gaps: &Gaps) -> String {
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
    missing.extend(gaps.rpm.clone());
    if gaps.kev_outdated {
        missing.push("the CISA KEV catalog is outdated".to_string());
    }
    if !missing.is_empty() {
        let scope = if gaps.unverified > 0 {
            " among verified components"
        } else if gaps.unread > 0 || gaps.rpm.is_some() {
            " in what was read"
        } else {
            ""
        };
        format!(
            "No vulnerability matches{scope}; {}.",
            missing.join(" and ")
        )
    } else if looked_up == 0 {
        "Nothing was checked: no supported dependency files were found, or none of their packages could be looked up."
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
            "Components: {} · Matches: {} · Exploited (KEV/EUVD): {} · Unverified: {}{}",
            result.sbom.components.len(),
            result.matches.len(),
            result.kev_hits().len(),
            result.unverified_components.len(),
            malicious_count(result.malicious_packages().len())
        ),
        String::new(),
    ];

    push_gaps(&mut lines, &result.warnings, &result.sbom.unread_inputs);

    if result.matches.is_empty() {
        lines.push(no_matches(
            if result.triaged.is_empty() {
                "No vulnerability matches found."
            } else {
                "No open vulnerability matches."
            },
            result.looked_up(),
            &Gaps {
                unverified: result.unverified_components.len(),
                place: "",
                unread: result.sbom.unread_inputs.len(),
                rpm: result.unchecked_rpm(),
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
                let id = id_cell(m);
                let sev = markdown_code(&severity_text(m).unwrap_or_default());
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
                let id = id_cell(m);
                let sev = markdown_code(&severity_text(m).unwrap_or_default());
                let exploited = exploited_badge(m.in_kev, m.in_euvd_kev);
                let fix = markdown_code(&fixed_in(m));
                lines.push(format!(
                    "| {pkg} | {ver} | {id} | {sev} | {exploited} | {fix} |"
                ));
            }
        }
    }

    let triaged: Vec<_> = result.triaged.iter().map(|m| (None, m)).collect();
    push_triaged(&mut lines, &triaged);
    push_lifecycle(&mut lines, &lifecycle_rows([(None, &result.sbom)]));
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
            "Projects: {} · Ecosystems: {} · Components: {} · Matches: {} · Exploited (KEV/EUVD): {} · Unverified: {}{}",
            result.summary.project_count,
            ecosystems,
            result.summary.total_components,
            result.summary.total_matches,
            result.summary.total_kev_hits,
            result.summary.total_unverified,
            malicious_count(result.malicious_packages().len())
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

    let triaged: Vec<_> = result
        .projects
        .iter()
        .flat_map(|p| {
            let path = Some(p.relative_path.as_str());
            p.result.triaged.iter().map(move |m| (path, m))
        })
        .collect();
    if result.summary.total_matches == 0 {
        lines.push(no_matches(
            if triaged.is_empty() {
                "No vulnerability matches across workspace."
            } else {
                "No open vulnerability matches across workspace."
            },
            result.looked_up(),
            &Gaps {
                unverified: result.summary.total_unverified,
                place: " across the workspace",
                unread: unread.len(),
                rpm: result.unchecked_rpm(),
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
                let id = id_cell(m);
                let sev = markdown_code(&severity_text(m).unwrap_or_default());
                let exploited = exploited_badge(m.in_kev, m.in_euvd_kev);
                let fix = markdown_code(&fixed_in(m));
                lines.push(format!(
                    "| {} | {pkg} | {ver} | {id} | {sev} | {exploited} | {fix} |",
                    markdown_code(&p.relative_path)
                ));
            }
        }
    }

    push_triaged(&mut lines, &triaged);
    let sboms = result.projects.iter();
    let sboms = sboms.map(|p| (Some(p.relative_path.as_str()), &p.result.sbom));
    push_lifecycle(&mut lines, &lifecycle_rows(sboms));
    let mut out = lines.join("\n");
    out.push('\n');
    out
}
