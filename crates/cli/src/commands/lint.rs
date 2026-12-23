//! Handler for `ward sbom lint`.

use std::process::ExitCode;

use ward_core::models::SbomDocument;
use ward_core::sbom::cyclonedx::{load_cyclonedx_file, parse_cyclonedx};
use ward_core::sbom::{Profile, parse_spdx, profile_reports};

use crate::cli::LintArgs;
use crate::commands::exit_with;

/// Execute `ward sbom lint`.
pub fn run(args: LintArgs) -> ExitCode {
    let Some(document) = load_document(&args.file) else {
        return exit_with(
            2,
            Some(&format!(
                "'{}' is not a readable CycloneDX or SPDX JSON file.",
                args.file.display()
            )),
        );
    };
    let profiles: Vec<Profile> = if args.profile.is_empty() {
        Profile::ALL.to_vec()
    } else {
        args.profile.iter().map(|p| (*p).into()).collect()
    };

    let mut failed = false;
    println!(
        "{}: {} component(s)",
        args.file.display(),
        document.components.len()
    );
    for report in profile_reports(&document, &profiles) {
        println!(
            "{:<8} {:>3}%  {}/{} checks  ({})",
            report.profile.key(),
            report.score(),
            report.passed,
            report.total,
            report.profile.label()
        );
        for failure in &report.failures {
            println!("           - {failure}");
        }
        for note in &report.notes {
            println!("           note: {note}");
        }
        failed |= !report.failures.is_empty();
    }

    if failed && args.strict {
        return exit_with(1, Some("sbom lint: one or more checks failed (--strict)."));
    }
    ExitCode::SUCCESS
}

/// Read a CycloneDX, SPDX 2.3 or SPDX 3.0.1 JSON file.
fn load_document(path: &std::path::Path) -> Option<SbomDocument> {
    if let Some(payload) = load_cyclonedx_file(path) {
        return Some(parse_cyclonedx(&payload));
    }
    let text = std::fs::read_to_string(path).ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    parse_spdx(value.as_object()?)
}
