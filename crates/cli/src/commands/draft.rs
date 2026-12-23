//! Handler for `ward draft`.

use std::io::{self, Write};
use std::process::ExitCode;

use ward_core::report::{parse_cve, render_draft};

use super::checks;
use crate::cli::DraftArgs;
use crate::commands::{exit_with, unless_reader_left};

/// Execute `ward draft`: exit 0 with a draft, 2 when the report has no such finding, or when saved
/// checks could not be read (the draft is printed and names them).
pub fn run(args: DraftArgs) -> ExitCode {
    let Some(cve) = parse_cve(&args.cve) else {
        return exit_with(2, Some(&format!("'{}' is not a CVE ID.", args.cve)));
    };
    let loaded = match checks::current(args.report.as_deref()) {
        Ok(loaded) => loaded,
        Err(error) => return exit_with(2, Some(&error.to_string())),
    };
    let seen = checks::first_sightings(loaded.report.target(), &cve);
    let Some(draft) = render_draft(&loaded.report, &loaded.name, &cve, &seen) else {
        return exit_with(
            2,
            Some(&format!("{} has no finding about {cve}.", loaded.name)),
        );
    };
    let written = io::stdout().lock().write_all(draft.as_bytes());
    if let Err(error) = unless_reader_left(written) {
        return exit_with(2, Some(&error.to_string()));
    }
    if !seen.problems.is_empty() {
        return exit_with(
            2,
            Some(&format!(
                "The times in the draft are incomplete: {} problem(s) reading the check history, e.g. {}",
                seen.problems.len(),
                seen.problems[0]
            )),
        );
    }
    ExitCode::SUCCESS
}
