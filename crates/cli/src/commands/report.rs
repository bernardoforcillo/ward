//! Handler for `ward report`.

use std::process::ExitCode;

use ward_core::cache::Cache;
use ward_core::models::OutputFormat;
use ward_core::report::{
    check_looked_up, format_payload, format_workspace_payload, missing_document,
    missing_workspace_document, requires_findings,
};
use ward_core::review::Report;
use ward_core::sanitize::terminal;
use ward_core::sbom::bsi_compliance_warnings;

use crate::cli::{LogArgs, ReportArgs};
use crate::commands::{
    apply_cdx_version, drops_signature, exit_with, is_signable, load_sign_key, sign_payload,
};
use crate::{guide, render};

/// Execute `ward report`: render the whole last scan, single-target or workspace.
pub fn run(args: ReportArgs, log: LogArgs) -> ExitCode {
    guide::maybe_print_first_run(log.quiet);
    let cache = match Cache::open_default() {
        Ok(c) => c,
        Err(err) => return exit_with(2, Some(&err.to_string())),
    };
    let mut report = match cache.last_scan() {
        Ok(Some(report)) => report,
        Ok(None) => return exit_with(2, Some("No cached scans. Run `ward scan .` first.")),
        Err(err) => return exit_with(2, Some(&err.to_string())),
    };

    let format: OutputFormat = args.format.into();
    let sign_key = match load_sign_key(args.sign.sign_key.as_deref()) {
        Ok(key) => key,
        Err(msg) => return exit_with(2, Some(&msg)),
    };
    if sign_key.is_some() && !is_signable(format) && !log.quiet {
        eprintln!(
            "warn: signing applies only to --format cyclonedx or vex; {} output stays unsigned.",
            format.as_str()
        );
    }
    if format == OutputFormat::Table {
        let printed = match &report {
            Report::Single(scan) => render::print_table(scan),
            Report::Workspace(ws) => render::print_workspace_table(ws),
        };
        return match printed {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => exit_with(2, Some(&format!("cannot write to stdout: {err}"))),
        };
    }

    if let Err(err) = check_looked_up(format, report.not_looked_up()) {
        return exit_with(2, Some(&err.to_string()));
    }
    let missing = match &report {
        Report::Single(scan) => missing_document(scan, format),
        Report::Workspace(ws) => missing_workspace_document(ws, format),
    };
    if let Some(reason) = missing {
        if requires_findings(format) {
            eprintln!("ward: {reason}.");
            return ExitCode::SUCCESS;
        }
        // The last scan was incomplete.
        return exit_with(2, Some(&format!("{reason}.")));
    }

    if let Report::Single(scan) = &mut report
        && format == OutputFormat::Cyclonedx
        && drops_signature(&scan.sbom, args.sign.spec_version, sign_key.as_deref())
    {
        scan.sbom.raw.remove("signature");
    }
    let payload = match &report {
        Report::Single(scan) => format_payload(scan, format),
        Report::Workspace(ws) => format_workspace_payload(ws, format),
    };
    let payload = payload
        .map_err(|err| err.to_string())
        .and_then(|p| apply_cdx_version(p, format, args.sign.spec_version))
        .and_then(|p| sign_payload(p, format, sign_key.as_deref()));
    match payload {
        Ok(payload) => println!("{payload}"),
        Err(msg) => return exit_with(2, Some(&msg)),
    }
    if matches!(format, OutputFormat::Cyclonedx | OutputFormat::Spdx) {
        let warnings = match &report {
            Report::Single(scan) => bsi_compliance_warnings(&scan.sbom),
            Report::Workspace(ws) => bsi_compliance_warnings(&ws.merged_sbom()),
        };
        for warning in warnings {
            eprintln!("warn: {}", terminal(&warning));
        }
    }
    ExitCode::SUCCESS
}
