//! Handler for `ward scan` (unified single-target and monorepo workspace flows).

use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use ward_core::cache::Cache;
use ward_core::error::Result as CoreResult;
use ward_core::models::{FailOn, OutputFormat, SbomEntity, ScanResult, UnreadInput, VulnMatch};
use ward_core::providers::remote_image_target;
use ward_core::report::{format_payload, format_workspace_payload, infer_format_from_path};
use ward_core::sanitize::terminal;
use ward_core::sbom::{Profile, bsi_compliance_warnings, compliance_warnings};
use ward_core::scope::Scope;
use ward_core::workspace::{WorkspaceScanResult, discover_workspace_scoped, run_workspace_scan};
use ward_core::{ScanOptions, run_scan};

use crate::cli::{FormatArg, LogArgs, OutputSpec, ScanArgs};
use crate::commands::{
    apply_cdx_version, exit_with, is_detached_signable, is_signable, load_sign_key, sign_payload,
    write_detached_signature,
};
use crate::{guide, render};

enum ScanOutcome {
    Single(Box<ScanResult>),
    Workspace(WorkspaceScanResult),
}

impl ScanOutcome {
    fn save_to_cache(&self, cache: &Cache) -> CoreResult<()> {
        match self {
            Self::Single(res) => {
                cache.save_scan(res)?;
            }
            Self::Workspace(ws) => {
                cache.save_workspace_scan(ws)?;
            }
        }
        Ok(())
    }

    fn print_table(&self) {
        match self {
            Self::Single(res) => render::print_table(res),
            Self::Workspace(ws) => render::print_workspace_table(ws),
        }
    }

    fn format_payload(&self, fmt: OutputFormat) -> CoreResult<String> {
        match self {
            Self::Single(res) => format_payload(res, fmt),
            Self::Workspace(ws) => format_workspace_payload(ws, fmt),
        }
    }

    fn apply_vex(&mut self, vex: &ward_core::vexfile::VexInput) -> usize {
        match self {
            Self::Single(res) => vex.apply(res),
            Self::Workspace(ws) => vex.apply_workspace(ws),
        }
    }

    fn bsi_warnings(&self, profiles: &[Profile], signed: bool) -> Vec<String> {
        let check = |sbom: &ward_core::models::SbomDocument| {
            // The signature is attached to the serialized output, not the in-memory document,
            // so mark it here to keep the signature check truthful.
            let mut sbom = sbom.clone();
            if signed {
                sbom.raw
                    .insert("signature".to_string(), serde_json::Value::Bool(true));
            }
            let sbom = &sbom;
            if profiles.is_empty() {
                bsi_compliance_warnings(sbom)
            } else {
                compliance_warnings(sbom, profiles)
            }
        };
        match self {
            Self::Single(res) => check(&res.sbom),
            Self::Workspace(ws) => check(&ws.merged_sbom()),
        }
    }

    fn print_completion_banner(&self, to_stderr: bool) {
        match self {
            Self::Single(res) => render::print_completion_banner(res, to_stderr),
            Self::Workspace(ws) => render::print_workspace_completion_banner(ws, to_stderr),
        }
    }

    fn unverified_count(&self) -> usize {
        match self {
            Self::Single(res) => res.unverified_components.len(),
            Self::Workspace(ws) => ws.summary.total_unverified,
        }
    }

    fn unread_inputs(&self) -> Vec<UnreadInput> {
        match self {
            Self::Single(res) => res.sbom.unread_inputs.clone(),
            Self::Workspace(ws) => ws.all_unread_inputs(),
        }
    }

    /// Warnings for stderr, when the table that normally shows them is not printed.
    fn warnings(&self) -> Vec<String> {
        match self {
            Self::Single(res) => res.warnings.clone(),
            Self::Workspace(ws) => ws
                .projects
                .iter()
                .flat_map(|p| {
                    p.result
                        .warnings
                        .iter()
                        .map(|w| format!("[{}] {w}", p.relative_path))
                })
                .chain(ws.warnings.iter().cloned())
                .collect(),
        }
    }

    fn kev_outdated(&self) -> bool {
        match self {
            Self::Single(res) => res.kev_outdated(),
            Self::Workspace(ws) => ws.kev_outdated(),
        }
    }

    fn count_matches(&self, predicate: fn(&VulnMatch) -> bool) -> usize {
        let count = |res: &ScanResult| res.matches.iter().filter(|m| predicate(m)).count();
        match self {
            Self::Single(res) => count(res),
            Self::Workspace(ws) => ws.projects.iter().map(|p| count(&p.result)).sum(),
        }
    }

    fn fails(&self, threshold: FailOn) -> bool {
        match self {
            Self::Single(res) => res.fails(threshold),
            Self::Workspace(ws) => ws.fails(threshold),
        }
    }

    fn license_violations(&self, deny: &[String]) -> Vec<ward_core::licenses::Violation> {
        use ward_core::licenses::find_violations;
        match self {
            Self::Single(res) => find_violations(&res.sbom.components, deny),
            Self::Workspace(ws) => ws
                .projects
                .iter()
                .flat_map(|p| find_violations(&p.result.sbom.components, deny))
                .collect(),
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Self::Single(_) => "Scan",
            Self::Workspace(_) => "Workspace scan",
        }
    }
}

fn write_stdout_payload(payload: &str) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(payload.as_bytes())?;
    if !payload.ends_with('\n') {
        stdout.write_all(b"\n")?;
    }
    stdout.flush()
}

/// Resolve every `--output` destination to a concrete format before scanning, so a typo fails fast.
fn resolve_outputs(
    specs: &[OutputSpec],
) -> Result<Vec<(OutputFormat, std::path::PathBuf)>, String> {
    specs
        .iter()
        .map(|spec| {
            let fmt = match spec.format {
                Some(FormatArg::Table) => {
                    return Err(format!(
                        "Cannot write `table` to '{}'. Use a file format ({}) or drop `--output` to print the table.",
                        spec.path.display(),
                        OutputFormat::file_format_list()
                    ));
                }
                Some(fmt) => fmt.into(),
                None => infer_format_from_path(&spec.path).ok_or_else(|| {
                    format!(
                        "Cannot infer output format from '{}'. Use `--output FORMAT=PATH` with FORMAT in {{{}}} or a recognized extension ({}).",
                        spec.path.display(),
                        OutputFormat::file_format_list(),
                        OutputFormat::SUFFIXES
                            .iter()
                            .map(|(suffix, _)| *suffix)
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                })?,
            };
            Ok((fmt, spec.path.clone()))
        })
        .collect()
}

/// Resolve the effective target: `--dir` is the context root, and a relative `TARGET` that exists
/// inside it is taken from there (anything else, such as an image reference, stays as given).
fn resolve_target(dir: Option<&Path>, target: &str) -> String {
    let Some(dir) = dir else {
        return target.to_string();
    };
    if target == "." {
        return dir.to_string_lossy().into_owned();
    }
    let inside = dir.join(target);
    if !Path::new(target).is_absolute() && inside.exists() {
        return inside.to_string_lossy().into_owned();
    }
    target.to_string()
}

/// How the scan covers its target.
struct Plan {
    target: String,
    workspace: bool,
    scope: Scope,
}

/// Decide between a single-project and a workspace scan, and apply the scope.
fn plan(args: &ScanArgs, log: LogArgs) -> Result<Plan, String> {
    let target = resolve_target(args.scope.dir.as_deref(), &args.target);
    let mut scope = Scope {
        exclude: args.scope.exclude.clone(),
        projects: args.scope.project.clone(),
    };
    let root = Path::new(&target);
    if root.is_dir() {
        let added = scope.load_ignore_file(root);
        if added > 0 && log.verbose && !log.quiet {
            eprintln!(
                "ward: {added} pattern(s) from {}",
                ward_core::scope::IGNORE_FILE
            );
        }
    }
    if args.no_workspace {
        if !scope.projects.is_empty() {
            return Err("--project needs workspace detection; drop --no-workspace.".to_string());
        }
        return Ok(Plan {
            target,
            workspace: false,
            scope,
        });
    }
    if !root.is_dir() {
        if !scope.projects.is_empty() {
            return Err("--project only applies to a directory target.".to_string());
        }
        return Ok(Plan {
            target,
            workspace: false,
            scope,
        });
    }
    match discover_workspace_scoped(root, &scope) {
        Ok(projects) if projects.len() > 1 => Ok(Plan {
            target,
            workspace: true,
            scope,
        }),
        // One project selected explicitly: scan it on its own, as a plain single-project scan.
        Ok(projects) if !scope.projects.is_empty() => {
            let project = &projects[0];
            scope.projects.clear();
            Ok(Plan {
                target: project.path.to_string_lossy().into_owned(),
                workspace: false,
                scope,
            })
        }
        Ok(_) => Ok(Plan {
            target,
            workspace: false,
            scope,
        }),
        Err(err) if !scope.projects.is_empty() => Err(err.to_string()),
        Err(_) => Ok(Plan {
            target,
            workspace: false,
            scope,
        }),
    }
}

/// Execute `ward scan` (single target, or a monorepo workspace when the directory holds several projects).
pub fn run(args: ScanArgs, log: LogArgs) -> ExitCode {
    guide::maybe_print_first_run(log.quiet);

    let files = match resolve_outputs(&args.output.outputs) {
        Ok(files) => files,
        Err(msg) => return exit_with(2, Some(&msg)),
    };
    // Stdout: the explicit `--format`, else the table, unless files were requested instead.
    let stdout_format: Option<OutputFormat> = match args.output.format {
        Some(fmt) => Some(fmt.into()),
        None if files.is_empty() => Some(OutputFormat::Table),
        None => None,
    };
    let emitted: Vec<OutputFormat> = stdout_format
        .iter()
        .copied()
        .chain(files.iter().map(|(fmt, _)| *fmt))
        .collect();

    let sign_key = match load_sign_key(args.sign.sign_key.as_deref()) {
        Ok(key) => key,
        Err(msg) => return exit_with(2, Some(&msg)),
    };
    let signed = sign_key.is_some() && emitted.iter().any(|fmt| is_signable(*fmt));
    if sign_key.is_some() && !log.quiet {
        let detached = files.iter().any(|(fmt, _)| is_detached_signable(*fmt));
        if stdout_format.is_some_and(is_detached_signable) {
            eprintln!(
                "warn: openvex and csaf-vex are signed with a detached .sig file; stdout output stays unsigned."
            );
        } else if !signed && !detached && args.output.bundle.is_none() {
            eprintln!(
                "warn: signing applies to cyclonedx, vex, openvex and csaf-vex files; nothing requested is signable."
            );
        }
    }

    let cache = match Cache::open_default() {
        Ok(c) => c,
        Err(err) => return exit_with(2, Some(&err.to_string())),
    };

    let Plan {
        target,
        workspace,
        scope,
    } = match plan(&args, log) {
        Ok(plan) => plan,
        Err(msg) => return exit_with(2, Some(&msg)),
    };
    if log.verbose && !log.quiet {
        eprintln!(
            "ward: scanning target={} workspace={workspace} cache={}",
            target,
            cache.path().display()
        );
    }

    let env_or_arg = |arg: Option<&str>, env_key: &str| -> Option<String> {
        arg.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| {
                std::env::var(env_key)
                    .ok()
                    .map(|v| v.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
    };
    let sbom_author =
        env_or_arg(args.metadata.author.as_deref(), "WARD_SBOM_AUTHOR").map(|name| SbomEntity {
            name,
            email: env_or_arg(
                args.metadata.author_email.as_deref(),
                "WARD_SBOM_AUTHOR_EMAIL",
            ),
            url: None,
        });
    let sbom_supplier =
        env_or_arg(args.metadata.supplier.as_deref(), "WARD_SBOM_SUPPLIER").map(|name| {
            SbomEntity {
                name,
                email: None,
                url: env_or_arg(
                    args.metadata.supplier_url.as_deref(),
                    "WARD_SBOM_SUPPLIER_URL",
                ),
            }
        });

    if !log.quiet
        && let Some(image) = remote_image_target(&target)
    {
        eprintln!(
            "ward: '{}' is not a local path; scanning the remote image {}/{}:{}.",
            terminal(&target),
            image.registry,
            image.repository,
            image.reference
        );
    }

    let opts_target = target.clone();
    let opts = ScanOptions {
        target,
        scope,
        enrich: args.enrichment.providers(),
        sbom_author,
        sbom_supplier,
        hash_download: args.enrichment.hashes(),
        license_lookup: args.enrichment.licenses(),
    };

    let outcome = if workspace {
        match run_workspace_scan(&opts, &cache) {
            Ok(ws) => ScanOutcome::Workspace(ws),
            Err(err) => {
                let code = u8::try_from(err.exit_code()).unwrap_or(2);
                return exit_with(code, Some(&err.to_string()));
            }
        }
    } else {
        match run_scan(&opts, &cache) {
            Ok(res) => ScanOutcome::Single(Box::new(res)),
            Err(err) => {
                let code = u8::try_from(err.exit_code()).unwrap_or(2);
                return exit_with(code, Some(&err.to_string()));
            }
        }
    };

    let mut outcome = outcome;
    // Applied together: the CVEs of one advisory may be covered by statements in several files.
    let mut vex = ward_core::vexfile::VexInput::default();
    for path in &args.vex {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                return exit_with(
                    2,
                    Some(&format!("cannot read VEX file '{}': {e}", path.display())),
                );
            }
        };
        match ward_core::vexfile::VexInput::parse(&text) {
            Ok(v) => vex.extend(v),
            Err(e) => return exit_with(2, Some(&format!("{}: {e}", path.display()))),
        }
    }
    if !args.vex.is_empty() {
        let suppressed = outcome.apply_vex(&vex);
        if !log.quiet {
            eprintln!(
                "ward: VEX {} — {suppressed} finding(s) suppressed ({} not_affected statement(s)).",
                args.vex
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
                vex.len()
            );
        }
    }

    if let Err(err) = outcome.save_to_cache(&cache) {
        return exit_with(2, Some(&err.to_string()));
    }

    // Serialize, retarget the CycloneDX version and sign (in that order: the signature covers the body).
    let render = |fmt: OutputFormat| -> Result<String, String> {
        outcome
            .format_payload(fmt)
            .map_err(|e| e.to_string())
            .and_then(|p| apply_cdx_version(p, fmt, args.sign.spec_version))
            .and_then(|p| sign_payload(p, fmt, sign_key.as_deref()))
    };

    for (fmt, path) in &files {
        let written = render(*fmt).and_then(|payload| {
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(path, &payload).map_err(|e| format!("{}: {e}", path.display()))?;
            match sign_key.as_deref() {
                Some(key) if is_detached_signable(*fmt) => {
                    write_detached_signature(path, payload.as_bytes(), key).map(Some)
                }
                _ => Ok(None),
            }
        });
        let signature_path = match written {
            Ok(sig) => sig,
            Err(msg) => return exit_with(2, Some(&msg)),
        };
        if !log.quiet {
            eprintln!("Wrote {} to {}", fmt.as_str(), path.display());
            if let Some(sig) = signature_path {
                eprintln!("Wrote detached signature to {}", sig.display());
            }
        }
    }

    match stdout_format {
        Some(OutputFormat::Table) => {
            if !log.quiet {
                outcome.print_table();
            }
        }
        Some(fmt) => match render(fmt) {
            Ok(payload) => {
                if let Err(err) = write_stdout_payload(&payload) {
                    return exit_with(2, Some(&err.to_string()));
                }
            }
            Err(msg) => return exit_with(2, Some(&msg)),
        },
        None => {}
    }

    if let Some(dir) = &args.output.bundle {
        let mut bundle_files: Vec<(String, Vec<u8>)> = Vec::new();
        for (name, fmt) in [
            ("sbom.cdx.json", OutputFormat::Cyclonedx),
            ("sbom.spdx3.json", OutputFormat::Spdx3),
            ("vex.cdx.json", OutputFormat::Vex),
            ("vex.csaf.json", OutputFormat::CsafVex),
        ] {
            match render(fmt) {
                Ok(p) => bundle_files.push((name.to_string(), p.into_bytes())),
                Err(msg) => return exit_with(2, Some(&format!("bundle {name}: {msg}"))),
            }
        }
        if let Some(key) = sign_key.as_deref() {
            let csaf = bundle_files
                .iter()
                .find(|(name, _)| name == "vex.csaf.json");
            if let Some((name, content)) = csaf {
                match ward_core::sbom::signature::sign_detached(content, key) {
                    Ok(sig) => bundle_files.push((
                        format!("{name}{}", ward_core::sbom::signature::DETACHED_SUFFIX),
                        sig.into_bytes(),
                    )),
                    Err(err) => return exit_with(2, Some(&format!("bundle signature: {err}"))),
                }
            }
        }
        // The bundle is handed to third parties: name a local directory, not its path.
        let bundle_target = if std::path::Path::new(&opts_target).exists() {
            ward_core::workspace::folder_name(&opts_target)
        } else {
            opts_target.clone()
        };
        let generated_at = jiff::Timestamp::now().to_string();
        if let Err(err) =
            ward_core::bundle::write_bundle(dir, &bundle_target, &generated_at, &bundle_files)
        {
            return exit_with(2, Some(&format!("cannot write bundle: {err}")));
        }
        if let Some(key) = sign_key.as_deref() {
            let path = dir.join(ward_core::bundle::MANIFEST_NAME);
            let signed_manifest = std::fs::read(&path)
                .map_err(|e| e.to_string())
                .and_then(|content| write_detached_signature(&path, &content, key));
            if let Err(msg) = signed_manifest {
                return exit_with(2, Some(&format!("bundle signature: {msg}")));
            }
        }
        if !log.quiet {
            eprintln!(
                "ward: wrote evidence bundle ({} files + manifest.json) to {}",
                bundle_files.len(),
                dir.display()
            );
        }
    }

    if !log.quiet {
        if emitted
            .iter()
            .any(|fmt| matches!(fmt, OutputFormat::Cyclonedx | OutputFormat::Spdx))
        {
            let profiles: Vec<Profile> = args.policy.profile.iter().map(|p| (*p).into()).collect();
            for warning in outcome.bsi_warnings(&profiles, signed) {
                eprintln!("warn: {}", terminal(&warning));
            }
        }
        let to_stderr = stdout_format != Some(OutputFormat::Table);
        if to_stderr {
            for warning in outcome.warnings() {
                eprintln!("warn: {}", terminal(&warning));
            }
        }
        outcome.print_completion_banner(to_stderr);
    }

    let unverified = outcome.unverified_count();
    let unread = outcome.unread_inputs();
    let in_table = !log.quiet && stdout_format == Some(OutputFormat::Table);
    let silenced = log.quiet && args.policy.allow_partial;
    if !in_table && !silenced {
        for input in &unread {
            eprintln!(
                "not read: {}: {}",
                terminal(&input.path),
                terminal(&input.reason)
            );
        }
    }
    if !unread.is_empty() && !args.policy.allow_partial {
        return exit_with(
            2,
            Some(&format!(
                "{} incomplete: {} input(s) could not be read. Fix them, exclude their folder, or pass --allow-partial.",
                outcome.label(),
                unread.len()
            )),
        );
    }
    if unverified > 0 && !args.policy.allow_partial {
        return exit_with(
            2,
            Some(&format!(
                "{} incomplete: {unverified} component(s) could not be verified. Re-run online or pass --allow-partial.",
                outcome.label()
            )),
        );
    }

    let kev_outdated = outcome.kev_outdated();
    if kev_outdated && !args.policy.allow_partial {
        return exit_with(
            2,
            Some(&format!(
                "{} incomplete: the CISA KEV catalog is over {} days old and could not be refreshed. Re-run online or pass --allow-partial.",
                outcome.label(),
                ward_core::kev::KEV_MAX_AGE_DAYS
            )),
        );
    }

    let mut gaps = Vec::new();
    if unverified > 0 {
        gaps.push(format!("{unverified} component(s) not verified"));
    }
    if !unread.is_empty() {
        gaps.push(format!("{} input(s) not read", unread.len()));
    }
    if kev_outdated {
        gaps.push("outdated CISA KEV catalog".to_string());
    }
    if args.output.save_check && !gaps.is_empty() {
        // Even with --quiet: `ward review` would take the previous check for the latest one.
        eprintln!(
            "warn: check not saved: the scan is incomplete ({}).",
            gaps.join(", ")
        );
    } else if args.output.save_check
        && let Err(error) = outcome
            .format_payload(OutputFormat::Json)
            .map_err(|error| error.to_string())
            .and_then(|json| {
                super::checks::save(
                    &json,
                    serde_json::json!({
                        "target": args.target, "directory": args.scope.dir,
                        "project": args.scope.project, "exclude": args.scope.exclude,
                        "workspace": !args.no_workspace, "vex": args.vex,
                    }),
                )
                .map_err(|error| format!("cannot save the check: {error}"))
            })
            .map(|id| {
                if !log.quiet {
                    eprintln!("Saved check {id}");
                }
            })
    {
        return exit_with(2, Some(&error));
    }

    let violations = outcome.license_violations(&args.policy.license_deny);
    if !violations.is_empty() {
        for v in violations.iter().take(20) {
            eprintln!(
                "license denied: {} ({})",
                terminal(&v.component),
                terminal(&v.license)
            );
        }
        return exit_with(
            1,
            Some(&format!(
                "{} failed --license-deny: {} component(s) use a denied license.",
                outcome.label(),
                violations.len()
            )),
        );
    }

    let fail_on: FailOn = args.policy.fail_on.into();
    if !log.quiet && matches!(fail_on, FailOn::Critical | FailOn::High) {
        let unscored = outcome.count_matches(VulnMatch::is_unscored);
        if unscored > 0 {
            eprintln!(
                "warn: {unscored} finding(s) have no severity, so --fail-on {} does not consider them.",
                fail_on.as_str()
            );
        }
        let incomplete = outcome.count_matches(|m| m.score_incomplete);
        if incomplete > 0 {
            eprintln!(
                "warn: {incomplete} finding(s) cover CVEs without a known score, so --fail-on {} may underestimate them.",
                fail_on.as_str()
            );
        }
    }
    if outcome.fails(fail_on) {
        return exit_with(
            1,
            Some(&format!(
                "{} failed --fail-on {}.",
                outcome.label(),
                fail_on.as_str()
            )),
        );
    }

    ExitCode::SUCCESS
}
