//! Handler for `ward scan` (unified single-target and monorepo workspace flows).

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ward_core::cache::Cache;
use ward_core::error::Result as CoreResult;
use ward_core::models::{FailOn, OutputFormat, SbomEntity, ScanResult, UnreadInput, VulnMatch};
use ward_core::providers::remote_image_target;
use ward_core::report::{
    check_looked_up, format_payload, format_workspace_payload, infer_format_from_path,
    missing_document, missing_workspace_document,
};
use ward_core::sanitize::terminal;
use ward_core::sbom::{Profile, bsi_compliance_warnings, compliance_warnings};
use ward_core::scope::Scope;
use ward_core::vexfile::{ROOT_FILE, VexInput};
use ward_core::workspace::{
    WorkspaceProject, WorkspaceScanResult, discover_workspace_scoped, scan_projects,
};
use ward_core::{ScanOptions, run_scan};

use crate::cli::{FormatArg, LogArgs, OutputSpec, ScanArgs};
use crate::commands::{
    apply_cdx_version, drops_signature, exit_with, is_detached_signable, is_signable,
    load_sign_key, sign_payload, unless_reader_left, write_detached_signature,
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

    fn print_table(&self) -> io::Result<()> {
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

    fn apply_vex(&mut self, vex: &VexInput) -> usize {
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

    /// Why no `fmt` document can be written for this scan, if so.
    fn no_document(&self, fmt: OutputFormat) -> Option<String> {
        match self {
            Self::Single(res) => missing_document(res, fmt),
            Self::Workspace(ws) => missing_workspace_document(ws, fmt),
        }
    }

    /// The Ward JSON result for a document that is handed on: `label` replaces the local path.
    fn shareable_json(&self, label: &str) -> CoreResult<String> {
        match self {
            Self::Single(res) => {
                let mut res = res.clone();
                res.target = label.to_string();
                format_payload(&res, OutputFormat::Json)
            }
            Self::Workspace(ws) => {
                let mut ws = ws.clone();
                ws.root = label.to_string();
                for project in &mut ws.projects {
                    project.result.target.clone_from(&project.relative_path);
                }
                format_workspace_payload(&ws, OutputFormat::Json)
            }
        }
    }

    /// Name and version of the scanned product, as the SBOM states them.
    fn product(&self) -> (Option<String>, Option<String>) {
        let metadata = match self {
            Self::Single(res) => res.sbom.metadata.clone(),
            Self::Workspace(ws) => ws.merged_sbom().metadata,
        };
        (metadata.name, metadata.version)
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

    fn kev_unavailable(&self) -> bool {
        match self {
            Self::Single(res) => res.kev_unavailable(),
            Self::Workspace(ws) => ws.kev_unavailable(),
        }
    }

    fn count_matches(&self, predicate: impl Fn(&VulnMatch) -> bool) -> usize {
        let count = |res: &ScanResult| res.matches.iter().filter(|m| predicate(m)).count();
        match self {
            Self::Single(res) => count(res),
            Self::Workspace(ws) => ws.projects.iter().map(|p| count(&p.result)).sum(),
        }
    }

    fn fails_where(&self, threshold: FailOn, counts: impl Fn(&VulnMatch) -> bool) -> bool {
        match self {
            Self::Single(res) => res.fails_where(threshold, counts),
            Self::Workspace(ws) => ws.fails_where(threshold, counts),
        }
    }

    /// Known malicious packages when they are why the scan fails `threshold`, and whether it would
    /// fail without them too, with the findings that `counts` holds for.
    fn malicious_reason(
        &self,
        threshold: FailOn,
        counts: impl Fn(&VulnMatch) -> bool,
    ) -> Option<String> {
        let packages = match self {
            Self::Single(res) => res.malicious_packages(),
            Self::Workspace(ws) => ws.malicious_packages(),
        };
        let others = match self.fails_where(threshold, |m| !m.is_malicious() && counts(m)) {
            true => ", and other findings",
            false => "",
        };
        render::malicious_text(&packages).map(|text| format!("{text}{others}"))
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

    /// Warning about licenses that `--license-deny` cannot be compared with, if there are any.
    fn unreadable_licenses(&self) -> Option<String> {
        let components: Box<dyn Iterator<Item = _>> = match self {
            Self::Single(res) => Box::new(std::iter::once(&res.sbom.components)),
            Self::Workspace(ws) => Box::new(ws.projects.iter().map(|p| &p.result.sbom.components)),
        };
        let mut found: BTreeMap<String, usize> = BTreeMap::new();
        for list in components {
            for (license, count) in ward_core::licenses::unreadable_licenses(list) {
                *found.entry(license).or_default() += count;
            }
        }
        let mut licenses: Vec<(String, usize)> = found.into_iter().collect();
        licenses.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
        let named = |(license, count): &(String, usize)| {
            let start: String = license.chars().take(60).collect();
            format!("{} ({count})", terminal(&start))
        };
        let shown: Vec<String> = licenses.iter().take(5).map(named).collect();
        let more = match licenses.len().saturating_sub(shown.len()) {
            0 => String::new(),
            more => format!(" and {more} more"),
        };
        let total: usize = licenses.iter().map(|(_, count)| count).sum();
        (total > 0).then(|| {
            format!(
                "--license-deny may miss {total} declared license(s) that are not SPDX expressions: {}{more}.",
                shown.join(", ")
            )
        })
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
    let mut write = || {
        stdout.write_all(payload.as_bytes())?;
        if !payload.ends_with('\n') {
            stdout.write_all(b"\n")?;
        }
        stdout.flush()
    };
    unless_reader_left(write())
}

/// Remove the document (and its signature) that an earlier scan left at an `--output` path, so an
/// old VEX is not mistaken for the current result. Returns whether there was one, and the files
/// that were left in place.
fn remove_stale_output(path: &Path) -> Result<(bool, Vec<PathBuf>), String> {
    let mut removed = false;
    let mut kept = Vec::new();
    for file in [path.to_path_buf(), signature_path(path)] {
        // Regular files only: a link or a device such as /dev/stdout may not be ours to remove.
        if std::fs::symlink_metadata(&file).is_ok_and(|meta| meta.is_file()) {
            std::fs::remove_file(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            removed = true;
        } else if std::fs::metadata(&file).map_or_else(
            |e| e.kind() != io::ErrorKind::NotFound,
            |meta| meta.is_file() && meta.len() > 0,
        ) {
            kept.push(file);
        }
    }
    Ok((removed, kept))
}

fn signature_path(path: &Path) -> PathBuf {
    let mut signature = path.as_os_str().to_owned();
    signature.push(ward_core::sbom::signature::DETACHED_SUFFIX);
    signature.into()
}

/// Refuse an `--output` file that is also a VEX input: the triage decisions in it would be replaced
/// by the result, which has only those that match a finding, or removed.
fn check_outputs_spare_inputs(
    files: &[(OutputFormat, PathBuf)],
    vex: &[PathBuf],
) -> Result<(), String> {
    let same = |a: &Path, b: &Path| match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b && a.is_file(),
        _ => false,
    };
    for (_, output) in files {
        let signature = signature_path(output);
        if let Some(input) = vex
            .iter()
            .find(|input| same(output, input) || same(&signature, input))
        {
            return Err(format!(
                "'{}' is read {}, so --output must not replace it. Choose another output file.",
                input.display(),
                if input.ends_with(ROOT_FILE) {
                    "with --vex or from the scan root (see --no-vex)"
                } else {
                    "with --vex"
                }
            ));
        }
    }
    Ok(())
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

/// The VEX file at the root of the directory the user chose, if it applies: not with `--no-vex`, and
/// not when `--vex` names it already. Files deeper in the tree are never applied on their own,
/// because a dependency or a nested repository could rule out its own findings with them.
fn root_vex_file(args: &ScanArgs) -> Option<PathBuf> {
    let root = PathBuf::from(resolve_target(args.scope.dir.as_deref(), &args.target));
    let file = root.join(ROOT_FILE);
    if args.no_vex || !root.is_dir() || std::fs::symlink_metadata(&file).is_err() {
        return None;
    }
    let real = file.canonicalize().ok();
    let named = args
        .vex
        .iter()
        .any(|path| real.is_some() && path.canonicalize().ok() == real);
    (!named).then_some(file)
}

/// How the scan covers its target.
struct Plan {
    target: String,
    /// The projects of a workspace scan; `None` for a scan of the target as a whole.
    workspace: Option<Vec<WorkspaceProject>>,
    scope: Scope,
}

/// Decide between a single-project and a workspace scan, and apply the scope.
fn plan(args: &ScanArgs, log: LogArgs) -> Result<Plan, String> {
    let target = resolve_target(args.scope.dir.as_deref(), &args.target);
    let mut scope = Scope {
        exclude: args.scope.exclude.clone(),
        projects: args.scope.project.clone(),
        github_actions: args.scope.github_actions,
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
            workspace: None,
            scope,
        });
    }
    if !root.is_dir() {
        if !scope.projects.is_empty() {
            return Err("--project only applies to a directory target.".to_string());
        }
        return Ok(Plan {
            target,
            workspace: None,
            scope,
        });
    }
    match discover_workspace_scoped(root, &scope) {
        Ok(projects) if projects.len() > 1 => Ok(Plan {
            target,
            workspace: Some(projects),
            scope,
        }),
        // One project selected explicitly: scan it on its own, as a plain single-project scan.
        Ok(projects) if !scope.projects.is_empty() => {
            let project = &projects[0];
            scope.projects.clear();
            Ok(Plan {
                target: project.path.to_string_lossy().into_owned(),
                workspace: None,
                scope,
            })
        }
        Ok(_) => Ok(Plan {
            target,
            workspace: None,
            scope,
        }),
        Err(err) if !scope.projects.is_empty() => Err(err.to_string()),
        Err(_) => Ok(Plan {
            target,
            workspace: None,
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
    // An inventory has no findings to rule out.
    let root_vex = root_vex_file(&args).filter(|_| !args.sbom_only);
    let vex_files: Vec<PathBuf> = args.vex.iter().chain(&root_vex).cloned().collect();
    if let Err(msg) = check_outputs_spare_inputs(&files, &vex_files) {
        return exit_with(2, Some(&msg));
    }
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

    for fmt in &emitted {
        if let Err(err) = check_looked_up(*fmt, args.sbom_only) {
            return exit_with(2, Some(&err.to_string()));
        }
    }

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
            "ward: scanning target={} workspace={} cache={}",
            target,
            workspace.is_some(),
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
        sbom_only: args.sbom_only,
        notice: (!log.quiet).then_some(|text: &str| eprintln!("ward: {text}")),
    };

    let outcome = if let Some(projects) = workspace {
        match scan_projects(&opts, &cache, projects) {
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
    let mut vex = VexInput::default();
    let mut vex_inputs: Vec<Vec<u8>> = Vec::new();
    if let Some(file) = root_vex.as_ref().filter(|file| !file.is_file()) {
        let file = terminal(&file.display().to_string());
        return exit_with(
            2,
            Some(&format!("{file} is not a file. Use --no-vex to ignore it.")),
        );
    }
    for path in &vex_files {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                return exit_with(
                    2,
                    Some(&format!("cannot read VEX file '{}': {e}", path.display())),
                );
            }
        };
        match VexInput::parse(&text) {
            Ok(v) => vex.extend(v),
            Err(e) => return exit_with(2, Some(&format!("{}: {e}", path.display()))),
        }
        vex_inputs.push(text.into_bytes());
    }
    if !vex_files.is_empty() {
        let suppressed = outcome.apply_vex(&vex);
        if let Some(file) = &root_vex {
            // Even with --quiet: nothing on the command line says that this file is applied.
            eprintln!(
                "ward: applied {} from the scan root; its statements can rule out findings. Use --no-vex to ignore it.",
                terminal(&file.display().to_string())
            );
        }
        if !log.quiet {
            eprintln!(
                "ward: VEX {} — {suppressed} finding(s) suppressed ({} not_affected statement(s)).",
                vex_files
                    .iter()
                    .map(|path| terminal(&path.display().to_string()))
                    .collect::<Vec<_>>()
                    .join(", "),
                vex.len()
            );
        }
    }

    if let Err(err) = outcome.save_to_cache(&cache) {
        return exit_with(2, Some(&err.to_string()));
    }

    // The bundle has a CycloneDX file, too.
    let writes_cyclonedx =
        emitted.contains(&OutputFormat::Cyclonedx) || args.output.bundle.is_some();
    let mut unsigned = None;
    if let ScanOutcome::Single(res) = &outcome
        && writes_cyclonedx
        && drops_signature(&res.sbom, args.sign.spec_version, sign_key.as_deref())
    {
        let mut res = res.clone();
        res.sbom.raw.remove("signature");
        unsigned = Some(ScanOutcome::Single(res));
    }
    // Serialize, retarget the CycloneDX version and sign (in that order: the signature covers the body).
    let render = |fmt: OutputFormat| -> Result<String, String> {
        let outcome = match &unsigned {
            Some(unsigned) if fmt == OutputFormat::Cyclonedx => unsigned,
            _ => &outcome,
        };
        outcome
            .format_payload(fmt)
            .map_err(|e| e.to_string())
            .and_then(|p| apply_cdx_version(p, fmt, args.sign.spec_version))
            .and_then(|p| sign_payload(p, fmt, sign_key.as_deref()))
    };

    for (fmt, path) in &files {
        if let Some(reason) = outcome.no_document(*fmt) {
            let (removed, kept) = match remove_stale_output(path) {
                Ok(outcome) => outcome,
                Err(msg) => return exit_with(2, Some(&msg)),
            };
            eprintln!(
                "ward: {}: not written{}: {reason}.",
                terminal(&path.display().to_string()),
                if removed {
                    ", and the previous file was removed"
                } else {
                    ""
                }
            );
            for file in kept {
                eprintln!(
                    "warn: {}: the existing file is not from this scan and was left in place, because the path is a link.",
                    terminal(&file.display().to_string())
                );
            }
            continue;
        }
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
            if !log.quiet
                && let Err(err) = outcome.print_table()
            {
                return exit_with(2, Some(&format!("cannot write to stdout: {err}")));
            }
        }
        Some(fmt) => match outcome.no_document(fmt) {
            Some(reason) => eprintln!("ward: {reason}."),
            None => match render(fmt) {
                Ok(payload) => {
                    if let Err(err) = write_stdout_payload(&payload) {
                        return exit_with(2, Some(&err.to_string()));
                    }
                }
                Err(msg) => return exit_with(2, Some(&msg)),
            },
        },
        None => {}
    }

    let git_head = |dir: &Path, consequence: &str| {
        ward_core::bundle::git_head(dir).unwrap_or_else(|reason| {
            if !log.quiet {
                eprintln!("ward: {consequence}: {}.", terminal(&reason));
            }
            None
        })
    };
    if let Some(dir) = &args.output.bundle {
        use ward_core::bundle::{
            Bundle, CSAF_NAME, MANIFEST_NAME, RESULT_NAME, SBOM_NAME, VEX_NAME, vex_input_name,
        };
        // The bundle is handed to third parties: name a local directory, not its path.
        let bundle_target = if Path::new(&opts_target).exists() {
            ward_core::workspace::folder_name(&opts_target)
        } else {
            opts_target.clone()
        };
        let mut bundle_files: Vec<(String, Vec<u8>)> = Vec::new();
        let mut omitted = Vec::new();
        for (name, fmt) in [
            (SBOM_NAME, OutputFormat::Cyclonedx),
            ("sbom.spdx3.json", OutputFormat::Spdx3),
            (VEX_NAME, OutputFormat::Vex),
            (CSAF_NAME, OutputFormat::CsafVex),
        ] {
            if let Some(reason) = outcome.no_document(fmt) {
                omitted.push((name.to_string(), reason));
                continue;
            }
            match render(fmt) {
                Ok(p) => bundle_files.push((name.to_string(), p.into_bytes())),
                Err(msg) => return exit_with(2, Some(&format!("bundle {name}: {msg}"))),
            }
        }
        match outcome.shareable_json(&bundle_target) {
            Ok(json) => bundle_files.push((RESULT_NAME.to_string(), json.into_bytes())),
            Err(err) => return exit_with(2, Some(&format!("bundle {RESULT_NAME}: {err}"))),
        }
        for (index, content) in vex_inputs.into_iter().enumerate() {
            bundle_files.push((vex_input_name(index), content));
        }
        if let Some(key) = sign_key.as_deref() {
            let csaf = bundle_files.iter().find(|(name, _)| name == CSAF_NAME);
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
        let (product_name, product_version) = outcome.product();
        let target_dir = Path::new(&opts_target);
        let git_head = target_dir
            .is_dir()
            .then(|| git_head(target_dir, "the bundle manifest has no git_head"))
            .flatten()
            .map(|head| head.commit);
        let bundle = Bundle {
            target: bundle_target,
            generated_at: jiff::Timestamp::now().to_string(),
            product_name,
            product_version,
            git_head,
            files: bundle_files,
            omitted,
        };
        if let Err(err) = ward_core::bundle::write_bundle(dir, &bundle) {
            return exit_with(2, Some(&format!("cannot write bundle: {err}")));
        }
        if let Some(key) = sign_key.as_deref() {
            let path = dir.join(MANIFEST_NAME);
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
                bundle.files.len(),
                dir.display()
            );
            for (name, reason) in &bundle.omitted {
                eprintln!("ward: {name} is not in the bundle: {reason}.");
            }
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

    let fail_on: FailOn = args.policy.fail_on.into();
    let ignore_dev = args.policy.fail_on_ignore_dev;
    let counts = |m: &VulnMatch| !(ignore_dev && m.is_development_only());
    if ignore_dev {
        // Also with --quiet, and whatever the scan ends with: nothing is left out silently.
        let now = jiff::Timestamp::now();
        let ignored = outcome.count_matches(|m| !counts(m));
        let relevant = outcome.count_matches(|m| !counts(m) && m.meets(fail_on, now));
        let needs_kev = matches!(fail_on, FailOn::Kev | FailOn::KevOverdue);
        let relevant = match ignored > 0 && needs_kev && outcome.kev_unavailable() {
            true if relevant == 0 => {
                "without a CISA KEV catalog it is not known how many".to_string()
            }
            _ => relevant.to_string(),
        };
        eprintln!(
            "note: --fail-on-ignore-dev leaves out {ignored} finding(s) in packages only for development or tests; {relevant} of them would meet --fail-on {}.",
            fail_on.as_str()
        );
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
    if args.sbom_only {
        return ExitCode::SUCCESS;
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

    if outcome.kev_unavailable() {
        return exit_with(
            2,
            Some(&format!(
                "{} incomplete: the CISA KEV catalog could not be loaded, so no finding was checked for known exploitation. Requested files were written. Re-run online, or use --sbom-only for the inventory alone.",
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
                let mut scope = serde_json::json!({
                    "target": args.target, "directory": args.scope.dir,
                    "project": args.scope.project, "exclude": args.scope.exclude,
                    "workspace": !args.no_workspace, "vex": vex_files,
                });
                // Left out otherwise, so that the scope still equals that of earlier checks.
                if args.scope.github_actions {
                    scope["github_actions"] = true.into();
                }
                super::checks::save(
                    &json,
                    scope,
                    git_head(Path::new("."), "the saved check has no Git commit"),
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

    if !args.policy.license_deny.is_empty()
        && !log.quiet
        && let Some(warning) = outcome.unreadable_licenses()
    {
        eprintln!("warn: {warning}");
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

    if !log.quiet && matches!(fail_on, FailOn::Critical | FailOn::High) {
        let unscored = outcome.count_matches(|m| counts(m) && m.is_unscored());
        if unscored > 0 {
            eprintln!(
                "warn: {unscored} finding(s) have no severity, so --fail-on {} does not consider them.",
                fail_on.as_str()
            );
        }
        let incomplete = outcome.count_matches(|m| counts(m) && m.score_incomplete);
        if incomplete > 0 {
            eprintln!(
                "warn: {incomplete} finding(s) cover CVEs whose CVSS v3 or v4 score is missing or could not be looked up, so --fail-on {} may underestimate them.",
                fail_on.as_str()
            );
        }
    }
    if outcome.fails_where(fail_on, counts) {
        let reason = outcome.malicious_reason(fail_on, counts);
        return exit_with(
            1,
            Some(&format!(
                "{} failed --fail-on {}{}.",
                outcome.label(),
                fail_on.as_str(),
                reason.map_or_else(String::new, |reason| format!(": {reason}"))
            )),
        );
    }

    ExitCode::SUCCESS
}
