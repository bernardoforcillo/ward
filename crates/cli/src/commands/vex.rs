//! Handlers for `ward vex add` and `ward vex list`.

use std::fs::{self, File, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use ward_core::cache::Cache;
use ward_core::review::Report;
use ward_core::sanitize::terminal;
use ward_core::vexfile::ROOT_FILE;
use ward_core::vexfile::decisions::{Decision, Listed, Standing, list_statements, record};

use crate::cli::{VexAddArgs, VexListArgs, VexSourceArgs};
use crate::commands::{exit_with, review};

/// The report the user named, or else the last scan, if there was one.
fn load_report(args: &VexSourceArgs) -> Result<Option<Report>, String> {
    match &args.report {
        Some(path) => review::load(path).map(Some).map_err(|e| e.to_string()),
        None => Cache::open_default()
            .and_then(|cache| cache.last_scan())
            .map_err(|e| e.to_string()),
    }
}

/// The file in `dir`, with its content if it exists. A link is followed, so that it stays one.
fn load_file(dir: &Path) -> Result<(PathBuf, Option<String>), String> {
    if !dir.is_dir() {
        return Err(format!("'{}' is not a directory.", dir.display()));
    }
    let named = dir.join(ROOT_FILE);
    let fail = |e: io::Error| format!("cannot read '{}': {e}", named.display());
    if fs::symlink_metadata(&named).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
        return Ok((named, None));
    }
    let path = named.canonicalize().map_err(fail)?;
    if !path.is_file() {
        return Err(format!("'{}' is not a regular file.", named.display()));
    }
    let text = fs::read_to_string(&path).map_err(fail)?;
    Ok((path, Some(text)))
}

/// How long `ward vex add` waits for another one.
const LOCK_WAIT: Duration = Duration::from_secs(30);

/// Let only one `ward vex add` of this user read and write at a time, or two would record on the same
/// content and lose a decision. The lock is that of the operating system on an open file, which ends
/// with the process: a file that is left over blocks nobody. It is in the state directory, because the
/// file with the decisions is replaced, and nothing else belongs next to it.
fn lock() -> Result<Option<File>, String> {
    let dir = ward_core::paths::ward_home();
    let path = dir.join("vex.lock");
    let opened = fs::create_dir_all(&dir).and_then(|()| {
        let mut options = File::options();
        options.create(true).truncate(false).write(true).open(&path)
    });
    let unlocked = |e: io::Error| {
        // `write_file` still notices most changes.
        eprintln!(
            "warn: cannot lock '{}': {e}. Do not run another `ward vex add` at the same time.",
            terminal(&path.display().to_string())
        );
        Ok(None)
    };
    let file = match opened {
        Ok(file) => file,
        Err(e) => return unlocked(e),
    };
    let start = Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(Some(file)),
            Err(TryLockError::Error(e)) => return unlocked(e),
            Err(TryLockError::WouldBlock) if start.elapsed() < LOCK_WAIT => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(TryLockError::WouldBlock) => {
                return Err(format!(
                    "another `ward vex add` has held '{}' for {} seconds. Nothing was written; try again.",
                    path.display(),
                    LOCK_WAIT.as_secs()
                ));
            }
        }
    }
}

/// Replace the file at `path` as a whole, so that no reader sees half of it. `before` is what it
/// held when it was read.
fn write_file(path: &Path, before: Option<&str>, text: &str) -> io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::other("no directory"))?;
    let builder = tempfile::Builder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::PermissionsExt;
        let mut builder = builder;
        // As for any new file, instead of one that only the user can read.
        builder.permissions(fs::Permissions::from_mode(0o666));
        builder
    };
    let mut file = builder.tempfile_in(dir)?;
    file.write_all(text.as_bytes())?;
    file.as_file().sync_all()?;
    let Some(before) = before else {
        // Fails when another process created the file since.
        file.persist_noclobber(path).map_err(|e| e.error)?;
        return Ok(());
    };
    fs::set_permissions(file.path(), fs::metadata(path)?.permissions())?;
    if fs::read_to_string(path)? != before {
        return Err(io::Error::other(
            "it was changed by another program at the same time; try again",
        ));
    }
    file.persist(path).map_err(|e| e.error)?;
    Ok(())
}

/// Which report the findings are from.
fn describe(report: &Report) -> String {
    format!(
        "`{}`, scanned at {}",
        terminal(report.target()),
        report.scanned_at().strftime("%Y-%m-%d %H:%M:%S UTC")
    )
}

fn is_same(a: &Path, b: &Path) -> bool {
    matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
}

/// What the report leaves open, as a finding that is missing in it need not be gone.
fn gaps(report: &Report) -> Option<String> {
    let coverage = report.coverage();
    let (unverified, unread) = (coverage.unverified, coverage.unread);
    if report.not_looked_up() {
        // Said where the statements are.
        return None;
    }
    (unverified + unread > 0).then(|| {
        format!(
            "warn: that scan was incomplete ({unverified} component(s) not verified, {unread} input(s) not read), so a finding can be missing in it."
        )
    })
}

/// Without the catalog a decision still finds its findings, but nobody knows which are exploited.
fn warn_without_kev(report: &Report) {
    let coverage = report.coverage();
    if coverage.kev_unavailable {
        eprintln!(
            "warn: that scan had no CISA KEV catalog, so it does not say which findings are known to be exploited."
        );
    } else if coverage.kev_outdated {
        eprintln!(
            "warn: that scan had an outdated CISA KEV catalog, so findings exploited since then may not be marked."
        );
    }
}

/// Execute `ward vex add`.
pub fn add(args: VexAddArgs) -> ExitCode {
    match try_add(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => exit_with(2, Some(&message)),
    }
}

fn try_add(args: VexAddArgs) -> Result<(), String> {
    // Before the lock, as a report can be large.
    let report = load_report(&args.source)?;
    let decision = Decision {
        id: args.id,
        status: args.status,
        justification: args.justification,
        impact_statement: args.impact,
        action_statement: args.action,
        notes: args.notes,
        products: args.products,
        force: args.force,
    };
    let lock = lock()?;
    let (path, existing) = load_file(&args.source.dir)?;
    let recorded = record(
        existing.as_deref(),
        report.as_ref(),
        &decision,
        args.author.as_deref(),
        jiff::Timestamp::now(),
    )
    .map_err(|e| e.to_string())?;
    write_file(&path, existing.as_deref(), &recorded.text)
        .map_err(|e| format!("cannot write '{}': {e}", path.display()))?;
    drop(lock);

    let shown = path.canonicalize().unwrap_or(path);
    println!(
        "Recorded in {} (version {}):",
        terminal(&shown.display().to_string()),
        recorded.version
    );
    let aliases = match recorded.aliases.as_slice() {
        [] => String::new(),
        aliases => format!(" ({})", aliases.join(", ")),
    };
    println!(
        "  {}{}: {}",
        terminal(&recorded.name),
        terminal(&aliases),
        decision.status
    );
    if let Some(report) = report.as_ref().filter(|report| !report.not_looked_up()) {
        println!("  Compared with the report of {}", describe(report));
        warn_without_kev(report);
    }
    for (id, advisories) in &recorded.decides {
        let advisories = match advisories.as_slice() {
            [] => String::new(),
            advisories => format!(" ({})", advisories.join(", ")),
        };
        println!("  Counts for: {}{}", terminal(id), terminal(&advisories));
    }
    if !recorded.not_decided.is_empty() {
        println!(
            "  Not for the other CVEs of the same advisory: {}",
            terminal(&recorded.not_decided.join(", "))
        );
    }
    for (purl, projects) in &recorded.products {
        let projects = match projects.as_slice() {
            [] => String::new(),
            projects => format!("  [{}]", projects.join(", ")),
        };
        println!("  Product: {}{}", terminal(purl), terminal(&projects));
    }
    for old in &recorded.replaced {
        println!(
            "  Earlier decision, kept in the file: {}",
            terminal(&summary(old))
        );
    }
    for note in &recorded.notes {
        eprintln!("note: {}", terminal(note));
    }
    let scans_dir = |report: &Report| is_same(Path::new(report.target()), &args.source.dir);
    if report.as_ref().is_some_and(|report| !scans_dir(report)) {
        eprintln!(
            "note: the report is of another target than {}. `ward scan` applies the file on its own only when it scans the directory that holds it; name it with --vex otherwise.",
            terminal(&args.source.dir.display().to_string())
        );
    }
    println!("The next `ward scan` of this directory applies the file.");
    Ok(())
}

/// Status, time and reason of a statement.
fn summary(row: &Listed) -> String {
    let time = row.time.map_or_else(
        || "no readable time".to_string(),
        |time| time.strftime("%Y-%m-%d %H:%M UTC").to_string(),
    );
    let reason = match row.reason.as_slice() {
        [] => "no reason given".to_string(),
        reason => reason.join("; "),
    };
    format!("{} ({time}): {reason}", row.status)
}

/// Execute `ward vex list`.
pub fn list(args: VexListArgs) -> ExitCode {
    match try_list(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => exit_with(2, Some(&message)),
    }
}

fn try_list(args: VexListArgs) -> Result<(), String> {
    let (path, text) = load_file(&args.source.dir)?;
    let Some(text) = text else {
        println!(
            "No decisions: there is no {}.",
            terminal(&path.display().to_string())
        );
        return Ok(());
    };
    let report = load_report(&args.source)?;
    let rows = list_statements(&text, report.as_ref()).map_err(|e| e.to_string())?;
    println!(
        "{} statement(s) in {}",
        rows.len(),
        terminal(&path.display().to_string())
    );
    let mut unchecked = "that scan did not look up the package";
    match &report {
        Some(report) if report.not_looked_up() => {
            unchecked = "that scan only took the inventory";
            println!(
                "Not compared with findings: the report of {} only took the inventory (--sbom-only). Run `ward scan` without it.",
                describe(report)
            );
        }
        Some(report) => {
            warn_without_kev(report);
            println!("Compared with the report of {}", describe(report));
            if let Some(gaps) = gaps(report) {
                eprintln!("{gaps}");
            }
        }
        None => {
            unchecked = "no report";
            println!(
                "Not compared with findings: there is no scan. Run `ward scan` or name a report with --report."
            );
        }
    }
    for row in &rows {
        let name = match row.name.as_str() {
            "" => "(no vulnerability)",
            name => name,
        };
        println!("\n{}  {}", terminal(name), terminal(&summary(row)));
        for product in &row.products {
            println!("  {}", terminal(product));
        }
        println!("  -> {}", standing(row.standing, unchecked));
    }
    Ok(())
}

/// `unchecked` says why a statement was not compared with findings.
fn standing(standing: Standing, unchecked: &str) -> String {
    match standing {
        Standing::NotChecked => format!("not checked: {unchecked}"),
        Standing::Unusable => {
            "not used by Ward: no vulnerability ID, or no product with a PURL".to_string()
        }
        Standing::NoFinding => "matches no finding in that report".to_string(),
        Standing::Replaced { findings } => format!(
            "matches {findings} finding(s), but does not count: another statement is newer or contradicts it"
        ),
        Standing::Decides {
            findings,
            decided,
            in_part,
        } => {
            let mut text = format!("matches {findings} finding(s)");
            if decided < findings {
                text.push_str(&format!(", and counts for {decided} of them"));
            }
            if in_part > 0 {
                text.push_str(&format!(
                    "; for {in_part} of them only in part: other statements decide some of the CVEs"
                ));
            }
            text
        }
    }
}
