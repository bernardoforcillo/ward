//! Check history and baseline storage.

use std::{
    env,
    fmt::Display,
    fs,
    io::{self, ErrorKind, Write},
    path::{Path, PathBuf},
    process::{Command, ExitCode, Output},
};

use serde_json::Value;
use ward_core::bundle::GitHead;
use ward_core::review::{Report, Review, review};

const BASELINE: &str = "base/baseline.json";
const HISTORY: &str = "history/";
/// A check is named `history/<UTC time>-ward-check-<random suffix>.json`.
const NAME_TIME: &str = "%Y-%m-%dT%H%M%S%.9fZ";
const NAME_MARK: &str = "ward-check-";
/// How far ahead of this clock a check may be named: machines sharing a store can disagree a bit.
const CLOCK_SKEW: jiff::SignedDuration = jiff::SignedDuration::from_mins(5);

/// Name the file or check an I/O error is about.
pub(super) fn in_file(name: &dyn Display, error: &io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{name}: {error}"))
}

enum Store {
    Gcs(Box<super::gcs_checks::GcsChecks>),
    Directory(PathBuf),
    S3 { bucket: String, prefix: String },
}

impl Store {
    fn open() -> io::Result<Self> {
        let directory = env::var_os("WARD_CHECKS_DIR");
        let s3 = env::var_os("WARD_CHECKS_S3");
        let gcs = env::var_os("WARD_CHECKS_GCS");
        if [&directory, &s3, &gcs]
            .into_iter()
            .filter(|v| v.is_some())
            .count()
            > 1
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "Set only one check backend",
            ));
        }
        if let Some(uri) = gcs {
            let uri = uri
                .to_str()
                .and_then(|s| s.strip_prefix("gs://"))
                .ok_or_else(|| {
                    io::Error::new(
                        ErrorKind::InvalidInput,
                        "Expected WARD_CHECKS_GCS=gs://bucket/prefix",
                    )
                })?;
            let (bucket, prefix) = uri.split_once('/').unwrap_or((uri, ""));
            if bucket.is_empty()
                || !bucket.bytes().all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'-' | b'_')
                })
            {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "Invalid GCS bucket",
                ));
            }
            return Ok(Self::Gcs(Box::new(super::gcs_checks::GcsChecks::open(
                bucket,
                prefix.trim_matches('/'),
            )?)));
        }
        if let Some(uri) = s3 {
            let uri = uri
                .to_str()
                .and_then(|s| s.strip_prefix("s3://"))
                .ok_or_else(|| {
                    io::Error::new(
                        ErrorKind::InvalidInput,
                        "Expected WARD_CHECKS_S3=s3://bucket/prefix",
                    )
                })?;
            let (bucket, prefix) = uri.split_once('/').unwrap_or((uri, ""));
            if bucket.is_empty() || bucket.starts_with('-') {
                return Err(io::Error::new(ErrorKind::InvalidInput, "Invalid S3 bucket"));
            }
            return Ok(Self::S3 {
                bucket: bucket.into(),
                prefix: prefix.trim_matches('/').into(),
            });
        }
        Ok(Self::Directory(
            directory
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(".ward/checks")),
        ))
    }

    fn key(prefix: &str, name: &str) -> String {
        if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        }
    }

    fn aws(args: &[&str]) -> io::Result<Output> {
        let output = Command::new("aws")
            .args(args)
            .env("AWS_PAGER", "")
            .output()?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "AWS CLI failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(output)
    }

    fn entries(&self, prefix: &str) -> io::Result<Vec<String>> {
        match self {
            Self::Gcs(store) => store.entries(prefix),
            Self::Directory(root) => {
                let paths = match fs::read_dir(root.join(prefix)) {
                    Ok(paths) => paths,
                    Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
                    Err(error) => return Err(error),
                };
                let mut names = Vec::new();
                for path in paths {
                    let path = path?;
                    if path.file_type()?.is_file()
                        && let Ok(name) = path.file_name().into_string()
                    {
                        names.push(format!("{prefix}{name}"));
                    }
                }
                Ok(names)
            }
            Self::S3 {
                bucket,
                prefix: root,
            } => {
                let output = Self::aws(&[
                    "s3api",
                    "list-objects-v2",
                    "--bucket",
                    bucket,
                    "--prefix",
                    &Self::key(root, prefix),
                    "--output",
                    "json",
                ])?;
                let response: Value = serde_json::from_slice(&output.stdout)?;
                Ok(response["Contents"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|item| item["Key"].as_str())
                    .filter_map(|key| key.strip_prefix(&Self::key(root, "")))
                    .map(str::to_owned)
                    .collect())
            }
        }
    }

    fn read_bytes(&self, name: &str) -> io::Result<Vec<u8>> {
        match self {
            Self::Gcs(store) => store.read(name),
            Self::Directory(root) => fs::read(root.join(name)),
            Self::S3 { bucket, prefix } => {
                let uri = format!("s3://{bucket}/{}", Self::key(prefix, name));
                Self::aws(&["s3", "cp", &uri, "-", "--only-show-errors"]).map(|out| out.stdout)
            }
        }
        .map_err(|error| in_file(&name, &error))
    }

    /// Read a check with the metadata stored next to it.
    fn read(&self, name: &str) -> io::Result<(Report, Option<Value>)> {
        let bytes = self.read_bytes(name)?;
        let report = super::review::parse(&name, &bytes)?;
        let metadata = serde_json::from_slice::<Value>(&bytes)?
            .get("ward_check")
            .cloned();
        Ok((report, metadata))
    }

    fn load(&self, name: String) -> io::Result<Loaded> {
        let (report, metadata) = self.read(&name)?;
        Ok(Loaded {
            name,
            metadata,
            report,
        })
    }

    fn write(&self, name: &str, content: &[u8]) -> io::Result<()> {
        match self {
            Self::Gcs(store) => store.write(name, content)?,
            Self::Directory(root) => {
                let path = root.join(name);
                let directory = path
                    .parent()
                    .ok_or_else(|| io::Error::other("Missing check directory"))?;
                fs::create_dir_all(directory)?;
                let mut file = tempfile::NamedTempFile::new_in(directory)?;
                file.write_all(content)?;
                file.persist(path).map_err(|error| error.error)?;
            }
            Self::S3 { bucket, prefix } => {
                let mut file = tempfile::NamedTempFile::new()?;
                file.write_all(content)?;
                let uri = format!("s3://{bucket}/{}", Self::key(prefix, name));
                let path = file
                    .path()
                    .to_str()
                    .ok_or_else(|| io::Error::other("AWS CLI requires a UTF-8 temporary path"))?;
                Self::aws(&[
                    "s3",
                    "cp",
                    path,
                    &uri,
                    "--only-show-errors",
                    "--content-type",
                    "application/json",
                ])?;
            }
        }
        Ok(())
    }
}

fn baseline_key() -> io::Result<String> {
    match env::var("WARD_CHECK_BASELINE") {
        Ok(name)
            if !name.is_empty()
                && name.len() <= 100
                && name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')) =>
        {
            Ok(format!("base/{name}.json"))
        }
        Err(env::VarError::NotPresent) => Ok(BASELINE.into()),
        _ => Err(io::Error::new(
            ErrorKind::InvalidInput,
            "Invalid WARD_CHECK_BASELINE. Use letters, digits, hyphens or underscores.",
        )),
    }
}

/// Store a scan in the history and return its check ID.
pub(super) fn save(content: &str, scope: Value, git: Option<GitHead>) -> io::Result<String> {
    let store = Store::open()?;
    let time = jiff::Timestamp::now().strftime(NAME_TIME);
    let nonce = tempfile::Builder::new().prefix(NAME_MARK).tempfile()?;
    let suffix = nonce
        .path()
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::other("Invalid temporary filename"))?;
    let mut report: Value = serde_json::from_str(content)?;
    let (commit, reference) = git.map(|head| (head.commit, head.branch)).unzip();
    report["ward_check"] = serde_json::json!({"commit": commit, "ref": reference, "scope": scope});
    let id = format!("{HISTORY}{time}-{suffix}.json");
    store.write(&id, &serde_json::to_vec(&report)?)?;
    Ok(id)
}

/// A report together with where it came from.
pub(super) struct Loaded {
    /// Check ID, baseline name in the store, or path of the file.
    pub name: String,
    /// `ward_check` metadata (commit, ref, scope) of a stored check.
    metadata: Option<Value>,
    pub report: Report,
}

impl Loaded {
    fn file(path: &Path) -> io::Result<Self> {
        Ok(Self {
            name: path.display().to_string(),
            metadata: None,
            report: super::review::load(path)?,
        })
    }

    /// What this report is: name, target, scan time and, for a stored check, the Git commit.
    fn identity(&self) -> Value {
        serde_json::json!({
            "report": self.name,
            "target": self.report.target(),
            "scanned_at": self.report.scanned_at(),
            "commit": self.metadata.as_ref().and_then(|m| m.get("commit")),
        })
    }
}

/// The reports selected on the command line or loaded from the check store.
pub(super) struct Reports {
    pub current: Loaded,
    pub baseline: Option<Loaded>,
    /// Whether `current` is the latest stored check rather than an explicit file.
    stored: bool,
}

impl Reports {
    pub fn review(&self) -> Review<'_> {
        review(
            &self.current.report,
            self.baseline.as_ref().map(|b| &b.report),
        )
    }

    /// Add the identity of both reports to a JSON object describing them.
    pub fn identify(&self, value: &mut Value) {
        value["current_report"] = self.current.identity();
        value["baseline_report"] = self.baseline.as_ref().map_or(Value::Null, Loaded::identity);
    }

    /// Whether the store now holds a later check than the loaded one. `None` for explicit files.
    pub fn newer_check_available(&self) -> io::Result<Option<bool>> {
        if !self.stored {
            return Ok(None);
        }
        let latest = stored_checks(&Store::open()?)?.0.pop();
        Ok(Some(latest.is_some_and(|name| name > self.current.name)))
    }
}

/// The latest stored check.
fn latest(store: &Store) -> io::Result<Loaded> {
    let name = check_names(store)?.pop().ok_or_else(|| {
        io::Error::new(
            ErrorKind::NotFound,
            "No stored checks. Run ward scan --save-check first.",
        )
    })?;
    store.load(name)
}

pub(super) fn reports(current: Option<&Path>, baseline: Option<&Path>) -> io::Result<Reports> {
    if let Some(current) = current {
        return Ok(Reports {
            current: Loaded::file(current)?,
            baseline: baseline.map(Loaded::file).transpose()?,
            stored: false,
        });
    }
    let store = Store::open()?;
    let current = latest(&store)?;
    let key = baseline_key()?;
    let baseline = match baseline {
        Some(path) => Some(Loaded::file(path)?),
        None if store.entries("base/")?.iter().any(|name| name == &key) => Some(store.load(key)?),
        None => None,
    };
    Ok(Reports {
        current,
        baseline,
        stored: true,
    })
}

/// Make a stored check (by ID) or a report file the baseline.
pub fn set_baseline(report: &Path) -> ExitCode {
    fn persist(report: &Path) -> io::Result<()> {
        let store = Store::open()?;
        // The stored bytes are copied as they are, which keeps the `ward_check` metadata.
        let content = match report.to_str().filter(|id| valid_id(id)) {
            Some(id) => store.read_bytes(id)?,
            None => fs::read(report).map_err(|error| in_file(&report.display(), &error))?,
        };
        let parsed = super::review::parse(&report.display(), &content)?;
        if parsed.not_looked_up() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "{}: only an inventory (--sbom-only). A baseline needs a scan that looked for vulnerabilities.",
                    report.display()
                ),
            ));
        }
        let coverage = parsed.coverage();
        if !coverage.has_current_kev() {
            eprintln!(
                "warn: {}: that scan had {}, so a review can list findings as newly exploited that were exploited before.",
                report.display(),
                match coverage.kev_unavailable {
                    true => "no CISA KEV catalog",
                    false => "an outdated CISA KEV catalog",
                }
            );
        }
        if !coverage.is_complete() {
            eprintln!(
                "warn: {}: that scan was incomplete, so a review can list findings as new that were there before.",
                report.display()
            );
        }
        store.write(&baseline_key()?, &content)
    }

    match persist(report) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => super::exit_with(2, Some(&error.to_string())),
    }
}

/// The time in a check name, if [`save`] could have generated that name.
fn check_time(name: &str) -> Option<jiff::Timestamp> {
    let (time, suffix) = name
        .strip_prefix(HISTORY)?
        .strip_suffix(".json")?
        .split_once(&format!("-{NAME_MARK}"))?;
    if suffix.is_empty() || !suffix.bytes().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    let parsed = jiff::civil::DateTime::strptime("%Y-%m-%dT%H%M%S%.fZ", time)
        .ok()?
        .to_zoned_datetime(jiff::tz::TimeZone::UTC)
        .ok()?
        .timestamp();
    // Names are sorted as text, so only the exact generated spelling counts.
    (parsed.strftime(NAME_TIME).to_string() == time).then_some(parsed)
}

/// Whether `id` is a check Ward can have saved by now. The store may lie inside the scanned
/// repository: a planted `9999-z.json` must not outrank every real check.
fn valid_id(id: &str) -> bool {
    check_time(id).is_some_and(|time| time.duration_since(jiff::Timestamp::now()) <= CLOCK_SKEW)
}

/// Valid check IDs, oldest first, and the number of other JSON files in the history.
fn stored_checks(store: &Store) -> io::Result<(Vec<String>, usize)> {
    let mut names = store.entries(HISTORY)?;
    names.retain(|name| {
        name.strip_prefix(HISTORY)
            .is_some_and(|file| !file.contains('/') && file.ends_with(".json"))
    });
    let found = names.len();
    names.retain(|name| valid_id(name));
    names.sort_unstable();
    let ignored = found - names.len();
    Ok((names, ignored))
}

/// [`stored_checks`], reporting ignored files on stderr.
fn check_names(store: &Store) -> io::Result<Vec<String>> {
    let (names, ignored) = stored_checks(store)?;
    if ignored > 0 {
        eprintln!(
            "warn: ignored {ignored} file(s) in the check history: not named by `ward scan --save-check`, or dated in the future."
        );
    }
    Ok(names)
}

pub(super) fn history(limit: usize) -> io::Result<Value> {
    let store = Store::open()?;
    let names = check_names(&store)?;
    let total = names.len();
    let mut items = Vec::new();
    for name in &names[total.saturating_sub(limit)..] {
        let (report, metadata) = store.read(name)?;
        let summary = review(&report, None);
        items.push(serde_json::json!({
            "check": name,
            "metadata": metadata,
            "target": report.target(),
            "scanned_at": report.scanned_at(),
            "components": summary.components,
            "not_looked_up": summary.not_looked_up,
            "nothing_answered": summary.nothing_answered,
            "kev_unavailable": summary.kev_unavailable,
            "kev_outdated": summary.kev_outdated,
            "kev_fetched_at": summary.kev_fetched_at,
            "findings": summary.findings,
            "exploited": summary.exploited,
            "skipped": summary.skipped,
            "unverified": summary.unverified,
            "warnings": summary.warnings,
        }));
    }
    Ok(serde_json::json!({"total": total, "items": items}))
}

pub fn history_command(limit: u32) -> ExitCode {
    match history(limit as usize) {
        Ok(result) => {
            println!("{result:#}");
            ExitCode::SUCCESS
        }
        Err(error) => super::exit_with(2, Some(&error.to_string())),
    }
}

pub(super) fn compare(base: &str, current: &str) -> io::Result<Value> {
    if let Some(id) = [base, current].into_iter().find(|id| !valid_id(id)) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("{id}: not a check ID. Use check IDs from ward history"),
        ));
    }
    let store = Store::open()?;
    let (baseline, base_metadata) = store.read(base)?;
    let (head, current_metadata) = store.read(current)?;
    let scope_matches = base_metadata
        .as_ref()
        .and_then(|v| v.get("scope"))
        .zip(current_metadata.as_ref().and_then(|v| v.get("scope")))
        .map(|(a, b)| a == b);
    let result = review(&head, Some(&baseline));
    let value = serde_json::json!({
        "baseline": base,
        "current": current,
        "baseline_metadata": base_metadata,
        "current_metadata": current_metadata,
        "scope_matches": scope_matches,
        "review": result,
        "totals": result.totals(),
    });
    Ok(value)
}

pub fn compare_command(base: &str, current: &str) -> ExitCode {
    match compare(base, current) {
        Ok(result) => {
            println!("{result:#}");
            ExitCode::SUCCESS
        }
        Err(error) => super::exit_with(2, Some(&error.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_generated_names_up_to_now_are_check_ids() {
        let named = |time: jiff::Timestamp| {
            format!(
                "history/{}-ward-check-a1B2c3.json",
                time.strftime(NAME_TIME)
            )
        };
        let now = jiff::Timestamp::now();
        assert!(valid_id(&named(now)));
        assert!(valid_id(
            "history/2026-01-02T030405.000000000Z-ward-check-a1B2c3.json"
        ));
        assert!(!valid_id(&named(now + jiff::SignedDuration::from_hours(1))));
        for forged in [
            "history/9999-z.json",
            "history/2026-01-02T030405.0Z-ward-check-a1B2c3.json",
            "history/2026-13-02T030405.000000000Z-ward-check-a1B2c3.json",
            "history/2026-01-02T030405.000000000Z-ward-check-.json",
            "history/2026-01-02T030405.000000000Z-ward-check-../x.json",
            "history/2026-01-02T030405.000000000Z.json",
            "2026-01-02T030405.000000000Z-ward-check-a1B2c3.json",
        ] {
            assert!(!valid_id(forged), "{forged}");
        }
    }
}
