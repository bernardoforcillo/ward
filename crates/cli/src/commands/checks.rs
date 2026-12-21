//! Check history and baseline storage.

use std::{
    env, fs,
    io::{self, ErrorKind, Write},
    path::{Path, PathBuf},
    process::{Command, ExitCode, Output},
};

use serde_json::Value;
use ward_core::review::Report;

const BASELINE: &str = "base/baseline.json";
const HISTORY: &str = "history/";

enum Store {
    Directory(PathBuf),
    S3 { bucket: String, prefix: String },
}

impl Store {
    fn open() -> io::Result<Self> {
        if let Some(uri) = env::var_os("WARD_CHECKS_S3") {
            if env::var_os("WARD_CHECKS_DIR").is_some() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "Set only one check backend",
                ));
            }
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
            env::var_os("WARD_CHECKS_DIR")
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

    fn read_json(&self, name: &str) -> io::Result<Value> {
        let bytes = match self {
            Self::Directory(root) => fs::read(root.join(name))?,
            Self::S3 { bucket, prefix } => {
                let uri = format!("s3://{bucket}/{}", Self::key(prefix, name));
                Self::aws(&["s3", "cp", &uri, "-", "--only-show-errors"])?.stdout
            }
        };
        Ok(serde_json::from_slice(&bytes)?)
    }

    fn read(&self, name: &str) -> io::Result<Report> {
        Ok(serde_json::from_value(self.read_json(name)?)?)
    }

    fn write(&self, name: &str, content: &[u8]) -> io::Result<()> {
        match self {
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

pub(super) fn save(content: &str, scope: Value) -> io::Result<()> {
    let store = Store::open()?;
    let time = jiff::Timestamp::now().strftime("%Y-%m-%dT%H%M%S%.9fZ");
    let nonce = tempfile::Builder::new().prefix("ward-check-").tempfile()?;
    let suffix = nonce
        .path()
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::other("Invalid temporary filename"))?;
    let mut report: Value = serde_json::from_str(content)?;
    let commit = git_value(&["rev-parse", "HEAD"]);
    let reference = git_value(&["symbolic-ref", "--quiet", "--short", "HEAD"]);
    report["ward_check"] = serde_json::json!({"commit": commit, "ref": reference, "scope": scope});
    store.write(
        &format!("{HISTORY}{time}-{suffix}.json"),
        &serde_json::to_vec(&report)?,
    )
}

fn git_value(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8(output.stdout).ok()?.trim().to_owned())
}

pub(super) fn reports(
    current: Option<&Path>,
    baseline: Option<&Path>,
) -> io::Result<(Report, Option<Report>)> {
    if let Some(current) = current {
        return Ok((
            super::review::load(current)?,
            baseline.map(super::review::load).transpose()?,
        ));
    }
    let store = Store::open()?;
    let latest = check_names(&store)?.pop().ok_or_else(|| {
        io::Error::new(
            ErrorKind::NotFound,
            "No stored checks. Run ward scan --save-check first.",
        )
    })?;
    let current = store.read(&latest)?;
    let key = baseline_key()?;
    let baseline = match baseline {
        Some(path) => Some(super::review::load(path)?),
        None if store.entries("base/")?.iter().any(|name| name == &key) => Some(store.read(&key)?),
        None => None,
    };
    Ok((current, baseline))
}

pub fn set_baseline(report: &Path) -> ExitCode {
    fn persist(report: &Path) -> io::Result<()> {
        let content = fs::read(report)?;
        let _: Report = serde_json::from_slice(&content)?;
        Store::open()?.write(&baseline_key()?, &content)
    }

    match persist(report) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => super::exit_with(2, Some(&error.to_string())),
    }
}

fn check_names(store: &Store) -> io::Result<Vec<String>> {
    let mut names = store.entries(HISTORY)?;
    names.retain(|name| {
        name.strip_prefix(HISTORY)
            .is_some_and(|file| !file.contains('/') && file.ends_with(".json"))
    });
    names.sort_unstable();
    Ok(names)
}

pub(super) fn history(limit: usize) -> io::Result<Value> {
    let store = Store::open()?;
    let names = check_names(&store)?;
    let total = names.len();
    let mut items = Vec::new();
    for name in &names[total.saturating_sub(limit)..] {
        let data = store.read_json(name)?;
        let metadata = data.get("ward_check").cloned();
        let report: Report = serde_json::from_value(data)?;
        let (target, scanned_at) = match &report {
            Report::Single(scan) => (&scan.target, scan.scanned_at),
            Report::Workspace(scan) => (&scan.root, scan.scanned_at),
        };
        let summary = ward_core::review::review(&report, None);
        items.push(serde_json::json!({
            "check": name,
            "metadata": metadata,
            "target": target,
            "scanned_at": scanned_at,
            "components": summary.components,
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

fn valid_id(id: &str) -> bool {
    id.strip_prefix(HISTORY).is_some_and(|file| {
        file.ends_with(".json")
            && file
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
    })
}

pub(super) fn compare(base: &str, current: &str) -> io::Result<Value> {
    if !valid_id(base) || !valid_id(current) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "Use check IDs from ward history",
        ));
    }
    let store = Store::open()?;
    let baseline = store.read_json(base)?;
    let head = store.read_json(current)?;
    let base_metadata = baseline.get("ward_check").cloned();
    let current_metadata = head.get("ward_check").cloned();
    let scope_matches = base_metadata
        .as_ref()
        .and_then(|v| v.get("scope"))
        .zip(current_metadata.as_ref().and_then(|v| v.get("scope")))
        .map(|(a, b)| a == b);
    let baseline = serde_json::from_value(baseline)?;
    let head = serde_json::from_value(head)?;
    Ok(serde_json::json!({
        "baseline": base,
        "current": current,
        "baseline_metadata": base_metadata,
        "current_metadata": current_metadata,
        "scope_matches": scope_matches,
        "review": ward_core::review::review(&head, Some(&baseline)),
    }))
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
