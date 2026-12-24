//! Evidence bundle: SBOM, VEX and advisory files written side by side with a hash manifest.
//!
//! CRA Annex VII expects the SBOM to be part of the technical documentation handed to market
//! surveillance authorities on request. The bundle packages one scan's outputs so they can be
//! archived together; it does not store or transmit anything.
//!
//! [`verify_bundle`] checks a bundle later. It treats the directory as untrusted: the manifest
//! can only name files directly inside it, and links are not followed.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::error::{Result, WardError};
use crate::sbom::signature::{
    DETACHED_SUFFIX, Verification, verify_cyclonedx_payload, verify_detached,
};

/// Name of the manifest file written next to the bundled documents.
pub const MANIFEST_NAME: &str = "manifest.json";
/// Name of the Ward JSON result in the bundle.
pub const RESULT_NAME: &str = "result.json";
/// Name of the CycloneDX SBOM in the bundle.
pub const SBOM_NAME: &str = "sbom.cdx.json";
/// Name of the CycloneDX VEX document in the bundle, left out after an incomplete scan
/// without findings.
pub const VEX_NAME: &str = "vex.cdx.json";
/// Name of the CSAF document, left out when there is no finding to state.
pub const CSAF_NAME: &str = "vex.csaf.json";
/// Prefix of the copies of the VEX files applied with `--vex`.
const VEX_INPUT_PREFIX: &str = "vex-input-";

/// Name of the copy of the VEX file applied as number `index`, counted from zero.
pub fn vex_input_name(index: usize) -> String {
    format!("{VEX_INPUT_PREFIX}{}.json", index + 1)
}

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(digest: &[u8]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// What goes into a bundle.
#[derive(Debug, Clone, Default)]
pub struct Bundle {
    /// Scanned target, without a local path.
    pub target: String,
    /// When the bundle was made.
    pub generated_at: String,
    /// Name of the scanned product, if known.
    pub product_name: Option<String>,
    /// Version of the scanned product, if known.
    pub product_version: Option<String>,
    /// Git commit checked out in the scanned directory. Uncommitted changes are not recorded.
    pub git_head: Option<String>,
    /// Name and content of each file. Names are plain, without path separators.
    pub files: Vec<(String, Vec<u8>)>,
    /// Name of each document left out on purpose, and why.
    pub omitted: Vec<(String, String)>,
}

/// Whether `name` can only mean a file directly inside the bundle directory, on every platform.
fn is_plain_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && !name.contains(['/', '\\', ':'])
        && !name.contains(char::is_control)
        && !is_manifest_name(name)
}

/// The manifest and its signature describe the listed files, so they cannot be listed.
fn is_manifest_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.strip_suffix(DETACHED_SUFFIX).unwrap_or(&name) == MANIFEST_NAME
}

/// Whether `name` is one Ward itself gives to an optional bundle file. Only these are removed
/// when an earlier bundle in the same directory left them behind.
fn is_optional_ward_file(name: &str) -> bool {
    let base = name.strip_suffix(DETACHED_SUFFIX).unwrap_or(name);
    base == CSAF_NAME
        || base == VEX_NAME
        || name == format!("{MANIFEST_NAME}{DETACHED_SUFFIX}")
        || name
            .strip_prefix(VEX_INPUT_PREFIX)
            .and_then(|rest| rest.strip_suffix(".json"))
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Write the files of `bundle` into `dir` plus a `manifest.json` listing each file's SHA-256.
///
/// Optional files of an earlier bundle that are not part of this one are removed, so an old VEX
/// cannot be mistaken for the current result. Returns the manifest.
pub fn write_bundle(dir: &Path, bundle: &Bundle) -> Result<Value> {
    if let Some((name, _)) = bundle.files.iter().find(|(name, _)| !is_plain_name(name)) {
        return Err(WardError::Config(format!(
            "invalid bundle file name '{name}'"
        )));
    }
    fs::create_dir_all(dir)?;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let stale = entry.file_name().to_str().is_some_and(|name| {
            is_optional_ward_file(name) && !bundle.files.iter().any(|(new, _)| new == name)
        });
        if stale && !entry.file_type()?.is_dir() {
            fs::remove_file(entry.path())?;
        }
    }
    let mut entries = Vec::with_capacity(bundle.files.len());
    for (name, bytes) in &bundle.files {
        fs::write(dir.join(name), bytes)?;
        entries.push(json!({
            "name": name,
            "sha256": sha256_hex(bytes),
            "bytes": bytes.len(),
        }));
    }
    let mut manifest = json!({
        "generator": { "name": "ward", "version": env!("CARGO_PKG_VERSION") },
        "generated_at": bundle.generated_at,
        "target": bundle.target,
        "product": { "name": bundle.product_name, "version": bundle.product_version },
        "files": entries,
    });
    if let Some(commit) = &bundle.git_head {
        manifest["git_head"] = json!(commit);
    }
    if !bundle.omitted.is_empty() {
        manifest["omitted"] = bundle
            .omitted
            .iter()
            .map(|(name, reason)| json!({ "name": name, "reason": reason }))
            .collect();
    }
    fs::write(
        dir.join(MANIFEST_NAME),
        serde_json::to_string_pretty(&manifest)?,
    )?;
    Ok(manifest)
}

/// Size limits for reading files of a Git repository.
const MAX_REF_BYTES: u64 = 64 * 1024;
const MAX_PACKED_REFS_BYTES: u64 = 64 * 1024 * 1024;

/// What is checked out in a Git repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHead {
    /// Full object name of the commit.
    pub commit: String,
    /// Name of the branch, when one is checked out.
    pub branch: Option<String>,
}

/// The commit checked out in `dir`, or `None` when it is in no Git repository.
///
/// Read from the files of the repository, because container images have no `git` program and `git`
/// refuses a repository that belongs to another user. Only what cannot be read that way, such as
/// the reftable format, is asked of `git`. Errors when there is a repository, but not a commit that
/// can be read with certainty.
pub fn git_head(dir: &Path) -> std::result::Result<Option<GitHead>, String> {
    read_git_head(dir).or_else(
        |reason| match run_git(dir, &["rev-parse", "--verify", "HEAD"]) {
            Some(commit) if is_commit(&commit) => Ok(Some(GitHead {
                commit,
                branch: run_git(dir, &["symbolic-ref", "--quiet", "HEAD"]).and_then(|r| branch(&r)),
            })),
            _ => Err(reason),
        },
    )
}

fn branch(name: &str) -> Option<String> {
    name.strip_prefix("refs/heads/").map(ToString::to_string)
}

/// Output of `git` for the repository of `dir`, or `None` when it fails or is not installed.
fn run_git(dir: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        // Set while a hook runs, and naming the repository of that hook.
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .stdin(Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8(output.stdout).ok()?;
    output.status.success().then(|| text.trim().to_string())
}

fn read_git_head(dir: &Path) -> std::result::Result<Option<GitHead>, String> {
    let dir = fs::canonicalize(dir).map_err(|e| e.to_string())?;
    let Some(dot_git) = dir
        .ancestors()
        .map(|dir| dir.join(".git"))
        // Like Git, pass over a directory that is no repository.
        .find(|path| path.is_file() || fs::symlink_metadata(path.join("HEAD")).is_ok())
    else {
        return Ok(None);
    };
    // The path in `file`, relative to the directory `base`.
    let linked = |file: &Path, prefix: &str, base: &Path| -> std::result::Result<PathBuf, String> {
        let text = read_text(file, MAX_REF_BYTES)?;
        let path = text.strip_prefix(prefix).unwrap_or_default().trim();
        if path.is_empty() {
            return Err(format!("unexpected content of {}", file.display()));
        }
        Ok(base.join(path))
    };
    // Worktrees and submodules have a file that names the directory.
    let git_dir = if dot_git.is_dir() {
        dot_git
    } else {
        linked(&dot_git, "gitdir:", dot_git.parent().unwrap_or(&dir))?
    };
    // Worktrees share the branches of the main repository.
    let common_file = git_dir.join("commondir");
    let common = if common_file.exists() {
        linked(&common_file, "", &git_dir)?
    } else {
        git_dir.clone()
    };

    let mut value = read_text(&git_dir.join("HEAD"), MAX_REF_BYTES)
        .map_err(|e| format!("cannot read HEAD: {e}"))?;
    let checked_out = value.trim().strip_prefix("ref:").map(str::trim);
    let checked_out = checked_out.and_then(branch);
    // A branch may itself point to another one. Git stops at five, too.
    for _ in 0..5 {
        let Some(name) = value.trim().strip_prefix("ref:").map(str::trim) else {
            let commit = value.trim();
            return if is_commit(commit) {
                Ok(Some(GitHead {
                    commit: commit.to_string(),
                    branch: checked_out,
                }))
            } else {
                Err("HEAD names no commit".to_string())
            };
        };
        // Untrusted: the name must stay inside the repository.
        if !name.starts_with("refs/")
            || name.contains(['\\', ':'])
            || name.contains(char::is_control)
            || name
                .split('/')
                .any(|part| part.is_empty() || part.starts_with('.'))
        {
            return Err("unsupported ref name in HEAD".to_string());
        }
        let loose = common.join(name);
        // The packed value is outdated when there is a file.
        value = if loose.is_dir() || fs::symlink_metadata(&loose).is_err_and(|e| not_found(&e)) {
            packed_ref(&common.join("packed-refs"), name)?
        } else {
            read_text(&loose, MAX_REF_BYTES).map_err(|e| format!("cannot read {name}: {e}"))?
        };
    }
    Err("too many linked refs".to_string())
}

/// The commit of the ref `name` in a `packed-refs` file.
fn packed_ref(path: &Path, name: &str) -> std::result::Result<String, String> {
    read_text(path, MAX_PACKED_REFS_BYTES)
        .ok()
        .and_then(|text| {
            text.lines()
                .filter_map(|line| line.trim_end().split_once(' '))
                .find(|(_, packed)| *packed == name)
                .map(|(commit, _)| commit.to_string())
        })
        .ok_or_else(|| format!("no commit found for {name}"))
}

fn not_found(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound
}

/// Whether `text` is a full SHA-1 or SHA-256 object name.
fn is_commit(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Size limits for reading an untrusted bundle.
const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SIGNED_BYTES: u64 = 1024 * 1024 * 1024;

// A repeated `files`, `name` or `sha256` key is a parse error in a derived struct, so the
// manifest cannot say one thing here and another in a different parser.
#[derive(Deserialize)]
struct Manifest {
    files: Vec<ManifestFile>,
    #[serde(default)]
    omitted: Vec<Omitted>,
}

#[derive(Deserialize)]
struct ManifestFile {
    name: String,
    sha256: String,
    bytes: u64,
}

/// A document that was left out of a bundle on purpose.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Omitted {
    /// File name the document would have had.
    pub name: String,
    /// Why it was left out.
    pub reason: String,
}

/// Result of [`verify_bundle`].
#[derive(Debug, Clone, Default)]
pub struct BundleCheck {
    /// Number of listed files whose size and hash match.
    pub verified: usize,
    /// Documents the manifest says were left out.
    pub omitted: Vec<Omitted>,
    /// Outcome of the manifest signature check, when there is a valid signature.
    pub signature: Option<Verification>,
    /// What a reader should know, although it is no problem.
    pub notes: Vec<String>,
    /// Everything that is wrong. The bundle is intact only when this is empty.
    pub problems: Vec<String>,
}

/// Open a regular file without following a link placed at `path`.
fn open_regular(path: &Path) -> std::result::Result<fs::File, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => "missing".to_string(),
        _ => e.to_string(),
    })?;
    if !meta.is_file() {
        return Err("not a regular file".to_string());
    }
    fs::File::open(path).map_err(|e| e.to_string())
}

fn read_text(path: &Path, limit: u64) -> std::result::Result<String, String> {
    let mut bytes = Vec::new();
    open_regular(path)?
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err(format!("larger than {limit} bytes"));
    }
    String::from_utf8(bytes).map_err(|_| "not UTF-8 text".to_string())
}

/// Size and SHA-256 of a file, reading at most one byte more than `expected`.
fn hash_file(path: &Path, expected: u64) -> std::result::Result<(u64, String), String> {
    let mut file = open_regular(path)?.take(expected.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buffer[..n]);
                size += n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok((size, hex(&hasher.finalize())))
}

fn check_file(dir: &Path, file: &ManifestFile) -> std::result::Result<(), String> {
    let (size, hash) = hash_file(&dir.join(&file.name), file.bytes)?;
    if size != file.bytes {
        return Err(format!("size differs from the {} bytes listed", file.bytes));
    }
    if !hash.eq_ignore_ascii_case(&file.sha256) {
        return Err("SHA-256 differs from the manifest".to_string());
    }
    Ok(())
}

/// Check the signature a listed file carries: its `.sig` companion, or the one embedded in a
/// CycloneDX document that Ward wrote. Copies of applied VEX files belong to other signers.
/// Returns `None` for a file without a signature.
fn check_file_signature(
    dir: &Path,
    name: &str,
    trusted: Option<&str>,
) -> std::result::Result<Option<Verification>, String> {
    if let Some(signed) = name.strip_suffix(DETACHED_SUFFIX) {
        if !is_plain_name(signed) {
            return Err("signs a file outside the bundle".to_string());
        }
        let content = read_text(&dir.join(signed), MAX_SIGNED_BYTES)
            .map_err(|e| format!("cannot check it against {signed}: {e}"))?;
        let signature = read_text(&dir.join(name), MAX_MANIFEST_BYTES)?;
        return verify_detached(content.as_bytes(), &signature, trusted)
            .map(Some)
            .map_err(|e| e.to_string());
    } else if name.ends_with(".cdx.json") {
        let content = read_text(&dir.join(name), MAX_SIGNED_BYTES)?;
        let document: Value = serde_json::from_str(&content).map_err(|e| e.to_string())?;
        if document.get("signature").is_some() {
            return verify_cyclonedx_payload(&content, trusted)
                .map(Some)
                .map_err(|e| e.to_string());
        }
    }
    Ok(None)
}

/// Whether the listed VEX document shows that Ward had no key when it wrote the bundle. With a key
/// it signs this document, and it writes it itself, so nobody else can have signed it.
fn is_written_unsigned(dir: &Path, manifest: &Manifest) -> bool {
    manifest.files.iter().any(|file| file.name == VEX_NAME)
        && read_text(&dir.join(VEX_NAME), MAX_SIGNED_BYTES)
            .ok()
            .and_then(|content| serde_json::from_str::<Value>(&content).ok())
            .is_some_and(|vex| vex.get("bomFormat").is_some() && vex.get("signature").is_none())
}

/// Describe the signature that the author of the scanned SBOM put on it. Errors when the signature
/// is one that Ward can check, and is wrong.
fn check_input_signature(dir: &Path) -> std::result::Result<Option<String>, String> {
    let content = read_text(&dir.join(SBOM_NAME), MAX_SIGNED_BYTES)?;
    let document: Value = serde_json::from_str(&content).map_err(|e| e.to_string())?;
    let Some(signature) = document.get("signature") else {
        return Ok(None);
    };
    let is_checkable =
        signature["algorithm"] == "Ed25519" && signature["publicKey"]["x"].is_string();
    if !is_checkable {
        return Ok(Some(format!(
            "{SBOM_NAME}: has a signature from the scanned SBOM, of a kind that Ward cannot check"
        )));
    }
    let verified = verify_cyclonedx_payload(&content, None).map_err(|e| e.to_string())?;
    Ok(Some(format!(
        "{SBOM_NAME}: has the signature of the scanned SBOM, by the key {}",
        verified.public_key
    )))
}

/// Check a bundle directory: every listed file is present with the listed size and hash, nothing
/// else is in the directory, and every signature is valid.
///
/// With `trusted_public_key_pem` the manifest must be signed by that key. Without it, a signature
/// is checked against the key it carries, which shows integrity but not who signed. Hashes alone
/// do not protect against somebody who rewrites the manifest too.
///
/// Ward signs the manifest whenever it signs a file of the bundle, with the same key. So a bundle
/// with a signed file and an unsigned manifest, or with signatures of different keys, is not intact.
/// The exception is the SBOM of a bundle written without a key: a scanned SBOM keeps the signature
/// of its author, which [`BundleCheck::notes`] mentions.
///
/// Errors only when the manifest or the directory cannot be read; findings about the content are
/// in [`BundleCheck::problems`].
pub fn verify_bundle(dir: &Path, trusted_public_key_pem: Option<&str>) -> Result<BundleCheck> {
    let mut check = BundleCheck::default();
    let content = read_text(&dir.join(MANIFEST_NAME), MAX_MANIFEST_BYTES)
        .map_err(|e| WardError::Config(format!("{MANIFEST_NAME}: {e}")))?;

    let signature_name = format!("{MANIFEST_NAME}{DETACHED_SUFFIX}");
    let signature_path = dir.join(&signature_name);
    // A dangling link counts as present: it must not pass for an unsigned bundle.
    let has_signature = fs::symlink_metadata(&signature_path).is_ok();
    if has_signature {
        let verified = read_text(&signature_path, MAX_MANIFEST_BYTES).and_then(|signature| {
            verify_detached(content.as_bytes(), &signature, trusted_public_key_pem)
                .map_err(|e| e.to_string())
        });
        match verified {
            Ok(v) => check.signature = Some(v),
            Err(e) => check.problems.push(format!("{signature_name}: {e}")),
        }
    } else if trusted_public_key_pem.is_some() {
        check
            .problems
            .push(format!("{signature_name}: missing, the bundle is unsigned"));
    }

    let manifest: Manifest = match serde_json::from_str(&content) {
        Ok(manifest) => manifest,
        Err(e) => {
            check
                .problems
                .push(format!("{MANIFEST_NAME}: not a bundle manifest: {e}"));
            return Ok(check);
        }
    };
    if manifest.files.is_empty() {
        check
            .problems
            .push(format!("{MANIFEST_NAME}: lists no files"));
    }

    let keeps_input_signature =
        !has_signature && trusted_public_key_pem.is_none() && is_written_unsigned(dir, &manifest);
    let mut listed = BTreeSet::new();
    let mut signed = Vec::new();
    for file in &manifest.files {
        let name = &file.name;
        // Before any path is built from it.
        if !is_plain_name(name) {
            check.problems.push(format!(
                "{name}: not a plain file name, the manifest must not point elsewhere"
            ));
            continue;
        }
        if !listed.insert(name.as_str()) {
            check.problems.push(format!("{name}: listed twice"));
            continue;
        }
        let result = check_file(dir, file).and_then(|()| {
            if keeps_input_signature && name == SBOM_NAME {
                check.notes.extend(check_input_signature(dir)?);
                return Ok(None);
            }
            check_file_signature(dir, name, trusted_public_key_pem)
        });
        match result {
            Ok(signature) => {
                check.verified += 1;
                signed.extend(signature.map(|v| (name.as_str(), v.public_key)));
            }
            Err(e) => check.problems.push(format!("{name}: {e}")),
        }
    }

    if let Some(manifest_signature) = &check.signature {
        for (name, key) in &signed {
            if *key != manifest_signature.public_key {
                check
                    .problems
                    .push(format!("{name}: signed with another key than the manifest"));
            }
        }
    } else if !has_signature && trusted_public_key_pem.is_none() && !signed.is_empty() {
        let names: Vec<_> = signed.iter().map(|(name, _)| *name).collect();
        check.problems.push(format!(
            "{signature_name}: missing, although {} carries a signature",
            names.join(", ")
        ));
    }

    let mut extra = Vec::new();
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if name != MANIFEST_NAME && name != signature_name && !listed.contains(name.as_str()) {
            extra.push(format!("{name}: not listed in the manifest"));
        }
    }
    extra.sort();
    check.problems.extend(extra);
    check.omitted = manifest.omitted;
    Ok(check)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle(files: &[(&str, &str)]) -> Bundle {
        Bundle {
            target: "app".into(),
            generated_at: "2026-01-01T00:00:00Z".into(),
            files: files
                .iter()
                .map(|(name, text)| (name.to_string(), text.as_bytes().to_vec()))
                .collect(),
            ..Bundle::default()
        }
    }

    fn problems(dir: &Path) -> String {
        verify_bundle(dir, None)
            .expect("readable")
            .problems
            .join("\n")
    }

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn bundle_writes_files_and_manifest_with_matching_hashes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut bundle = bundle(&[("sbom.cdx.json", "{\"a\":1}"), ("vex.json", "{}")]);
        bundle.omitted = vec![(CSAF_NAME.into(), "no findings".into())];
        let manifest = write_bundle(dir.path(), &bundle).expect("write");
        assert_eq!(manifest["files"].as_array().map(Vec::len), Some(2));
        assert_eq!(manifest["omitted"][0]["name"], CSAF_NAME);
        let on_disk = fs::read(dir.path().join("sbom.cdx.json")).expect("read");
        assert_eq!(manifest["files"][0]["sha256"], sha256_hex(&on_disk));

        let check = verify_bundle(dir.path(), None).expect("verify");
        assert!(check.problems.is_empty(), "{:?}", check.problems);
        assert_eq!((check.verified, check.omitted.len()), (2, 1));
        assert!(check.signature.is_none());
    }

    #[test]
    fn path_traversal_names_are_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let inside = dir.path().join("bundle");
        fs::create_dir(&inside).expect("mkdir");
        fs::write(dir.path().join("x.json"), "secret").expect("write");
        for bad in [
            "../x.json",
            "..\\x.json",
            "a/b.json",
            "/etc/passwd",
            "C:x.json",
            "manifest.json",
            "MANIFEST.json",
            "manifest.json.sig",
            ".hidden",
            "..",
            "",
        ] {
            assert!(
                write_bundle(&inside, &bundle(&[(bad, "")])).is_err(),
                "{bad}"
            );
            // The hash is right, so only the name can be the problem.
            let manifest = json!({"files": [
                {"name": bad, "sha256": sha256_hex(b"secret"), "bytes": 6}
            ]});
            fs::write(inside.join(MANIFEST_NAME), manifest.to_string()).expect("write");
            let check = verify_bundle(&inside, None).expect("verify");
            assert_eq!(check.verified, 0, "{bad}");
            assert!(check.problems[0].contains("not a plain file name"), "{bad}");
        }
    }

    #[test]
    fn changed_missing_extra_and_repeated_files_are_reported() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path();
        write_bundle(path, &bundle(&[("a.json", "one"), ("b.json", "two")])).expect("write");
        fs::write(path.join("a.json"), "eno").expect("same size");
        assert_eq!(problems(path), "a.json: SHA-256 differs from the manifest");
        fs::write(path.join("a.json"), "longer").expect("other size");
        assert!(problems(path).contains("a.json: size differs"));
        fs::remove_file(path.join("a.json")).expect("remove");
        fs::write(path.join("c.json"), "new").expect("extra");
        let found = problems(path);
        assert!(found.contains("a.json: missing"), "{found}");
        assert!(found.contains("c.json: not listed"), "{found}");

        let entry = json!({"name": "b.json", "sha256": sha256_hex(b"two"), "bytes": 3});
        let manifest = json!({"files": [entry, entry]});
        fs::write(path.join(MANIFEST_NAME), manifest.to_string()).expect("write");
        assert!(problems(path).contains("b.json: listed twice"));
    }

    #[test]
    fn a_signed_file_needs_a_manifest_signed_with_the_same_key() {
        use crate::sbom::signature::{sign_cyclonedx_payload, sign_detached};
        const KEY: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH\n-----END PRIVATE KEY-----\n";
        const OTHER: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI\n-----END PRIVATE KEY-----\n";
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path();
        let signed =
            sign_cyclonedx_payload(r#"{"bomFormat":"CycloneDX"}"#, KEY).expect("sign document");
        let sign_manifest = |key: &str| {
            let manifest = fs::read(path.join(MANIFEST_NAME)).expect("manifest");
            let signature = sign_detached(&manifest, key).expect("sign manifest");
            fs::write(path.join("manifest.json.sig"), signature).expect("write");
        };

        write_bundle(path, &bundle(&[("sbom.cdx.json", &signed)])).expect("write");
        assert_eq!(
            problems(path),
            "manifest.json.sig: missing, although sbom.cdx.json carries a signature"
        );
        sign_manifest(KEY);
        assert_eq!(problems(path), "");
        sign_manifest(OTHER);
        assert_eq!(
            problems(path),
            "sbom.cdx.json: signed with another key than the manifest"
        );

        let detached = sign_detached(b"{}", KEY).expect("sign");
        write_bundle(
            path,
            &bundle(&[(CSAF_NAME, "{}"), ("vex.csaf.json.sig", &detached)]),
        )
        .expect("write");
        fs::remove_file(path.join("sbom.cdx.json")).expect("remove");
        assert!(problems(path).contains("vex.csaf.json.sig carries a signature"));

        // Without a key, a scanned SBOM keeps the signature of its author.
        fs::remove_file(path.join(CSAF_NAME)).expect("remove");
        fs::remove_file(path.join("vex.csaf.json.sig")).expect("remove");
        let vex = r#"{"bomFormat":"CycloneDX"}"#;
        let write = |sbom: &str, vex: &str| {
            write_bundle(path, &bundle(&[(SBOM_NAME, sbom), (VEX_NAME, vex)])).expect("write");
        };
        write(&signed, vex);
        assert_eq!(problems(path), "");
        let notes = verify_bundle(path, None).expect("readable").notes;
        assert!(
            notes[0].contains("signature of the scanned SBOM"),
            "{notes:?}"
        );
        write(
            r#"{"bomFormat":"CycloneDX","signature":{"algorithm":"ES256"}}"#,
            vex,
        );
        assert_eq!(problems(path), "");
        write(
            &signed.replace("CycloneDX\"", "CycloneDX\",\"version\":2"),
            vex,
        );
        assert!(problems(path).starts_with("sbom.cdx.json: "));
        // With a key, Ward signs both, so the signature of the manifest was removed.
        write(&signed, &signed);
        assert!(problems(path).contains("manifest.json.sig: missing"));
        fs::remove_file(path.join(SBOM_NAME)).expect("remove");
        fs::remove_file(path.join(VEX_NAME)).expect("remove");

        // A copy of an applied VEX file may carry the signature of its author.
        write_bundle(path, &bundle(&[("vex-input-1.json", &signed)])).expect("write");
        assert_eq!(problems(path), "");
    }

    #[test]
    fn git_head_is_read_from_the_repository_files() {
        const A: &str = "1111111111111111111111111111111111111111";
        const B: &str = "2222222222222222222222222222222222222222";
        let dir = tempfile::tempdir().expect("tempdir");
        let git = dir.path().join("repo/.git");
        let work = dir.path().join("repo/src");
        for new in [&work, &git.join("refs/heads"), &git.join("worktrees/wt")] {
            fs::create_dir_all(new).expect("mkdir");
        }
        let write = |name: &str, text: String| fs::write(git.join(name), text).expect("write");
        let some = |commit: &str| Ok(Some(commit.to_string()));
        let head = |dir: &Path| git_head(dir).map(|head| head.map(|h| h.commit));

        // No commit yet.
        write("HEAD", "ref: refs/heads/main\n".into());
        assert!(git_head(&work).is_err());
        write(
            "packed-refs",
            format!(
                "# pack-refs with: peeled fully-peeled sorted \n{B} refs/heads/feature/main\n{A} refs/heads/main\n^{B}\n"
            ),
        );
        assert_eq!(head(&work), some(A));
        assert_eq!(
            git_head(&work)
                .expect("head")
                .expect("repo")
                .branch
                .as_deref(),
            Some("main")
        );
        // Git passes over a `.git` directory that is no repository.
        fs::create_dir(work.join(".git")).expect("mkdir");
        assert_eq!(head(&work), some(A));
        fs::remove_dir(work.join(".git")).expect("remove");
        // A file is newer than the packed value, also when it cannot be read.
        write("refs/heads/main", format!("{B}\n"));
        assert_eq!(head(&work), some(B));
        write("refs/heads/main", String::new());
        assert!(git_head(&work).is_err());

        // A worktree has its own HEAD and shares the branches.
        write("worktrees/wt/HEAD", "ref: refs/heads/feature/main\n".into());
        write("worktrees/wt/commondir", "../..\n".into());
        let worktree = dir.path().join("wt");
        fs::create_dir(&worktree).expect("mkdir");
        fs::write(
            worktree.join(".git"),
            format!("gitdir: {}\n", git.join("worktrees/wt").display()),
        )
        .expect("write");
        assert_eq!(head(&worktree), some(B));
        fs::write(worktree.join(".git"), "gitdir: /not/mounted\n").expect("write");
        assert!(git_head(&worktree).is_err());

        write("HEAD", format!("{A}\n"));
        assert_eq!(head(&work), some(A));
        write("outside", format!("{A}\n"));
        for bad in [
            "",
            "1234",
            "ref: outside",
            "ref: refs/../outside",
            "ref: refs/heads/.invalid",
            "ref: ",
        ] {
            write("HEAD", bad.into());
            assert!(git_head(&work).is_err(), "{bad}");
        }
        write("refs/heads/main", "ref: refs/heads/main\n".into());
        write("HEAD", "ref: refs/heads/main\n".into());
        assert!(git_head(&work).is_err());
    }

    #[test]
    fn git_is_asked_for_what_cannot_be_read_from_the_files() {
        const A: &str = "1111111111111111111111111111111111111111";
        let dir = tempfile::tempdir().expect("tempdir");
        let git = dir.path().join(".git");
        for new in ["objects", "refs"] {
            fs::create_dir_all(git.join(new)).expect("mkdir");
        }
        fs::write(git.join("HEAD"), format!("{A}\n")).expect("write");
        let work = dir.path().join("sub");
        fs::create_dir_all(work.join(".git")).expect("mkdir");
        // As in a reftable repository. Git sees that this one is none, and goes on.
        fs::write(work.join(".git/HEAD"), "ref: refs/heads/.invalid\n").expect("write");
        assert!(read_git_head(&work).is_err());
        // Whether `git` is installed, and accepts the owner of the directory.
        if run_git(dir.path(), &["rev-parse", "--verify", "HEAD"]).is_some() {
            let head = git_head(&work).expect("head").expect("repo");
            assert_eq!((head.commit.as_str(), head.branch), (A, None));
        }
    }

    #[test]
    fn broken_manifests_are_reported_without_a_panic() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(verify_bundle(dir.path(), None).is_err());
        for bad in [
            "",
            "[]",
            "{}",
            r#"{"files":[]}"#,
            r#"{"files":[{"name":"a","sha256":"","bytes":-1}]}"#,
            r#"{"files":[{"name":"a","sha256":"","bytes":18446744073709551615}]}"#,
            r#"{"files":[],"files":[]}"#,
        ] {
            fs::write(dir.path().join(MANIFEST_NAME), bad).expect("write");
            assert!(!problems(dir.path()).is_empty(), "{bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn links_are_not_followed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let outside = tempfile::NamedTempFile::new().expect("file");
        fs::write(outside.path(), "one").expect("write");
        write_bundle(dir.path(), &bundle(&[("a.json", "one")])).expect("write");
        fs::remove_file(dir.path().join("a.json")).expect("remove");
        std::os::unix::fs::symlink(outside.path(), dir.path().join("a.json")).expect("link");
        assert_eq!(problems(dir.path()), "a.json: not a regular file");
    }

    #[test]
    fn rewriting_a_bundle_drops_only_its_own_old_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path();
        write_bundle(
            path,
            &bundle(&[
                ("a.json", "one"),
                (CSAF_NAME, "{}"),
                (VEX_NAME, "{}"),
                ("vex-input-1.json", "{}"),
            ]),
        )
        .expect("write");
        fs::write(path.join("manifest.json.sig"), "old").expect("write");
        fs::write(path.join("notes.txt"), "mine").expect("write");
        write_bundle(path, &bundle(&[("a.json", "one")])).expect("rewrite");
        assert_eq!(problems(path), "notes.txt: not listed in the manifest");
    }
}
