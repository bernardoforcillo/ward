//! Subcommand handlers and shared CLI helpers.

pub mod bundle;
pub mod checks;
pub mod diff;
pub mod doctor;
mod gcs_checks;
pub mod lint;
pub mod mcp;
pub mod report;
pub mod review;
pub mod scan;
pub mod update;
pub mod verify;
pub mod vex;

use std::io::{self, ErrorKind, Write};
use std::process::ExitCode;

/// `result` of writing to stdout, without the error that its reader is gone, as after
/// `ward scan . | head`. What the command found, and its exit code, do not depend on the reader.
pub fn unless_reader_left(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Ok(()),
        result => result,
    }
}

/// Print one line to stdout. Exits with code 2 when that fails, for example on a full disk.
pub fn print_line(line: std::fmt::Arguments<'_>) {
    if let Err(e) = unless_reader_left(writeln!(io::stdout(), "{line}")) {
        eprintln!("cannot write to stdout: {e}");
        std::process::exit(2);
    }
}

/// Print an optional error message to stderr and return the given exit code.
///
/// Errors can quote names and paths of the scanned project, so control characters are replaced.
pub fn exit_with(code: u8, message: Option<&str>) -> ExitCode {
    if let Some(msg) = message {
        eprintln!("{}", ward_core::sanitize::terminal(msg));
    }
    ExitCode::from(code)
}

/// Environment variable holding an Ed25519 PKCS#8 PEM private key (contents, not a path).
pub const SIGN_KEY_ENV: &str = "WARD_SBOM_SIGN_KEY";

/// Load the optional SBOM signing key from `--sign-key <PATH>` or `WARD_SBOM_SIGN_KEY`.
pub fn load_sign_key(path: Option<&std::path::Path>) -> Result<Option<String>, String> {
    if let Some(path) = path {
        return std::fs::read_to_string(path)
            .map(Some)
            .map_err(|e| format!("cannot read signing key '{}': {e}", path.display()));
    }
    Ok(std::env::var(SIGN_KEY_ENV)
        .ok()
        .filter(|v| !v.trim().is_empty()))
}

/// Whether `format` is a CycloneDX document that can carry a JSF signature.
pub fn is_signable(format: ward_core::models::OutputFormat) -> bool {
    use ward_core::models::OutputFormat;
    matches!(format, OutputFormat::Cyclonedx | OutputFormat::Vex)
}

/// Whether a file of `format` gets a detached `<file>.sig` signature.
pub fn is_detached_signable(format: ward_core::models::OutputFormat) -> bool {
    use ward_core::models::OutputFormat;
    matches!(format, OutputFormat::Openvex | OutputFormat::CsafVex)
}

/// Write `<path>.sig` for the file just written at `path`.
pub fn write_detached_signature(
    path: &std::path::Path,
    content: &[u8],
    key: &str,
) -> Result<std::path::PathBuf, String> {
    let mut name = path.as_os_str().to_owned();
    name.push(ward_core::sbom::signature::DETACHED_SUFFIX);
    let sig_path = std::path::PathBuf::from(name);
    let signature =
        ward_core::sbom::signature::sign_detached(content, key).map_err(|e| e.to_string())?;
    std::fs::write(&sig_path, signature).map_err(|e| format!("{}: {e}", sig_path.display()))?;
    Ok(sig_path)
}

/// Rewrite the CycloneDX `specVersion` of `payload` (only for CycloneDX/VEX output, and only when
/// it differs from the 1.6 Ward emits). The document body is compatible between 1.6 and 1.7.
/// Must run before signing, because the signature covers the document.
pub fn apply_cdx_version(
    payload: String,
    format: ward_core::models::OutputFormat,
    version: crate::cli::CdxVersionArg,
) -> Result<String, String> {
    if !is_signable(format) || version == crate::cli::CdxVersionArg::V16 {
        return Ok(payload);
    }
    let mut doc: serde_json::Value =
        serde_json::from_str(&payload).map_err(|e| format!("cannot retarget version: {e}"))?;
    let target = serde_json::json!(version.as_str());
    if doc["specVersion"] == target {
        return Ok(payload);
    }
    doc["specVersion"] = target;
    // The author of a scanned SBOM signed the other version.
    if let Some(doc) = doc.as_object_mut() {
        doc.remove("signature");
    }
    serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())
}

/// Whether the CycloneDX output of `sbom` loses the signature that the scanned file has, because
/// another one takes its place or the version changes. Then Ward can also correct what the file says
/// about the lookup; otherwise it warns when that is wrong.
pub fn drops_signature(
    sbom: &ward_core::models::SbomDocument,
    version: crate::cli::CdxVersionArg,
    key: Option<&str>,
) -> bool {
    if !sbom.raw.contains_key("signature") {
        return false;
    }
    let is_retargeted = version != crate::cli::CdxVersionArg::V16
        && sbom
            .raw
            .get("specVersion")
            .and_then(serde_json::Value::as_str)
            != Some(version.as_str());
    if key.is_some() || is_retargeted {
        return true;
    }
    if ward_core::sbom::cyclonedx::states_no_lookup(&sbom.raw) != sbom.not_looked_up {
        eprintln!(
            "warn: the scanned SBOM is signed, so its CycloneDX output is left unchanged and {}.",
            match sbom.not_looked_up {
                true => "does not say that nothing was looked up",
                false => "still says that nothing was looked up, although this scan did",
            }
        );
    }
    false
}

/// Sign `payload` when a key is configured and the format supports it; otherwise pass it through.
pub fn sign_payload(
    payload: String,
    format: ward_core::models::OutputFormat,
    key: Option<&str>,
) -> Result<String, String> {
    match key {
        Some(pem) if is_signable(format) => {
            ward_core::sbom::signature::sign_cyclonedx_payload(&payload, pem)
                .map_err(|e| e.to_string())
        }
        _ => Ok(payload),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::CdxVersionArg;
    use ward_core::models::OutputFormat;

    #[test]
    fn cdx_version_only_rewrites_cyclonedx_family_when_requested() {
        let doc = r#"{"bomFormat":"CycloneDX","specVersion":"1.6"}"#.to_string();
        let v17 = apply_cdx_version(doc.clone(), OutputFormat::Cyclonedx, CdxVersionArg::V17)
            .expect("retarget");
        assert!(v17.contains("\"specVersion\": \"1.7\""));
        // Default leaves the payload byte-for-byte untouched.
        assert_eq!(
            apply_cdx_version(doc.clone(), OutputFormat::Cyclonedx, CdxVersionArg::V16).unwrap(),
            doc
        );
        // Non-CycloneDX formats are never touched.
        assert_eq!(
            apply_cdx_version(doc.clone(), OutputFormat::Spdx, CdxVersionArg::V17).unwrap(),
            doc
        );
    }
}
