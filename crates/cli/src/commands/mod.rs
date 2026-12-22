//! Subcommand handlers and shared CLI helpers.

pub mod checks;
pub mod doctor;
pub mod lint;
pub mod mcp;
pub mod report;
pub mod review;
pub mod scan;
pub mod update;
pub mod verify;

use std::process::ExitCode;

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
    doc["specVersion"] = serde_json::json!(version.as_str());
    serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())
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
