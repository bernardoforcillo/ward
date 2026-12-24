//! Handler for `ward bundle verify`.

use std::process::ExitCode;

use ward_core::bundle::verify_bundle;
use ward_core::sanitize::terminal;

use crate::cli::BundleVerifyArgs;
use crate::commands::exit_with;

/// Execute `ward bundle verify`: exit 0 when intact, 1 when not, 2 when it cannot be read.
pub fn verify(args: BundleVerifyArgs) -> ExitCode {
    let trusted = match args.public_key.as_deref().map(std::fs::read_to_string) {
        Some(Ok(pem)) => Some(pem),
        Some(Err(err)) => return exit_with(2, Some(&format!("cannot read public key: {err}"))),
        None => None,
    };
    let check = match verify_bundle(&args.dir, trusted.as_deref()) {
        Ok(check) => check,
        Err(err) => {
            return exit_with(
                2,
                Some(&format!(
                    "cannot read the bundle '{}': {err}",
                    args.dir.display()
                )),
            );
        }
    };
    for omitted in &check.omitted {
        println!(
            "Not included: {} ({})",
            terminal(&omitted.name),
            terminal(&omitted.reason)
        );
    }
    for note in &check.notes {
        println!("Note: {}.", terminal(note));
    }
    if !check.problems.is_empty() {
        for problem in &check.problems {
            eprintln!("{}", terminal(problem));
        }
        return exit_with(
            1,
            Some(&format!(
                "Bundle verification FAILED: {} problem(s).",
                check.problems.len()
            )),
        );
    }
    let files = check.verified;
    match check.signature {
        Some(v) if v.trusted => println!(
            "OK: {files} file(s) match the manifest, signed by the trusted key ({}).",
            v.public_key
        ),
        Some(v) => println!(
            "OK (integrity only): {files} file(s) match the manifest, signed by the embedded key {}. Pass --public-key to confirm the signer.",
            v.public_key
        ),
        None => println!(
            "OK (unsigned): {files} file(s) match the manifest. Without a signature, this does not show that nobody rewrote both."
        ),
    }
    ExitCode::SUCCESS
}
