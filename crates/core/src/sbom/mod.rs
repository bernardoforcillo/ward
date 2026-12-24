//! SBOM parsing, PURL normalization, native lockfile scanning, and format conversion.

pub mod compliance;
pub mod cyclonedx;
pub mod diff;
pub(crate) mod fedora_license;
pub mod image;
pub mod native;
pub mod occurrences;
pub mod purl;
pub mod signature;
pub mod spdx;
pub mod spdx3;
pub mod spdx_parse;

pub use compliance::{
    Check, Outcome, Profile, ProfileReport, compliance_warnings, profile_reports,
};
pub use cyclonedx::{
    bsi_compliance_warnings, load_cyclonedx_file, normalize_component, parse_cyclonedx,
    serialize_cyclonedx,
};
pub use diff::{SbomDiff, SbomFile, diff_sboms};
pub use native::{LockfileParser, NativeSbomScanner, SUPPORTED_LOCKFILES};
pub use purl::{normalize_purl, synthesize_purl};
pub use spdx::cyclonedx_to_spdx;
pub use spdx_parse::parse_spdx;
pub use spdx3::serialize_spdx3;
