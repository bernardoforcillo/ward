//! Atomic Package URL (PURL) validation, canonicalization, and synthesis.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

fn map_type_to_ecosystem(cdx_type: &str) -> Option<&'static str> {
    match cdx_type {
        "pypi" => Some("pypi"),
        "npm" => Some("npm"),
        "golang" | "go" => Some("golang"),
        "maven" => Some("maven"),
        "cargo" => Some("cargo"),
        "nuget" => Some("nuget"),
        "gem" => Some("gem"),
        "composer" => Some("composer"),
        "hex" => Some("hex"),
        "pub" => Some("pub"),
        "swift" => Some("swift"),
        "apk" => Some("apk"),
        "deb" => Some("deb"),
        "rpm" => Some("rpm"),
        _ => None,
    }
}

fn has_broken_percent_encoding(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

/// Decode `%XX` escapes; invalid escapes are kept as they are.
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let hex = |i: usize| bytes.get(i).and_then(|b| (*b as char).to_digit(16));
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let (Some(high), Some(low)) = (hex(i + 1), hex(i + 2))
        {
            out.push((high * 16 + low) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Percent-encode a qualifier value, so it cannot introduce further qualifiers.
fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Source package of an installed OS package, as OSV indexes distribution advisories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsSourcePackage {
    /// OSV ecosystem with its release, e.g. `Debian:12` or `Alpine:v3.18`.
    pub ecosystem: String,
    /// Source package name, e.g. `openssl` for the binary package `libssl3`.
    pub name: String,
    /// Source package version.
    pub version: String,
}

/// OSV ecosystem of a distribution release (`ID` and `VERSION_ID` of `/etc/os-release`).
///
/// Returns `None` for other distributions and for releases without a plain numeric version,
/// such as Debian sid or Alpine edge.
fn release_ecosystem(distro: &str, release: &str) -> Option<String> {
    let parts: Vec<&str> = release.split('.').collect();
    if !parts
        .iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    match (distro, parts.as_slice()) {
        ("debian", [major, ..]) => Some(format!("Debian:{major}")),
        ("alpine", [major, minor, ..]) => Some(format!("Alpine:v{major}.{minor}")),
        // Records use `Ubuntu:22.04:LTS` and `Ubuntu:Pro:22.04:LTS`. OSV also indexes both
        // under the name without variants, so one query covers ESM-only advisories too.
        ("ubuntu", [year, month, ..]) => Some(format!("Ubuntu:{year}.{month}")),
        _ => None,
    }
}

/// Build the `distro` and `upstream` qualifiers of an installed OS package.
///
/// They follow the names used by other SBOM tools: `distro=debian-12` and
/// `upstream=openssl` or `upstream=openssl%403.0.11-1` when the source version differs.
/// The list is empty when OSV has no ecosystem for the release.
pub(crate) fn os_package_qualifiers(
    distro: &str,
    release: Option<&str>,
    (name, version): (&str, &str),
    source: Option<(&str, Option<&str>)>,
) -> Vec<String> {
    let Some(release) = release.filter(|r| release_ecosystem(distro, r).is_some()) else {
        return Vec::new();
    };
    let mut out = vec![format!("distro={distro}-{release}")];
    if let Some((source_name, source_version)) = source {
        let source_version = source_version.filter(|v| *v != version);
        if source_name != name || source_version.is_some() {
            let value = match source_version {
                Some(v) => format!("{source_name}@{v}"),
                None => source_name.to_string(),
            };
            out.push(format!("upstream={}", percent_encode(&value)));
        }
    }
    out
}

/// Split `pkg:deb/<distro>/...` and `pkg:apk/<distro>/...` into distribution and remainder.
fn os_purl_parts(purl: &str) -> Option<(&str, &str)> {
    purl.strip_prefix("pkg:deb/")
        .or_else(|| purl.strip_prefix("pkg:apk/"))?
        .split_once('/')
}

/// Source package to look up in OSV for a `deb` or `apk` PURL that names its release.
///
/// OSV files Debian, Ubuntu and Alpine advisories under the source package, so a lookup by the
/// binary name finds nothing for packages such as `libssl3`. Returns `None` for other PURLs and
/// when the `distro` qualifier is missing or names an unsupported release.
pub fn os_source_package(purl: &str) -> Option<OsSourcePackage> {
    let (distro, rest) = os_purl_parts(purl)?;
    let (path, qualifiers) = rest.split('#').next()?.split_once('?')?;
    let (name, version) = path.split_once('@')?;
    if name.is_empty() || name.contains('/') || version.is_empty() {
        return None;
    }
    let qualifier = |key: &str| {
        qualifiers
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .find(|(k, _)| *k == key)
            .map(|(_, value)| percent_decode(value))
    };
    let release = qualifier("distro")?;
    let release = release
        .strip_prefix(distro)
        .and_then(|r| r.strip_prefix('-'))
        .unwrap_or(&release);
    let ecosystem = release_ecosystem(distro, release)?;
    let upstream = qualifier("upstream").unwrap_or_default();
    let (source_name, source_version) = match upstream.split_once('@') {
        Some((n, v)) => (n, v),
        None => (upstream.as_str(), ""),
    };
    let or_binary = |source: &str, binary: &str| {
        if source.is_empty() {
            percent_decode(binary)
        } else {
            source.to_string()
        }
    };
    Some(OsSourcePackage {
        ecosystem,
        name: or_binary(source_name, name),
        version: or_binary(source_version, version),
    })
}

/// Whether advisories for this OS package may be missed because its release is not known.
///
/// Wolfi and Chainguard are rolling and OSV files their advisories by package name.
pub(crate) fn is_os_package_without_release(purl: &str) -> bool {
    os_purl_parts(purl).is_some_and(|(distro, _)| !matches!(distro, "wolfi" | "chainguard"))
        && os_source_package(purl).is_none()
}

fn validate_and_canonicalize_purl(raw: &str) -> Option<String> {
    let rest = raw.strip_prefix("pkg:")?;
    let rest = rest.trim_start_matches('/');
    let (without_subpath, subpath) = match rest.split_once('#') {
        Some((before, after)) => (before, Some(after)),
        None => (rest, None),
    };
    let (without_qualifiers, qualifiers) = match without_subpath.split_once('?') {
        Some((before, after)) => (before, Some(after)),
        None => (without_subpath, None),
    };

    let (purl_type_raw, remainder) = without_qualifiers.split_once('/')?;
    let purl_type = purl_type_raw.trim().to_ascii_lowercase();
    if purl_type.is_empty()
        || !purl_type.bytes().next()?.is_ascii_alphabetic()
        || !purl_type
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'))
    {
        return None;
    }

    if remainder.is_empty() {
        return None;
    }

    let (path_part, version) = match remainder.rsplit_once('@') {
        Some((before, ver)) if !before.is_empty() => (before, Some(ver)),
        _ => (remainder, None),
    };

    let segments: Vec<&str> = path_part.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return None;
    }

    let normalized_qualifiers = if let Some(q) = qualifiers {
        if has_broken_percent_encoding(q) {
            return None;
        }
        let mut pairs = BTreeMap::new();
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair.split_once('=')?;
            let key = k.trim().to_ascii_lowercase();
            if key.is_empty()
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return None;
            }
            if !v.is_empty() {
                pairs.insert(key, v);
            }
        }
        if pairs.is_empty() {
            None
        } else {
            let joined = pairs
                .into_iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("&");
            Some(joined)
        }
    } else {
        None
    };

    let mut out = format!("pkg:{purl_type}/{}", segments.join("/"));
    if let Some(ver) = version
        && !ver.is_empty()
    {
        out.push('@');
        out.push_str(ver);
    }
    if let Some(q) = normalized_qualifiers {
        out.push('?');
        out.push_str(&q);
    }
    if let Some(sub) = subpath {
        let sub_segments: Vec<&str> = sub
            .split('/')
            .filter(|s| !s.is_empty() && *s != "." && *s != "..")
            .collect();
        if !sub_segments.is_empty() {
            out.push('#');
            out.push_str(&sub_segments.join("/"));
        }
    }

    Some(out)
}

/// Parse and re-serialize a Package URL, dropping invalid/unencodable qualifiers.
///
/// Returns `None` if the value cannot be made into a valid Package URL.
pub fn normalize_purl(value: Option<&str>) -> Option<String> {
    let raw = value?.trim();
    if raw.is_empty() {
        return None;
    }

    let candidate = if let Some((before_q, after_q)) = raw.split_once('?') {
        if has_broken_percent_encoding(after_q) {
            before_q.split_once('#').map_or(before_q, |(b, _)| b)
        } else {
            raw
        }
    } else {
        raw
    };

    if let Some(normalized) = validate_and_canonicalize_purl(candidate) {
        return Some(normalized);
    }

    let base = raw
        .split_once('?')
        .map_or(raw, |(b, _)| b)
        .split_once('#')
        .map_or(raw, |(b, _)| b);
    validate_and_canonicalize_purl(base)
}

/// Attempt to synthesize a valid PURL from raw CycloneDX component fields.
pub fn synthesize_purl(component: &Map<String, Value>) -> Option<String> {
    let name = component.get("name").and_then(Value::as_str)?;
    let version = component.get("version").and_then(Value::as_str)?;
    if name.is_empty() || version.is_empty() {
        return None;
    }

    if let Some(bom_ref) = component.get("bom-ref").and_then(Value::as_str)
        && bom_ref.starts_with("pkg:")
    {
        return normalize_purl(Some(bom_ref));
    }

    let cdx_type = component
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("library")
        .to_ascii_lowercase();
    let purl_type = component
        .get("purl-type")
        .and_then(Value::as_str)
        .or_else(|| map_type_to_ecosystem(&cdx_type))?;

    let candidate = format!("pkg:{purl_type}/{name}@{version}");
    normalize_purl(Some(&candidate))
}

#[cfg(test)]
mod os_source_tests {
    use super::*;

    fn source(purl: &str) -> Option<(String, String, String)> {
        os_source_package(purl).map(|s| (s.ecosystem, s.name, s.version))
    }

    #[test]
    fn os_purls_map_to_the_source_package_of_their_release() {
        let expect = |e: &str, n: &str, v: &str| Some((e.into(), n.into(), v.into()));
        assert_eq!(
            source("pkg:deb/debian/libssl3@3.0.11-1?arch=amd64&distro=debian-12&upstream=openssl"),
            expect("Debian:12", "openssl", "3.0.11-1")
        );
        assert_eq!(
            source(
                "pkg:deb/ubuntu/libstdc%2B%2B6@12.3.0-1?distro=ubuntu-22.04&upstream=gcc-12%4012.3.0-0"
            ),
            expect("Ubuntu:22.04", "gcc-12", "12.3.0-0")
        );
        assert_eq!(
            source("pkg:apk/alpine/musl@1.2.4-r2?distro=3.18.4"),
            expect("Alpine:v3.18", "musl", "1.2.4-r2")
        );
        // Encoded epoch and plus signs of the binary package.
        assert_eq!(
            source("pkg:deb/debian/g%2B%2B@4%3A12.2.0-3?distro=debian-12"),
            expect("Debian:12", "g++", "4:12.2.0-3")
        );
    }

    #[test]
    fn unknown_releases_have_no_source_query() {
        for purl in [
            "pkg:deb/debian/libssl3@3.0.11-1?arch=amd64",
            "pkg:deb/debian/libssl3@3.0.11-1?distro=debian-sid",
            "pkg:apk/alpine/musl@1.2.5-r0?distro=alpine-3.21.0_alpha20240807",
            "pkg:deb/raspbian/libssl3@3.0.11-1?distro=raspbian-12",
            "pkg:deb/debian/libssl3?distro=debian-12",
        ] {
            assert_eq!(source(purl), None, "{purl}");
            assert!(is_os_package_without_release(purl), "{purl}");
        }
        assert!(!is_os_package_without_release("pkg:apk/wolfi/curl@8.0-r0"));
        assert!(!is_os_package_without_release("pkg:npm/debian/x@1"));
    }

    #[test]
    fn percent_decoding_tolerates_malformed_input() {
        assert_eq!(percent_decode("a%2Bb%"), "a+b%");
        assert_eq!(percent_decode("%a\u{e9}%zz"), "%a\u{e9}%zz");
        assert_eq!(percent_encode("a&b=c@1:2"), "a%26b%3Dc%401%3A2");
    }
}
