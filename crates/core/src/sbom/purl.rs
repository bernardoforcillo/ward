//! Atomic Package URL (PURL) validation, canonicalization, and synthesis.

use std::collections::{BTreeMap, HashMap};

use serde_json::{Map, Value};

use crate::sbom::native::python::normalize_pypi_name;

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
pub(crate) fn percent_decode(text: &str) -> String {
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
pub(crate) fn percent_encode(text: &str) -> String {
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

/// Whether a Git tag is a whole version such as `v4.2.2`. A shorter one, such as `v4`, moves on to newer
/// versions, and a branch or a commit does not say which version it is.
pub(crate) fn is_full_version(tag: &str) -> bool {
    let numbers = tag.strip_prefix('v').unwrap_or(tag).split('.');
    numbers.clone().count() >= 3
        && numbers
            .into_iter()
            .all(|n| !n.is_empty() && n.len() < 10 && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Version and repository, with the folder of the action if there is one, of a `pkg:github` PURL.
fn github_parts(purl: &str) -> Option<(String, String, Option<String>)> {
    let path = purl.strip_prefix("pkg:github/")?;
    let (path, folder) = match path.split_once('#') {
        Some((path, folder)) => (path, Some(folder)),
        None => (path, None),
    };
    let path = path.split('?').next().unwrap_or(path);
    let (name, version) = path.rsplit_once('@').unwrap_or((path, ""));
    let name = percent_decode(name);
    let folder = folder.map(|folder| format!("{name}/{}", percent_decode(folder)));
    Some((percent_decode(version), name, folder))
}

/// The `pkg:github` PURL `purl` with the repository spelled as in `name`, the name of its component, if
/// that differs in case. An advisory can have a spelling that Ward does not know.
pub(crate) fn github_purl_as_named(purl: &str, name: &str) -> Option<String> {
    let path = purl.strip_prefix("pkg:github/")?;
    let (repository, rest) = path.split_at(path.find(['@', '?', '#'])?);
    let spelled = name.get(..repository.len())?;
    (spelled != repository && spelled.eq_ignore_ascii_case(repository))
        .then(|| format!("pkg:github/{spelled}{rest}"))
}

/// Whether the version of a `pkg:github` PURL is not one that advisories can be compared with.
pub(crate) fn is_github_without_version(purl: &str) -> bool {
    github_parts(purl).is_some_and(|(version, ..)| !is_full_version(&version))
}

/// Repositories that records of OSV for GitHub Actions spell with capitals (all of them on 2026-12-23).
/// GitHub ignores the case, OSV does not, and workflows spell them as they like.
const ACTIONS_WITH_CAPITALS: [&str; 8] = [
    "Azure/setup-kubectl",
    "BoldestDungeon/steam-workshop-deploy",
    "OZI-Project/publish",
    "RageAgainstThePixel/setup-steamcmd",
    "SHAdd0WTAka/Zen-Ai-Pentest",
    "Samsung/CredSweeper",
    "SonarSource/sonarqube-scan-action",
    "Tiryoh/actions-mkdocs",
];

/// Names that a record of OSV can have for the GitHub Action `purl`. An advisory is about the
/// repository, or about one action in a folder of it.
pub(crate) fn github_action_names(purl: &str) -> Vec<String> {
    let Some((_, repository, folder)) = github_parts(purl) else {
        return Vec::new();
    };
    let is_same = |known: &&&str| known.eq_ignore_ascii_case(&repository);
    let known = ACTIONS_WITH_CAPITALS.iter().find(is_same);
    let mut names: Vec<String> = Vec::new();
    for name in [
        Some(repository.clone()),
        folder,
        known.map(ToString::to_string),
    ]
    .into_iter()
    .flatten()
    {
        for name in [name.to_ascii_lowercase(), name] {
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    names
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
    let is_known = |r: &&str| release_ecosystem(distro, r).is_some() || is_rolling_apk(distro);
    let Some(release) = release.filter(is_known) else {
        return Vec::new();
    };
    let mut out = vec![format!("distro={distro}-{}", percent_encode(release))];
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
    let (path, _) = rest.split('#').next()?.split_once('?')?;
    let (name, version) = path.split_once('@')?;
    if name.is_empty() || name.contains('/') || version.is_empty() {
        return None;
    }
    let release = qualifier(purl, "distro")?;
    let release = release
        .strip_prefix(distro)
        .and_then(|r| r.strip_prefix('-'))
        .unwrap_or(&release);
    let ecosystem = release_ecosystem(distro, release)?;
    let upstream = qualifier(purl, "upstream").unwrap_or_default();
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

/// Whether `distro` is Wolfi or Chainguard, whose advisories OSV files without a release.
fn is_rolling_apk(distro: &str) -> bool {
    matches!(distro, "wolfi" | "chainguard")
}

/// For a package of Wolfi or Chainguard, the PURL of the package it was built with, if that has
/// another name.
///
/// OSV has some advisories of these distributions under the name of the installed package and many
/// only under this one: in December 2026, 3 CVEs for `libssl3` 3.3.0-r0 and 52 for `openssl`.
pub(crate) fn rolling_source(purl: &str) -> Option<String> {
    let (distro, rest) = os_purl_parts(purl).filter(|(distro, _)| is_rolling_apk(distro))?;
    let (name, version) = rest.split(['?', '#']).next()?.split_once('@')?;
    let source = percent_encode(&qualifier(purl, "upstream")?);
    (!source.is_empty() && source != name).then(|| format!("pkg:apk/{distro}/{source}@{version}"))
}

/// Whether advisories for this OS package may be missed because its release is not known.
///
/// Wolfi and Chainguard are rolling and OSV files their advisories by package name.
pub(crate) fn is_os_package_without_release(purl: &str) -> bool {
    os_purl_parts(purl).is_some_and(|(distro, _)| !is_rolling_apk(distro))
        && os_source_package(purl).is_none()
}

/// OSV ecosystems of RPM distributions, as they appeared in the OSV database in December 2026.
///
/// An unknown ecosystem has no advisories, which would look like a clean result, so a release
/// must be listed here to be looked up.
const RPM_ECOSYSTEMS: [&str; 37] = [
    "AlmaLinux:8",
    "AlmaLinux:9",
    "AlmaLinux:10",
    "Rocky Linux:8",
    "Rocky Linux:9",
    "Rocky Linux:10",
    "Azure Linux:2",
    "Azure Linux:3",
    "Mageia:7",
    "Mageia:8",
    "Mageia:9",
    "Mageia:10",
    "openEuler:20.03-LTS",
    "openEuler:20.03-LTS-SP1",
    "openEuler:20.03-LTS-SP2",
    "openEuler:20.03-LTS-SP3",
    "openEuler:20.03-LTS-SP4",
    "openEuler:22.03-LTS",
    "openEuler:22.03-LTS-SP1",
    "openEuler:22.03-LTS-SP2",
    "openEuler:22.03-LTS-SP3",
    "openEuler:22.03-LTS-SP4",
    "openEuler:24.03-LTS",
    "openEuler:24.03-LTS-SP1",
    "openEuler:24.03-LTS-SP2",
    "openEuler:24.03-LTS-SP3",
    "openEuler:24.03-LTS-SP4",
    "openSUSE:Leap 15.0",
    "openSUSE:Leap 15.1",
    "openSUSE:Leap 15.2",
    "openSUSE:Leap 15.3",
    "openSUSE:Leap 15.4",
    "openSUSE:Leap 15.5",
    "openSUSE:Leap 15.6",
    "openSUSE:Leap 16.0",
    "openSUSE:Leap 16.1",
    "openSUSE:Tumbleweed",
];

/// OSV ecosystem of a `distro` qualifier such as `rocky-9.4`, and how the vendor field of the
/// distribution's own packages starts.
pub(crate) fn rpm_ecosystem(distro: &str) -> Option<(&'static str, &'static [&'static str])> {
    let lower = distro.to_ascii_lowercase();
    let release = |id: &str| lower.strip_prefix(id)?.strip_prefix('-');
    let major = |id: &str| release(id)?.split('.').next();
    let (name, vendors): (String, &[&str]) =
        if let Some(r) = major("almalinux").or_else(|| major("alma")) {
            // CloudLinux built the first packages of AlmaLinux.
            (format!("AlmaLinux:{r}"), &["AlmaLinux", "CloudLinux"])
        } else if let Some(r) = major("rocky") {
            (format!("Rocky Linux:{r}"), &["Rocky"])
        } else if let Some(r) = major("azurelinux").or_else(|| major("mariner")) {
            (format!("Azure Linux:{r}"), &["Microsoft"])
        } else if let Some(r) = major("mageia") {
            (format!("Mageia:{r}"), &["Mageia"])
        } else if let Some(r) = release("openeuler") {
            (format!("openEuler:{r}"), &["openEuler"])
        } else if let Some(r) = release("opensuse-leap") {
            (format!("openSUSE:Leap {r}"), &["SUSE", "openSUSE"])
        } else if lower.starts_with("opensuse-tumbleweed") {
            ("openSUSE:Tumbleweed".to_string(), &["SUSE", "openSUSE"])
        } else {
            return None;
        };
    let known = RPM_ECOSYSTEMS
        .iter()
        .find(|e| e.eq_ignore_ascii_case(&name))?;
    Some((known, vendors))
}

/// OSV ecosystems that are certain to apply to a `distro` of Red Hat or SUSE, such as `rhel-9.4`.
///
/// OSV files these advisories by product, and a PURL does not say from which one a package comes.
/// These are the repositories of the base system, so advisories of other products may be missing.
fn product_ecosystems(distro: &str) -> Vec<String> {
    let lower = distro.to_ascii_lowercase();
    let Some((id, release)) = lower.split_once('-') else {
        return Vec::new();
    };
    let (major, minor) = release.split_once('.').unwrap_or((release, "0"));
    match (id, major) {
        ("rhel" | "redhat", "5" | "6" | "7") => {
            vec![format!("Red Hat:enterprise_linux:{major}::server")]
        }
        ("rhel" | "redhat", "8" | "9") => ["baseos", "appstream", "crb"]
            .map(|part| format!("Red Hat:enterprise_linux:{major}::{part}"))
            .to_vec(),
        // Filed by the minor release that brought the fix.
        ("rhel" | "redhat", "10") => ["0", "1", "2", "3"]
            .map(|minor| format!("Red Hat:enterprise_linux:10.{minor}"))
            .to_vec(),
        ("sles" | "sled" | "sles_sap", "12" | "15")
            if !minor.is_empty() && minor.bytes().all(|b| b.is_ascii_digit()) =>
        {
            let pack = match minor {
                "0" => major.to_string(),
                minor => format!("{major} SP{minor}"),
            };
            // Service packs out of general support get their advisories as LTSS.
            let mut names = vec![format!("SUSE:Linux Enterprise Server {pack}-LTSS")];
            names.push(if major == "15" {
                format!("SUSE:Linux Enterprise Module for Basesystem {pack}")
            } else {
                format!("SUSE:Linux Enterprise Server {pack}")
            });
            names
        }
        ("sles" | "sled" | "sles_sap", "16") => {
            vec![format!("SUSE:Linux Enterprise Server 16.{minor}")]
        }
        _ => Vec::new(),
    }
}

/// Split the file name of a source package, `<name>-<version>-<release>.src.rpm`, into name and
/// `<version>-<release>`.
pub(crate) fn split_source_rpm(file: &str) -> Option<(&str, &str)> {
    let stem = file
        .strip_suffix(".src.rpm")
        .or_else(|| file.strip_suffix(".nosrc.rpm"))?;
    let (rest, _) = stem.rsplit_once('-')?;
    let (name, _) = rest.rsplit_once('-')?;
    (!name.is_empty()).then(|| (name, &stem[name.len() + 1..]))
}

fn qualifier(purl: &str, key: &str) -> Option<String> {
    let (_, qualifiers) = purl.split('#').next()?.split_once('?')?;
    qualifiers
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, value)| percent_decode(value))
}

/// Starts the reason of a package that was looked up although its advisories may be incomplete.
pub(crate) const LOOKED_UP_IN_PART: &str = "looked up only in part: ";

/// Programs that Ward lists as `pkg:generic/<name>`, with the name Bitnami has for them. OSV has no
/// advisories for generic packages, but those of Bitnami give the affected releases of the project
/// itself, whoever built it.
const BITNAMI_NAMES: [(&str, &str); 11] = [
    ("httpd", "apache"),
    ("java", "java"),
    ("memcached", "memcached"),
    ("nginx", "nginx"),
    ("node", "node"),
    ("php", "php"),
    ("postgresql", "postgresql"),
    ("python", "python"),
    ("redis", "redis"),
    ("ruby", "ruby"),
    ("valkey", "valkey"),
];

/// The name under which Bitnami publishes advisories for the program `name`.
pub(crate) fn bitnami_name(name: &str) -> Option<&'static str> {
    let known = BITNAMI_NAMES.iter().find(|(known, _)| *known == name);
    known.map(|(_, bitnami)| *bitnami)
}

/// Words that mark a version before the release.
const EARLY: [&str; 11] = [
    "a", "alpha", "b", "beta", "c", "canary", "dev", "nightly", "pre", "preview", "rc",
];

/// Whether the word that `text` starts with marks a version before the release.
pub(crate) fn is_early(text: &str) -> bool {
    let end = text.find(|c: char| !c.is_ascii_alphabetic());
    let word = text[..end.unwrap_or(text.len())].to_ascii_lowercase();
    EARLY.contains(&word.as_str())
}

/// Whether Bitnami writes `mark` behind a release to count its builds: `0`, `7-1`.
pub(crate) fn is_build_number(mark: &str) -> bool {
    mark.starts_with(|c: char| c.is_ascii_digit())
        && mark.bytes().all(|b| b.is_ascii_digit() || b == b'-')
}

/// The release in `version` as the advisories of Bitnami write it: three numbers, and what marks a
/// version before the release. They have Java 8 in two ways, as `8.0.432` and as `1.8.432`.
///
/// OSV cannot compare a fourth number, as Java has.
fn bitnami_releases(name: &str, version: &str) -> Vec<String> {
    let is_java = matches!(name, "java" | "java-min" | "jre");
    let version = version.strip_prefix('v').unwrap_or(version);
    // `8u432-b06`, and `1.8.0_432` in the files of Java itself.
    let java = is_java.then(|| match version.strip_prefix("8u") {
        Some(update) => format!("8.0.{update}"),
        None => version.replacen('_', ".", 1),
    });
    let mut rest = java.as_deref().unwrap_or(version);
    let mut numbers: Vec<&str> = Vec::new();
    loop {
        let end = rest.find(|c: char| !c.is_ascii_digit());
        let (number, after) = rest.split_at(end.unwrap_or(rest.len()));
        if number.is_empty() {
            return Vec::new();
        }
        // `08` is no number in SemVer.
        let digits = number.trim_start_matches('0');
        numbers.push(if digits.is_empty() { "0" } else { digits });
        rest = after;
        match rest.strip_prefix('.') {
            Some(next) if next.starts_with(|c: char| c.is_ascii_digit()) => rest = next,
            _ => break,
        }
    }
    // `3` can be any release of it. Java 21 is the first one.
    if numbers.len() < 2 && !is_java {
        return Vec::new();
    }
    let mut releases = Vec::new();
    if is_java {
        let update = match numbers.as_slice() {
            ["1", "8", "0", rest @ ..] | ["1", "8", rest @ ..] | ["8", "0", rest @ ..] => {
                Some(rest.first().copied().unwrap_or("0"))
            }
            ["8"] => Some("0"),
            _ => None,
        };
        if let Some(update) = update {
            numbers = vec!["8", "0", update];
            releases.push(format!("1.8.{update}"));
        } else if numbers.len() > 1 && numbers[0] == "1" {
            numbers.remove(0);
        }
    }
    numbers.resize(3, "0");
    releases.insert(0, numbers.join("."));
    // `3.14.0a7+` is built from the source after 3.14.0a7. For the release, nothing is lost: what it
    // has more is not known.
    let mark = rest.split('+').next().unwrap_or_default();
    let mark = mark.trim_start_matches(['-', '.', '_']);
    let is_before = match is_java {
        // `8u432-b06` is a build of the release.
        true => mark.to_ascii_lowercase().starts_with("ea"),
        false => is_early(mark),
    };
    let is_plain = mark
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    if is_before && is_plain {
        // Python has `3.12.0a7`, the advisories `3.12.0-alpha7`.
        let mark = match mark.as_bytes() {
            [b'a', b'0'..=b'9', ..] if name == "python" => mark.replacen('a', "alpha", 1),
            [b'b', b'0'..=b'9', ..] if name == "python" => mark.replacen('b', "beta", 1),
            _ => mark.to_string(),
        };
        for release in &mut releases {
            *release = format!("{release}-{mark}");
        }
    }
    releases
}

/// Name and version that Bitnami has for the program or package `purl`, and whether it made it.
fn bitnami_package(purl: &str) -> Option<(&str, String, bool)> {
    let (kind, rest) = purl.strip_prefix("pkg:")?.split_once('/')?;
    let path = rest.split(['?', '#']).next()?;
    let (name, version) = path.rsplit_once('@').unwrap_or((path, ""));
    let (name, is_own) = match kind {
        // The same server under another name, for which there are no advisories.
        "bitnami" if name == "redis-sentinel" => ("redis", true),
        "bitnami" if name == "valkey-sentinel" => ("valkey", true),
        "bitnami" => (name, true),
        "generic" => (bitnami_name(name)?, false),
        _ => return None,
    };
    Some((name, percent_decode(version), is_own))
}

/// PURLs with the version of `purl` in each way the advisories of Bitnami write it, with its build
/// number. Empty when `purl` is neither a program of [`BITNAMI_NAMES`] nor a package of Bitnami.
pub(crate) fn bitnami_versions(purl: &str) -> Vec<String> {
    let Some((name, version, _)) = bitnami_package(purl) else {
        return Vec::new();
    };
    let build = version.split_once('-').map(|(_, mark)| mark);
    let build = build.filter(|mark| is_build_number(mark));
    let end = build.map_or_else(String::new, |build| format!("-{build}"));
    let releases = bitnami_releases(name, &version);
    let with_build = |release: String| format!("pkg:bitnami/{name}@{release}{end}");
    releases.into_iter().map(with_build).collect()
}

/// PURLs to query for `purl` when it is a program of [`BITNAMI_NAMES`] or a package of Bitnami, and
/// why its advisories may be incomplete. There are none when the version cannot be compared.
///
/// Bitnami counts its builds in `1.31.11-0`, which OSV takes for a version before 1.31.11. So it does
/// not find what is there since 1.31.11, and finds what 1.31.11 fixed. But some ranges have build
/// numbers themselves, so both are asked for, and the answers are checked against the ranges.
pub(crate) fn bitnami_plan(purl: &str) -> Option<(Vec<String>, String)> {
    let (name, version, is_own) = bitnami_package(purl)?;
    let releases = bitnami_releases(name, &version);
    let has_version = !releases.is_empty();
    let mut purls: Vec<String> = releases
        .into_iter()
        .filter(|release| !is_own || *release != version)
        .map(|release| format!("pkg:bitnami/{name}@{release}"))
        .collect();
    if is_own {
        let asked = format!("pkg:bitnami/{name}@");
        if has_version && !purl.starts_with(&asked) {
            purls.insert(0, format!("{asked}{version}"));
        }
        purls.insert(0, purl.to_string());
    }
    let gap = match (is_own, has_version) {
        (true, true) => "OSV has advisories for only some of the packages of Bitnami",
        (false, true) => {
            "program without a package, compared with the advisories that Bitnami publishes for \
             releases of the same project"
        }
        (_, false) => "version that cannot be compared with the advisories of Bitnami",
    };
    let gap = match purls.is_empty() {
        true => gap.to_string(),
        false => format!("{LOOKED_UP_IN_PART}{gap}"),
    };
    Some((purls, gap))
}

/// How to look up an RPM package.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RpmPlan {
    /// PURLs to query. The advisories found for any of them are those of the package.
    pub(crate) purls: Vec<String>,
    /// Why advisories may be missing. It starts with [`LOOKED_UP_IN_PART`] when there may be some.
    pub(crate) gap: Option<String>,
}

/// Whether `vendor` starts with one of the names in `own`. openEuler has stated its address instead:
/// `http://openeuler.org`.
fn is_own_vendor(vendor: &str, own: &[&str]) -> bool {
    let name = vendor
        .strip_prefix("http://")
        .or_else(|| vendor.strip_prefix("https://"))
        .unwrap_or(vendor);
    own.iter().any(|known| {
        let start = name.get(..known.len());
        start.is_some_and(|start| start.eq_ignore_ascii_case(known))
    })
}

/// Namespaces of RPM PURLs that OSV resolves, per `osv/purl_helpers.py` of OSV.
const OSV_RPM_NAMESPACES: [&str; 8] = [
    "almalinux",
    "azure-linux",
    "mageia",
    "openeuler",
    "opensuse",
    "redhat",
    "rocky-linux",
    "suse",
];

/// How to look up `purl`, or `None` when it is not one of an RPM package. `vendor` is the vendor the
/// package states.
///
/// A package that Ward `installed`-scanned itself is only looked up where the answer is about its
/// distribution release. For one listed in an SBOM file, OSV is always asked. Where Ward cannot tell
/// the release, that is a query by the bare PURL, which finds the advisories of every release: it
/// may name one that does not apply, but a gate must not pass because Ward left the package out.
pub(crate) fn rpm_plan(purl: &str, vendor: Option<&str>, installed: bool) -> Option<RpmPlan> {
    let path = purl.strip_prefix("pkg:rpm/")?;
    let namespace = path.split_once('/').map(|(namespace, _)| namespace);
    // OSV does not read the qualifiers of a PURL. It reads an epoch in the version, which the records
    // of these distributions have. Those of the others have none, so one would be newer than any fix.
    let bare = || {
        let bare = purl.split(['?', '#']).next().unwrap_or(purl);
        let versioned = bare.rsplit_once('@').filter(|_| {
            namespace.is_some_and(|n| matches!(n, "almalinux" | "redhat" | "rocky-linux"))
        });
        vec![match versioned {
            Some((name, version)) => {
                let epoch = qualifier(purl, "epoch");
                let version = with_epoch(epoch.as_deref(), &percent_decode(version));
                format!("{name}@{}", percent_encode(&version))
            }
            None => bare.to_string(),
        }]
    };
    let precise = !rpm_lookups(purl).is_empty();
    let distro = qualifier(purl, "distro");
    let release = distro.as_deref().map(|d| (d, rpm_ecosystem(d)));
    let (reason, purls) = match release {
        None => (
            "the distribution of the RPM package is not known".to_string(),
            bare(),
        ),
        Some((distro, None)) if product_ecosystems(distro).is_empty() => (
            format!("Ward knows no OSV advisories for RPM packages of {distro}"),
            bare(),
        ),
        Some(_) if !precise => ("RPM package without a version".to_string(), bare()),
        Some((distro, ecosystem)) => {
            let vendors = match ecosystem {
                Some((_, vendors)) => vendors,
                None if distro.starts_with(['r', 'R']) => &["Red Hat"],
                None => &["SUSE"],
            };
            let mut purls = vec![purl.to_string()];
            let mut gap = None;
            if ecosystem.is_none() {
                gap = Some(format!(
                    "{LOOKED_UP_IN_PART}OSV files the advisories for RPM packages of {distro} by product, which Ward does not determine"
                ));
                if !installed {
                    purls.extend(bare());
                }
            }
            match vendor.filter(|vendor| !is_own_vendor(vendor, vendors)) {
                None => return Some(RpmPlan { purls, gap }),
                Some(vendor) => {
                    let advisories = ecosystem.map_or(distro, |(name, _)| name);
                    let reason = format!(
                        "RPM packages that {advisories} advisories do not cover, by {vendor}"
                    );
                    (reason, purls)
                }
            }
        }
    };
    if installed {
        return Some(RpmPlan {
            purls: Vec::new(),
            gap: Some(reason),
        });
    }
    let answered = namespace.is_some_and(|n| OSV_RPM_NAMESPACES.contains(&n))
        || purls.iter().any(|p| !rpm_lookups(p).is_empty());
    Some(RpmPlan {
        purls,
        gap: Some(if answered {
            format!("{LOOKED_UP_IN_PART}{reason}")
        } else {
            reason
        }),
    })
}

/// `version` without the epoch in front of it, if there is one.
pub(crate) fn without_epoch(version: &str) -> &str {
    match version.split_once(':') {
        Some((epoch, rest)) if !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()) => {
            rest
        }
        _ => version,
    }
}

/// `version` with `epoch` in front, unless the epoch is 0, not a number or already there.
fn with_epoch(epoch: Option<&str>, version: &str) -> String {
    match epoch.map(|e| e.trim_start_matches('0')) {
        Some(epoch)
            if !epoch.is_empty()
                && epoch.bytes().all(|b| b.is_ascii_digit())
                && without_epoch(version) == version =>
        {
            format!("{epoch}:{version}")
        }
        _ => version.to_string(),
    }
}

/// What the PURL of an RPM package says about it.
pub(crate) struct RpmPackage {
    pub(crate) name: String,
    /// `[<epoch>:]<version>-<release>`.
    pub(crate) version: String,
    /// Name of the source package, or of the package itself where the PURL names none.
    pub(crate) source: String,
    /// Like `version`. When it differs from that of the package, its epoch may not be known.
    pub(crate) source_version: String,
    pub(crate) distro: Option<String>,
    /// Module, stream, version and context: `php:8.3:9060020250109:rhel9`.
    pub(crate) module: Option<String>,
}

/// Read the PURL of an RPM package that has a version.
pub(crate) fn rpm_package(purl: &str) -> Option<RpmPackage> {
    let path = purl.strip_prefix("pkg:rpm/")?.split(['?', '#']).next()?;
    let (name, version) = path.rsplit('/').next()?.split_once('@')?;
    let (name, version) = (percent_decode(name), percent_decode(version));
    if name.is_empty() || version.is_empty() {
        return None;
    }
    let epoch = qualifier(purl, "epoch");
    let full = with_epoch(epoch.as_deref(), &version);
    let upstream = qualifier(purl, "upstream").unwrap_or_default();
    let (source, source_version) = match split_source_rpm(&upstream) {
        // As written by Syft, which leaves the epoch of the source out. That of the package is only
        // the same when both have the same version, as `perl-Errno` 1.30 of `perl` 4:5.32.1 shows.
        Some((source, v)) if v == without_epoch(&version) => (source.to_string(), full.clone()),
        Some((source, v)) => (source.to_string(), v.to_string()),
        None => match upstream.split_once('@') {
            Some((source, v)) => (source.to_string(), v.to_string()),
            None if upstream.is_empty() => (name.clone(), full.clone()),
            None => (upstream, full.clone()),
        },
    };
    Some(RpmPackage {
        name,
        version: full,
        source,
        source_version,
        distro: qualifier(purl, "distro"),
        // The names that Syft and Trivy use.
        module: qualifier(purl, "rpmmod").or_else(|| qualifier(purl, "modularitylabel")),
    })
}

/// Epochs of the source packages whose file name Syft gives in `purls`, from the packages that have
/// the version of their source.
pub(crate) fn source_epochs<'a>(purls: impl Iterator<Item = &'a str>) -> HashMap<String, u32> {
    let mut epochs = HashMap::new();
    for purl in purls.filter(|purl| purl.starts_with("pkg:rpm/")) {
        let Some(file) = qualifier(purl, "upstream") else {
            continue;
        };
        let (Some((_, version)), Some(package)) = (split_source_rpm(&file), rpm_package(purl))
        else {
            continue;
        };
        if version == without_epoch(&package.version) {
            let epoch = package.version.split_once(':');
            let epoch = epoch.and_then(|(epoch, _)| epoch.parse().ok()).unwrap_or(0);
            // The lowest can only find more.
            let known = epochs.entry(file).or_insert(epoch);
            *known = epoch.min(*known);
        }
    }
    epochs
}

/// `purl` with the epoch of its source package from `epochs`, or `None` when there is none to add
/// or the package has the version of its source and so states the epoch itself.
pub(crate) fn with_source_epoch(purl: &str, epochs: &HashMap<String, u32>) -> Option<String> {
    if epochs.is_empty() || !purl.starts_with("pkg:rpm/") {
        return None;
    }
    let file = qualifier(purl, "upstream")?;
    let epoch = epochs.get(&file).filter(|epoch| **epoch > 0)?;
    let (name, version) = split_source_rpm(&file)?;
    if version == without_epoch(&rpm_package(purl)?.version) {
        return None;
    }
    let upstream = percent_encode(&format!("{name}@{epoch}:{version}"));
    let (start, qualifiers) = purl.split_once('?')?;
    let pairs: Vec<String> = qualifiers
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some(("upstream", _)) => format!("upstream={upstream}"),
            _ => pair.to_string(),
        })
        .collect();
    Some(format!("{start}?{}", pairs.join("&")))
}

/// The PURL of an OS package of the same distribution release in a version older than any fix, for
/// which OSV returns every advisory it has about the package. `None` for Alpine: the version of its
/// packages does not show the branch they are from, so that the fixes cannot be compared with it.
pub(crate) fn before_every_fix(purl: &str) -> Option<String> {
    let version = match purl.strip_prefix("pkg:")?.split_once('/')?.0 {
        "rpm" => "0-0",
        "deb" => "0",
        _ => return None,
    };
    let (start, qualifiers) = purl.split('#').next()?.split_once('?')?;
    let (name, _) = start.rsplit_once('@')?;
    let source = match qualifier(purl, "upstream") {
        // Syft gives the file name of the source package.
        Some(source) => match split_source_rpm(&source) {
            Some((name, _)) => Some(name.to_string()),
            None => source.split('@').next().map(str::to_string),
        },
        None => None,
    };
    let mut pairs: Vec<String> = qualifiers
        .split('&')
        .filter(|pair| !pair.starts_with("epoch=") && !pair.starts_with("upstream="))
        .map(str::to_string)
        .collect();
    // In alphabetical order, as in every PURL Ward writes.
    pairs.extend(source.map(|source| format!("upstream={}", percent_encode(&source))));
    let first = normalize_purl(Some(&format!("{name}@{version}?{}", pairs.join("&"))))?;
    let is_known = !rpm_lookups(&first).is_empty() || os_source_package(&first).is_some();
    is_known.then_some(first)
}

/// What to look up in OSV for an RPM package; empty without a known ecosystem.
///
/// The OSV schema files all these advisories under the source package. The records of AlmaLinux
/// name every binary package instead, and those of Rocky Linux do so in part, so both names are
/// looked up there. Those of Red Hat name every binary package too.
pub(crate) fn rpm_lookups(purl: &str) -> Vec<OsSourcePackage> {
    let Some(package) = rpm_package(purl) else {
        return Vec::new();
    };
    let ecosystems = match package.distro.as_deref().map(|d| (d, rpm_ecosystem(d))) {
        None => return Vec::new(),
        Some((_, Some((ecosystem, _)))) => vec![ecosystem.to_string()],
        Some((distro, None)) => product_ecosystems(distro),
    };
    let Some(ecosystem) = ecosystems.first() else {
        return Vec::new();
    };
    let RpmPackage {
        name,
        version: full,
        source: source_name,
        source_version,
        ..
    } = &package;
    let lookup_in = |ecosystem: &String, name: &str, version: &str| OsSourcePackage {
        ecosystem: ecosystem.clone(),
        name: name.to_string(),
        version: version.to_string(),
    };
    let lookup = |name: &str, version: &str| lookup_in(ecosystem, name, version);
    if ecosystem.starts_with("Red Hat") {
        let all = ecosystems.iter().map(|e| lookup_in(e, name, full));
        return all.collect();
    }
    if ecosystem.starts_with("AlmaLinux") || ecosystem.starts_with("Rocky") {
        let mut lookups = vec![lookup(name, full)];
        let source = lookup(source_name, source_version);
        if source != lookups[0] {
            lookups.push(source);
        }
        return lookups;
    }
    // The records of the others have no epoch. One in the query would be newer than every fix.
    let mut version = without_epoch(source_version);
    // Those of Azure Linux have no distribution tag either: `3.3.7-9`, not `3.3.7-9.azl3`.
    if ecosystem.starts_with("Azure")
        && let Some((rest, tag)) = version.rsplit_once('.')
        && let Some(number) = tag.strip_prefix("azl").or_else(|| tag.strip_prefix("cm"))
        && !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
    {
        version = rest;
    }
    let all = ecosystems.iter();
    all.map(|e| lookup_in(e, source_name, version)).collect()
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

/// `purl` spelled so that two reports about the same package version agree: canonical form, decoded
/// name and version, and the PyPI name as PEP 503 normalizes it. Only for comparisons.
pub(crate) fn comparable_purl(purl: &str) -> String {
    let purl = normalize_purl(Some(purl)).unwrap_or_else(|| purl.to_string());
    let (path, rest) = purl.split_at(purl.find(['?', '#']).unwrap_or(purl.len()));
    let path = percent_decode(path);
    match path.strip_prefix("pkg:pypi/") {
        Some(package) => {
            let (name, version) = package.split_at(package.find('@').unwrap_or(package.len()));
            format!("pkg:pypi/{}{version}{rest}", normalize_pypi_name(name))
        }
        None => format!("{path}{rest}"),
    }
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
    fn programs_are_looked_up_under_the_name_and_version_of_bitnami() {
        for (purl, lookups) in [
            ("pkg:generic/node@22.24.0", &["node@22.24.0"][..]),
            ("pkg:generic/httpd@2.4.72?arch=amd64", &["apache@2.4.72"]),
            ("pkg:generic/java@21.0.13.1", &["java@21.0.13"]),
            ("pkg:generic/java@21", &["java@21.0.0"]),
            ("pkg:generic/java@1.7.0_80", &["java@7.0.80"]),
            (
                "pkg:generic/java@1.8.0_432-b06",
                &["java@8.0.432", "java@1.8.432"],
            ),
            (
                "pkg:generic/java@8u432-b06",
                &["java@8.0.432", "java@1.8.432"],
            ),
            ("pkg:generic/java@21.0.5%2B11", &["java@21.0.5"]),
            ("pkg:generic/java@27-ea+35", &["java@27.0.0-ea"]),
            ("pkg:generic/postgresql@17.2", &["postgresql@17.2.0"]),
            ("pkg:generic/python@3.14.0rc1", &["python@3.14.0-rc1"]),
            // A development build comes after the version it names.
            ("pkg:generic/python@3.12.0a7+", &["python@3.12.0-alpha7"]),
            ("pkg:generic/python@3.13.0b2%2B", &["python@3.13.0-beta2"]),
            ("pkg:generic/python@3.13.5+", &["python@3.13.5"]),
            (
                "pkg:generic/node@v22.0.0-nightly1",
                &["node@22.0.0-nightly1"],
            ),
            ("pkg:generic/nginx@1.25.3-alpine", &["nginx@1.25.3"]),
            // Bitnami names Java 8 and its builds in ways of its own.
            (
                "pkg:bitnami/java@1.8.432-7-1",
                &["java@1.8.432-7-1", "java@8.0.432", "java@1.8.432"],
            ),
            (
                "pkg:bitnami/jre@1.8.432-7-1",
                &["jre@1.8.432-7-1", "jre@8.0.432", "jre@1.8.432"],
            ),
            (
                "pkg:bitnami/nginx@1.31.11-0?distro=photon-5",
                &["nginx@1.31.11-0?distro=photon-5", "nginx@1.31.11"],
            ),
            (
                "pkg:bitnami/magento@2.4.7-p3",
                &["magento@2.4.7-p3", "magento@2.4.7"],
            ),
            ("pkg:bitnami/openssl@3.5.4", &["openssl@3.5.4"]),
            ("pkg:bitnami/nginx@1", &["nginx@1"]),
        ] {
            let (found, gap) = bitnami_plan(purl).expect(purl);
            let lookups: Vec<String> = lookups.iter().map(|p| format!("pkg:bitnami/{p}")).collect();
            assert_eq!(found, lookups, "{purl}");
            assert!(gap.starts_with(LOOKED_UP_IN_PART), "{purl}");
        }
        for purl in ["pkg:generic/node@latest", "pkg:generic/node"] {
            let (found, gap) = bitnami_plan(purl).expect(purl);
            assert!(found.is_empty(), "{purl}");
            assert!(!gap.starts_with(LOOKED_UP_IN_PART), "{purl}");
        }
        for purl in [
            "pkg:generic/openssl@3.0.1",
            "pkg:generic/x/node@1.0",
            "pkg:npm/node@1.0",
        ] {
            assert_eq!(bitnami_plan(purl), None, "{purl}");
        }
    }

    #[test]
    fn sentinel_is_looked_up_as_its_server() {
        let (purls, _) = bitnami_plan("pkg:bitnami/redis-sentinel@8.0.2-1").expect("plan");
        assert_eq!(
            purls,
            [
                "pkg:bitnami/redis-sentinel@8.0.2-1",
                "pkg:bitnami/redis@8.0.2-1",
                "pkg:bitnami/redis@8.0.2"
            ]
        );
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
    fn rpm_purls_map_to_the_names_and_versions_osv_uses() {
        let lookups = |purl: &str| -> Vec<String> {
            rpm_lookups(purl)
                .into_iter()
                .map(|s| format!("{} {} {}", s.ecosystem, s.name, s.version))
                .collect()
        };
        for (purl, expected) in [
            (
                "pkg:rpm/rocky/openssl-libs@3.0.7-27.el9?distro=rocky-9.4&epoch=1&upstream=openssl",
                &[
                    "Rocky Linux:9 openssl-libs 1:3.0.7-27.el9",
                    "Rocky Linux:9 openssl 1:3.0.7-27.el9",
                ][..],
            ),
            (
                "pkg:rpm/almalinux/perl-Errno@1.30-481.el9?distro=almalinux-9.4&upstream=perl%404%3A5.32.1-481.el9",
                &[
                    "AlmaLinux:9 perl-Errno 1.30-481.el9",
                    "AlmaLinux:9 perl 4:5.32.1-481.el9",
                ],
            ),
            // As written by Syft.
            (
                "pkg:rpm/almalinux/openssl-libs@3.0.7-27.el9?distro=almalinux-9.4&epoch=1&upstream=openssl-3.0.7-27.el9.src.rpm",
                &[
                    "AlmaLinux:9 openssl-libs 1:3.0.7-27.el9",
                    "AlmaLinux:9 openssl 1:3.0.7-27.el9",
                ],
            ),
            (
                "pkg:rpm/rocky/perl-Module-Loaded@0.08-481.el9?distro=rocky-9.4&epoch=1&upstream=perl-5.32.1-481.el9.src.rpm",
                &[
                    "Rocky Linux:9 perl-Module-Loaded 1:0.08-481.el9",
                    "Rocky Linux:9 perl 5.32.1-481.el9",
                ],
            ),
            (
                "pkg:rpm/rocky/bash@5.1.8-9.el9?distro=rocky-9.4&epoch=0",
                &["Rocky Linux:9 bash 5.1.8-9.el9"],
            ),
            // The epoch and the tag would hide every advisory of these ecosystems.
            (
                "pkg:rpm/mageia/glibc@2.36-59.mga9?distro=mageia-9&epoch=6",
                &["Mageia:9 glibc 2.36-59.mga9"],
            ),
            (
                "pkg:rpm/azurelinux/openssl-libs@3.3.7-9.azl3?distro=azurelinux-3.0&upstream=openssl",
                &["Azure Linux:3 openssl 3.3.7-9"],
            ),
            (
                "pkg:rpm/mariner/bash@5.1.8-4.cm2?distro=mariner-2.0",
                &["Azure Linux:2 bash 5.1.8-4"],
            ),
            (
                "pkg:rpm/opensuse/libstdc%2B%2B6@13.2-1.1?distro=opensuse-leap-15.6&upstream=gcc13",
                &["openSUSE:Leap 15.6 gcc13 13.2-1.1"],
            ),
            (
                "pkg:rpm/opensuse/bash@5.3-1.1?distro=opensuse-tumbleweed-20261221",
                &["openSUSE:Tumbleweed bash 5.3-1.1"],
            ),
            (
                "pkg:rpm/openeuler/bash@5.2-1.oe2403sp1?distro=openeuler-24.03-LTS-SP1",
                &["openEuler:24.03-LTS-SP1 bash 5.2-1.oe2403sp1"],
            ),
            (
                "pkg:rpm/redhat/openssl-libs@3.0.7-27.el9?distro=rhel-9.4&epoch=1&upstream=openssl",
                &[
                    "Red Hat:enterprise_linux:9::baseos openssl-libs 1:3.0.7-27.el9",
                    "Red Hat:enterprise_linux:9::appstream openssl-libs 1:3.0.7-27.el9",
                    "Red Hat:enterprise_linux:9::crb openssl-libs 1:3.0.7-27.el9",
                ],
            ),
            (
                "pkg:rpm/suse/libopenssl3@3.1.4-150600.5.7.1?distro=sles-15.6&upstream=openssl-3",
                &[
                    "SUSE:Linux Enterprise Server 15 SP6-LTSS openssl-3 3.1.4-150600.5.7.1",
                    "SUSE:Linux Enterprise Module for Basesystem 15 SP6 openssl-3 3.1.4-150600.5.7.1",
                ],
            ),
            ("pkg:rpm/fedora/bash@5.2-1.fc41?distro=fedora-41", &[]),
            ("pkg:npm/x@1?distro=rocky-9", &[]),
        ] {
            assert_eq!(lookups(purl), expected, "{purl}");
        }
    }

    #[test]
    fn rpm_packages_ward_scanned_are_looked_up_for_their_release_only() {
        let plan = |purl: &str, vendor| rpm_plan(purl, vendor, true).expect(purl);
        let covered = "pkg:rpm/almalinux/bash@5.1.8-9.el9?distro=almalinux-9.4";
        let openeuler = "pkg:rpm/openeuler/bash@5.0-14.oe1?distro=openeuler-20.03-LTS-SP1";
        for (purl, vendor) in [
            (covered, None),
            (covered, Some("AlmaLinux")),
            (covered, Some("CloudLinux")),
            (openeuler, Some("openEuler")),
            (openeuler, Some("http://openeuler.org")),
        ] {
            assert_eq!(
                plan(purl, vendor),
                RpmPlan {
                    purls: vec![purl.to_string()],
                    gap: None
                }
            );
        }
        assert_eq!(rpm_plan("pkg:deb/debian/bash@5", None, true), None);
        for (purl, vendor, expected) in [
            (covered, Some("Fedora Project"), "by Fedora Project"),
            (openeuler, Some("http://example.org"), "by http://"),
            (
                "pkg:rpm/almalinux/bash@5?distro=almalinux-99",
                None,
                "almalinux-99",
            ),
            (
                "pkg:rpm/amzn/bash@5?distro=amzn-2023",
                None,
                "no OSV advisories",
            ),
            (
                "pkg:rpm/redhat/docker-ce@5?distro=rhel-9.4",
                Some("Docker"),
                "by Docker",
            ),
            ("pkg:rpm/redhat/bash@5", None, "is not known"),
            (
                "pkg:rpm/redhat/bash?distro=rhel-9.4",
                None,
                "without a version",
            ),
            (
                "pkg:rpm/rocky/bash?distro=rocky-9",
                None,
                "without a version",
            ),
        ] {
            let RpmPlan { purls, gap } = plan(purl, vendor);
            assert!(purls.is_empty(), "{purl}");
            let reason = gap.expect(purl);
            assert!(reason.contains(expected), "{purl}: {reason}");
            assert!(!reason.starts_with(LOOKED_UP_IN_PART));
        }
        let ubi = "pkg:rpm/redhat/bash@4.4.20-6.el8_10?distro=rhel-8.10";
        let RpmPlan { purls, gap } = plan(ubi, Some("Red Hat, Inc."));
        assert_eq!(purls, [ubi]);
        assert!(gap.is_some_and(|gap| gap.starts_with(LOOKED_UP_IN_PART)));
    }

    #[test]
    fn a_query_without_a_release_has_the_epoch_where_osv_records_have_it() {
        let asked = |purl: &str| rpm_plan(purl, None, false).expect(purl).purls;
        // `go/purl` and `osv/purl_helpers.py` of OSV decode the version, and compare it as
        // `<epoch>:<version>-<release>`.
        for (purl, bare) in [
            (
                "pkg:rpm/redhat/openssl-libs@3.5.5-99.el9?distro=rhel-9.9&epoch=1",
                "pkg:rpm/redhat/openssl-libs@1%3A3.5.5-99.el9",
            ),
            (
                "pkg:rpm/almalinux/openssl-libs@3.5.5-99.el9?epoch=1",
                "pkg:rpm/almalinux/openssl-libs@1%3A3.5.5-99.el9",
            ),
            (
                "pkg:rpm/redhat/openssl-libs@1%3A3.5.5-99.el9?epoch=1",
                "pkg:rpm/redhat/openssl-libs@1%3A3.5.5-99.el9",
            ),
            (
                "pkg:rpm/redhat/bash@5.1.8-9.el9?epoch=0",
                "pkg:rpm/redhat/bash@5.1.8-9.el9",
            ),
            (
                "pkg:rpm/redhat/bash@5.1.8-9.el9?epoch=x%26",
                "pkg:rpm/redhat/bash@5.1.8-9.el9",
            ),
            ("pkg:rpm/redhat/bash?epoch=1", "pkg:rpm/redhat/bash"),
            // The records of SUSE have no epoch.
            (
                "pkg:rpm/suse/shadow@4.8.1-1?distro=sles-15.5&epoch=1",
                "pkg:rpm/suse/shadow@4.8.1-1",
            ),
        ] {
            assert_eq!(asked(purl).last().map(String::as_str), Some(bare), "{purl}");
        }
    }

    #[test]
    fn every_rpm_package_of_an_sbom_file_is_sent_to_osv() {
        let bare = |purl: &str| purl.split('?').next().unwrap_or_default().to_string();
        // PURL, vendor, whether the bare PURL is queried, and whether OSV may know advisories.
        for (purl, vendor, by_bare, partly) in [
            (
                "pkg:rpm/redhat/glibc@2.28-225.el8?distro=rhel-8.8",
                None,
                true,
                true,
            ),
            ("pkg:rpm/redhat/glibc@2.28-225.el8", None, true, true),
            (
                "pkg:rpm/suse/glibc@2.31-1?distro=sles-15.5",
                None,
                true,
                true,
            ),
            ("pkg:rpm/almalinux/glibc@2.34-60.el9", None, true, true),
            (
                "pkg:rpm/almalinux/glibc@2.34-60.el9?distro=almalinux-9.2",
                Some("Example"),
                false,
                true,
            ),
            (
                "pkg:rpm/almalinux/glibc?distro=almalinux-9.2",
                None,
                true,
                true,
            ),
            (
                "pkg:rpm/fedora/glibc@2.39-1.fc41?distro=fedora-41",
                None,
                true,
                false,
            ),
            ("pkg:rpm/glibc@2.39-1", None, true, false),
        ] {
            let RpmPlan { purls, gap } = rpm_plan(purl, vendor, false).expect(purl);
            assert_eq!(purls.contains(&bare(purl)), by_bare, "{purl}");
            assert!(!purls.is_empty(), "{purl}");
            let gap = gap.expect(purl);
            assert_eq!(gap.starts_with(LOOKED_UP_IN_PART), partly, "{purl}: {gap}");
        }
        // As Trivy writes it.
        let alma = "pkg:rpm/almalinux/glibc@2.34-60.el9?distro=alma-9.2";
        let plan = rpm_plan(alma, None, false).expect("plan");
        assert_eq!((plan.purls, plan.gap), (vec![alma.to_string()], None));
    }

    #[test]
    fn percent_decoding_tolerates_malformed_input() {
        assert_eq!(percent_decode("a%2Bb%"), "a+b%");
        assert_eq!(percent_decode("%a\u{e9}%zz"), "%a\u{e9}%zz");
        assert_eq!(percent_encode("a&b=c@1:2"), "a%26b%3Dc%401%3A2");
    }
}
