//! Pure-Rust OS package database parsers (`dpkg` for Debian/Ubuntu, `apk` for Alpine)
//! with installed dependency graph resolution.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use crate::models::Component;
use crate::sbom::native::LockfileParser;
use crate::sbom::native::util::parse_author_entity;
use crate::sbom::purl::{normalize_purl, os_package_qualifiers};

/// Extract lowercase distro ID (e.g. `"ubuntu"`, `"debian"`, `"alpine"`) from `/etc/os-release`.
pub fn detect_os_distro(os_release_content: &str) -> Option<String> {
    for raw_line in os_release_content.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("ID=") {
            let id = rest.trim().trim_matches(['"', '\'']).to_ascii_lowercase();
            if !id.is_empty() {
                return Some(id);
            }
        }
    }
    None
}

/// Value of `key`, such as `VERSION_ID`, in an `os-release` file.
pub(crate) fn os_release_value(os_release: &str, key: &str) -> Option<String> {
    os_release.lines().find_map(|line| {
        let value = line.trim().strip_prefix(key)?.strip_prefix('=')?;
        let value = value.trim().trim_matches('"').trim_matches('\'').trim();
        (!value.is_empty()).then(|| value.to_string())
    })
}

fn parse_deb_dep_names(raw: &str) -> Vec<String> {
    let mut names = Vec::new();
    for part in raw.split(',') {
        for alt in part.split('|') {
            let name = alt
                .split('(')
                .next()
                .unwrap_or("")
                .split(':')
                .next()
                .unwrap_or("")
                .trim();
            if !name.is_empty() {
                names.push(name.to_string());
            }
        }
    }
    names
}

fn parse_apk_tokens(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for part in raw.split_whitespace() {
        if part.starts_with('!') {
            continue;
        }
        let name = part.split(['=', '<', '>', '~']).next().unwrap_or("").trim();
        if !name.is_empty() {
            tokens.push(name.to_string());
        }
    }
    tokens
}

/// Split a dpkg `Source:` value, `name` or `name (version)`.
fn parse_deb_source(raw: &str) -> Option<(String, Option<String>)> {
    let (name, rest) = raw.split_once('(').unwrap_or((raw, ""));
    let name = name.trim();
    let version = rest.split(')').next().unwrap_or("").trim();
    (!name.is_empty()).then(|| {
        (
            name.to_string(),
            (!version.is_empty()).then(|| version.to_string()),
        )
    })
}

/// Build the PURL of a binary OS package. With a known release it also records the release and
/// the source package, because OSV files distribution advisories under the source package.
fn os_purl(
    kind: &str,
    (distro, release): (&str, Option<&str>),
    (name, version): (&str, &str),
    arch: Option<String>,
    source: Option<(String, Option<String>)>,
) -> Option<String> {
    let mut qualifiers: Vec<String> = arch
        .filter(|a| !a.is_empty())
        .map(|a| format!("arch={a}"))
        .into_iter()
        .collect();
    qualifiers.extend(os_package_qualifiers(
        distro,
        release,
        (name, version),
        source.as_ref().map(|(n, v)| (n.as_str(), v.as_deref())),
    ));
    let mut raw = format!("pkg:{kind}/{distro}/{name}@{version}");
    if !qualifiers.is_empty() {
        raw.push('?');
        raw.push_str(&qualifiers.join("&"));
    }
    normalize_purl(Some(&raw))
}

pub(crate) struct RawOsStanza {
    pub(crate) component: Component,
    pub(crate) depends: Vec<String>,
    pub(crate) provides: Vec<String>,
}

pub(crate) fn resolve_os_stanzas(stanzas: Vec<RawOsStanza>) -> Vec<Component> {
    let own_ref = |stanza: &RawOsStanza| {
        let component = &stanza.component;
        component.bom_ref.clone().or_else(|| component.purl.clone())
    };
    let refs: Vec<Option<String>> = stanzas.iter().map(own_ref).collect();
    // Borrowed names and indexes: packages can name hundreds of thousands of others.
    let mut by_name: HashMap<&str, usize> = HashMap::new();
    for (i, stanza) in stanzas.iter().enumerate() {
        if refs[i].is_some() {
            by_name.insert(&stanza.component.name, i);
            for alias in &stanza.provides {
                by_name.entry(alias).or_insert(i);
            }
        }
    }
    let resolved: Vec<Vec<String>> = stanzas
        .iter()
        .enumerate()
        .map(|(i, stanza)| {
            let mut seen: HashSet<&str> = refs[i].as_deref().into_iter().collect();
            stanza
                .depends
                .iter()
                .filter_map(|name| refs[*by_name.get(name.as_str())?].as_deref())
                .filter(|target| seen.insert(target))
                .map(ToString::to_string)
                .collect()
        })
        .collect();

    stanzas
        .into_iter()
        .zip(resolved)
        .map(|(mut stanza, found)| {
            stanza.component.dependencies.extend(found);
            stanza.component
        })
        .collect()
}

/// Parse a Debian/Ubuntu `/var/lib/dpkg/status` file into `pkg:deb/<distro>/...` components
/// with `Depends:` / `Pre-Depends:` graph edges.
pub fn parse_dpkg_status(content: &str, distro: &str) -> Vec<Component> {
    parse_dpkg_status_for_release(content, distro, None)
}

/// Like [`parse_dpkg_status`], for a known distribution release (`VERSION_ID` of `/etc/os-release`).
///
/// The PURLs then carry `distro` and `upstream` (source package) qualifiers, which
/// [`crate::sbom::purl::os_source_package`] reads to look up advisories.
pub fn parse_dpkg_status_for_release(
    content: &str,
    distro: &str,
    release: Option<&str>,
) -> Vec<Component> {
    let mut stanzas: Vec<RawOsStanza> = Vec::new();
    let mut package: Option<String> = None;
    let mut version: Option<String> = None;
    let mut arch: Option<String> = None;
    let mut source: Option<(String, Option<String>)> = None;
    let mut maintainer: Option<String> = None;
    let mut homepage: Option<String> = None;
    let mut depends: Vec<String> = Vec::new();
    let mut provides: Vec<String> = Vec::new();
    let mut installed = true;

    let flush = |stanzas: &mut Vec<RawOsStanza>,
                 package: &mut Option<String>,
                 version: &mut Option<String>,
                 arch: &mut Option<String>,
                 source: &mut Option<(String, Option<String>)>,
                 maintainer: &mut Option<String>,
                 homepage: &mut Option<String>,
                 depends: &mut Vec<String>,
                 provides: &mut Vec<String>,
                 installed: &mut bool| {
        if *installed && let (Some(pkg), Some(ver)) = (package.take(), version.take()) {
            let purl = os_purl(
                "deb",
                (distro, release),
                (&pkg, &ver),
                arch.take(),
                source.take(),
            );
            let skipped_reason = if purl.is_some() {
                None
            } else {
                Some("invalid or missing PURL".to_string())
            };
            let hp = homepage.take();
            let supplier = maintainer.take().and_then(|m| parse_author_entity(&m, hp));
            stanzas.push(RawOsStanza {
                component: Component {
                    component_type: "library".to_string(),
                    bom_ref: purl.clone(),
                    name: pkg,
                    version: Some(ver),
                    purl,
                    supplier,
                    licenses: Vec::new(),
                    hashes: BTreeMap::new(),
                    dependencies: Vec::new(),
                    properties: BTreeMap::new(),
                    skipped_reason,
                },
                depends: std::mem::take(depends),
                provides: std::mem::take(provides),
            });
        }
        *package = None;
        *version = None;
        *arch = None;
        *source = None;
        *maintainer = None;
        *homepage = None;
        depends.clear();
        provides.clear();
        *installed = true;
    };

    for raw_line in content.lines() {
        if raw_line.trim().is_empty() {
            flush(
                &mut stanzas,
                &mut package,
                &mut version,
                &mut arch,
                &mut source,
                &mut maintainer,
                &mut homepage,
                &mut depends,
                &mut provides,
                &mut installed,
            );
            continue;
        }
        if let Some(val) = raw_line.strip_prefix("Package:") {
            package = Some(val.trim().to_string());
        } else if let Some(val) = raw_line.strip_prefix("Version:") {
            version = Some(val.trim().to_string());
        } else if let Some(val) = raw_line.strip_prefix("Source:") {
            source = parse_deb_source(val);
        } else if let Some(val) = raw_line.strip_prefix("Architecture:") {
            arch = Some(val.trim().to_string());
        } else if let Some(val) = raw_line.strip_prefix("Maintainer:") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                maintainer = Some(trimmed.to_string());
            }
        } else if let Some(val) = raw_line.strip_prefix("Homepage:") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                homepage = Some(trimmed.to_string());
            }
        } else if let Some(val) = raw_line.strip_prefix("Status:") {
            installed = val.contains("installed");
        } else if let Some(val) = raw_line
            .strip_prefix("Depends:")
            .or_else(|| raw_line.strip_prefix("Pre-Depends:"))
        {
            depends.extend(parse_deb_dep_names(val));
        } else if let Some(val) = raw_line.strip_prefix("Provides:") {
            provides.extend(parse_deb_dep_names(val));
        }
    }
    flush(
        &mut stanzas,
        &mut package,
        &mut version,
        &mut arch,
        &mut source,
        &mut maintainer,
        &mut homepage,
        &mut depends,
        &mut provides,
        &mut installed,
    );
    resolve_os_stanzas(stanzas)
}

/// Parse an Alpine `/lib/apk/db/installed` database into `pkg:apk/<distro>/...` components
/// with `D:` dependency graph edges.
pub fn parse_apk_installed(content: &str, distro: &str) -> Vec<Component> {
    parse_apk_installed_for_release(content, distro, None)
}

/// Like [`parse_apk_installed`], for a known distribution release (`VERSION_ID` of `/etc/os-release`).
///
/// The PURLs then carry `distro` and `upstream` (source package) qualifiers, which
/// [`crate::sbom::purl::os_source_package`] reads to look up advisories.
pub fn parse_apk_installed_for_release(
    content: &str,
    distro: &str,
    release: Option<&str>,
) -> Vec<Component> {
    let mut stanzas: Vec<RawOsStanza> = Vec::new();
    let mut package: Option<String> = None;
    let mut version: Option<String> = None;
    let mut arch: Option<String> = None;
    let mut source: Option<(String, Option<String>)> = None;
    let mut license: Option<String> = None;
    let mut maintainer: Option<String> = None;
    let mut homepage: Option<String> = None;
    let mut depends: Vec<String> = Vec::new();
    let mut provides: Vec<String> = Vec::new();

    let flush = |stanzas: &mut Vec<RawOsStanza>,
                 package: &mut Option<String>,
                 version: &mut Option<String>,
                 arch: &mut Option<String>,
                 source: &mut Option<(String, Option<String>)>,
                 license: &mut Option<String>,
                 maintainer: &mut Option<String>,
                 homepage: &mut Option<String>,
                 depends: &mut Vec<String>,
                 provides: &mut Vec<String>| {
        if let (Some(pkg), Some(ver)) = (package.take(), version.take()) {
            let purl = os_purl(
                "apk",
                (distro, release),
                (&pkg, &ver),
                arch.take(),
                source.take(),
            );
            let skipped_reason = if purl.is_some() {
                None
            } else {
                Some("invalid or missing PURL".to_string())
            };
            let licenses = license.take().into_iter().collect();
            let hp = homepage.take();
            let supplier = maintainer.take().and_then(|m| parse_author_entity(&m, hp));
            stanzas.push(RawOsStanza {
                component: Component {
                    component_type: "library".to_string(),
                    bom_ref: purl.clone(),
                    name: pkg,
                    version: Some(ver),
                    purl,
                    supplier,
                    licenses,
                    hashes: BTreeMap::new(),
                    dependencies: Vec::new(),
                    properties: BTreeMap::new(),
                    skipped_reason,
                },
                depends: std::mem::take(depends),
                provides: std::mem::take(provides),
            });
        } else {
            *package = None;
            *version = None;
            *arch = None;
            *source = None;
            *license = None;
            *maintainer = None;
            *homepage = None;
            depends.clear();
            provides.clear();
        }
    };

    for raw_line in content.lines() {
        if raw_line.trim().is_empty() {
            flush(
                &mut stanzas,
                &mut package,
                &mut version,
                &mut arch,
                &mut source,
                &mut license,
                &mut maintainer,
                &mut homepage,
                &mut depends,
                &mut provides,
            );
            continue;
        }
        if let Some(val) = raw_line.strip_prefix("P:") {
            package = Some(val.trim().to_string());
        } else if let Some(val) = raw_line.strip_prefix("V:") {
            version = Some(val.trim().to_string());
        } else if let Some(val) = raw_line.strip_prefix("o:") {
            let origin = val.trim();
            source = (!origin.is_empty()).then(|| (origin.to_string(), None));
        } else if let Some(val) = raw_line.strip_prefix("A:") {
            arch = Some(val.trim().to_string());
        } else if let Some(val) = raw_line.strip_prefix("L:") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                license = Some(trimmed.to_string());
            }
        } else if let Some(val) = raw_line.strip_prefix("m:") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                maintainer = Some(trimmed.to_string());
            }
        } else if let Some(val) = raw_line.strip_prefix("U:") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                homepage = Some(trimmed.to_string());
            }
        } else if let Some(val) = raw_line.strip_prefix("D:") {
            depends.extend(parse_apk_tokens(val));
        } else if let Some(val) = raw_line.strip_prefix("p:") {
            provides.extend(parse_apk_tokens(val));
        }
    }
    flush(
        &mut stanzas,
        &mut package,
        &mut version,
        &mut arch,
        &mut source,
        &mut license,
        &mut maintainer,
        &mut homepage,
        &mut depends,
        &mut provides,
    );
    resolve_os_stanzas(stanzas)
}

/// [`LockfileParser`] matching `/var/lib/dpkg/status` and `/var/lib/dpkg/status.d/*`.
#[derive(Debug, Default, Clone, Copy)]
pub struct DpkgStatusParser;

impl LockfileParser for DpkgStatusParser {
    fn ecosystem(&self) -> &'static str {
        "deb"
    }

    fn matches(&self, path: &Path) -> bool {
        let normalized = path.to_string_lossy().replace('\\', "/");
        normalized.ends_with("/var/lib/dpkg/status")
            || normalized == "var/lib/dpkg/status"
            || normalized.contains("/var/lib/dpkg/status.d/")
            || normalized.starts_with("var/lib/dpkg/status.d/")
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        parse_dpkg_status(content, "debian")
    }
}

/// [`LockfileParser`] matching `/lib/apk/db/installed`.
#[derive(Debug, Default, Clone, Copy)]
pub struct ApkInstalledParser;

impl LockfileParser for ApkInstalledParser {
    fn ecosystem(&self) -> &'static str {
        "apk"
    }

    fn matches(&self, path: &Path) -> bool {
        let normalized = path.to_string_lossy().replace('\\', "/");
        normalized.ends_with("/lib/apk/db/installed") || normalized == "lib/apk/db/installed"
    }

    fn parse(&self, content: &str) -> Vec<Component> {
        parse_apk_installed(content, "alpine")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sbom::purl::os_source_package;

    #[test]
    fn binary_packages_record_their_source_package_and_release() {
        let status = "Package: libssl3\nStatus: install ok installed\nSource: openssl\n\
             Architecture: amd64\nVersion: 3.0.11-1~deb12u2\n\n\
             Package: libgcc-s1\nStatus: install ok installed\nSource: gcc-12 (12.2.0-14)\n\
             Architecture: amd64\nVersion: 12.2.0-14+b1\n\n\
             Package: curl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 7.88.1-10\n";
        let found = parse_dpkg_status_for_release(status, "debian", Some("12"));
        let sources: Vec<_> = found
            .iter()
            .filter_map(|c| os_source_package(c.purl.as_deref()?))
            .map(|s| (s.ecosystem, s.name, s.version))
            .collect();
        let row = |n: &str, v: &str| ("Debian:12".to_string(), n.to_string(), v.to_string());
        assert_eq!(
            sources,
            [
                row("openssl", "3.0.11-1~deb12u2"),
                row("gcc-12", "12.2.0-14"),
                // The previous stanza's source must not leak into this one.
                row("curl", "7.88.1-10"),
            ]
        );
        assert_eq!(found[0].name, "libssl3");
        assert_eq!(
            found[0].purl.as_deref(),
            Some(
                "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12&upstream=openssl"
            )
        );

        let apk = parse_apk_installed_for_release(
            "P:libssl3\nV:3.1.4-r5\nA:x86_64\no:openssl\n\nP:musl\nV:1.2.4-r2\nA:x86_64\n",
            "alpine",
            Some("3.18.4"),
        );
        let names: Vec<_> = apk
            .iter()
            .filter_map(|c| os_source_package(c.purl.as_deref()?))
            .map(|s| format!("{} {}", s.ecosystem, s.name))
            .collect();
        assert_eq!(names, ["Alpine:v3.18 openssl", "Alpine:v3.18 musl"]);
    }

    #[test]
    fn unknown_release_keeps_the_plain_purl() {
        let status =
            "Package: libssl3\nStatus: install ok installed\nSource: openssl\nVersion: 3.0.11-1\n";
        for release in [None, Some("sid"), Some("12&upstream=x")] {
            let found = parse_dpkg_status_for_release(status, "debian", release);
            assert_eq!(
                found[0].purl.as_deref(),
                Some("pkg:deb/debian/libssl3@3.0.11-1")
            );
        }
    }

    #[test]
    fn source_names_cannot_inject_qualifiers() {
        let status =
            "Package: x\nStatus: install ok installed\nSource: a&distro=debian-99\nVersion: 1\n";
        let found = parse_dpkg_status_for_release(status, "debian", Some("12"));
        let source = os_source_package(found[0].purl.as_deref().unwrap()).unwrap();
        assert_eq!(source.ecosystem, "Debian:12");
        assert_eq!(source.name, "a&distro=debian-99");
    }
}
