//! Whether an OSV record itself shows that an installed RPM package is not affected.
//!
//! OSV matches a source package by the one version its record gives. Some records also say more,
//! such as the fixed version of every binary package. A match is only left out where the record
//! proves that it is wrong; whatever is unclear keeps it.

use std::cmp::Ordering;
use std::collections::HashMap;

use serde_json::Value;

use crate::fixes::states_fixes;
use crate::models::Component;
use crate::sbom::purl::{RpmPackage, rpm_ecosystem, rpm_lookups, rpm_package, without_epoch};

/// `distro`, source package and its version: one build of a source package.
type Build = (Option<String>, String, String);

fn build(package: &RpmPackage) -> Build {
    (
        package.distro.clone(),
        package.source.clone(),
        package.source_version.clone(),
    )
}

/// The installed packages of openSUSE and SUSE, by the build they come from.
#[derive(Default)]
pub(crate) struct InstalledRpms {
    /// Name and version of the packages of each build.
    builds: HashMap<Build, Vec<(String, String)>>,
}

impl InstalledRpms {
    pub(crate) fn new(components: &[Component]) -> Self {
        let mut builds: HashMap<Build, Vec<(String, String)>> = HashMap::new();
        let packages = components
            .iter()
            .filter_map(|c| c.purl.as_deref())
            .filter(|p| p.starts_with("pkg:rpm/opensuse/") || p.starts_with("pkg:rpm/suse/"))
            .filter_map(rpm_package);
        for package in packages {
            let key = build(&package);
            let of_build = builds.entry(key).or_default();
            of_build.push((package.name, package.version));
        }
        Self { builds }
    }

    /// Whether `advisory`, which OSV returned for `purl`, shows that the package is not affected.
    pub(crate) fn rules_out(&self, purl: &str, advisory: &Value) -> bool {
        let Some(package) = rpm_package(purl) else {
            return false;
        };
        let release = package.distro.as_deref().and_then(rpm_ecosystem);
        // Without a known release, OSV was asked for all of them, and any may be the one matched.
        let entries: Vec<&Value> = advisory["affected"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|entry| release.is_none_or(|(name, _)| ecosystem(entry) == name))
            .collect();
        let all_of = |families: &[&str]| {
            let family = |entry: &&Value| {
                let name = ecosystem(entry);
                families.contains(&name.split(':').next().unwrap_or(name))
            };
            !entries.is_empty() && entries.iter().all(family)
        };
        if all_of(&["openSUSE", "SUSE"]) {
            return self.suse_binaries_are_fixed(&package, &entries);
        }
        if all_of(&["AlmaLinux", "Rocky Linux"]) {
            let title = advisory["summary"].as_str().unwrap_or_default();
            let module = package.module.as_deref();
            return module.is_some_and(|label| is_for_another_stream(title, label))
                || is_fixed(&package, &entries);
        }
        all_of(&["Red Hat"]) && is_for_another_red_hat(&package, &entries)
    }

    /// The range of these records gives one version for the source package, which is sometimes that
    /// of another package built from it: `bash` is fixed in 4.4, but its range ends with the 7.0 of
    /// `libreadline7`. The list of binary packages has the right one of each.
    fn suse_binaries_are_fixed(&self, package: &RpmPackage, entries: &[&Value]) -> bool {
        let is_listed_fixed = |entry: &Value, name: &str, version: &str| -> Option<bool> {
            let lists = entry["ecosystem_specific"]["binaries"].as_array()?;
            let mut fixes = lists.iter().filter_map(|list| list.get(name)).peekable();
            fixes.peek()?;
            Some(fixes.all(|fix| {
                fix.as_str().is_some_and(|fix| {
                    // Most of the versions have no epoch, whatever that of the package is.
                    let has_epoch = without_epoch(fix) != fix;
                    let version = if has_epoch {
                        version
                    } else {
                        without_epoch(version)
                    };
                    is_not_older(version, fix)
                })
            }))
        };
        // A package that is not listed, such as the newer `bash-sh`, is fixed when the build it
        // comes from is, which the listed packages of the same build show.
        let build_is_fixed = |entry: &Value| {
            let packages = self.builds.get(&build(package));
            let mut listed = packages
                .into_iter()
                .flatten()
                .filter_map(|(name, version)| is_listed_fixed(entry, name, version))
                .peekable();
            listed.peek().is_some() && listed.all(|fixed| fixed)
        };
        all_named(entries, &[&package.name, &package.source], |entry| {
            is_listed_fixed(entry, &package.name, &package.version)
                .unwrap_or_else(|| build_is_fixed(entry))
        })
    }
}

fn ecosystem(entry: &Value) -> &str {
    entry["package"]["ecosystem"].as_str().unwrap_or_default()
}

/// Whether `entries` has some for one of the packages `names`, and `holds` is true for all of them.
fn all_named(entries: &[&Value], names: &[&str], holds: impl Fn(&Value) -> bool) -> bool {
    let mut named = entries
        .iter()
        .filter(|entry| {
            let name = entry["package"]["name"].as_str();
            name.is_some_and(|name| names.contains(&name))
        })
        .peekable();
    named.peek().is_some() && named.all(|entry| holds(entry))
}

/// Whether the entries for the package, or for its source package, are all for products of another
/// major release than the one the package states. OSV was asked for all releases of the package.
fn is_for_another_red_hat(package: &RpmPackage, entries: &[&Value]) -> bool {
    let distro = package.distro.as_deref().unwrap_or_default();
    let distro = distro.to_ascii_lowercase();
    let release = distro
        .strip_prefix("rhel-")
        .or_else(|| distro.strip_prefix("redhat-"));
    let Some(major) = release.and_then(|r| r.split('.').next()?.parse::<u32>().ok()) else {
        return false;
    };
    all_named(entries, &[&package.name, &package.source], |entry| {
        match red_hat_product(ecosystem(entry)) {
            Product::Release(other) => other != major,
            // Hummingbird images have packages of their own, which say so in their release.
            Product::Hummingbird => !package.version.contains(".hum"),
            Product::Unknown => false,
        }
    })
}

/// The product of an ecosystem such as `Red Hat:rhel_eus:9.0::baseos`.
enum Product {
    /// For this major release of Red Hat Enterprise Linux.
    Release(u32),
    Hummingbird,
    /// Nothing says for which release it is.
    Unknown,
}

fn red_hat_product(ecosystem: &str) -> Product {
    const RHEL: [&str; 9] = [
        "enterprise_linux",
        "enterprise_linux_eus",
        "rhel_eus",
        "rhel_eus_long_life",
        "rhel_e4s",
        "rhel_aus",
        "rhel_tus",
        "rhel_els",
        "rhel_mission_critical",
    ];
    let mut parts = ecosystem.split(':').skip(1);
    let name = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    if name == "hummingbird" {
        return Product::Hummingbird;
    }
    let release = if RHEL.contains(&name) {
        version.split('.').next().and_then(|r| r.parse().ok())
    } else {
        // Other products have versions of their own, and may name the release: `openshift:4.12::el8`.
        parts.find_map(|part| part.strip_prefix("el")?.parse().ok())
    };
    release.map_or(Product::Unknown, Product::Release)
}

/// Whether the title, such as `Important: php:8.4 security update`, names the module of `label`,
/// `<module>:<stream>:<version>:<context>`, but only with other streams.
fn is_for_another_stream(title: &str, label: &str) -> bool {
    let mut parts = label.split(':');
    let (Some(module), Some(stream)) = (parts.next(), parts.next()) else {
        return false;
    };
    if module.is_empty() || stream.is_empty() {
        return false;
    }
    let extends = |a: &str, b: &str| a.strip_prefix(b).is_some_and(|rest| rest.starts_with('.'));
    let mut streams = title
        .split_whitespace()
        .filter_map(|word| word.trim_end_matches(',').split_once(':'))
        .filter(|(name, stream)| *name == module && !stream.is_empty())
        // `httpd:2.4/mod_http2` names one package of the stream.
        .map(|(_, stream)| stream.split('/').next().unwrap_or(stream))
        .peekable();
    streams.peek().is_some()
        && streams.all(|other| {
            other != stream
                && !extends(other, stream)
                && !extends(stream, other)
                // `go-toolset:Rocky Linux8` stands for the stream `rhel8`.
                && !other.eq_ignore_ascii_case("rocky")
        })
}

/// Whether `advisory` is about the module stream that the package of `purl` comes from, going by the
/// title: `nodejs:18` for a package of that stream, and no stream for one of none. The builds of
/// two streams cannot be compared, so that a higher version says nothing about a fix.
pub(crate) fn names_module_of(purl: &str, advisory: &Value) -> bool {
    let Some(package) = rpm_package(purl) else {
        return !purl.starts_with("pkg:rpm/");
    };
    let title = advisory["summary"].as_str().unwrap_or_default();
    let mut streams = title
        .split_whitespace()
        .filter_map(|word| word.trim_end_matches(',').split_once(':'))
        .filter(|(name, stream)| !name.is_empty() && !stream.is_empty())
        .peekable();
    let label = package.module.unwrap_or_default();
    let mut label = label.split(':');
    match (label.next().filter(|name| !name.is_empty()), label.next()) {
        (Some(module), Some(own)) => streams.any(|stream| stream == (module, own)),
        _ => streams.peek().is_none(),
    }
}

/// Whether the entries of an AlmaLinux or Rocky Linux record for the package, or for its source
/// package, all have a fix that is not newer than what is installed.
fn is_fixed(package: &RpmPackage, entries: &[&Value]) -> bool {
    let binary = |entry: &Value| has_fixes(entry, |fix| is_not_older(&package.version, fix));
    // An AlmaLinux record names binary packages. The entry for the package itself decides, not one
    // for a package that has the name of its source.
    let alma = |entry: &&Value| ecosystem(entry).starts_with("AlmaLinux");
    if entries.iter().all(alma) && all_named(entries, &[&package.name], binary) {
        return true;
    }
    // SBOM files and package databases give the version of a source package, but not its epoch.
    let epoch_is_unknown = package.source_version == without_epoch(&package.source_version)
        && package.source_version != without_epoch(&package.version);
    let source = |entry: &Value| {
        has_fixes(entry, |fix| {
            is_not_older(&package.source_version, fix)
                || (epoch_is_unknown && is_later_release(&package.source_version, fix))
        })
    };
    all_named(entries, &[&package.name, &package.source], |entry| {
        if entry["package"]["name"] == package.name.as_str() {
            binary(entry)
        } else {
            source(entry)
        }
    })
}

/// Whether `entry` only says that all versions before a fix are affected, and `holds` is true for
/// each fix.
fn has_fixes(entry: &Value, holds: impl Fn(&str) -> bool) -> bool {
    let no_versions = entry["versions"].as_array().is_none_or(Vec::is_empty);
    let ranges = entry["ranges"].as_array().map_or(&[][..], Vec::as_slice);
    no_versions
        && !ranges.is_empty()
        && ranges.iter().all(|range| {
            let events = range["events"].as_array().map_or(&[][..], Vec::as_slice);
            match events {
                [start, end] if range["type"] == "ECOSYSTEM" && start["introduced"] == "0" => {
                    end["fixed"].as_str().is_some_and(&holds)
                }
                _ => false,
            }
        })
}

/// Whether the installed build `purl` of a package for Enterprise Linux has the fixes that `advisory`
/// states for it. `None` when it states none for the package in its release.
///
/// The version of a fix must be the installed one, and the release tag the one of the image, such as
/// `el9`. Red Hat also fixes older minor releases, whose builds say nothing about newer ones, so only
/// the entries for the current one count. Other distributions have no tag that every build carries.
pub(crate) fn has_fix(purl: &str, advisory: &Value) -> Option<bool> {
    let package = rpm_package(purl)?;
    let (_, release) = package.distro.as_deref()?.rsplit_once('-')?;
    let major: u32 = release.split('.').next()?.parse().ok()?;
    let ecosystems: Vec<String> = rpm_lookups(purl).into_iter().map(|p| p.ecosystem).collect();
    let is_own = |entry: &Value, name: &str| {
        let ecosystem = ecosystem(entry);
        let is_release = ecosystem.starts_with("Red Hat:enterprise_linux:")
            && matches!(red_hat_product(ecosystem), Product::Release(of) if of == major);
        entry["package"]["name"] == name
            && (ecosystems.iter().any(|own| own == ecosystem)
                || is_release && purl.starts_with("pkg:rpm/redhat/"))
    };
    let has = |installed: &str, fix: &str| {
        let (Some(a), Some(b)) = (parse_evr(installed), parse_evr(fix)) else {
            return false;
        };
        let (Some(own), Some(fixed)) = (split_release(a.2), split_release(b.2)) else {
            return false;
        };
        let order = compare(own.1, fixed.1).then_with(|| compare(own.2, fixed.2));
        (a.0, a.1) == (b.0, b.1) && (own.0, fixed.0) == (major, major) && order != Ordering::Less
    };
    let binary = states_fixes(
        advisory,
        |entry| is_own(entry, &package.name),
        |fix| has(&package.version, fix),
    );
    binary.or_else(|| {
        states_fixes(
            advisory,
            |entry| is_own(entry, &package.source),
            |fix| has(&package.source_version, fix),
        )
    })
}

/// The major release in the tag of a release such as `3.el9_4.1` or `5.module+el8.10.0+20345+671a55aa.1`,
/// and what is before and after it: `3` and `1`. The minor release in it says nothing about the
/// changes in the build.
fn split_release(release: &str) -> Option<(u32, &str, &str)> {
    let at = release.find(".el").or_else(|| release.find("+el"))?;
    let rest = &release[at + 3..];
    let end = rest.find(|c: char| !c.is_ascii_digit());
    let (major, rest) = rest.split_at(end.unwrap_or(rest.len()));
    let major = major.parse().ok()?;
    if let Some(before) = release[..at].strip_suffix(".module") {
        let after = rest.rsplit_once('.').map_or("", |(_, after)| after);
        let is_number = after.bytes().all(|b| b.is_ascii_digit());
        return Some((major, before, if is_number { after } else { "" }));
    }
    let minor = |c: char| c.is_ascii_digit() || c == '_';
    let rest = if rest.starts_with('_') {
        rest.trim_start_matches(minor)
    } else {
        rest
    };
    // `3.el9ost` is for another product.
    let is_plain = rest.is_empty() || rest.starts_with(['.', '+']);
    is_plain.then_some((major, &release[..at], rest))
}

/// Epoch, version and release. `None` when the text does not give a version and a release.
fn parse_evr(text: &str) -> Option<(u32, &str, &str)> {
    let rest = without_epoch(text);
    let epoch = match text.strip_suffix(rest)?.strip_suffix(':') {
        Some(epoch) => epoch.parse().ok()?,
        None => 0,
    };
    let (version, release) = rest.rsplit_once('-')?;
    (!version.is_empty() && !release.is_empty()).then_some((epoch, version, release))
}

/// Whether `installed` is the same as `fix` or newer. False when one of them cannot be read.
fn is_not_older(installed: &str, fix: &str) -> bool {
    let (Some(a), Some(b)) = (parse_evr(installed), parse_evr(fix)) else {
        return false;
    };
    let order = a.0.cmp(&b.0);
    let order = order.then_with(|| compare(a.1, b.1));
    order.then_with(|| compare(a.2, b.2)) != Ordering::Less
}

/// Whether `installed`, whose epoch is not known, is a release of the same version as `fix` and not
/// an older one. A higher version could be one from before the epoch was raised.
fn is_later_release(installed: &str, fix: &str) -> bool {
    let (Some(a), Some(b)) = (parse_evr(installed), parse_evr(fix)) else {
        return false;
    };
    compare(a.1, b.1) == Ordering::Equal && compare(a.2, b.2) != Ordering::Less
}

/// Compare two versions or two releases as `rpmvercmp` of RPM does: by segments of digits or of
/// ASCII letters. All other characters only separate them, except that `~` sorts before everything,
/// also the end, and `^` after the end but before everything else.
fn compare(a: &str, b: &str) -> Ordering {
    fn trimmed(text: &[u8]) -> &[u8] {
        let separator = |c: &u8| !c.is_ascii_alphanumeric() && !matches!(c, b'~' | b'^');
        let start = text.iter().position(|c| !separator(c));
        &text[start.unwrap_or(text.len())..]
    }
    fn segment(text: &[u8], digits: bool) -> (&[u8], &[u8]) {
        let part = |c: &u8| {
            if digits {
                c.is_ascii_digit()
            } else {
                c.is_ascii_alphabetic()
            }
        };
        text.split_at(text.iter().position(|c| !part(c)).unwrap_or(text.len()))
    }
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    loop {
        (a, b) = (trimmed(a), trimmed(b));
        match (a.first(), b.first()) {
            (Some(b'~'), Some(b'~')) | (Some(b'^'), Some(b'^')) => {
                (a, b) = (&a[1..], &b[1..]);
                continue;
            }
            (Some(b'~'), _) => return Ordering::Less,
            (_, Some(b'~')) => return Ordering::Greater,
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(b'^'), _) => return Ordering::Less,
            (_, Some(b'^')) => return Ordering::Greater,
            (Some(x), Some(y)) if x.is_ascii_digit() != y.is_ascii_digit() => {
                // Digits are newer than letters.
                return x.is_ascii_digit().cmp(&y.is_ascii_digit());
            }
            (Some(x), Some(_)) => {
                let digits = x.is_ascii_digit();
                let (mut one, mut two);
                (one, a) = segment(a, digits);
                (two, b) = segment(b, digits);
                if digits {
                    let number = |text: &[u8]| text.iter().position(|c| *c != b'0');
                    one = &one[number(one).unwrap_or(one.len())..];
                    two = &two[number(two).unwrap_or(two.len())..];
                    // The number with more digits is higher.
                    match one.len().cmp(&two.len()) {
                        Ordering::Equal => {}
                        order => return order,
                    }
                }
                match one.cmp(two) {
                    Ordering::Equal => {}
                    order => return order,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn component(purl: &str) -> Component {
        serde_json::from_value(json!({"name": "x", "purl": purl})).expect("component")
    }

    /// Whether `advisory` is left out for the first of `purls`, installed next to the others.
    fn ruled_out(purls: &[&str], advisory: &Value) -> bool {
        let components: Vec<Component> = purls.iter().map(|purl| component(purl)).collect();
        InstalledRpms::new(&components).rules_out(purls[0], advisory)
    }

    #[test]
    fn a_build_has_a_fix_for_its_release_of_the_same_version() {
        let main = "Red Hat:enterprise_linux:9::appstream";
        let of = |installed: &str, ecosystem: &str, fix: &str| {
            let purl = format!("pkg:rpm/redhat/x@{installed}?distro=rhel-9.4");
            super::has_fix(&purl, &json!({"affected": [entry(ecosystem, "x", fix)]}))
        };
        for (installed, fix, expected) in [
            ("1.26.5-11.el9_9", "0:1.26.5-8.el9_8", true),
            ("1.26.5-8.el9_8", "0:1.26.5-8.el9_8", true),
            ("1.26.5-8.el9_8", "0:1.26.5-11.el9_9", false),
            // The fix came as an update of the older minor release.
            ("1.26.5-3.el9_4", "0:1.26.5-3.el9_2.2", false),
            ("1.26.5-3.el9_4.2", "0:1.26.5-3.el9_2.2", true),
            ("1.27.0-1.el9", "0:1.26.5-3.el9", false),
            ("1.26.5-3.el9", "1:1.26.5-3.el9", false),
            ("1.26.5-9.el10", "0:1.26.5-3.el9", false),
            ("1.26.5-9.el9", "0:1.26.5-3.el8", false),
            ("1.26.5-9.fc40", "0:1.26.5-3.el9", false),
            (
                "8-6.module%2Bel9.4.0%2B1%2Bab",
                "0:8-5.module+el9.5.0+2+cd.1",
                true,
            ),
            (
                "8-5.module%2Bel9.5.0%2B9%2Bab",
                "0:8-5.module+el9.5.0+2+cd.1",
                false,
            ),
        ] {
            assert_eq!(
                of(installed, main, fix),
                Some(expected),
                "{installed} {fix}"
            );
        }
        // Another release, and an older minor release that Red Hat still fixes.
        for other in [
            "Red Hat:enterprise_linux:8::appstream",
            "Red Hat:rhel_eus:9.2::appstream",
        ] {
            assert_eq!(of("1.26.5-9.el9_4", other, "0:1.26.5-3.el9_2.2"), None);
        }
        let alma = "pkg:rpm/almalinux/x@1.0-3.el9?distro=almalinux-9.4";
        let advisory = |ecosystem| json!({"affected": [entry(ecosystem, "x", "1.0-2.el9")]});
        assert_eq!(super::has_fix(alma, &advisory("AlmaLinux:9")), Some(true));
        assert_eq!(super::has_fix(alma, &advisory("AlmaLinux:8")), None);
        let open = json!({"affected": [{"package": {"ecosystem": main, "name": "x"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]});
        let purl = "pkg:rpm/redhat/x@1.0-3.el9?distro=rhel-9.4";
        assert_eq!(super::has_fix(purl, &open), Some(false));
    }

    fn entry(ecosystem: &str, name: &str, fixed: &str) -> Value {
        json!({
            "package": {"ecosystem": ecosystem, "name": name},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}],
        })
    }

    #[test]
    fn versions_are_compared_as_rpm_does() {
        // Checked against `rpm.vercmp` of RPM 4.18.
        for (a, order, b) in [
            ("1.0", "=", "1.0"),
            ("1.0", "<", "2.0"),
            ("2.0", "<", "2.0.1"),
            ("5.5p1", "<", "5.5p2"),
            ("5.5p2", "<", "5.5p10"),
            ("9", "<", "10"),
            ("1.05", "=", "1.5"),
            ("1.000", "=", "1.0"),
            ("20101121", "<", "20101122"),
            ("99999999999999999999998", "<", "99999999999999999999999"),
            // Digits are newer than letters.
            ("10xyz", "<", "10.1xyz"),
            ("xyz.4", "<", "8"),
            ("xyz.4", "<", "2"),
            ("1.a", "<", "1.1"),
            ("alpha", "<", "beta"),
            ("a", "<", "ab"),
            ("A", "<", "a"),
            // What is left at the end is newer.
            ("1.0", "<", "1.0a"),
            ("1", "<", "1.a"),
            // Separators only separate.
            ("2.0", "=", "2_0"),
            ("1..0", "=", "1.0"),
            ("1.0.", "=", "1.0"),
            ("+", "=", "_"),
            ("2.0.1a", "=", "2.0.1.a"),
            ("1.é1", "=", "1.1"),
            // A tilde is older than the end, a caret newer.
            ("1.0~rc1", "<", "1.0"),
            ("1.0~rc1", "<", "1.0~rc2"),
            ("1.0~rc1~git123", "<", "1.0~rc1"),
            ("1.0", "<", "1.0^"),
            ("1.0^git1", "<", "1.0^git2"),
            ("1.0^git1", "<", "1.0.1"),
            ("1.0^git1", "<", "1.01"),
            ("1.0^git1~pre", "<", "1.0^git1"),
            ("1.0~rc1", "<", "1.0~rc1^git1"),
            ("1.0^20160101", "<", "1.0.1^20160102"),
            ("1.0~rc1", "<", "1.0^git1"),
            ("", "<", "1"),
            ("~", "<", ""),
        ] {
            let expected = if order == "=" {
                Ordering::Equal
            } else {
                Ordering::Less
            };
            assert_eq!(compare(a, b), expected, "{a} {b}");
            assert_eq!(compare(b, a), expected.reverse(), "{b} {a}");
        }
        for (installed, fix, expected) in [
            ("1:1.0-1", "2.0-1", true),
            ("2.0-1", "1:1.0-1", false),
            ("0:1.0-1", "1.0-1", true),
            ("1.0-1", "0:1.0-1", true),
            ("1.0-2.el9", "1.0-10.el9", false),
            ("1.0-10.el9_4", "1.0-10.el9", true),
            ("1.0-1~a", "1.0-1", false),
            // Nothing is proven when a version cannot be read.
            ("2.0", "1.0-1", false),
            ("2.0-1", "1.0", false),
            ("2.0-1", "", false),
            ("99999999999:2.0-1", "1.0-1", false),
        ] {
            assert_eq!(is_not_older(installed, fix), expected, "{installed} {fix}");
        }
    }

    #[test]
    fn suse_packages_are_compared_with_their_own_fixed_version() {
        // Part of openSUSE-SU-2024:10106-1.
        let mut shellshock = entry("openSUSE:Tumbleweed", "bash", "7.0-92.1");
        shellshock["ecosystem_specific"] = json!({"binaries": [{
            "bash": "4.4-92.1", "bash-doc": "4.4-92.1", "libreadline7": "7.0-92.1",
        }]});
        let record = json!({"affected": [shellshock]});
        let purl = |name: &str, version: &str, upstream: &str| {
            let distro = "distro=opensuse-tumbleweed-20261221";
            format!("pkg:rpm/opensuse/{name}@{version}?arch=x86_64&{distro}{upstream}")
        };
        let bash = purl("bash", "5.3.20-11.1", "");
        let sh = purl("bash-sh", "5.3.20-11.1", "&upstream=bash");
        let old = purl("bash", "4.3-1.1", "");
        let old_sh = purl("bash-sh", "4.3-1.1", "&upstream=bash");
        let readline = purl("libreadline7", "6.3-1.1", "&upstream=bash%404.4-93.1");
        let syft = purl(
            "bash-sh",
            "5.3.20-11.1",
            "&upstream=bash-5.3.20-11.1.src.rpm",
        );
        for (purls, expected) in [
            (&[bash.as_str()][..], true),
            (&[&purl("bash", "4.4-92.1", "&epoch=0")], true),
            (&[&old, &bash], false),
            (&[&readline, &bash], false),
            // `bash-sh` is not in the list. The `bash` of the same build shows that it is fixed.
            (&[&sh, &bash], true),
            (&[&syft, &bash], true),
            (&[&sh], false),
            (&[&sh, &old], false),
            (&[&old_sh, &old], false),
        ] {
            assert_eq!(ruled_out(purls, &record), expected, "{purls:?}");
        }

        // Another release says nothing about this one, and every entry for this one counts.
        let mut other = record.clone();
        other["affected"][0]["package"]["ecosystem"] = json!("openSUSE:Leap 15.6");
        assert!(!ruled_out(&[&bash], &other));
        let mut two = record.clone();
        let mut newer = record["affected"][0].clone();
        newer["ecosystem_specific"]["binaries"][0]["bash"] = json!("6.0-1.1");
        two["affected"].as_array_mut().expect("array").push(newer);
        assert!(!ruled_out(&[&bash], &two));
        for binaries in [json!([]), json!("x"), json!([{"bash": 4}])] {
            let mut damaged = record.clone();
            damaged["affected"][0]["ecosystem_specific"]["binaries"] = binaries;
            assert!(!ruled_out(&[&bash], &damaged));
        }
        assert!(!ruled_out(&[&bash], &json!({"id": "x"})));
    }

    #[test]
    fn advisories_of_other_module_streams_do_not_apply() {
        // Part of ALSA-2026:97880.
        let fixed = "8.4.27-1.module_el9.9.0+340+d5af24ac";
        let record = |title: &str| json!({"summary": title, "affected": [entry("AlmaLinux:9", "php-common", fixed)]});
        let installed = |qualifier: &str| {
            let version = "8.3.36-1.module_el9.8.0%2B330%2Bfdc30075";
            format!("pkg:rpm/almalinux/php-common@{version}?distro=almalinux-9.8{qualifier}")
        };
        let php83 = installed("&rpmmod=php%3A8.3%3A9080020261209%3Arhel9");
        let title = |modules: &str| format!("Important: {modules} security update");
        assert!(ruled_out(&[&php83], &record(&title("php:8.4"))));
        assert!(!ruled_out(&[&php83], &record(&title("php:8.3"))));
        // Trivy has another name for the label.
        let trivy = installed("&modularitylabel=php%3A8.3%3A9080020261209%3Arhel9");
        assert!(ruled_out(&[&trivy], &record(&title("php:8.4"))));
        // Not a module package, or no other stream named.
        assert!(!ruled_out(&[&installed("")], &record(&title("php:8.4"))));
        for title in ["php", "nodejs:24", "php:", "php:8.4 and php:8.3"].map(title) {
            assert!(!ruled_out(&[&php83], &record(&title)), "{title}");
        }
        assert!(!ruled_out(&[&php83], &json!({"summary": title("php:8.4")})));

        // Titles of the OSV exports of AlmaLinux and Rocky Linux.
        for (modules, label, other) in [
            ("httpd:2.4/mod_http2", "httpd:2.4:1:c", false),
            (
                "go-toolset:Rocky Linux8 security and bug fix",
                "go-toolset:rhel8:1:c",
                false,
            ),
            (
                "virt:rhel and virt-devel:rhel",
                "virt-devel:rhel:1:c",
                false,
            ),
            ("idm:DL1 and idm:client", "idm:client:1:c", false),
            ("gimp:2.8.22", "gimp:2.8:1:c", false),
            ("container-tools:4.0", "container-tools:rhel8:1:c", true),
            ("nodejs:18 security, bug fix,", "nodejs:20:1:c", true),
            ("perl:5.32", "perl:5.3:1:c", true),
            ("nodejs:18", "nodejs", false),
            ("nodejs:18", "nodejs::1:c", false),
        ] {
            let title = title(modules);
            assert_eq!(is_for_another_stream(&title, label), other, "{title}");
        }
    }

    #[test]
    fn a_fixed_source_without_its_epoch_is_not_older_than_the_fix() {
        let rocky = |fixed| json!({"affected": [entry("Rocky Linux:9", "perl", fixed)]});
        let errno = |distro: &str, version: &str, source: &str| {
            format!(
                "pkg:rpm/{distro}/perl-Errno@{version}?distro={distro}-9.8&upstream=perl-{source}.src.rpm"
            )
        };
        let own = "1.30-484.el9_8";
        let fixed = errno("rocky", own, "5.32.1-484.el9_8");
        // Part of RLSA-2026:67155.
        let record = rocky("4:5.32.1-484.el9_8");
        assert!(ruled_out(&[&fixed], &record));
        let older = errno("rocky", "1.30-481.el9", "5.32.1-481.el9");
        assert!(!ruled_out(&[&older], &record));
        // A higher version may be from before the epoch was raised.
        let higher = errno("rocky", own, "5.40.0-1.el9");
        assert!(!ruled_out(&[&higher], &record));
        // The package has the version of its source, so it would also have the epoch.
        let libs = "pkg:rpm/rocky/perl-libs@5.32.1-484.el9_8?distro=rocky-9.8&upstream=perl";
        assert!(!ruled_out(&[libs], &record));

        // AlmaLinux names the package itself. Its version decides, whatever that of the source is.
        let alma = json!({"affected": [
            entry("AlmaLinux:9", "perl-Errno", own),
            entry("AlmaLinux:9", "perl", "4:5.32.1-484.el9_8"),
        ]});
        assert!(ruled_out(&[&errno("almalinux", own, "5.0-1")], &alma));
        let older = errno("almalinux", "1.30-481.el9", "5.32.1-484.el9_8");
        assert!(!ruled_out(&[&older], &alma));
        // In a record of Rocky Linux, the name may be that of another source package.
        let both = json!({"affected": [
            entry("Rocky Linux:9", "perl-Errno", own),
            entry("Rocky Linux:9", "perl", "4:5.32.1-485.el9_8"),
        ]});
        assert!(!ruled_out(&[&fixed], &both));
        // Only plain ranges are understood.
        for change in [
            json!({"versions": ["1.30-484.el9_8"]}),
            json!({"ranges": []}),
            json!({"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}),
        ] {
            let mut record = record.clone();
            for (key, value) in change.as_object().expect("object") {
                record["affected"][0][key] = value.clone();
            }
            assert!(!ruled_out(&[&fixed], &record), "{change}");
        }
    }

    #[test]
    fn red_hat_advisories_for_other_releases_only_are_left_out() {
        let glibc =
            |distro: &str| format!("pkg:rpm/redhat/glibc@2.28-251.el8_10.55.1?distro={distro}");
        let real = crate::matcher::real_record("RHSA-2024:3339");
        assert!(ruled_out(&[&glibc("rhel-8.10")], &real));
        // The same release, or none known.
        assert!(!ruled_out(&[&glibc("rhel-9.4")], &real));
        assert!(!ruled_out(
            &["pkg:rpm/redhat/glibc@2.28-251.el8_10.55.1"],
            &real
        ));

        let on = |ecosystems: &[&str]| {
            let entries: Vec<Value> = ecosystems
                .iter()
                .map(|e| entry(e, "glibc", "0:2.34-1"))
                .collect();
            ruled_out(
                &[&glibc("rhel-8.10")],
                &json!({"id": "RHSA-1", "affected": entries}),
            )
        };
        let other = [
            "Red Hat:enterprise_linux:10.2",
            "Red Hat:rhel_eus:9.0::baseos",
            "Red Hat:hummingbird:1",
        ];
        assert!(on(&other));
        for applies in [
            "Red Hat:enterprise_linux:8::baseos",
            "Red Hat:rhel_eus:8.6::baseos",
            "Red Hat:openshift:4.12::el8",
            // Says nothing about the release.
            "Red Hat:some_product:9",
            "Red Hat",
        ] {
            assert!(!on(&[other[0], applies]), "{applies}");
        }
        // Without an entry for the package nothing shows what the record is for.
        assert!(!ruled_out(
            &[&glibc("rhel-8.10")],
            &json!({"id": "RHSA-1", "affected": [entry(other[0], "x", "1")]})
        ));
    }
}
