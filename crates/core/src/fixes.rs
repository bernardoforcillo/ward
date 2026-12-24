//! Which fixed versions an OSV record states for an installed package.
//!
//! Only entries for this package count and, for a distribution, only those for its release. OSV has
//! already matched the version, so the record is right that it is affected. What is open is which of
//! its ranges that is. Versions are compared only as far as all ecosystems agree; where that does not
//! decide, the fixes of all ranges that are left are candidates.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use serde_json::Value;

use crate::sbom::purl::{
    bitnami_versions, comparable_purl, github_action_names, is_build_number, is_early,
    os_source_package, percent_decode, rolling_source, rpm_lookups, rpm_package, without_epoch,
};

/// Part of a range: from `start` to before `fixed`, or to `last` or without an end.
struct Interval<'a> {
    start: &'a str,
    fixed: Option<&'a str>,
    last: Option<&'a str>,
    /// Without an end: the range `< 3.0.0` or `<= 3.0.0` that the advisory states apart from the events.
    known: Option<&'a str>,
    /// Whether the versions are SemVer.
    semver: bool,
}

impl Interval<'_> {
    /// Whether `version` is in it. `None` when that cannot be told.
    fn contains(&self, version: &str) -> Option<bool> {
        self.contains_by(|other| compare(version, other, self.semver))
    }

    /// Like [`Self::contains`], for a version of a package that Bitnami made.
    fn contains_build(&self, version: &str) -> Option<bool> {
        self.contains_by(|other| compare_build(version, other))
    }

    /// Whether the version is in it that `order` compares with others.
    fn contains_by(&self, order: impl Fn(&str) -> Option<Ordering>) -> Option<bool> {
        let from = match self.start {
            "0" => Some(true),
            start => order(start).map(Ordering::is_ge),
        };
        let to = match (self.fixed, self.last) {
            (Some(fixed), _) => order(fixed).map(Ordering::is_lt),
            (None, Some(last)) => order(last).map(Ordering::is_le),
            (None, None) => match self.known.and_then(|known| known.strip_prefix('<')) {
                Some(end) => match end.strip_prefix('=') {
                    Some(last) => order(last.trim()).map(Ordering::is_le),
                    None => order(end.trim()).map(Ordering::is_lt),
                },
                None => Some(true),
            },
        };
        match (from, to) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        }
    }
}

/// Ecosystem of OSV for actions.
pub(crate) const GITHUB_ACTIONS: &str = "GitHub Actions";

fn list<'a>(value: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    value[key].as_array().into_iter().flatten()
}

/// The intervals of all ranges of an `affected` entry.
fn intervals(entry: &Value) -> Vec<Interval<'_>> {
    let mut found: Vec<Interval<'_>> = Vec::new();
    for range in list(entry, "ranges") {
        let semver = range["type"] == "SEMVER";
        if !semver && range["type"] != "ECOSYSTEM" {
            continue;
        }
        let mut open = false;
        for event in list(range, "events") {
            if let Some(start) = event["introduced"].as_str() {
                open = true;
                found.push(Interval {
                    start,
                    fixed: None,
                    last: None,
                    known: None,
                    semver,
                });
            } else if let Some(interval) = found.last_mut().filter(|_| open) {
                interval.fixed = event["fixed"].as_str();
                interval.last = event["last_affected"].as_str();
                open = interval.fixed.is_none() && interval.last.is_none();
            }
        }
    }
    found
}

/// The fixed versions among `intervals` for the installed version, which is in those that `contains`
/// says.
fn applicable(
    intervals: &[Interval<'_>],
    contains: impl Fn(&Interval<'_>) -> Option<bool>,
) -> BTreeSet<String> {
    let mut certain = Vec::new();
    let mut possible = Vec::new();
    for interval in intervals {
        match contains(interval) {
            Some(true) => certain.push(interval),
            None => possible.push(interval),
            Some(false) => {}
        }
    }
    let ranges = if certain.is_empty() {
        // One without a fix may be the one that applies.
        if possible.iter().any(|interval| interval.fixed.is_none()) {
            return BTreeSet::new();
        }
        possible
    } else {
        certain
    };
    let fix_of = |interval: &Interval<'_>| {
        let mut fix = interval.fixed?;
        // A fixed version can start the next range of the same record: Go fixed CVE-2023-45283 twice.
        for _ in 0..intervals.len().min(20) {
            match intervals.iter().find(|i| i.contains(fix) == Some(true)) {
                Some(next) => fix = next.fixed?,
                None => return Some(fix.to_string()),
            }
        }
        None
    };
    ranges.into_iter().filter_map(fix_of).collect()
}

/// The entries of `advisory` about the GitHub Action `purl`.
fn action_entries<'a>(advisory: &'a Value, purl: &str) -> Vec<&'a Value> {
    let names = github_action_names(purl);
    let is_own = |entry: &&Value| {
        let package = &entry["package"];
        package["ecosystem"] == GITHUB_ACTIONS
            && package["name"]
                .as_str()
                .is_some_and(|name| names.iter().any(|own| own.eq_ignore_ascii_case(name)))
    };
    list(advisory, "affected").filter(is_own).collect()
}

/// The intervals of the ranges for an action. The events alone make every later version affected
/// where the advisory has an upper bound that is no fix, as GHSA-vqf5-2xx6-9wfm does.
fn action_intervals(entry: &Value) -> Vec<Interval<'_>> {
    let known = entry["database_specific"]["last_known_affected_version_range"].as_str();
    let mut found = intervals(entry);
    for interval in &mut found {
        interval.known = known;
    }
    found
}

/// Whether the record `advisory` of the GitHub Action `purl` is only about other versions. OSV does not
/// compare them. One that cannot be compared counts as affected.
pub(crate) fn rules_out_action(purl: &str, advisory: &Value) -> bool {
    let (_, Some(version)) = split_purl(purl) else {
        return false;
    };
    let entries = action_entries(advisory, purl);
    let is_affected = |entry: &&Value| {
        let mut versions = list(entry, "versions").filter_map(Value::as_str);
        versions.any(|listed| compare(listed, &version, false) == Some(Ordering::Equal))
            || action_intervals(entry)
                .iter()
                .any(|interval| interval.contains(&version) != Some(false))
    };
    !entries.is_empty() && !entries.iter().any(is_affected)
}

/// The fixed versions `advisory` states for the package `purl`.
pub(crate) fn fixed_versions(advisory: &Value, purl: &str) -> Vec<String> {
    let is_os = ["pkg:deb/", "pkg:apk/", "pkg:rpm/"]
        .iter()
        .any(|kind| purl.starts_with(kind));
    // Rolling distributions without releases.
    let is_rolling = purl.starts_with("pkg:apk/wolfi/") || purl.starts_with("pkg:apk/chainguard/");
    let fixes = if is_os && !is_rolling {
        of_distribution(advisory, purl)
    } else {
        // The packages of one source have the same version, so its fix is also theirs.
        let bitnami = bitnami_versions(purl);
        let own = if bitnami.is_empty() {
            of_package(advisory, purl)
        } else {
            let fixes = bitnami.iter().filter_map(|purl| of_package(advisory, purl));
            Some(fixes.flatten().collect())
        };
        let own = own.filter(|fixes: &BTreeSet<String>| !fixes.is_empty());
        own.or_else(|| of_package(advisory, &rolling_source(purl)?))
    };
    fixes.unwrap_or_default().into_iter().collect()
}

/// Name of the package `purl`, spelled for comparisons, and its version.
fn split_purl(purl: &str) -> (String, Option<String>) {
    let path = purl.split(['?', '#']).next().unwrap_or(purl);
    let (name, version) = match path.rsplit_once('@') {
        // `pkg:npm/@scope/name` has no version.
        Some((name, version)) if !version.contains('/') => (name, Some(percent_decode(version))),
        _ => (path, None),
    };
    let name = comparable_purl(name);
    let folds_case = [
        "pkg:golang/",
        "pkg:nuget/",
        "pkg:composer/",
        "pkg:swift/github.com/",
    ]
    .iter()
    .any(|kind| name.starts_with(kind));
    let name = if folds_case {
        name.to_lowercase()
    } else {
        name
    };
    (name, version)
}

fn of_package(advisory: &Value, purl: &str) -> Option<BTreeSet<String>> {
    let (package, version) = split_purl(purl);
    let version = version?;
    let mut entries: Vec<&Value> = list(advisory, "affected")
        .filter(|entry| {
            let purl = entry["package"]["purl"].as_str();
            purl.is_some_and(|purl| split_purl(purl).0 == package)
        })
        .collect();
    // An entry that lists the version decides against others that have a list without it.
    let bare = |text: &str| text.strip_prefix('v').unwrap_or(text).to_string();
    let lists = |entry: &Value| {
        let mut versions = list(entry, "versions").filter_map(Value::as_str);
        versions.any(|listed| bare(listed) == bare(&version))
    };
    if entries.iter().any(|entry| lists(entry)) {
        entries.retain(|entry| lists(entry) || list(entry, "versions").next().is_none());
    }
    let actions = action_entries(advisory, purl)
        .into_iter()
        .flat_map(action_intervals);
    let intervals: Vec<Interval<'_>> = entries
        .into_iter()
        .flat_map(intervals)
        .chain(actions)
        .collect();
    let is_go = package.starts_with("pkg:golang/");
    let is_bitnami = package.starts_with("pkg:bitnami/");
    let mut fixes = applicable(&intervals, |interval| match is_bitnami {
        true => interval.contains_build(&version),
        false => interval.contains(&version),
    });
    let semver = intervals.iter().any(|interval| interval.semver);
    if !package.starts_with("pkg:apk/") {
        // There, `-r3` counts the builds.
        let is_build = |fix: &str| {
            let mark = fix.split_once('-').map(|(_, mark)| mark);
            is_bitnami && mark.is_some_and(is_build_number)
        };
        fixes.retain(|fix| {
            !is_prerelease(fix, semver) || (is_go && is_pseudo_version(fix)) || is_build(fix)
        });
    }
    prefer_releases(&mut fixes);
    Some(fixes)
}

/// Leave out the versions Go gives commits when there is a release with the fix. Advisories about the
/// same problem differ: GHSA-m5vv-6r4h-3vj9 names the commit, GO-2024-2918 the release after it.
pub(crate) fn prefer_releases(fixes: &mut BTreeSet<String>) {
    if fixes.iter().any(|fix| !is_pseudo_version(fix)) {
        fixes.retain(|fix| !is_pseudo_version(fix));
    }
}

/// The version of the binary package `name` in the list that Ubuntu, openSUSE and SUSE give, and
/// whether there is such a list.
fn of_binary<'a>(entry: &'a Value, name: &str) -> (Option<&'a str>, bool) {
    let mut binaries = list(&entry["ecosystem_specific"], "binaries").peekable();
    let has_list = binaries.peek().is_some();
    let version = binaries.find_map(|binary| {
        if binary["binary_name"] == name {
            return binary["binary_version"].as_str();
        }
        binary.get(name)?.as_str()
    });
    (version, has_list)
}

/// Whether an `affected` entry is for the release `ecosystem` of a distribution, of which the package
/// has the version `installed`.
pub(crate) fn is_for_release(entry: &Value, ecosystem: &str, installed: &str) -> bool {
    let name = entry["package"]["ecosystem"].as_str().unwrap_or_default();
    // The fixes of Ubuntu Pro are no option for a system without it.
    let release = match name.strip_prefix("Ubuntu:Pro:") {
        Some(release) if installed.contains("esm") => format!("Ubuntu:{release}"),
        _ => name.to_string(),
    };
    release.strip_suffix(":LTS").unwrap_or(&release) == ecosystem
}

/// Whether all fixes that `advisory` states in the entries for which `is_own` holds are ones that the
/// installed package `has`. `None` without such an entry, and false when a range has no fix.
pub(crate) fn states_fixes(
    advisory: &Value,
    is_own: impl Fn(&Value) -> bool,
    has: impl Fn(&str) -> bool,
) -> Option<bool> {
    let mut entries = list(advisory, "affected")
        .filter(|entry| is_own(entry))
        .peekable();
    entries.peek()?;
    Some(entries.all(|entry| {
        let ranges = intervals(entry);
        let mut fixes = ranges.iter().map(|range| range.fixed);
        !ranges.is_empty() && fixes.all(|fix| fix.is_some_and(&has))
    }))
}

/// Whether the numbers that `version` starts with are higher than those of `other`.
pub(crate) fn is_newer(version: &str, other: &str) -> bool {
    compare(version, other, false) == Some(Ordering::Greater)
}

/// Like [`of_package`] for an OS package whose release is known. The record names the source package,
/// so its fix is only that of the installed package when both have the same version, or when the
/// record lists the binary package.
fn of_distribution(advisory: &Value, purl: &str) -> Option<BTreeSet<String>> {
    let (path, installed) = split_purl(purl);
    let binary = path.rsplit('/').next()?;
    let (sources, installed, source_version) = match rpm_package(purl) {
        Some(package) => (rpm_lookups(purl), package.version, package.source_version),
        None => {
            let source = os_source_package(purl)?;
            let version = source.version.clone();
            (vec![source], installed?, version)
        }
    };
    // Debian adds `+b1` when it only builds a package again.
    let rebuilt = |version: &str| {
        let version = without_epoch(version);
        match version.rsplit_once("+b") {
            Some((rest, n)) if n.bytes().all(|b| b.is_ascii_digit()) => rest.to_string(),
            _ => version.to_string(),
        }
    };
    let same_version = rebuilt(&installed) == rebuilt(&source_version);
    let mut fixes = BTreeSet::new();
    for entry in list(advisory, "affected") {
        let name = entry["package"]["name"].as_str().unwrap_or_default();
        if !sources
            .iter()
            .any(|s| s.name == name && is_for_release(entry, &s.ecosystem, &installed))
        {
            continue;
        }
        let ecosystem = entry["package"]["ecosystem"].as_str().unwrap_or_default();
        let names_binaries = ["AlmaLinux", "Rocky Linux", "Red Hat"]
            .iter()
            .any(|family| ecosystem.starts_with(family));
        let is_same = same_version || (names_binaries && name == binary);
        let version = if names_binaries && name == binary {
            &installed
        } else {
            &source_version
        };
        let stated = applicable(&intervals(entry), |interval| interval.contains(version));
        if stated.is_empty() {
            continue;
        }
        match of_binary(entry, binary) {
            (Some(fix), _) => {
                fixes.insert(fix.to_string());
            }
            // The one version of a SUSE record is sometimes that of another binary package.
            (None, true) if purl.starts_with("pkg:rpm/") => {}
            _ if is_same => fixes.extend(stated),
            _ => {}
        }
    }
    Some(fixes)
}

/// Whether a version is one before a release, as far as its text shows.
fn is_prerelease(version: &str, semver: bool) -> bool {
    if semver && let Some(version) = SemVer::parse(version) {
        return !version.pre.is_empty();
    }
    const RELEASES: [&str; 9] = [
        "release", "final", "ga", "jre", "jdk", "android", "post", "sp", "patch",
    ];
    let Some((_, rest)) = numbers(version) else {
        return true;
    };
    let start = rest.find(|c: char| c.is_ascii_alphabetic());
    let word: String = start
        .map(|at| &rest[at..])
        .unwrap_or_default()
        .chars()
        .take_while(char::is_ascii_alphabetic)
        .collect::<String>()
        .to_ascii_lowercase();
    // `9.4.41.v20210516` of Jetty and `1.0-p1` are releases too.
    !(word.is_empty() || word == "v" || word == "p" || RELEASES.contains(&word.as_str()))
}

/// Whether this is the version Go gives a commit without a tag, such as
/// `0.0.0-20201216223049-8b5274cf687f`. Modules like `golang.org/x/crypto` had no other for years.
fn is_pseudo_version(version: &str) -> bool {
    let Some((start, commit)) = version.rsplit_once('-') else {
        return false;
    };
    let time = start.rsplit(['-', '.']).next().unwrap_or_default();
    commit.len() == 12
        && commit.bytes().all(|b| b.is_ascii_hexdigit())
        && time.len() == 14
        && time.bytes().all(|b| b.is_ascii_digit())
}

/// Order of two versions, or `None` where ecosystems differ or it cannot be told.
fn compare(a: &str, b: &str, semver: bool) -> Option<Ordering> {
    if semver && let (Some(a), Some(b)) = (SemVer::parse(a), SemVer::parse(b)) {
        return Some(a.compare(&b));
    }
    // Without an epoch it may be 0 or not be known.
    let epoch = |text: &str| match text.split_once([':', '!']) {
        Some((epoch, _)) => epoch.trim_start_matches('0').to_string(),
        None => String::new(),
    };
    if epoch(a) != epoch(b) {
        return None;
    }
    let rest = |text| str::split_once(text, [':', '!']).map_or(text, |(_, rest)| rest);
    let (a, b) = (rest(a), rest(b));
    if a == b {
        return Some(Ordering::Equal);
    }
    let ((mut x, rest_x), (mut y, rest_y)) = (numbers(a)?, numbers(b)?);
    let length = x.len().max(y.len());
    x.resize(length, 0);
    y.resize(length, 0);
    let is_plain = |rest: &str| {
        matches!(
            rest.to_ascii_lowercase().as_str(),
            "" | ".release" | "-release" | ".final" | "-final" | ".ga" | "-ga"
        )
    };
    match x.cmp(&y) {
        Ordering::Equal if rest_x == rest_y || (is_plain(rest_x) && is_plain(rest_y)) => {
            Some(Ordering::Equal)
        }
        // What follows equal numbers sorts differently in each ecosystem.
        Ordering::Equal => None,
        order => Some(order),
    }
}

/// Order of `version`, which can have the build number of Bitnami, and a `bound` in the advisories for
/// its packages. SemVer sorts `1.31.11-0` before 1.31.11, but it is a build of that release.
///
/// `None` also where OSV, which goes by SemVer, orders two build numbers otherwise than by their
/// numbers: `30-0` and `1115-0`.
fn compare_build(version: &str, bound: &str) -> Option<Ordering> {
    let (own, other) = (SemVer::parse(version)?, SemVer::parse(bound)?);
    if !is_build_number(own.pre) || own.core != other.core {
        return Some(own.compare(&other));
    }
    if other.pre.is_empty() {
        return Some(Ordering::Equal);
    }
    if is_early(other.pre) {
        return Some(Ordering::Greater);
    }
    if !is_build_number(other.pre) {
        return None;
    }
    let parts =
        |pre: &str| -> Option<Vec<u64>> { pre.split('-').map(|n| n.parse().ok()).collect() };
    let order = own.compare(&other);
    (parts(own.pre)?.cmp(&parts(other.pre)?) == order).then_some(order)
}

/// Whether the ranges of `advisory` show that the build of a Bitnami package with the PURL `purl` is
/// not affected, although OSV answered it for the release or for the version as SemVer sorts it.
pub(crate) fn rules_out_build(advisory: &Value, purl: &str) -> bool {
    if !purl.starts_with("pkg:bitnami/") {
        return false;
    }
    let versions: Vec<(String, Option<String>)> = bitnami_versions(purl)
        .iter()
        .map(|p| split_purl(p))
        .collect();
    let is_build = |version: &Option<String>| {
        let mark = version.as_deref().and_then(|v| v.split_once('-'));
        mark.is_some_and(|(_, mark)| is_build_number(mark))
    };
    if !versions.iter().any(|(_, version)| is_build(version)) {
        return false;
    }
    let is_outside = |interval: &Interval<'_>| {
        let mut versions = versions.iter().filter_map(|(_, version)| version.as_ref());
        versions.all(|version| interval.contains_build(version) == Some(false))
    };
    let mut entries = list(advisory, "affected")
        .filter(|entry| {
            let own = entry["package"]["purl"].as_str().map(|p| split_purl(p).0);
            own.is_some_and(|own| versions.iter().any(|(name, _)| *name == own))
        })
        .peekable();
    entries.peek().is_some()
        && entries.all(|entry| {
            let ranges = intervals(entry);
            // Where OSV goes by something else, the ranges alone do not decide.
            let only_semver = list(entry, "ranges").all(|range| range["type"] == "SEMVER");
            only_semver
                && list(entry, "versions").next().is_none()
                && !ranges.is_empty()
                && ranges.iter().all(is_outside)
        })
}

/// The numbers a version starts with, and what follows them.
fn numbers(version: &str) -> Option<(Vec<u64>, &str)> {
    let mut rest = version.strip_prefix(['v', 'V']).unwrap_or(version);
    let mut found = Vec::new();
    loop {
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        found.push(rest[..end].parse().ok()?);
        rest = &rest[end..];
        match rest.strip_prefix('.') {
            Some(next) if next.starts_with(|c: char| c.is_ascii_digit()) => rest = next,
            _ => break,
        }
    }
    // `8.x-dev` is a branch, and a single number with letters is more likely a commit.
    let is_branch = [".x", ".*"].iter().any(|start| rest.starts_with(start));
    let is_commit = found.len() == 1 && rest.starts_with(|c: char| c.is_ascii_alphanumeric());
    (!is_branch && !is_commit).then_some((found, rest))
}

/// A version as SemVer 2.0 defines it, also with a leading `v` or with fewer than three numbers.
struct SemVer<'a> {
    core: [u64; 3],
    pre: &'a str,
}

impl<'a> SemVer<'a> {
    fn parse(text: &'a str) -> Option<Self> {
        let text = text.strip_prefix('v').unwrap_or(text);
        let text = text.split('+').next()?;
        let (numbers, pre) = text.split_once('-').unwrap_or((text, ""));
        let mut core = [0; 3];
        let mut parts = numbers.split('.');
        for (at, number) in core.iter_mut().enumerate() {
            let Some(part) = parts.next() else {
                if at == 0 {
                    return None;
                }
                break;
            };
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            *number = part.parse().ok()?;
        }
        parts.next().is_none().then_some(Self { core, pre })
    }

    fn compare(&self, other: &Self) -> Ordering {
        let pre = || match (self.pre.is_empty(), other.pre.is_empty()) {
            (false, false) => identifiers(self.pre).cmp(identifiers(other.pre)),
            // A release comes after its pre-releases.
            (mine, theirs) => mine.cmp(&theirs),
        };
        self.core.cmp(&other.core).then_with(pre)
    }
}

/// The parts of a pre-release as they sort: numbers first, and of these the longer one is higher.
fn identifiers(pre: &str) -> impl Iterator<Item = (bool, usize, &str)> {
    pre.split('.').map(|part| {
        if part.bytes().all(|b| b.is_ascii_digit()) {
            let digits = part.trim_start_matches('0');
            (false, digits.len(), digits)
        } else {
            (true, 0, part)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::matcher::real_record;
    use serde_json::json;

    fn fixes(id: &str, purl: &str) -> Vec<String> {
        fixed_versions(&real_record(id), purl)
    }

    #[test]
    fn programs_get_the_fix_that_bitnami_names() {
        let advisory = json!({"affected": [{
            "package": {"ecosystem": "Bitnami", "name": "node", "purl": "pkg:bitnami/node"},
            "ranges": [{"type": "SEMVER", "events": [
                {"introduced": "22.0.0"}, {"fixed": "22.23.2"},
                {"introduced": "24.0.0"}, {"fixed": "24.3.0"}
            ]}],
        }]});
        for purl in [
            "pkg:generic/node@22.1.0",
            "pkg:bitnami/node@22.1.0-3?arch=amd64",
        ] {
            assert_eq!(fixed_versions(&advisory, purl), ["22.23.2"], "{purl}");
        }
        for (purl, fixes) in [
            ("pkg:bitnami/java@1.8.432-7-1", &["1.8.513-9-0"][..]),
            ("pkg:generic/java@1.8.0_432", &["1.8.513-9-0"]),
            ("pkg:bitnami/java@11.0.33-30-0", &["11.0.33-37-0"]),
            // Its end does not say which build has the fix.
            ("pkg:bitnami/java@1.8.513-7-0", &["1.8.513-9-0"]),
        ] {
            assert_eq!(self::fixes("BIT-java-2026-114820", purl), fixes, "{purl}");
        }
    }

    #[test]
    fn a_build_of_bitnami_is_compared_with_the_ranges_as_a_build_of_its_release() {
        for (id, purl, expected) in [
            // Builds inside a range that has build numbers itself.
            ("BIT-java-2026-114820", "java@11.0.33-30-0", true),
            ("BIT-java-2026-114820", "java@1.8.432-7-1", true),
            ("BIT-java-2026-114820", "java@1.8.513-7-0", true),
            ("BIT-java-2026-114820", "java@1.8.513-9-0", false),
            // OSV and the numbers do not agree on the order of `37-0` and `1115-0`.
            ("BIT-java-2026-114820", "java@11.0.33-37-0", true),
            ("BIT-java-2026-91403", "java@1.8.432-7-1", true),
            // The release has the fix, and so do its builds.
            ("BIT-java-2026-101516", "java@11.0.33-30-0", false),
            ("BIT-java-2026-101516", "java@11.0.32-3-0", true),
            ("BIT-java-2026-101516", "java@1.8.432-7-1", true),
            ("BIT-java-2026-101516", "java@1.8.511-3-0", false),
            // `p3` is not known to be a build of the release.
            ("BIT-java-2026-101516", "java@11.0.33-p3", true),
            ("BIT-java-2026-101516", "java@11.0.33", true),
            // Another package says nothing.
            ("BIT-java-2026-101516", "jre@11.0.33-30-0", true),
            // The build of the release is not one before it.
            ("BIT-golang-2025-22865", "golang@1.24.0-0", false),
            ("BIT-golang-2024-24788", "golang@1.22.0-0", true),
            ("BIT-golang-2024-24788", "golang@1.22.3-0", false),
        ] {
            let purl = format!("pkg:bitnami/{purl}?arch=amd64");
            let is_kept = !rules_out_build(&real_record(id), &purl);
            assert_eq!(is_kept, expected, "{id} {purl}");
        }
        // A record that could not be fetched has no ranges.
        let stub = json!({"id": "BIT-java-2026-101516"});
        assert!(!rules_out_build(&stub, "pkg:bitnami/java@11.0.33-30-0"));
    }

    #[test]
    fn github_repositories_of_swift_packages_are_compared_without_case() {
        let name = |purl| split_purl(purl).0;
        let lower = "pkg:swift/github.com/vapor/vapor";
        assert_eq!(name("pkg:swift/github.com/Vapor/Vapor@4.84.1"), lower);
        let other = "pkg:swift/git.example/A/B";
        assert_eq!(name(&format!("{other}@1")), other);
    }

    #[test]
    fn the_fix_of_the_installed_branch_is_shown_for_every_ecosystem() {
        for (id, purl, expected) in [
            // The `@` of the scope is escaped in the record, but not in all lockfiles.
            (
                "GHSA-67hx-6x53-jw92",
                "pkg:npm/@babel/traverse@7.22.0",
                "7.23.2",
            ),
            (
                "GHSA-67hx-6x53-jw92",
                "pkg:npm/%40babel/traverse@7.22.0",
                "7.23.2",
            ),
            // The events of this record are not in order.
            ("PYSEC-2023-212", "pkg:pypi/urllib3@1.26.4", "1.26.18"),
            ("PYSEC-2023-212", "pkg:pypi/urllib3@2.0.3", "2.0.7"),
            ("GHSA-g4mx-q9vg-27p4", "pkg:pypi/urllib3@1.26.4", "1.26.18"),
            // One entry, or one range, for each branch.
            (
                "GHSA-7fh9-933g-885p",
                "pkg:composer/drupal/core@8.5.0",
                "8.5.1",
            ),
            (
                "DRUPAL-CORE-2018-002",
                "pkg:composer/drupal/core@8.4.2",
                "8.4.6",
            ),
            (
                "GHSA-jfh8-c2jp-5v3q",
                "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                "2.15.0",
            ),
            // Ranges that start with a pre-release.
            ("GO-2023-2041", "pkg:golang/stdlib@1.21.0", "1.21.1"),
            ("GO-2023-2041", "pkg:golang/stdlib@1.19.5", "1.20.8"),
            ("RUSTSEC-2023-0022", "pkg:cargo/openssl@0.10.38", "0.10.48"),
            // The first fix, 1.21.4, was affected again.
            ("GO-2023-2185", "pkg:golang/stdlib@1.21.0", "1.21.5"),
            (
                "GO-2021-0227",
                "pkg:golang/golang.org/x/crypto@v0.0.0-20200622213623-75b288015ac9",
                "0.0.0-20201216223049-8b5274cf687f",
            ),
        ] {
            assert_eq!(fixes(id, purl), [expected], "{id} {purl}");
        }
    }

    #[test]
    fn a_distribution_gets_the_fix_of_its_release_for_the_installed_package() {
        let libssl = "pkg:deb/debian/libssl3@3.0.11-1~deb12u1?distro=debian-12&upstream=openssl";
        assert_eq!(fixes("DSA-5532-1", libssl), ["3.0.11-1~deb12u2"]);
        let other_release = libssl.replace("debian-12", "debian-11");
        assert!(fixes("DSA-5532-1", &other_release).is_empty());
        // The record does not name a version for a binary package that has one of its own.
        let own_version =
            "pkg:deb/debian/x@7.1?distro=debian-12&upstream=openssl%403.0.11-1~deb12u1";
        assert!(fixes("DSA-5532-1", own_version).is_empty());

        let expat = "pkg:deb/ubuntu/libexpat1@2.4.7-1?distro=ubuntu-22.04&upstream=expat";
        assert_eq!(fixes("UBUNTU-CVE-2024-45490", expat), ["2.4.7-1ubuntu0.4"]);
        // The version in a record without a fix is only the newest one.
        let tirpc = "pkg:deb/ubuntu/libtirpc3@1.3.2-2?distro=ubuntu-22.04&upstream=libtirpc";
        assert!(fixes("UBUNTU-CVE-2026-141999", tirpc).is_empty());

        let suse = "pkg:rpm/opensuse/libopenssl3@3.0.8-150500.5.3.1?distro=opensuse-leap-15.5&upstream=openssl-3-3.0.8-150500.5.3.1.src.rpm";
        assert_eq!(fixes("SUSE-SU-2024:3105-1", suse), ["3.0.8-150500.5.42.1"]);
        let not_listed = suse.replace("/libopenssl3@", "/openssl-3-doc@");
        assert!(fixes("SUSE-SU-2024:3105-1", &not_listed).is_empty());

        let alma = "pkg:rpm/almalinux/openssl-libs@3.0.1-1.el9?distro=almalinux-9&epoch=1&upstream=openssl-3.0.1-1.el9.src.rpm";
        assert_eq!(fixes("ALSA-2024:0310", alma), ["1:3.0.7-25.el9_3"]);
    }

    fn advisory(kind: &str, purl: &str, events: Value) -> Value {
        json!({"affected": [{"package": {"purl": purl}, "ranges": [
            {"type": kind, "events": events},
            {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "4.0.0"}]},
        ]}]})
    }

    #[test]
    fn a_wolfi_package_gets_the_fix_of_its_source() {
        // Excerpt of CGA-6r9r-wppq-f3vf.
        let advisory = json!({"id": "CGA-6r9r-wppq-f3vf", "affected": [{
            "package": {"name": "openssl", "ecosystem": "Wolfi",
                        "purl": "pkg:apk/wolfi/openssl?arch=aarch64"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.3.1-r3"}]}]
        }]});
        let fixes = |purl: &str| fixed_versions(&advisory, purl);
        let libssl = "pkg:apk/wolfi/libssl3@3.3.0-r0?distro=wolfi-20230201&upstream=openssl";
        assert_eq!(fixes(libssl), ["3.3.1-r3"]);
        assert_eq!(fixes("pkg:apk/wolfi/openssl@3.3.0-r0"), ["3.3.1-r3"]);
        assert!(fixes("pkg:apk/wolfi/curl@3.3.0-r0?upstream=curl").is_empty());
    }

    #[test]
    fn hints_require_matching_package_and_interval() {
        let events = json!([{"introduced": "0"}, {"fixed": "1.0.0"}, {"introduced": "2.0.0"}, {"fixed": "2.1.1"}]);
        for kind in ["SEMVER", "ECOSYSTEM"] {
            let advisory = advisory(kind, "pkg:npm/demo", events.clone());
            for version in ["2.1.0", "2.1.0-beta"] {
                let purl = format!("pkg:npm/demo@{version}");
                assert_eq!(
                    fixed_versions(&advisory, &purl),
                    ["2.1.1"],
                    "{kind} {version}"
                );
            }
            for purl in [
                "pkg:npm/demo@1.2.0",
                "pkg:npm/demo@2.1.1",
                "pkg:npm/other@2.1.0",
                "pkg:npm/demo",
            ] {
                assert!(fixed_versions(&advisory, purl).is_empty(), "{kind} {purl}");
            }
        }
    }

    #[test]
    fn an_undecided_branch_gives_all_candidates_or_nothing() {
        let maven = "pkg:maven/a/b";
        // Ecosystems differ on whether `2.0-xyz` comes before `2.0`.
        let fixed =
            json!([{"introduced": "0"}, {"fixed": "2.0"}, {"introduced": "2.0"}, {"fixed": "2.4"}]);
        let purl = "pkg:maven/a/b@2.0-xyz";
        assert_eq!(
            fixed_versions(&advisory("ECOSYSTEM", maven, fixed), purl),
            ["2.4"]
        );
        let branches = json!([{"introduced": "1.0"}, {"fixed": "2.0"}, {"introduced": "2.0-b"}, {"fixed": "2.0.4"}]);
        assert_eq!(
            fixed_versions(&advisory("ECOSYSTEM", maven, branches), purl),
            ["2.0", "2.0.4"]
        );
        let open_end = json!([{"introduced": "0"}, {"fixed": "2.0"}, {"introduced": "2.0-b"}]);
        assert!(fixed_versions(&advisory("ECOSYSTEM", maven, open_end), purl).is_empty());
        // A pre-release is no upgrade to propose.
        for fix in ["3.0.0-beta.1", "3.0rc1", "3.x-dev"] {
            let events = json!([{"introduced": "0"}, {"fixed": fix}]);
            assert!(
                fixed_versions(&advisory("ECOSYSTEM", maven, events), purl).is_empty(),
                "{fix}"
            );
        }
        for fix in ["3.0.0.RELEASE", "3.0-jre", "9.4.41.v20210516"] {
            let events = json!([{"introduced": "0"}, {"fixed": fix}]);
            assert_eq!(
                fixed_versions(&advisory("ECOSYSTEM", maven, events), purl),
                [fix]
            );
        }
    }

    #[test]
    fn semver_orders_pre_releases() {
        let ordered = [
            "1.0.0-0",
            "1.0.0-2",
            "1.0.0-10",
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-beta",
            "1.0.0",
            "1.0.1-0.20200101000000-abcdefabcdef",
            "1.0.1",
        ];
        for (at, a) in ordered.iter().enumerate() {
            for (other, b) in ordered.iter().enumerate() {
                assert_eq!(compare(a, b, true), Some(at.cmp(&other)), "{a} {b}");
            }
        }
        // Numbers too large to read decide nothing.
        assert_eq!(compare("99999999999999999999999", "1", false), None);
    }

    #[test]
    fn advisories_for_other_versions_of_an_action_are_left_out() {
        let changed = "GHSA-mrrh-fwg8-r2c3";
        let codeql = "GHSA-vqf5-2xx6-9wfm";
        for (id, purl, expected) in [
            (
                changed,
                "pkg:github/tj-actions/changed-files@v45.0.7",
                Some("46.0.1"),
            ),
            (
                changed,
                "pkg:github/TJ-Actions/Changed-Files@45.0.7",
                Some("46.0.1"),
            ),
            (changed, "pkg:github/tj-actions/changed-files@v46.0.1", None),
            (
                codeql,
                "pkg:github/github/codeql-action@v3.27.0#init",
                Some("3.28.3"),
            ),
            (codeql, "pkg:github/github/codeql-action@v3.28.3#init", None),
            // Its second range has no end; that it is below 3.0.0 is stated elsewhere.
            (codeql, "pkg:github/github/codeql-action@v4.0.0#init", None),
        ] {
            let record = real_record(id);
            assert_eq!(
                rules_out_action(purl, &record),
                expected.is_none(),
                "{purl}"
            );
            if let Some(fix) = expected {
                assert_eq!(fixes(id, purl), [fix], "{purl}");
            }
        }
        let old = "pkg:github/github/codeql-action@v2.27.0#init";
        assert!(!rules_out_action(old, &real_record(codeql)));
        assert!(fixes(codeql, old).is_empty());
        // A record about something else is not judged.
        assert!(!rules_out_action(
            "pkg:github/o/r@v9.9.9",
            &real_record(changed)
        ));
        assert!(!rules_out_action("pkg:npm/x@9.9.9", &real_record(changed)));
        // What cannot be compared counts.
        let odd = json!({"affected": [{
            "package": {"ecosystem": "GitHub Actions", "name": "o/r"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "main"}]}],
        }]});
        assert!(!rules_out_action("pkg:github/o/r@v9.9.9", &odd));
    }
}
