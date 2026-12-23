//! One row for each problem of a package, although several advisories describe it.
//!
//! Two advisories are about the same problem when both are about the same single CVE, or when one
//! names the other as an alias. An advisory about several CVEs, such as a DSA or a USN, joins the rows
//! of its CVEs only when each has one, so that no CVE is lost. Everything else keeps its own row:
//! aliases alone do not make advisories with different CVEs the same. A report that the package is
//! malicious is another problem than a vulnerability in it, also when both name the same CVE.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, HashSet};

use crate::fixes::prefer_releases;
use crate::models::{MergedAdvisory, VulnMatch};
use crate::providers::match_cves;

/// The CVE at the end of an ID such as `DEBIAN-CVE-2023-5363` or `CVE-2023-5363`.
fn cve_in(id: &str) -> Option<String> {
    let id = id.to_ascii_uppercase();
    let at = id.find("CVE-")?;
    let (year, number) = id[at + 4..].split_once('-')?;
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    (digits(year) && digits(number) && (at == 0 || id[..at].ends_with('-')))
        .then(|| id[at..].to_string())
}

/// What an advisory is about: its CVEs, and the other upstream IDs it names. Aliases without a CVE are
/// only other names for it.
fn problems(m: &VulnMatch) -> BTreeSet<String> {
    let mut found: BTreeSet<String> = match_cves(m).into_iter().collect();
    for id in &m.upstream {
        found.insert(cve_in(id).unwrap_or_else(|| id.to_ascii_uppercase()));
    }
    found
}

/// Merge the rows of one package that describe the same problem.
pub(crate) fn merge_same_problem(rows: Vec<VulnMatch>) -> Vec<VulnMatch> {
    if rows.len() < 2 {
        return rows;
    }
    let about: Vec<BTreeSet<String>> = rows.iter().map(problems).collect();
    let mut groups = Groups::new(rows.len());

    // Advisories about one and the same CVE.
    let malicious: Vec<bool> = rows.iter().map(VulnMatch::is_malicious).collect();
    let mut by_cve: HashMap<(bool, &str), usize> = HashMap::new();
    for (at, about) in about
        .iter()
        .enumerate()
        .filter(|(_, about)| about.len() == 1)
    {
        let first = about.first().map(String::as_str).unwrap_or_default();
        groups.join(at, *by_cve.entry((malicious[at], first)).or_insert(at));
    }

    // Those without a CVE join the advisory they name, or that names them, unless that leads to
    // several problems.
    let by_id: HashMap<String, usize> = rows
        .iter()
        .enumerate()
        .filter_map(|(at, m)| Some((m.osv_id.as_ref()?.to_ascii_uppercase(), at)))
        .collect();
    let named = |at: usize| {
        let aliases = rows[at].aliases.iter();
        aliases.filter_map(|id| by_id.get(&id.to_ascii_uppercase()).copied())
    };
    let links = (0..rows.len()).flat_map(|a| named(a).map(move |b| (a, b)));
    let mut to_named: HashMap<usize, HashSet<usize>> = HashMap::new();
    let links: Vec<(usize, usize)> = links
        .filter(|(a, b)| malicious[*a] == malicious[*b])
        .collect();
    for (a, b) in &links {
        if about[*a].is_empty() && about[*b].is_empty() {
            groups.join(*a, *b);
        }
    }
    for (a, b) in links.into_iter().flat_map(|(a, b)| [(a, b), (b, a)]) {
        if about[a].is_empty() && about[b].len() == 1 {
            let (without, with) = (groups.first(a), groups.first(b));
            to_named.entry(without).or_default().insert(with);
        }
    }
    for (without, with) in to_named {
        if let (1, Some(with)) = (with.len(), with.into_iter().next()) {
            groups.join(without, with);
        }
    }

    // Advisories about several problems that all have a row. Each has to be rated at least as high:
    // a VEX statement can close the others.
    let mut by_name: HashMap<String, usize> = HashMap::new();
    for (at, m) in rows
        .iter()
        .enumerate()
        .filter(|(at, _)| about[*at].len() <= 1 && !malicious[*at])
    {
        for id in m.osv_id.iter().chain(&m.aliases) {
            by_name.entry(id.to_ascii_uppercase()).or_insert(at);
        }
    }
    let mut severity: HashMap<usize, u8> = HashMap::new();
    for (at, m) in rows.iter().enumerate() {
        let highest = severity.entry(groups.first(at)).or_default();
        *highest = m.severity_rank().max(*highest);
    }
    let mut covering: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut covered: HashSet<usize> = HashSet::new();
    for (at, about) in about
        .iter()
        .enumerate()
        .filter(|(_, about)| about.len() > 1)
    {
        let owners: Option<BTreeSet<usize>> = about
            .iter()
            .map(|id| {
                let owner = by_cve
                    .get(&(false, id.as_str()))
                    .or_else(|| by_name.get(id))?;
                Some(groups.first(*owner))
            })
            .collect();
        let Some(owners) = owners else { continue };
        let lowest = owners.iter().filter_map(|owner| severity.get(owner)).min();
        if malicious[at] || lowest < Some(&rows[at].severity_rank()) {
            continue;
        }
        covered.insert(at);
        for owner in owners {
            covering.entry(owner).or_default().push(at);
        }
    }

    let mut members: HashMap<usize, Vec<usize>> = HashMap::new();
    for at in (0..rows.len()).filter(|at| !covered.contains(at)) {
        members.entry(groups.first(at)).or_default().push(at);
    }
    (0..rows.len())
        .filter_map(|at| {
            let same = members.get(&at)?;
            let covering = covering.get(&at).map_or(&[][..], Vec::as_slice);
            Some(combine(&rows, same, covering))
        })
        .collect()
}

/// Disjoint groups of rows, each known by its first row.
struct Groups(Vec<usize>);

impl Groups {
    fn new(rows: usize) -> Self {
        Self((0..rows).collect())
    }

    fn first(&mut self, mut at: usize) -> usize {
        while self.0[at] != at {
            self.0[at] = self.0[self.0[at]];
            at = self.0[at];
        }
        at
    }

    fn join(&mut self, a: usize, b: usize) {
        let (a, b) = (self.first(a), self.first(b));
        self.0[a.max(b)] = a.min(b);
    }
}

fn add_ids<'a>(
    known: &mut Vec<String>,
    ids: impl IntoIterator<Item = &'a String>,
    own: Option<&str>,
) {
    for id in ids {
        if Some(id.as_str()) != own && !known.contains(id) {
            known.push(id.clone());
        }
    }
}

/// One row for the advisories `same` about one problem, and for `covering`, those that also cover
/// others. The worst rated one gives it its ID and summary.
fn combine(rows: &[VulnMatch], same: &[usize], covering: &[usize]) -> VulnMatch {
    let worst = same.iter().copied().min_by_key(|at| {
        let m = &rows[*at];
        let score = m.max_cvss().map_or(0, |score| (score * 10.0) as u32);
        let rating = (m.severity_rank(), score);
        (Reverse(rating), *at)
    });
    let main = worst.unwrap_or(same[0]);
    let mut row = rows[main].clone();
    if same.len() + covering.len() < 2 {
        return row;
    }
    let mut fixes: BTreeSet<String> = row.fixed_versions.drain(..).collect();
    let own_id = row.osv_id.clone();
    let own_id = own_id.as_deref();
    for other in same.iter().filter(|at| **at != main).map(|at| &rows[*at]) {
        row.cvss_v3 = row
            .cvss_v3
            .into_iter()
            .chain(other.cvss_v3)
            .reduce(f64::max);
        row.cvss_v4 = row
            .cvss_v4
            .into_iter()
            .chain(other.cvss_v4)
            .reduce(f64::max);
        if row.cve_id.is_none() {
            row.cve_id.clone_from(&other.cve_id);
        }
        if other.in_kev && !row.in_kev {
            row.in_kev = true;
            row.kev_due_date = other.kev_due_date;
            row.kev_added_at = other.kev_added_at;
            row.kev_ransomware.clone_from(&other.kev_ransomware);
        }
        // The advisory of a distribution is about the problem, but no other name for it.
        let named = other.osv_id.iter().filter(|_| other.upstream.is_empty());
        add_ids(&mut row.aliases, other.aliases.iter().chain(named), own_id);
        add_ids(&mut row.upstream, &other.upstream, own_id);
    }
    // Each of them would have been looked up on its own, and the one without a score may be about the
    // higher one.
    row.score_missing = same
        .iter()
        .chain(covering)
        .any(|at| rows[*at].cvss_v3.is_none());
    for at in same.iter().filter(|at| **at != main).chain(covering) {
        let other = &rows[*at];
        fixes.extend(other.fixed_versions.iter().cloned());
        if row.summary.as_deref().is_none_or(str::is_empty) {
            row.summary.clone_from(&other.summary);
        }
        row.merged_advisories.push(MergedAdvisory {
            id: other.osv_id.clone().unwrap_or_default(),
            severity: other.severity.clone(),
            fixed_versions: other.fixed_versions.clone(),
            summary: other.summary.clone(),
            covers_others: covering.contains(at),
        });
    }
    prefer_releases(&mut fixes);
    row.fixed_versions = fixes.into_iter().collect();
    row
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::matcher::{findings, real_record};
    use serde_json::{Value, json};

    fn rows(purl: &str, ids: &[&str]) -> Vec<VulnMatch> {
        findings(purl, ids.iter().map(|id| real_record(id)).collect())
    }

    fn ids(rows: &[VulnMatch]) -> Vec<Vec<&str>> {
        rows.iter().map(|m| m.advisory_ids().collect()).collect()
    }

    #[test]
    fn advisories_about_the_same_problem_are_one_row() {
        let rows_of = |purl: &str, unrated: &str, rated: &str| {
            for order in [[unrated, rated], [rated, unrated]] {
                let rows = rows(purl, &order);
                assert_eq!(rows.len(), 1, "{purl}");
                assert_eq!(ids(&rows), [[rated, unrated]]);
                assert!(rows[0].severity.is_some() && rows[0].summary.is_some());
                assert_eq!(rows[0].fixed_versions.len(), 1);
            }
        };
        let crypto = "pkg:golang/golang.org/x/crypto@v0.0.0-20200622213623-75b288015ac9";
        rows_of(crypto, "GO-2021-0227", "GHSA-3vm4-22fp-5rfm");
        rows_of(
            "pkg:composer/drupal/core@8.5.0",
            "DRUPAL-CORE-2018-002",
            "GHSA-7fh9-933g-885p",
        );
        // Neither has a CVE.
        rows_of(
            "pkg:cargo/openssl@0.10.38",
            "RUSTSEC-2023-0022",
            "GHSA-3gxf-9r58-2ghg",
        );
        let apt = "pkg:deb/debian/apt@2.6.1?distro=debian-12";
        rows_of(apt, "DLA-4880-1", "DEBIAN-CVE-2026-109518");

        // Both are rated alike; the CVSS 4.0 score of one is kept.
        let urllib3 = rows(
            "pkg:pypi/urllib3@1.26.4",
            &["PYSEC-2023-212", "GHSA-g4mx-q9vg-27p4"],
        );
        assert_eq!(urllib3.len(), 1);
        assert!(urllib3[0].cvss_v3.is_some() && urllib3[0].cvss_v4.is_some());
        assert_eq!(urllib3[0].fixed_versions, ["1.26.18"]);
    }

    #[test]
    fn the_commit_of_a_fix_is_not_offered_next_to_its_release() {
        // Excerpts of the two records.
        let azidentity = "pkg:golang/github.com/Azure/azure-sdk-for-go/sdk/azidentity";
        let record = |id: &str, alias: &str, fix: &str| {
            json!({"id": id, "aliases": ["CVE-2024-35255", alias], "affected": [{
                "package": {"ecosystem": "Go", "purl": azidentity},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fix}]}]
            }]})
        };
        let commit = "1.6.0-beta.4.0.20240610221955-50774cd97099";
        let github = record("GHSA-m5vv-6r4h-3vj9", "GO-2024-2918", commit);
        let go = record("GO-2024-2918", "GHSA-m5vv-6r4h-3vj9", "1.6.0");
        let installed = format!("{azidentity}@v1.5.0");
        let rows = findings(&installed, vec![github.clone(), go]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].fixed_versions, ["1.6.0"]);
        // It is all that is known here.
        let rows = findings(&installed, vec![github]);
        assert_eq!(rows[0].fixed_versions, [commit]);
    }

    #[test]
    fn an_advisory_for_several_cves_joins_their_rows_only_when_none_is_lost() {
        let expat = "pkg:deb/ubuntu/libexpat1@2.4.7-1?distro=ubuntu-22.04&upstream=expat";
        let cves = [
            "UBUNTU-CVE-2024-45490",
            "UBUNTU-CVE-2024-45491",
            "UBUNTU-CVE-2024-45492",
        ];
        let all = rows(expat, &["USN-7000-2", cves[0], cves[1], cves[2]]);
        assert_eq!(ids(&all), cves.map(|cve| vec![cve, "USN-7000-2"]));
        for m in &all {
            assert!(m.merged_advisories[0].covers_others);
            assert_eq!(crate::providers::match_cves(m).len(), 1);
            // It is no other name for one of its CVEs.
            assert!(!m.aliases.contains(&"USN-7000-2".to_string()));
        }
        let missing = rows(expat, &["USN-7000-2", cves[0], cves[1]]);
        assert_eq!(ids(&missing), [["USN-7000-2"], [cves[0]], [cves[1]]]);
    }

    #[test]
    fn a_covering_advisory_with_a_higher_rating_keeps_its_row() {
        let own = |id: &str, upstream: &[&str], label: &str| json!({"id": id, "upstream": upstream, "database_specific": {"severity": label}});
        let rows = |label: &str| {
            let records = vec![
                own("DEBIAN-CVE-2024-1", &["CVE-2024-1"], "LOW"),
                own("DEBIAN-CVE-2024-2", &["CVE-2024-2"], "MEDIUM"),
                own("DSA-1", &["CVE-2024-1", "DEBIAN-CVE-2024-2"], label),
            ];
            findings("pkg:deb/debian/x@1?distro=debian-12", records)
        };
        assert_eq!(rows("LOW").len(), 2);
        assert_eq!(rows("MEDIUM").len(), 3);
        assert_eq!(rows("HIGH").len(), 3);
    }

    #[test]
    fn aliases_do_not_join_different_problems() {
        // Malware in single versions, and a vulnerability that others have too.
        let fsevents = rows(
            "pkg:npm/fsevents@1.2.9",
            &["MAL-2023-462", "GHSA-8r6j-v8pm-fqw3"],
        );
        assert_eq!(fsevents.len(), 2);

        // One without a CVE that names two others with different CVEs.
        let own = |id: &str, aliases: &[&str]| json!({"id": id, "aliases": aliases});
        let records = |bridge: Value| {
            vec![
                own("GHSA-a", &["CVE-2024-1"]),
                own("GHSA-b", &["CVE-2024-2"]),
                bridge,
            ]
        };
        let both = findings("pkg:npm/a@1", records(own("OSV-c", &["GHSA-a", "GHSA-b"])));
        assert_eq!(both.len(), 3);
        let one = findings("pkg:npm/a@1", records(own("OSV-c", &["GHSA-b"])));
        assert_eq!(ids(&one), [vec!["GHSA-a"], vec!["GHSA-b", "OSV-c"]]);
    }

    #[test]
    fn a_merged_row_keeps_the_exploitation_and_malware_keeps_its_row() {
        let records = vec![
            json!({"id": "GHSA-a", "aliases": ["GO-1"], "database_specific": {"severity": "LOW"}}),
            json!({"id": "GO-1", "aliases": ["CVE-2021-44228"]}),
            json!({"id": "MAL-1", "aliases": ["GHSA-a", "CVE-2021-44228"]}),
        ];
        let purl = "pkg:npm/a@1";
        let component =
            serde_json::from_value(json!({"name": "a", "purl": purl})).expect("component");
        let kev = serde_json::from_value(json!({
            "cve_id": "CVE-2021-44228", "due_date": "2021-12-24T00:00:00Z",
        }));
        let kev = HashMap::from([("CVE-2021-44228".to_string(), kev.expect("entry"))]);
        let answers = HashMap::from([(purl.to_string(), records)]);
        let rows = crate::matcher::merge_matches(&[component], &answers, &kev);
        assert_eq!(ids(&rows), [vec!["GHSA-a", "GO-1"], vec!["MAL-1"]]);
        assert!(rows[0].in_kev && rows[0].kev_due_date.is_some() && !rows[0].is_malicious());
        assert_eq!(rows[0].cve_id.as_deref(), Some("CVE-2021-44228"));
        assert_eq!(rows[1].severity.as_deref(), Some("CRITICAL"));
    }
}
