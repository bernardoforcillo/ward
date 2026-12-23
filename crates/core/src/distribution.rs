//! Vulnerabilities of language packages that a distribution package installed.
//!
//! Distributions fix a vulnerability without raising the upstream version, so the advisories for
//! `urllib3` 1.26.5 do not describe what `python3-urllib3-1.26.5-11.el9_9` contains. Such a finding
//! is left to the distribution package, but only on evidence for each CVE. Either the CVE is listed
//! under that package, with a severity that is not lower. Or an advisory for the package names a fix
//! that the installed build has, going by its version alone: a higher version is no proof, because the
//! package can come from another release than the image. Whatever is unclear keeps the finding.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde_json::Value;

use crate::fixes::{is_for_release, is_newer, states_fixes};
use crate::models::{
    Component, DISTRIBUTION_ANSWERED_PROP, DISTRIBUTION_PACKAGE_PROP, SbomDocument, VulnMatch,
};
use crate::providers::AdvisoryBatchResult;
use crate::rpm_advisory::{self, InstalledRpms, names_module_of};
use crate::sbom::native::coverage::list_files;
use crate::sbom::purl::{before_every_fix, os_source_package};

/// Whether the distribution itself built the package, going by the maintainer and the version. Other
/// builds carry the same name, for example `nodejs` of NodeSource, but not the same fixes. The
/// vendor of an RPM package is checked when it is looked up.
fn is_distribution_build(component: &Component, purl: &str) -> bool {
    let version = component.version.as_deref().unwrap_or_default();
    let supplier = component.supplier.as_ref();
    // An epoch is no part of the release.
    let release = version.rsplit_once('-').map_or(version, |(_, r)| r);
    if purl.starts_with("pkg:rpm/redhat/") {
        // Other products of Red Hat have releases such as `3.el9ost` and `1.rhaos4.14.el9`.
        let is_base = |part: &str| {
            part.strip_prefix("el").is_some_and(|rest| {
                !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit() || b == b'_')
            })
        };
        let mut parts = release.split(['.', '+']);
        return supplier.is_some() && parts.any(is_base) && !release.contains("rhaos");
    }
    if purl.starts_with("pkg:rpm/") {
        return supplier.is_some();
    }
    if purl.starts_with("pkg:apk/") {
        // An owner is only recorded when all packages come from Alpine Linux.
        return true;
    }
    let email = supplier
        .and_then(|s| s.email.as_deref())
        .unwrap_or_default();
    let host = email.rsplit_once('@').map_or("", |(_, host)| host);
    let is_maintained = if purl.starts_with("pkg:deb/debian/") {
        host == "debian.org" || host.ends_with(".debian.org")
    } else {
        purl.starts_with("pkg:deb/ubuntu/") && host == "lists.ubuntu.com"
    };
    // Backports and private archives have words such as `~bpo12+1`, `~ppa1` and `+jammy1`. Ubuntu also
    // takes packages from Debian experimental, such as `1.26.5-1~exp1ubuntu0.4`.
    let mut words = release.split(|c: char| !c.is_ascii_alphabetic());
    is_maintained
        && words.all(|word| {
            matches!(
                word,
                "" | "b" | "u" | "deb" | "nmu" | "ubuntu" | "build" | "exp" | "esm"
            )
        })
}

fn owners_of(component: &Component) -> Vec<&str> {
    let owners = component.properties.get(DISTRIBUTION_PACKAGE_PROP);
    owners.map_or_else(Vec::new, |list| list.split(' ').collect())
}

/// Uppercase IDs a finding is known by: its CVEs, or without any the other names of the advisory.
fn ids_of(found: &VulnMatch) -> BTreeSet<String> {
    let cves = found.cves.iter().map(|c| &c.cve_id).chain(&found.cve_id);
    let cves: BTreeSet<String> = cves.map(|id| id.to_ascii_uppercase()).collect();
    if !cves.is_empty() {
        return cves;
    }
    let others = found.osv_id.iter().chain(&found.aliases);
    others.map(|id| id.to_ascii_uppercase()).collect()
}

/// Whether a Debian or Ubuntu package with the version `installed` has the change that came with
/// `fix`. `line` is what updates for the release of the image have in their version: `deb12u`.
fn is_built_on(installed: &str, fix: &str, line: Option<&str>) -> bool {
    if installed == fix {
        return true;
    }
    // `2.0+really1.5` is version 1.5.
    let is_of_line = line.is_some_and(|line| installed.contains(line));
    if is_of_line && !installed.contains("really") && is_newer(installed, fix) {
        return true;
    }
    // From here on, both have to be revisions of the same upstream version.
    let Some(revision) = fix.rfind('-').or_else(|| fix.rfind(['+', '~'])) else {
        return false;
    };
    let extends = |rest: &str| {
        let marks = ["+", ".", "ubuntu", "build"];
        marks.iter().any(|mark| rest.starts_with(mark))
    };
    if installed.strip_prefix(fix).is_some_and(extends) {
        return true;
    }
    let split = |text: &str| -> Option<(String, u64)> {
        let stem = text.trim_end_matches(|c: char| c.is_ascii_digit());
        Some((stem.to_string(), text[stem.len()..].parse().ok()?))
    };
    let Some((stem, number)) = split(fix).filter(|(stem, _)| stem.len() > revision) else {
        return false;
    };
    // `1.0-2+deb12u1` and `1.0-2ubuntu3` are built on `1.0-2`, a later revision than `1.0-1`. Two
    // versions that differ in more than the last number can come from different releases.
    let cuts = ["+", "ubuntu", "build"].map(|mark| installed.rfind(mark));
    let cuts = cuts.into_iter().flatten().filter(|at| *at > revision);
    cuts.chain([installed.len()]).any(|end| {
        split(&installed[..end]).is_some_and(|(own, later)| own == stem && later >= number)
    })
}

/// Whether the build `owner` has the fixes that `advisory` states for it. `None` when the advisory has
/// nothing about this package in the release of the image.
fn has_fix(owner: &str, advisory: &Value) -> Option<bool> {
    if owner.starts_with("pkg:rpm/") {
        return rpm_advisory::has_fix(owner, advisory);
    }
    let source = os_source_package(owner)?;
    let line = source.ecosystem.strip_prefix("Debian:");
    let line = line.map(|major| format!("deb{major}u"));
    states_fixes(
        advisory,
        |entry| {
            entry["package"]["name"] == source.name.as_str()
                && is_for_release(entry, &source.ecosystem, &source.version)
        },
        |fix| is_built_on(&source.version, fix, line.as_deref()),
    )
}

/// How the distribution package lists a CVE itself.
#[derive(Default)]
struct Listed {
    rank: u8,
    /// Whether the severity may be higher.
    is_open_end: bool,
}

fn may_be_higher(found: &VulnMatch) -> bool {
    found.is_unscored() || found.score_incomplete
}

/// The findings that distribution packages answer. Those that the installed build has a fix for are
/// taken out first, so that no other service is asked about them. For the others the severity
/// decides, so they wait until all sources of severities were asked.
#[derive(Default)]
pub(crate) struct Handover {
    /// PURLs of the distribution packages by that of the language package they installed.
    owners: HashMap<String, Vec<String>>,
    /// Distribution packages that OSV answered for.
    trusted: HashSet<String>,
    /// For each distribution package and uppercase ID, whether the installed build has all fixes.
    fixed: HashMap<String, HashMap<String, bool>>,
    /// Number of findings taken out and their IDs, by the PURL of the language package.
    answered: BTreeMap<String, (usize, BTreeSet<String>)>,
}

impl Handover {
    /// Look up what the owners of the packages with findings fixed, and take those findings out of
    /// `matches`. Returns warnings about the lookup too.
    ///
    /// `is_looked_up` tells whether OSV answered for a component. `query` asks OSV for more packages.
    pub(crate) fn of_fixed<E>(
        document: &SbomDocument,
        matches: &mut Vec<VulnMatch>,
        is_looked_up: impl Fn(&Component) -> bool,
        query: impl FnOnce(&[String]) -> Result<AdvisoryBatchResult, E>,
    ) -> Result<(Self, Vec<String>), E> {
        let mut handover = Self::default();
        // An SBOM file could claim any owner.
        if !document.scanned_by_ward {
            return Ok((handover, Vec::new()));
        }
        let vulnerable = matches.iter().filter(|m| !m.is_malicious());
        let with_findings: HashSet<&str> = vulnerable.map(|m| m.purl.as_str()).collect();
        for component in &document.components {
            let purl = component.purl.as_deref();
            let owners = owners_of(component);
            if let Some(purl) = purl.filter(|p| with_findings.contains(p) && !owners.is_empty()) {
                let owners = owners.into_iter().map(str::to_string).collect();
                handover.owners.insert(purl.to_string(), owners);
            }
        }
        let wanted: HashSet<&String> = handover.owners.values().flatten().collect();
        for component in &document.components {
            if let Some(purl) = component.purl.as_ref().filter(|p| wanted.contains(p))
                && is_distribution_build(component, purl)
                && is_looked_up(component)
            {
                handover.trusted.insert(purl.clone());
            }
        }
        // Every advisory about a package applies to a version before all of them.
        let first_of = |owner: &String| Some((owner.clone(), before_every_fix(owner)?));
        let asked: Vec<(String, String)> = handover.trusted.iter().filter_map(first_of).collect();
        let purls: BTreeSet<String> = asked.iter().map(|(_, first)| first.clone()).collect();
        if purls.is_empty() {
            return Ok((handover, Vec::new()));
        }
        let answer = query(&purls.into_iter().collect::<Vec<_>>())?;
        let unverified: HashSet<&String> = answer.unverified_purls.iter().collect();
        let rpms = InstalledRpms::default();
        for (owner, first) in asked {
            if unverified.contains(&first) {
                continue;
            }
            // The answer for the installed version can be older than this one, so it is no evidence
            // that a CVE it does not name is fixed. The versions in the records are.
            let mut fixed: HashMap<String, bool> = HashMap::new();
            for advisory in answer.advisories.get(&first).into_iter().flatten() {
                if rpms.rules_out(&first, advisory) || !names_module_of(&first, advisory) {
                    continue;
                }
                let Some(has_fix) = has_fix(&owner, advisory) else {
                    continue;
                };
                let lists = ["aliases", "upstream"].map(|key| advisory[key].as_array());
                let ids = lists.into_iter().flatten().flatten();
                for id in ids.chain([&advisory["id"]]).filter_map(|id| id.as_str()) {
                    *fixed.entry(id.to_ascii_uppercase()).or_insert(true) &= has_fix;
                }
            }
            handover.fixed.insert(owner, fixed);
        }
        handover.take_out(matches, |_, _| false);
        Ok((handover, answer.warnings))
    }

    /// Take the findings out of `matches` that the distribution packages list themselves, and record
    /// all that were taken out on their components. Returns a warning that says how many there are.
    pub(crate) fn finish(
        mut self,
        document: &mut SbomDocument,
        matches: &mut Vec<VulnMatch>,
    ) -> Vec<String> {
        self.take_out(matches, |found, own| {
            own.rank >= found.severity_rank()
                && (own.rank == 4 || own.is_open_end || !may_be_higher(found))
        });
        let total: usize = self.answered.values().map(|(count, _)| count).sum();
        if total == 0 {
            return Vec::new();
        }
        let mut names = Vec::new();
        for component in &mut document.components {
            let purl = component.purl.as_ref();
            let Some((count, ids)) = purl.and_then(|p| self.answered.remove(p)) else {
                continue;
            };
            let version = component.version.as_deref().unwrap_or_default();
            names.push(format!("{}@{version} ({count})", component.name));
            let ids: Vec<String> = ids.into_iter().collect();
            let property = DISTRIBUTION_ANSWERED_PROP.to_string();
            component.properties.insert(property, ids.join(", "));
        }
        vec![format!(
            "{total} finding(s) for {} package(s) that a distribution package installed are not \
             listed: by its own advisories, the distribution package has the fix, or the same \
             vulnerabilities are listed under it. The component property \
             {DISTRIBUTION_ANSWERED_PROP} names them. {}.",
            names.len(),
            list_files(&names)
        )]
    }

    /// Take out the findings of which every owner answers every ID: the ID is fixed, or it is listed
    /// under the owner and `is_enough` says that this makes up for the finding.
    fn take_out(
        &mut self,
        matches: &mut Vec<VulnMatch>,
        is_enough: impl Fn(&VulnMatch, &Listed) -> bool,
    ) {
        if self.trusted.is_empty() {
            return;
        }
        let mut listed: HashMap<(&str, String), Listed> = HashMap::new();
        for found in matches.iter().filter(|m| self.trusted.contains(&m.purl)) {
            for id in ids_of(found) {
                let own = listed.entry((&found.purl, id)).or_default();
                own.rank = found.severity_rank().max(own.rank);
                own.is_open_end |= may_be_higher(found);
            }
        }
        let answers = |owner: &String, id: &String, found: &VulnMatch| {
            let is_fixed = || self.fixed.get(owner).and_then(|ids| ids.get(id)) == Some(&true);
            self.trusted.contains(owner)
                && listed
                    .get(&(owner, id.clone()))
                    .map_or_else(is_fixed, |own| is_enough(found, own))
        };
        let is_answered = |found: &VulnMatch| {
            let owners = self.owners.get(&found.purl);
            !found.is_malicious()
                && owners.is_some_and(|owners| {
                    let ids = ids_of(found);
                    let mut pairs = owners
                        .iter()
                        .flat_map(|o| ids.iter().map(move |id| (o, id)));
                    !ids.is_empty() && pairs.all(|(owner, id)| answers(owner, id, found))
                })
        };
        let verdicts: Vec<bool> = matches.iter().map(is_answered).collect();
        let mut kept = Vec::with_capacity(matches.len());
        for (found, is_answered) in std::mem::take(matches).into_iter().zip(verdicts) {
            if is_answered {
                let (count, ids) = self.answered.entry(found.purl.clone()).or_default();
                *count += 1;
                ids.extend(ids_of(&found));
            } else {
                kept.push(found);
            }
        }
        *matches = kept;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Result;
    use crate::models::{FailOn, KevEntry, ScanResult};
    use crate::pipeline::ScanPipeline;
    use crate::providers::{AdvisoryProvider, SbomProvider, ThreatIntelProvider};
    use serde_json::json;

    const URLLIB3: &str = "pkg:pypi/urllib3@1.26.5";
    const RPM: &str = "pkg:rpm/redhat/python3-urllib3@1.26.5-11.el9_9?arch=noarch&distro=rhel-9.9&upstream=python-urllib3";
    const RPM_FIRST: &str =
        "pkg:rpm/redhat/python3-urllib3@0-0?arch=noarch&distro=rhel-9.9&upstream=python-urllib3";

    /// An SBOM of Ward's own and what OSV answers for each PURL.
    struct Image {
        document: SbomDocument,
        osv: HashMap<String, Vec<Value>>,
        unverified: Vec<String>,
    }

    impl SbomProvider for Image {
        fn load_sbom(&self, _: &str) -> Result<SbomDocument> {
            Ok(self.document.clone())
        }
    }
    impl AdvisoryProvider for Image {
        fn query_purls(&self, purls: &[String]) -> Result<AdvisoryBatchResult> {
            let answer = |purl: &String| {
                let found = self.osv.get(purl).into_iter().flatten();
                (purl.clone(), found.cloned().map(Into::into).collect())
            };
            let unverified = purls.iter().filter(|p| self.unverified.contains(p));
            Ok(AdvisoryBatchResult {
                advisories: purls.iter().map(answer).collect(),
                unverified_purls: unverified.cloned().collect(),
                warnings: Vec::new(),
            })
        }
    }
    impl ThreatIntelProvider for Image {
        fn load_kev_index(&self) -> Result<HashMap<String, KevEntry>> {
            Ok(HashMap::new())
        }
    }

    impl Image {
        fn new(owner: &str, version: &str, supplier: Value) -> Self {
            let components = json!([
                {"name": "python3-urllib3", "version": version, "purl": owner, "supplier": supplier},
                {"name": "urllib3", "version": "1.26.5", "purl": URLLIB3,
                 "properties": {DISTRIBUTION_PACKAGE_PROP: owner}},
            ]);
            Self {
                document: SbomDocument {
                    components: serde_json::from_value(components).expect("components"),
                    scanned_by_ward: true,
                    ..SbomDocument::default()
                },
                osv: HashMap::new(),
                unverified: Vec::new(),
            }
        }

        /// `redhat/ubi9` of December 2026: records of OSV, without their texts and references.
        fn ubi9() -> Self {
            let mut image = Self::new(RPM, "1.26.5-11.el9_9", json!({"name": "Red Hat, Inc."}));
            let high = json!([{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:H"}]);
            let upstream = vec![
                json!({"id": "GHSA-vxq7-64xx-v4gw", "aliases": ["CVE-2026-97689", "PYSEC-2026-4177"], "severity": high}),
                json!({"id": "PYSEC-2026-4177", "aliases": ["CVE-2026-97689", "GHSA-vxq7-64xx-v4gw"], "severity": high}),
                json!({"id": "PYSEC-2026-141", "aliases": ["CVE-2026-44431", "GHSA-qccp-gfcp-xxvc"]}),
                // Red Hat has no advisory for this one.
                json!({"id": "GHSA-pq67-6m6q-mj2v", "aliases": ["CVE-2025-50181", "PYSEC-2026-1999"]}),
            ];
            let fixes = vec![
                red_hat(
                    "RHSA-2026:113927",
                    "python-urllib3",
                    &["CVE-2026-97687", "CVE-2026-97689"],
                    "0:1.26.5-11.el9_9",
                ),
                red_hat(
                    "RHSA-2026:28158",
                    "python-urllib3",
                    &["CVE-2026-44431", "CVE-2026-44432"],
                    "0:1.26.5-8.el9_8",
                ),
            ];
            image.osv.insert(URLLIB3.to_string(), upstream);
            image.osv.insert(RPM_FIRST.to_string(), fixes);
            image
        }

        fn scan(&self) -> ScanResult {
            let pipeline = ScanPipeline::new(self, self, self);
            pipeline.execute("image").expect("scan")
        }

        /// IDs of the findings that are listed.
        fn findings(&self) -> Vec<String> {
            let found = self.scan().matches.into_iter();
            found.filter_map(|m| m.osv_id).collect()
        }
    }

    fn red_hat(id: &str, title: &str, cves: &[&str], fixed: &str) -> Value {
        let affected = ["python-urllib3", "python3-urllib3"].map(|name| {
            json!({
                "package": {"ecosystem": "Red Hat:enterprise_linux:9::baseos", "name": name},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}],
            })
        });
        json!({
            "id": id, "upstream": cves, "affected": affected,
            "summary": format!("Red Hat Security Advisory: {title} security update"),
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
        })
    }

    const HIGH: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H";

    #[test]
    fn findings_that_the_distribution_fixed_are_left_to_its_package() {
        // The advisories of GHSA and PYSEC about one CVE are one finding.
        let result = Image::ubi9().scan();
        let left: Vec<_> = result.matches.iter().map(|m| m.osv_id.as_deref()).collect();
        assert_eq!(left, [Some("GHSA-pq67-6m6q-mj2v")]);
        assert!(!result.fails(FailOn::High));
        let component = &result.sbom.components[1];
        assert_eq!(
            component.properties[DISTRIBUTION_ANSWERED_PROP],
            "CVE-2026-44431, CVE-2026-97689"
        );
        let said = result.warnings.last().expect("warning");
        assert!(
            said.starts_with("2 finding(s) for 1 package(s) that a"),
            "{said}"
        );
        assert!(said.ends_with("urllib3@1.26.5 (2)."), "{said}");
    }

    #[test]
    fn findings_stay_when_it_is_not_certain_that_the_distribution_answers() {
        type Change = fn(&mut Image);
        let changes: [(&str, Change); 8] = [
            ("an SBOM file", |i| i.document.scanned_by_ward = false),
            ("no owner", |i| i.document.components[1].properties.clear()),
            ("an owner that is not installed", |i| {
                i.document.components.remove(0);
            }),
            ("another vendor", |i| {
                i.document.components[0]
                    .supplier
                    .as_mut()
                    .expect("vendor")
                    .name = "EPEL".into();
            }),
            ("no vendor", |i| i.document.components[0].supplier = None),
            ("another product", |i| {
                i.document.components[0].version = Some("1.26.5-11.el9ost".into());
            }),
            ("no answer for the owner", |i| {
                i.unverified = vec![RPM.into()]
            }),
            ("no list of advisories", |i| {
                i.unverified = vec![RPM_FIRST.into()]
            }),
        ];
        for (what, change) in changes {
            let mut image = Image::ubi9();
            change(&mut image);
            assert_eq!(image.findings().len(), 3, "{what}");
        }
    }

    #[test]
    fn malicious_packages_are_always_listed() {
        let mut image = Image::ubi9();
        // The distribution names even the same ID.
        let malicious = json!({"id": "MAL-2026-1", "aliases": ["CVE-2026-44431"]});
        image.osv.get_mut(URLLIB3).expect("pypi").push(malicious);
        assert!(image.findings().contains(&"MAL-2026-1".to_string()));
        assert!(image.scan().fails(FailOn::Kev));
    }

    #[test]
    fn a_finding_is_not_replaced_by_a_milder_one() {
        // Debian lists the CVE under its package too, without a score.
        let owner = "pkg:deb/debian/python3-urllib3@1.26.12-1%2Bdeb12u1?arch=all&distro=debian-12&upstream=python-urllib3";
        let first =
            "pkg:deb/debian/python3-urllib3@0?arch=all&distro=debian-12&upstream=python-urllib3";
        let team = json!({"name": "Debian Python Team", "email": "team+python@tracker.debian.org"});
        let image = |severity: Value| {
            let mut image = Image::new(owner, "1.26.12-1+deb12u1", team.clone());
            let score = json!([{"type": "CVSS_V3", "score": HIGH}]);
            let upstream = json!({"id": "GHSA-38jv-5279-wg99", "aliases": ["CVE-2026-21441"], "severity": score});
            let debian = json!({"id": "DEBIAN-CVE-2026-21441", "upstream": ["CVE-2026-21441"], "severity": severity});
            image.osv.insert(URLLIB3.to_string(), vec![upstream]);
            for purl in [owner, first] {
                image.osv.insert(purl.to_string(), vec![debian.clone()]);
            }
            image
        };
        let both = ["DEBIAN-CVE-2026-21441", "GHSA-38jv-5279-wg99"];
        assert_eq!(image(json!([])).findings(), both);
        let score =
            json!([{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}]);
        assert_eq!(image(score.clone()).findings(), both[..1]);

        // Builds of others with the name of the package: a backport and a private repository.
        let mut other = image(score.clone());
        other.document.components[0].version = Some("2.0.7-1~bpo12+1".into());
        assert_eq!(other.findings(), both);
        let mut other = image(score);
        let supplier = other.document.components[0].supplier.as_mut();
        supplier.expect("supplier").email = Some("packages@debian.org.example".into());
        assert_eq!(other.findings(), both);
    }

    #[test]
    fn only_a_build_on_the_fix_shows_that_it_is_fixed() {
        for (installed, fix, expected) in [
            // `python3-urllib3` of Debian 12, and later updates of it.
            ("1.26.12-1+deb12u3", "1.26.12-1+deb12u3", true),
            ("1.26.12-1+deb12u10", "1.26.12-1+deb12u3", true),
            ("1.26.12-1+deb12u1", "1.26.12-1+deb12u3", false),
            ("1.26.12-1+deb12u1", "1.26.12-1", true),
            ("1.26.12-3+b1", "1.26.12-2", true),
            ("1.26.12-1.1", "1.26.12-1", true),
            ("3.0.17-1~deb12u2", "3.0.15-1~deb12u1", true),
            ("2:3.0.17-1~deb12u2", "1:3.1-1~deb12u1", false),
            ("2.6.1+deb12u2", "2.6.1+deb12u1", true),
            // From other releases, also with the same upstream version.
            ("2.3.0-3", "1.26.12-1+deb12u3", false),
            ("1.26.12-2", "1.26.12-1+deb12u3", false),
            ("1.26.12-1+deb13u4", "1.26.12-1+deb12u3", false),
            ("2.6.2", "2.6.1", false),
            ("2.0+really1.5-1+deb12u1", "1.9-1", false),
            // Ubuntu.
            ("1.26.5-1~exp1ubuntu0.3", "1.26.5-1~exp1ubuntu0.2", true),
            ("1.26.5-1~exp1ubuntu1", "1.26.5-1~exp1ubuntu0.2", false),
            ("2.0.7-1ubuntu0.24.04.1", "2.0.7-1ubuntu0.22.04.1", false),
            ("2.0.7-1ubuntu1.2", "2.0.7-1ubuntu1", true),
            ("2.0.7-2ubuntu1", "2.0.7-1", true),
            ("1.0-1", "1.0-1ubuntu0.1", false),
            ("1.0-1", "1.0-99999999999999999999999", false),
            ("", "", true),
            ("-", "é", false),
        ] {
            let found = is_built_on(installed, fix, Some("deb12u"));
            assert_eq!(found, expected, "{installed} {fix}");
        }
        assert!(!is_built_on("3.0.17-1~deb12u2", "3.0.15-1", None));
    }

    /// A finding with a high severity for urllib3, whose owner is `version` of a package that has this
    /// one advisory.
    fn owned(owner: &str, first: &str, version: &str, advisory: Value) -> Image {
        let team = json!({"name": "Debian Python Team", "email": "team+python@tracker.debian.org"});
        let mut image = Image::new(owner, version, team);
        let upstream = json!({"id": "GHSA-38jv-5279-wg99", "aliases": ["CVE-2026-21441"],
            "severity": [{"type": "CVSS_V3", "score": HIGH}]});
        image.osv.insert(URLLIB3.to_string(), vec![upstream]);
        image.osv.insert(first.to_string(), vec![advisory]);
        image
    }

    fn fixed_in(id: &str, ecosystem: &str, name: &str, fix: &str) -> Value {
        json!({"id": id, "upstream": ["CVE-2026-21441"], "affected": [{
            "package": {"ecosystem": ecosystem, "name": name},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fix}]}],
        }]})
    }

    #[test]
    fn a_debian_package_of_another_release_is_not_taken_for_fixed() {
        let open = |version: &str, ecosystem: &str| {
            let purl = |version: &str| {
                format!(
                    "pkg:deb/debian/python3-urllib3@{version}?arch=all&distro=debian-12&upstream=python-urllib3"
                )
            };
            let owner = purl(&version.replace('+', "%2B"));
            let fix = fixed_in(
                "DEBIAN-CVE-2026-21441",
                ecosystem,
                "python-urllib3",
                "1.26.12-1+deb12u3",
            );
            owned(&owner, &purl("0"), version, fix).findings().len()
        };
        assert_eq!(open("1.26.12-1+deb12u3", "Debian:12"), 0);
        assert_eq!(open("2.3.0-3", "Debian:12"), 1);
        // The record says nothing about the release of the image.
        assert_eq!(open("1.26.12-1+deb12u3", "Debian:13"), 1);
    }

    #[test]
    fn ubuntu_fixes_count_for_the_package_of_the_same_release() {
        let purl = |version: &str| {
            format!(
                "pkg:deb/ubuntu/python3-urllib3@{version}?arch=all&distro=ubuntu-22.04&upstream=python-urllib3"
            )
        };
        let version = "1.26.5-1~exp1ubuntu0.4";
        let open = |fix: &str, ecosystem: &str| {
            let id = "UBUNTU-CVE-2026-21441";
            let fix = fixed_in(id, ecosystem, "python-urllib3", fix);
            let mut image = owned(&purl(version), &purl("0"), version, fix);
            let supplier = image.document.components[0].supplier.as_mut();
            supplier.expect("supplier").email =
                Some("ubuntu-devel-discuss@lists.ubuntu.com".into());
            image.findings().len()
        };
        let lts = "Ubuntu:22.04:LTS";
        assert_eq!(open("1.26.5-1~exp1ubuntu0.2", lts), 0);
        assert_eq!(open("1.26.5-1~exp1ubuntu0.6", lts), 1);
        assert_eq!(open("1.26.5-1~exp1ubuntu0.2", "Ubuntu:Pro:22.04:LTS"), 1);
    }

    #[test]
    fn an_alpine_package_leaves_a_finding_only_to_one_of_its_own() {
        let owner = "pkg:apk/alpine/py3-urllib3@2.0.7-r0?arch=noarch&distro=alpine-3.20.3";
        let first = "pkg:apk/alpine/py3-urllib3@0-r0?arch=noarch&distro=alpine-3.20.3";
        let id = "ALPINE-CVE-2026-21441";
        let mut fix = fixed_in(id, "Alpine:v3.20", "py3-urllib3", "1.26.18-r2");
        let mut image = owned(owner, first, "2.0.7-r0", fix.clone());
        assert_eq!(image.findings(), ["GHSA-38jv-5279-wg99"]);
        // The same version can be a build of the edge branch, without the fix.
        let same = fixed_in(id, "Alpine:v3.20", "py3-urllib3", "2.0.7-r0");
        image.osv.insert(first.to_string(), vec![same]);
        assert_eq!(image.findings(), ["GHSA-38jv-5279-wg99"]);
        fix["severity"] = json!([{"type": "CVSS_V3", "score": HIGH}]);
        image.osv.insert(owner.to_string(), vec![fix]);
        assert_eq!(image.findings(), [id]);
    }

    #[test]
    fn a_fix_published_after_the_answer_for_the_installed_build_is_no_evidence() {
        // The list of advisories names a fix that the older answer for the build does not have.
        let mut image = Image::ubi9();
        let cves = ["CVE-2025-50181"];
        let new = red_hat("RHSA-2026:2", "python-urllib3", &cves, "0:1.26.5-12.el9_9");
        image.osv.get_mut(RPM_FIRST).expect("rpm").push(new);
        assert_eq!(image.findings(), ["GHSA-pq67-6m6q-mj2v"]);
        // One of two advisories about a CVE is not enough either.
        let cves = ["CVE-2026-44431"];
        let new = red_hat("RHSA-2026:3", "python-urllib3", &cves, "0:1.26.5-12.el9_9");
        image.osv.get_mut(RPM_FIRST).expect("rpm").push(new);
        assert_eq!(image.findings().len(), 2);
    }

    #[test]
    fn a_severity_that_enrichment_finds_is_not_lost() {
        use crate::models::EnrichProvider;
        use crate::nvd::CvssScores;
        // `skopeo` on RHEL 9.7: the Go record has no severity, and the fix is not installed.
        let owner = "pkg:rpm/redhat/skopeo@1.20.0-2.el9_7?arch=x86_64&distro=rhel-9.7&epoch=2";
        let go = "pkg:golang/stdlib@1.25.6";
        let mut image = Image::new(owner, "1.20.0-2.el9_7", json!({"name": "Red Hat, Inc."}));
        image.document.components[1].purl = Some(go.to_string());
        let upstream = json!({"id": "GO-2026-4337", "aliases": ["CVE-2025-68121"]});
        let cves = ["CVE-2025-68121", "CVE-2025-61726"];
        let open = red_hat("RHSA-2026:3340", "skopeo", &cves, "2:1.20.0-3.el9_7");
        image.osv.insert(go.to_string(), vec![upstream]);
        image.osv.insert(owner.to_string(), vec![open]);

        let both = ["GO-2026-4337", "RHSA-2026:3340"];
        let sorted = |mut ids: Vec<String>| {
            ids.sort();
            ids
        };
        // Its severity is not known, so that it may be higher.
        assert_eq!(sorted(image.findings()), both);

        let dir = tempfile::tempdir().expect("tempdir");
        let cache = crate::cache::Cache::open(dir.path().join("cache.db")).expect("cache");
        let now = jiff::Timestamp::now();
        for (cve, v3) in [(cves[0], 9.1), (cves[1], 7.5)] {
            let scores = CvssScores {
                v3: Some(v3),
                ..CvssScores::default()
            };
            cache.save_nvd_at(cve, &scores, now).expect("nvd");
            let record = crate::euvd::EuvdRecord {
                euvd_id: format!("EUVD-{cve}"),
                exploited: false,
                exploited_since: None,
                epss: None,
                scores,
            };
            cache.save_euvd(cve, Some(&record)).expect("euvd");
        }
        use EnrichProvider::{Euvd, Nvd};
        for enrich in [&[Euvd][..], &[Nvd], &[Nvd, Euvd]] {
            let options = crate::ScanOptions {
                target: String::new(),
                enrich: enrich.to_vec(),
                sbom_author: None,
                sbom_supplier: None,
                hash_download: false,
                license_lookup: false,
                sbom_only: false,
                scope: crate::scope::Scope::default(),
                notice: None,
            };
            let enrichers = options.enrichers(&cache);
            let mut pipeline = ScanPipeline::new(&image, &image, &image);
            for enricher in &enrichers {
                pipeline = pipeline.with_enricher(enricher.as_ref());
            }
            let result = pipeline.execute("image").expect("scan");
            assert!(result.fails(FailOn::Critical), "{enrich:?}");
        }
    }

    #[test]
    fn an_advisory_for_another_module_stream_is_no_evidence() {
        let mut image = Image::ubi9();
        let cves = ["CVE-2025-50181"];
        let other = red_hat("RHSA-2026:1", "python39:3.9", &cves, "0:1.0-1.el9");
        image.osv.get_mut(RPM_FIRST).expect("rpm").push(other);
        assert_eq!(image.findings(), ["GHSA-pq67-6m6q-mj2v"]);

        let purl =
            |module: &str| format!("pkg:rpm/redhat/npm@8-1.el8?distro=rhel-8.10&rpmmod={module}");
        let advisory = json!({"summary": "Red Hat Security Advisory: nodejs:18 security update"});
        assert!(names_module_of(&purl("nodejs:18:8100:rhel8"), &advisory));
        assert!(!names_module_of(&purl("nodejs:20:8100:rhel8"), &advisory));
    }
}
