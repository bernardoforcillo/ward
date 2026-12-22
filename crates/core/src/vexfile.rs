//! Apply externally authored VEX statements (OpenVEX or CycloneDX VEX) to scan results.
//!
//! Only `not_affected` (and CycloneDX `false_positive`) statements suppress a finding, and only
//! when the statement's product identifier equals the finding's PURL. Every suppression is
//! recorded as a scan warning so the decision stays auditable.
//!
//! Statements replace earlier ones on the same vulnerability and PURL, in all files together. When
//! their timestamps give no order, one that leaves the vulnerability open wins.
//!
//! A distribution advisory can cover several CVEs. A statement on one of them says nothing about
//! the others, so such a finding stays until all its CVEs, or the advisory itself, are covered.

use std::collections::HashSet;

use jiff::Timestamp;
use serde_json::Value;

use crate::error::{Result, WardError};
use crate::kev::extract_cves;
use crate::models::{ScanResult, VulnMatch};
use crate::providers::{match_cves, set_euvd_id};
use crate::workspace::WorkspaceScanResult;

/// What a statement says about a vulnerability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    NotAffected,
    Fixed,
    /// Affected, under investigation, or a status Ward does not know.
    Open,
}

/// One parsed statement.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Assertion {
    /// Lower-cased vulnerability identifiers (name plus aliases).
    ids: Vec<String>,
    /// PURLs the assertion covers, normalized (qualifiers/subpath stripped).
    purls: Vec<String>,
    status: Status,
    /// When the statement was made, if it says so in a readable way.
    time: Option<Timestamp>,
    reason: String,
}

/// Parsed VEX input ready to be applied.
#[derive(Debug, Clone, Default)]
pub struct VexInput {
    assertions: Vec<Assertion>,
}

/// What the statements say about one vulnerability.
enum Outcome<'a> {
    /// Nothing that suppresses it.
    Open,
    /// A `not_affected` statement is contradicted by one that may be as recent.
    Contradicted,
    /// Not affected, for this reason.
    NotAffected(&'a str),
}

/// Judge one vulnerability by the newest of the `statements` about it.
fn judge<'a>(statements: &[&'a Assertion]) -> Outcome<'a> {
    let with = |status| statements.iter().filter(move |a| a.status == status);
    // Of equally recent statements the reason decides, so that the order of the files does not.
    let Some(newest) =
        with(Status::NotAffected).max_by_key(|a| (a.time, std::cmp::Reverse(a.reason.as_str())))
    else {
        return Outcome::Open;
    };
    let later = |a: &&&Assertion| matches!((a.time, newest.time), (Some(a), Some(n)) if a > n);
    let earlier = |a: &&&Assertion| matches!((a.time, newest.time), (Some(a), Some(n)) if a < n);
    if with(Status::Open)
        .chain(with(Status::Fixed))
        .any(|a| later(&a))
    {
        Outcome::Open
    } else if with(Status::Open).all(|a| earlier(&a)) {
        Outcome::NotAffected(&newest.reason)
    } else {
        Outcome::Contradicted
    }
}

/// What the statements say about one finding.
#[derive(Default)]
struct Verdict {
    /// Reasons of the statements that rule out a vulnerability.
    reasons: Vec<String>,
    /// The vulnerabilities that stay open.
    open: Vec<String>,
    /// Those that stay open because statements contradict each other.
    contradicted: Vec<String>,
}

/// The time `key` holds. A value that cannot be read must not fall back to another time.
fn time_of(value: &Value, key: &str) -> Option<Option<Timestamp>> {
    let raw = value.get(key).filter(|raw| !raw.is_null())?;
    Some(raw.as_str().and_then(|text| text.trim().parse().ok()))
}

/// Limit a finding to the `open` CVEs of its advisory: only they decide whether it is exploited.
///
/// Severity and scores stay those of the whole advisory, which never understates them.
fn keep_open_cves(m: &mut VulnMatch, open: &[String]) {
    // Without the status of every open CVE the exploitation flags of the whole advisory stay.
    if !open
        .iter()
        .all(|cve| m.cves.iter().any(|c| c.cve_id == *cve))
    {
        return;
    }
    // So does a flag of an enricher that does not say which CVE it is about.
    let euvd_explained = m.cves.iter().any(|c| c.in_euvd_kev);
    m.cves.retain(|c| open.contains(&c.cve_id));
    if euvd_explained {
        m.in_euvd_kev = m.cves.iter().any(|c| c.in_euvd_kev);
    }
    let before = m.cve_id.clone();
    m.report_most_urgent_cve();
    if m.cve_id != before {
        if let Some(old) = m.euvd_id.take() {
            m.aliases.retain(|id| *id != old);
        }
        let euvd_id = m
            .cves
            .iter()
            .find(|c| Some(&c.cve_id) == m.cve_id.as_ref())
            .and_then(|c| c.euvd_id.clone());
        if let Some(id) = euvd_id {
            set_euvd_id(m, &id);
        }
    }
}

fn finding_id(m: &VulnMatch) -> &str {
    m.cve_id.as_deref().or(m.osv_id.as_deref()).unwrap_or("?")
}

fn norm_purl(purl: &str) -> String {
    let end = purl.find(['?', '#']).unwrap_or(purl.len());
    purl[..end].to_ascii_lowercase()
}

/// A normalized PURL without its version, which names every version of the package.
fn without_version(purl: &str) -> &str {
    let name = purl.rfind('/').map_or(0, |slash| slash + 1);
    match purl[name..].rfind('@') {
        Some(at) => &purl[..name + at],
        None => purl,
    }
}

impl VexInput {
    /// Parse an OpenVEX or CycloneDX VEX JSON document.
    pub fn parse(text: &str) -> Result<Self> {
        let doc: Value = serde_json::from_str(text)
            .map_err(|e| WardError::Config(format!("VEX file is not valid JSON: {e}")))?;
        if doc.get("@context").is_some() && doc.get("statements").is_some() {
            return Ok(Self::from_openvex(&doc));
        }
        if doc.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX") {
            return Ok(Self::from_cyclonedx(&doc));
        }
        Err(WardError::Config(
            "VEX file is neither OpenVEX (@context/statements) nor CycloneDX VEX".to_string(),
        ))
    }

    fn from_openvex(doc: &Value) -> Self {
        let mut assertions = Vec::new();
        // A statement without a timestamp has the one of its document.
        let doc_time = time_of(doc, "timestamp").flatten();
        for st in doc["statements"].as_array().into_iter().flatten() {
            let status = match st.get("status").and_then(Value::as_str) {
                Some("not_affected") => Status::NotAffected,
                Some("fixed") => Status::Fixed,
                _ => Status::Open,
            };
            let vuln = &st["vulnerability"];
            let mut ids = Vec::new();
            // v0.2 uses `name`; v0.0/0.1 used a plain string or `@id`.
            if let Some(s) = vuln.as_str() {
                ids.push(s.to_ascii_lowercase());
            }
            for key in ["name", "@id"] {
                if let Some(s) = vuln.get(key).and_then(Value::as_str) {
                    ids.push(s.to_ascii_lowercase());
                }
            }
            for a in vuln["aliases"].as_array().into_iter().flatten() {
                if let Some(s) = a.as_str() {
                    ids.push(s.to_ascii_lowercase());
                }
            }
            let mut purls = Vec::new();
            for p in st["products"].as_array().into_iter().flatten() {
                if let Some(s) = p.get("@id").and_then(Value::as_str)
                    && s.starts_with("pkg:")
                {
                    purls.push(norm_purl(s));
                }
                if let Some(s) = p["identifiers"]["purl"].as_str() {
                    purls.push(norm_purl(s));
                }
            }
            let reason = st
                .get("justification")
                .or_else(|| st.get("impact_statement"))
                .and_then(Value::as_str)
                .unwrap_or("not_affected")
                .to_string();
            if !ids.is_empty() && !purls.is_empty() {
                assertions.push(Assertion {
                    ids,
                    purls,
                    status,
                    time: time_of(st, "timestamp").unwrap_or(doc_time),
                    reason,
                });
            }
        }
        Self { assertions }
    }

    fn from_cyclonedx(doc: &Value) -> Self {
        let mut assertions = Vec::new();
        let doc_time = time_of(&doc["metadata"], "timestamp").flatten();
        for v in doc["vulnerabilities"].as_array().into_iter().flatten() {
            // An entry without a state lists the vulnerability but does not assess it.
            let Some(state) = v["analysis"]["state"].as_str() else {
                continue;
            };
            let status = match state {
                "not_affected" | "false_positive" => Status::NotAffected,
                "resolved" | "resolved_with_pedigree" => Status::Fixed,
                _ => Status::Open,
            };
            let mut ids = Vec::new();
            if let Some(s) = v.get("id").and_then(Value::as_str) {
                ids.push(s.to_ascii_lowercase());
            }
            for r in v["references"].as_array().into_iter().flatten() {
                if let Some(s) = r.get("id").and_then(Value::as_str) {
                    ids.push(s.to_ascii_lowercase());
                }
            }
            let purls: Vec<String> = v["affects"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|a| a.get("ref").and_then(Value::as_str))
                .filter(|r| r.starts_with("pkg:"))
                .map(norm_purl)
                .collect();
            let reason = v["analysis"]
                .get("justification")
                .and_then(Value::as_str)
                .unwrap_or(state)
                .to_string();
            if !ids.is_empty() && !purls.is_empty() {
                assertions.push(Assertion {
                    ids,
                    purls,
                    status,
                    time: time_of(&v["analysis"], "lastUpdated")
                        .or_else(|| time_of(&v["analysis"], "firstIssued"))
                        .unwrap_or(doc_time),
                    reason,
                });
            }
        }
        Self { assertions }
    }

    /// Add the assertions of another document.
    pub fn extend(&mut self, other: Self) {
        self.assertions.extend(other.assertions);
    }

    /// Number of usable `not_affected` assertions.
    pub fn len(&self) -> usize {
        self.assertions
            .iter()
            .filter(|a| a.status == Status::NotAffected)
            .count()
    }

    /// Whether there are no usable `not_affected` assertions.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn verdict(&self, m: &VulnMatch) -> Verdict {
        let purl = norm_purl(&m.purl);
        let statements: Vec<&Assertion> = self
            .assertions
            .iter()
            .filter(|a| {
                // Without a version, a statement can reopen a finding but never suppress one.
                a.purls.contains(&purl)
                    || a.status != Status::NotAffected
                        && a.purls.iter().any(|p| p == without_version(&purl))
            })
            .collect();
        // CVEs in `upstream` are separate vulnerabilities, unlike aliases.
        let mut cves = Vec::new();
        if !extract_cves(&m.upstream, None).is_empty() {
            cves = match_cves(m);
        }
        if cves.len() < 2 {
            cves.clear();
        }
        let names_cve =
            |a: &Assertion, cve: &String| a.ids.iter().any(|id| id.eq_ignore_ascii_case(cve));

        // Identifiers of the whole advisory. With several CVEs, the EUVD ID stands for one of them.
        let own_ids: HashSet<String> = [&m.cve_id, &m.osv_id, &m.euvd_id]
            .into_iter()
            .flatten()
            .chain(&m.aliases)
            .map(|id| id.to_ascii_lowercase())
            .filter(|id| {
                cves.is_empty()
                    || !(id.starts_with("euvd-") || cves.iter().any(|c| c.eq_ignore_ascii_case(id)))
            })
            .collect();
        // A statement on one CVE may list the advisory as an alias: what counts is its name, which
        // comes first.
        let names_all = |a: &Assertion| {
            a.ids.first().is_some_and(|name| own_ids.contains(name))
                || a.ids.iter().any(|id| own_ids.contains(id))
                    && !cves.iter().any(|cve| names_cve(a, cve))
        };

        let mut verdict = Verdict::default();
        let mut add = |id: String, about: Vec<&Assertion>| match judge(&about) {
            Outcome::NotAffected(reason) => {
                if !verdict.reasons.iter().any(|r| r == reason) {
                    verdict.reasons.push(reason.to_string());
                }
            }
            outcome => {
                if matches!(outcome, Outcome::Contradicted) {
                    verdict.contradicted.push(id.clone());
                }
                verdict.open.push(id);
            }
        };
        let about = |applies: &dyn Fn(&Assertion) -> bool| -> Vec<&Assertion> {
            statements.iter().copied().filter(|a| applies(a)).collect()
        };
        if cves.is_empty() {
            add(finding_id(m).to_string(), about(&names_all));
        }
        for cve in &cves {
            add(cve.clone(), about(&|a| names_all(a) || names_cve(a, cve)));
        }
        verdict
    }

    /// Remove findings the VEX marks `not_affected`; return how many were suppressed.
    /// Each suppression is added to `result.warnings`.
    pub fn apply(&self, result: &mut ScanResult) -> usize {
        let mut suppressed = 0usize;
        let mut notes = Vec::new();
        let matches = std::mem::take(&mut result.matches);
        for mut m in matches {
            let verdict = self.verdict(&m);
            if verdict.open.is_empty() {
                let (id, reasons) = (finding_id(&m), verdict.reasons.join("; "));
                notes.push(format!("VEX suppressed {id} on {} ({reasons})", m.purl));
                suppressed += 1;
                continue;
            }
            if !verdict.contradicted.is_empty() {
                notes.push(format!(
                    "VEX statements on {} for {} contradict each other and their timestamps do not say which one is newer, so not_affected is ignored",
                    verdict.contradicted.join(", "),
                    m.purl
                ));
            }
            if !verdict.reasons.is_empty() {
                notes.push(format!(
                    "VEX covers only some CVEs of {} on {}, so the finding stays; not covered: {}",
                    m.osv_id.as_deref().unwrap_or(finding_id(&m)),
                    m.purl,
                    verdict.open.join(", ")
                ));
                keep_open_cves(&mut m, &verdict.open);
            }
            result.matches.push(m);
        }
        result.warnings.extend(notes);
        suppressed
    }

    /// Apply to every project of a workspace scan and keep the summary counters consistent.
    pub fn apply_workspace(&self, ws: &mut WorkspaceScanResult) -> usize {
        let mut suppressed = 0;
        for p in &mut ws.projects {
            suppressed += self.apply(&mut p.result);
        }
        ws.summary.total_matches = ws.projects.iter().map(|p| p.result.matches.len()).sum();
        ws.summary.total_kev_hits = ws.projects.iter().map(|p| p.result.kev_hits().len()).sum();
        suppressed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn vuln(purl: &str, cve: &str) -> VulnMatch {
        serde_json::from_value(json!({ "purl": purl, "cve_id": cve, "status": "open" }))
            .expect("vuln")
    }

    fn result(matches: Vec<VulnMatch>) -> ScanResult {
        ScanResult {
            target: ".".into(),
            scanned_at: jiff::Timestamp::now(),
            sbom: Default::default(),
            matches,
            skipped_components: vec![],
            unverified_components: vec![],
            warnings: vec![],
            kev_catalog: None,
        }
    }

    #[test]
    fn openvex_not_affected_suppresses_only_matching_purl_and_id() {
        let vex = VexInput::parse(
            &json!({
                "@context": "https://openvex.dev/ns/v0.2.0",
                "statements": [
                    {
                        "vulnerability": { "name": "CVE-2024-1" },
                        "products": [{ "@id": "pkg:cargo/a@1.0.0" }],
                        "status": "not_affected",
                        "justification": "vulnerable_code_not_in_execute_path"
                    },
                    {
                        "vulnerability": { "name": "CVE-2024-9" },
                        "products": [{ "@id": "pkg:cargo/b@1.0.0" }],
                        "status": "affected"
                    }
                ]
            })
            .to_string(),
        )
        .expect("parse");
        assert_eq!(vex.len(), 1);
        let mut res = result(vec![
            vuln("pkg:cargo/a@1.0.0", "CVE-2024-1"),
            vuln("pkg:cargo/a@2.0.0", "CVE-2024-1"), // different version: kept
            vuln("pkg:cargo/b@1.0.0", "CVE-2024-9"), // affected: kept
        ]);
        assert_eq!(vex.apply(&mut res), 1);
        assert_eq!(res.matches.len(), 2);
        assert!(res.warnings[0].contains("vulnerable_code_not_in_execute_path"));
    }

    #[test]
    fn cyclonedx_false_positive_suppresses() {
        let vex = VexInput::parse(
            &json!({
                "bomFormat": "CycloneDX",
                "vulnerabilities": [{
                    "id": "CVE-2024-1",
                    "analysis": { "state": "false_positive" },
                    "affects": [{ "ref": "pkg:cargo/a@1.0.0" }]
                }]
            })
            .to_string(),
        )
        .expect("parse");
        let mut res = result(vec![vuln("pkg:cargo/a@1.0.0", "CVE-2024-1")]);
        assert_eq!(vex.apply(&mut res), 1);
        assert!(res.matches.is_empty());
    }

    #[test]
    fn a_statement_on_one_cve_does_not_cover_the_others_of_an_advisory() {
        let purl = "pkg:deb/debian/libssl3@3.0.11-1";
        let advisory = || -> VulnMatch {
            serde_json::from_value(json!({
                "purl": purl, "osv_id": "DSA-1-1", "cve_id": "CVE-2024-0011",
                "euvd_id": "EUVD-2024-1", "aliases": ["EUVD-2024-1"],
                "upstream": ["CVE-2024-0011", "CVE-2024-0012"], "in_kev": true,
            }))
            .expect("vuln")
        };
        let vex = |vulnerabilities: &[Value]| {
            let statements: Vec<Value> = vulnerabilities
                .iter()
                .map(|v| {
                    json!({ "vulnerability": v, "status": "not_affected",
                        "products": [{ "@id": purl }] })
                })
                .collect();
            let doc = json!({ "@context": "x", "statements": statements });
            VexInput::parse(&doc.to_string()).expect("parse")
        };
        // The second form is what Ward writes for such a match.
        for one in [
            json!({ "name": "CVE-2024-0011" }),
            json!({ "name": "CVE-2024-0011", "aliases": ["EUVD-2024-1"] }),
            json!({ "name": "CVE-2024-0011", "aliases": ["DSA-1-1"] }),
        ] {
            let mut res = result(vec![advisory()]);
            assert_eq!(vex(&[one]).apply(&mut res), 0);
            assert_eq!(res.matches.len(), 1);
            assert!(res.warnings[0].ends_with("not covered: CVE-2024-0012"));
        }
        let first = json!({ "name": "CVE-2024-0011" });
        let second = json!({ "name": "CVE-2024-0012" });
        let mut merged = vex(&[first]);
        merged.extend(vex(&[second]));
        for all in [merged, vex(&[json!({ "name": "DSA-1-1" })])] {
            let mut res = result(vec![advisory()]);
            assert_eq!(all.apply(&mut res), 1);
            assert!(res.matches.is_empty());
        }
    }

    const PURL: &str = "pkg:npm/lodash@4.17.20";

    /// An OpenVEX document of `(vulnerability, status, timestamp)` statements.
    fn openvex(time: Value, statements: &[(&str, &str, Value)]) -> VexInput {
        let statements: Vec<Value> = statements
            .iter()
            .map(|(id, status, time)| {
                json!({ "vulnerability": { "name": id }, "status": status, "timestamp": time,
                    "products": [{ "@id": PURL }] })
            })
            .collect();
        let doc = json!({ "@context": "x", "timestamp": time, "statements": statements });
        VexInput::parse(&doc.to_string()).expect("parse")
    }

    fn cyclonedx(state: &str, updated: &str) -> VexInput {
        let doc = json!({
            "bomFormat": "CycloneDX",
            "metadata": { "timestamp": "2020-01-01T00:00:00Z" },
            "vulnerabilities": [{
                "id": "CVE-2024-1",
                "analysis": { "state": state, "lastUpdated": updated },
                "affects": [{ "ref": PURL }],
            }],
        });
        VexInput::parse(&doc.to_string()).expect("parse")
    }

    /// Findings suppressed by `files`, and the warnings. The order of the files must not matter.
    fn apply_all(files: &[VexInput]) -> (usize, Vec<String>) {
        let run = |files: &mut dyn Iterator<Item = &VexInput>| {
            let mut vex = VexInput::default();
            files.for_each(|file| vex.extend(file.clone()));
            let mut found = vuln(PURL, "CVE-2024-1");
            found.aliases = vec!["GHSA-1".into()];
            let mut res = result(vec![found]);
            (vex.apply(&mut res), res.warnings)
        };
        let applied = run(&mut files.iter());
        assert_eq!(applied, run(&mut files.iter().rev()));
        applied
    }

    #[test]
    fn the_newest_statement_decides() {
        let (jan, june) = (json!("2026-01-01T00:00:00Z"), json!("2026-06-01T00:00:00Z"));
        let none = Value::Null;
        let id = "CVE-2024-1";
        let one = |status: &str, time: &Value| openvex(time.clone(), &[(id, status, Value::Null)]);
        for (files, suppressed) in [
            // One document, with the times on the statements.
            (
                vec![openvex(
                    june.clone(),
                    &[
                        (id, "not_affected", jan.clone()),
                        (id, "affected", june.clone()),
                    ],
                )],
                0,
            ),
            // The second statement has the time of the document, and names an alias.
            (
                vec![openvex(
                    june.clone(),
                    &[
                        (id, "not_affected", jan.clone()),
                        ("GHSA-1", "under_investigation", none.clone()),
                    ],
                )],
                0,
            ),
            (vec![one("not_affected", &jan), one("affected", &june)], 0),
            (vec![one("not_affected", &jan), one("fixed", &june)], 0),
            (vec![one("not_affected", &jan), one("typo", &june)], 0),
            (vec![one("affected", &jan), one("not_affected", &june)], 1),
            (vec![one("not_affected", &none), one("fixed", &june)], 1),
            // An offset is part of the time: this is 2025-12-31T23:30:00Z.
            (
                vec![
                    one("affected", &json!("2026-01-01T01:30:00+02:00")),
                    one("not_affected", &jan),
                ],
                1,
            ),
            (
                vec![
                    one("not_affected", &jan),
                    cyclonedx("exploitable", "2026-06-01T00:00:00Z"),
                ],
                0,
            ),
            (
                vec![
                    one("affected", &jan),
                    cyclonedx("false_positive", "2026-06-01T00:00:00Z"),
                ],
                1,
            ),
        ] {
            let (count, warnings) = apply_all(&files);
            assert_eq!(count, suppressed, "{files:?}");
            assert_eq!(warnings.len(), suppressed, "{warnings:?}");
        }
    }

    #[test]
    fn a_statement_without_a_version_only_reopens() {
        assert_eq!(without_version("pkg:npm/@s/a@1.0"), "pkg:npm/@s/a");
        assert_eq!(without_version("pkg:npm/@s/a"), "pkg:npm/@s/a");
        let about = |purl: &str, status: &str, time: &str| {
            let doc = json!({ "@context": "x", "timestamp": time, "statements": [{
                "vulnerability": { "name": "CVE-2024-1" }, "status": status,
                "products": [{ "@id": purl }] }] });
            VexInput::parse(&doc.to_string()).expect("parse")
        };
        let old = about(PURL, "not_affected", "2026-01-01T00:00:00Z");
        let all = |purl, status| about(purl, status, "2026-06-01T00:00:00Z");
        for (statement, suppressed) in [
            (all("pkg:npm/lodash", "affected"), 0),
            (all("pkg:npm/lodash-es", "affected"), 1),
            (all("pkg:npm/lodash@4.17.19", "affected"), 1),
        ] {
            assert_eq!(apply_all(&[old.clone(), statement]).0, suppressed);
        }
        assert_eq!(apply_all(&[all("pkg:npm/lodash", "not_affected")]).0, 0);
    }

    #[test]
    fn contradictions_without_an_order_leave_the_finding_open() {
        let jan = json!("2026-01-01T00:00:00Z");
        let id = "CVE-2024-1";
        for (first, second) in [
            (jan.clone(), jan.clone()),
            (jan.clone(), Value::Null),
            (Value::Null, jan.clone()),
            // Not the time of the document, which would hide that this one is unreadable.
            (jan.clone(), json!("soon")),
        ] {
            let files = [
                openvex(Value::Null, &[(id, "not_affected", first)]),
                openvex(json!("2025-01-01T00:00:00Z"), &[]),
                openvex(Value::Null, &[(id, "affected", second)]),
            ];
            let (count, warnings) = apply_all(&files);
            assert_eq!(count, 0);
            assert!(
                warnings[0].contains("contradict each other"),
                "{warnings:?}"
            );
        }
        // Without a contradiction no timestamp is needed.
        let alone = openvex(Value::Null, &[(id, "not_affected", Value::Null)]);
        assert_eq!(apply_all(&[alone]).0, 1);
    }

    #[test]
    fn a_partly_covered_advisory_is_judged_by_its_open_cves() {
        let advisory = || -> VulnMatch {
            serde_json::from_value(json!({
                "purl": PURL, "osv_id": "DSA-1-1", "cve_id": "CVE-2024-0011",
                "euvd_id": "EUVD-1", "aliases": ["EUVD-1"],
                "upstream": ["CVE-2024-0011", "CVE-2024-0012"],
                "in_kev": true, "kev_due_date": "2024-01-01T00:00:00Z", "in_euvd_kev": true,
                "cves": [
                    { "cve_id": "CVE-2024-0011", "in_kev": true, "in_euvd_kev": true,
                        "kev_due_date": "2024-01-01T00:00:00Z", "euvd_id": "EUVD-1" },
                    { "cve_id": "CVE-2024-0012", "euvd_id": "EUVD-2" },
                ],
            }))
            .expect("vuln")
        };
        let vex = |id| openvex(Value::Null, &[(id, "not_affected", Value::Null)]);
        let apply = |id, found| {
            let mut res = result(vec![found]);
            assert_eq!(vex(id).apply(&mut res), 0);
            res.matches.remove(0)
        };
        let left = apply("CVE-2024-0011", advisory());
        assert!(!left.is_exploited() && left.kev_due_date.is_none());
        assert_eq!(left.cve_id.as_deref(), Some("CVE-2024-0012"));
        assert_eq!(left.euvd_id.as_deref(), Some("EUVD-2"));
        assert_eq!(left.aliases, ["EUVD-2"]);

        let left = apply("CVE-2024-0012", advisory());
        assert!(left.in_kev && left.in_euvd_kev && left.kev_due_date.is_some());
        assert_eq!(left.cve_id.as_deref(), Some("CVE-2024-0011"));

        // Without the status of each CVE nothing shows that the open one is harmless.
        let mut unknown = advisory();
        unknown.cves.clear();
        assert!(apply("CVE-2024-0011", unknown).in_kev);
        let mut flagged = advisory();
        flagged.cves[0].in_euvd_kev = false;
        assert!(apply("CVE-2024-0011", flagged).in_euvd_kev);
    }

    #[test]
    fn a_reopened_cve_outweighs_an_older_statement_on_its_advisory() {
        let found: VulnMatch = serde_json::from_value(json!({
            "purl": PURL, "osv_id": "DSA-1-1", "cve_id": "CVE-2024-0011",
            "upstream": ["CVE-2024-0011", "CVE-2024-0012"],
        }))
        .expect("vuln");
        let vex = openvex(
            json!("2026-01-01T00:00:00Z"),
            &[
                ("DSA-1-1", "not_affected", Value::Null),
                ("CVE-2024-0012", "affected", json!("2026-06-01T00:00:00Z")),
            ],
        );
        let mut res = result(vec![found]);
        assert_eq!(vex.apply(&mut res), 0);
        assert!(res.warnings[0].ends_with("not covered: CVE-2024-0012"));
    }

    #[test]
    fn unknown_documents_are_rejected() {
        assert!(VexInput::parse("{}").is_err());
        assert!(VexInput::parse("not json").is_err());
    }
}
