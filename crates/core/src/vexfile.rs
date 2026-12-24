//! Apply externally authored VEX statements (OpenVEX or CycloneDX VEX) to scan results.
//!
//! Only `not_affected` (and CycloneDX `false_positive`) statements suppress a finding, and only
//! when the statement's product identifier equals the finding's PURL. Every suppression is
//! recorded as a scan warning so the decision stays auditable, and the finding moves to
//! [`ScanResult::triaged`] with what the statement says. Other statuses are noted on the open finding.
//!
//! Statements replace earlier ones on the same vulnerability and PURL, in all files together. When
//! their timestamps give no order, one that leaves the vulnerability open wins.
//!
//! An advisory can cover several CVEs, whether it lists them as upstream ones or as aliases. A
//! statement on one of them says nothing about the others, so such a finding stays until all its CVEs,
//! or the advisory itself, are covered.
//!
//! A finding can stand for several advisories. A statement on any of them counts for it, but one that
//! names an advisory only as an alias of another CVE does not.

pub mod decisions;

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

use jiff::Timestamp;
use serde_json::Value;

use crate::error::{Result, WardError};
use crate::models::{ScanResult, Triage, VulnMatch};
use crate::providers::{match_cves, set_euvd_id};
use crate::sbom::native::python::normalize_pypi_name;
use crate::workspace::WorkspaceScanResult;

/// Name of the OpenVEX file at the scan root that `ward scan` applies without being told to.
pub const ROOT_FILE: &str = "ward.openvex.json";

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
    /// The status as the document names it, if Ward knows it.
    state: Option<&'static str>,
    triage: Triage,
}

impl Assertion {
    /// When the statement was made, if it says so in a readable way.
    fn time(&self) -> Option<Timestamp> {
        self.triage.decided_at
    }

    fn reason(&self) -> &str {
        let given = self.triage.justification.as_deref();
        given
            .or(self.triage.impact_statement.as_deref())
            .or(self.state)
            .unwrap_or_default()
    }
}

/// Parsed VEX input ready to be applied.
#[derive(Debug, Clone, Default)]
pub struct VexInput {
    assertions: Vec<Assertion>,
}

type ByPurl<'a> = HashMap<&'a str, Vec<&'a Assertion>>;

/// What the statements say about one vulnerability.
enum Outcome<'a> {
    /// Nothing that suppresses it, but maybe a statement that gives another status.
    Open(Option<&'a Assertion>),
    /// A `not_affected` statement is contradicted by one that may be as recent, which gives the status.
    Contradicted(Option<&'a Assertion>),
    /// Not affected, according to this statement.
    NotAffected(&'a Assertion),
}

/// Whether `a` is known to be newer than `b`.
fn is_later(a: &Assertion, b: &Assertion) -> bool {
    matches!((a.time(), b.time()), (Some(a), Some(b)) if a > b)
}

/// The statement that gives the status of a vulnerability no statement suppresses. Of those that
/// no other one replaces, the least favourable decides.
fn current<'a>(statements: &[&'a Assertion]) -> Option<&'a Assertion> {
    let open = || {
        statements
            .iter()
            .filter(|a| a.status != Status::NotAffected)
    };
    let rank = |a: &Assertion| match (a.status, a.state) {
        (Status::Fixed, _) => 0,
        (_, Some("under_investigation" | "in_triage")) => 1,
        (_, None) => 2,
        _ => 3,
    };
    open()
        .filter(|a| !open().any(|b| is_later(b, a)))
        .max_by_key(|a| (rank(a), a.time(), Reverse((a.state, &a.triage))))
        .copied()
}

/// Judge one vulnerability by the newest of the `statements` about it.
fn judge<'a>(statements: &[&'a Assertion]) -> Outcome<'a> {
    let with = |status| statements.iter().filter(move |a| a.status == status);
    // Of equally recent statements the reason decides, so that the order of the files does not.
    let Some(newest) = with(Status::NotAffected)
        .max_by_key(|a| (a.time(), Reverse((a.reason(), a.state, &a.triage))))
    else {
        return Outcome::Open(current(statements));
    };
    let later = |a: &&&Assertion| is_later(a, newest);
    let earlier = |a: &&&Assertion| is_later(newest, a);
    if with(Status::Open)
        .chain(with(Status::Fixed))
        .any(|a| later(&a))
    {
        Outcome::Open(current(statements))
    } else if with(Status::Open).all(|a| earlier(&a)) {
        Outcome::NotAffected(newest)
    } else {
        // What the `not_affected` statement replaces does not count.
        let left: Vec<_> = statements
            .iter()
            .filter(|a| !is_later(newest, a))
            .copied()
            .collect();
        Outcome::Contradicted(current(&left))
    }
}

/// What the statements say about one finding.
#[derive(Default)]
struct Verdict<'a> {
    /// Whether the advisory covers several CVEs, each judged on its own.
    several: bool,
    /// The vulnerabilities that are ruled out, with the statement that does.
    covered: Vec<(String, &'a Assertion)>,
    /// Statements on vulnerabilities that stay open.
    noted: Vec<(String, &'a Assertion)>,
    /// The vulnerabilities that stay open.
    open: Vec<String>,
    /// Those that stay open because statements contradict each other.
    contradicted: Vec<String>,
}

/// The text `key` holds, if there is any.
fn text_of(value: &Value, key: &str) -> Option<String> {
    let text = value.get(key)?.as_str()?.trim();
    (!text.is_empty()).then(|| text.to_string())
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
    let open: HashSet<&str> = open.iter().map(String::as_str).collect();
    let known = m.cves.iter().filter(|c| open.contains(c.cve_id.as_str()));
    if known.map(|c| &c.cve_id).collect::<HashSet<_>>().len() < open.len() {
        return;
    }
    // So does a flag of an enricher that does not say which CVE it is about.
    let euvd_explained = m.cves.iter().any(|c| c.in_euvd_kev);
    m.cves.retain(|c| open.contains(c.cve_id.as_str()));
    if euvd_explained {
        m.in_euvd_kev = m.cves.iter().any(|c| c.in_euvd_kev);
        m.euvd_exploited_since = m.cves.iter().filter_map(|c| c.euvd_exploited_since).min();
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

/// The CVEs of a finding that are separate vulnerabilities, each to be decided on its own. Aliases
/// count too: an advisory about two CVEs lists both, and so does its twin on the other one. Empty when
/// there is only one.
pub(crate) fn separate_cves(m: &VulnMatch) -> Vec<String> {
    let cves = match_cves(m);
    if cves.len() < 2 { Vec::new() } else { cves }
}

/// Record on an open finding what the statements `noted` say.
fn note_status(m: &mut VulnMatch, verdict: &Verdict<'_>) {
    let noted: HashMap<&str, &Assertion> = verdict
        .noted
        .iter()
        .map(|(id, statement)| (id.as_str(), *statement))
        .collect();
    let said = |cve: &str| {
        let a = noted.get(cve)?;
        Some((a.state?.to_string(), a.triage.clone()))
    };
    if verdict.several {
        for status in &mut m.cves {
            (status.vex_status, status.triage) = said(&status.cve_id).unzip();
        }
    }
    // Several CVEs give the finding a status only when it is the same for all that are open.
    let mut all = verdict.open.iter().map(|id| said(id));
    if let Some(Some(first)) = all.next()
        && all.all(|other| other.as_ref() == Some(&first))
    {
        m.vex_status = Some(first.0);
        m.triage = Some(first.1);
    }
}

fn finding_id(m: &VulnMatch) -> &str {
    m.cve_id.as_deref().or(m.osv_id.as_deref()).unwrap_or("?")
}

fn norm_purl(purl: &str) -> String {
    let end = purl.find(['?', '#']).unwrap_or(purl.len());
    let purl = purl[..end].to_ascii_lowercase();
    // `zope.interface` and `zope-interface` are one package; decisions may use either spelling.
    match purl.strip_prefix("pkg:pypi/") {
        Some(rest) => {
            let (name, version) = rest.split_at(rest.find('@').unwrap_or(rest.len()));
            format!("pkg:pypi/{}{version}", normalize_pypi_name(name))
        }
        None => purl,
    }
}

/// A normalized PURL without its version, which names every version of the package.
pub(crate) fn without_version(purl: &str) -> &str {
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
            let (status, state) = match st.get("status").and_then(Value::as_str) {
                Some("not_affected") => (Status::NotAffected, Some("not_affected")),
                Some("fixed") => (Status::Fixed, Some("fixed")),
                Some("affected") => (Status::Open, Some("affected")),
                Some("under_investigation") => (Status::Open, Some("under_investigation")),
                _ => (Status::Open, None),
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
            if !ids.is_empty() && !purls.is_empty() {
                assertions.push(Assertion {
                    ids,
                    purls,
                    status,
                    state,
                    triage: Triage {
                        justification: text_of(st, "justification"),
                        impact_statement: text_of(st, "impact_statement"),
                        action_statement: text_of(st, "action_statement"),
                        notes: text_of(st, "status_notes"),
                        decided_at: time_of(st, "timestamp").unwrap_or(doc_time),
                    },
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
            let (status, state) = match state {
                "not_affected" => (Status::NotAffected, Some("not_affected")),
                "false_positive" => (Status::NotAffected, Some("false_positive")),
                "resolved" => (Status::Fixed, Some("resolved")),
                "resolved_with_pedigree" => (Status::Fixed, Some("resolved_with_pedigree")),
                "exploitable" => (Status::Open, Some("exploitable")),
                "in_triage" => (Status::Open, Some("in_triage")),
                _ => (Status::Open, None),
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
            let analysis = &v["analysis"];
            let responses: Vec<&str> = analysis["response"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            let response =
                (!responses.is_empty()).then(|| format!("Response: {}.", responses.join(", ")));
            let actions: Vec<String> = [
                text_of(v, "recommendation"),
                text_of(v, "workaround"),
                response,
            ]
            .into_iter()
            .flatten()
            .collect();
            if !ids.is_empty() && !purls.is_empty() {
                assertions.push(Assertion {
                    ids,
                    purls,
                    status,
                    state,
                    triage: Triage {
                        justification: text_of(analysis, "justification"),
                        impact_statement: text_of(analysis, "detail"),
                        action_statement: (!actions.is_empty()).then(|| actions.join(" ")),
                        notes: None,
                        decided_at: time_of(analysis, "lastUpdated")
                            .or_else(|| time_of(analysis, "firstIssued"))
                            .unwrap_or(doc_time),
                    },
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

    /// The statements by the PURLs they name.
    fn by_purl(&self) -> ByPurl<'_> {
        let mut index = ByPurl::new();
        for statement in &self.assertions {
            for purl in &statement.purls {
                index.entry(purl).or_default().push(statement);
            }
        }
        index
    }

    fn verdict<'v>(index: &ByPurl<'v>, m: &VulnMatch) -> Verdict<'v> {
        let purl = norm_purl(&m.purl);
        let on = |purl: &str| index.get(purl).into_iter().flatten().copied();
        // Without a version, a statement can reopen a finding but never suppress one.
        let any_version = on(without_version(&purl))
            .filter(|a| a.status != Status::NotAffected && !a.purls.contains(&purl));
        let cves = separate_cves(m);
        let lower_cves: HashSet<String> = cves.iter().map(|c| c.to_ascii_lowercase()).collect();

        // Identifiers of the whole advisory. With several CVEs, an alias may stand for one of them.
        let advisory = m.osv_id.as_ref().map(|id| id.to_ascii_lowercase());
        let others = [&m.cve_id, &m.euvd_id].into_iter().flatten();
        let own_ids: HashSet<String> = others
            .chain(&m.aliases)
            .filter(|_| cves.is_empty())
            .map(|id| id.to_ascii_lowercase())
            .chain(advisory.clone())
            .filter(|id| !lower_cves.contains(id))
            .collect();
        // A statement on one CVE may list the advisory as an alias: what counts is its name, which
        // comes first. One on an advisory that is also about other CVEs has to name that of the match.
        let merged: HashSet<String> = m
            .merged_advisories
            .iter()
            .filter(|other| !other.covers_others)
            .map(|other| other.id.to_ascii_lowercase())
            .collect();
        // A statement that names CVEs is about these only.
        let names_no_other_cve = |a: &Assertion| {
            let mut cves = a.ids.iter().filter(|id| id.starts_with("cve-")).peekable();
            cves.peek().is_none() || cves.any(|id| own_ids.contains(id))
        };
        let names_merged = |a: &Assertion| {
            a.ids.first().is_some_and(|name| merged.contains(name)) && names_no_other_cve(a)
        };
        // The finding may not name the CVE yet.
        let has_no_cve = cves.is_empty() && !own_ids.iter().any(|id| id.starts_with("cve-"));
        let names_all = |a: &Assertion| {
            let name = a.ids.first();
            let is_own = |id: &String| own_ids.contains(id);
            names_merged(a)
                || name.is_some_and(|name| {
                    advisory.as_ref() == Some(name) && is_own(name) || has_no_cve && is_own(name)
                })
                || a.ids.iter().any(is_own)
                    && !a.ids.iter().any(|id| lower_cves.contains(id))
                    && (names_no_other_cve(a) || has_no_cve && m.merged_advisories.is_empty())
        };
        // One that keeps the finding open counts for all its CVEs through any alias: only what closes
        // a finding, or calls it fixed, has to say which CVE it is about.
        let aliases: HashSet<String> = [&m.euvd_id]
            .into_iter()
            .flatten()
            .chain(&m.aliases)
            .map(|id| id.to_ascii_lowercase())
            .collect();
        // An advisory that is also about other problems counts when the statement names none of them.
        let shared: HashSet<String> = m
            .merged_advisories
            .iter()
            .map(|other| other.id.to_ascii_lowercase())
            .collect();
        let names_a_cve = |a: &Assertion| a.ids.iter().any(|id| id.starts_with("cve-"));
        let keeps_open = |a: &Assertion| {
            a.status == Status::Open
                && a.ids
                    .iter()
                    .any(|id| aliases.contains(id) || shared.contains(id) && !names_a_cve(a))
                && !a.ids.iter().any(|id| lower_cves.contains(id))
        };
        // Statements on the whole advisory, and those on single CVEs of it.
        let mut on_all: Vec<&'v Assertion> = Vec::new();
        let mut on_cve: HashMap<&str, Vec<&'v Assertion>> = HashMap::new();
        for statement in on(&purl).chain(any_version) {
            if names_all(statement) || keeps_open(statement) {
                on_all.push(statement);
                continue;
            }
            for id in &statement.ids {
                if let Some(cve) = lower_cves.get(id) {
                    on_cve.entry(cve).or_default().push(statement);
                }
            }
        }

        let mut verdict = Verdict {
            several: !cves.is_empty(),
            ..Verdict::default()
        };
        let mut add = |id: String, about: Vec<&'v Assertion>| match judge(&about) {
            Outcome::NotAffected(statement) => verdict.covered.push((id, statement)),
            outcome => {
                if matches!(outcome, Outcome::Contradicted(_)) {
                    verdict.contradicted.push(id.clone());
                }
                match outcome {
                    // Without a version, `fixed` does not say that this version is.
                    Outcome::Open(Some(statement)) | Outcome::Contradicted(Some(statement))
                        if statement.status != Status::Fixed || statement.purls.contains(&purl) =>
                    {
                        verdict.noted.push((id.clone(), statement));
                    }
                    _ => {}
                }
                verdict.open.push(id);
            }
        };
        if cves.is_empty() {
            add(finding_id(m).to_string(), on_all.clone());
        }
        for cve in &cves {
            let single = on_cve.get(cve.to_ascii_lowercase().as_str());
            let about = on_all.iter().chain(single.into_iter().flatten());
            add(cve.clone(), about.copied().collect());
        }
        verdict
    }

    /// Move findings the VEX marks `not_affected` to [`ScanResult::triaged`]; return how many were
    /// suppressed. Each suppression is added to `result.warnings`.
    pub fn apply(&self, result: &mut ScanResult) -> usize {
        let index = self.by_purl();
        let mut suppressed = 0usize;
        let mut notes = Vec::new();
        let matches = std::mem::take(&mut result.matches);
        for mut m in matches {
            let verdict = Self::verdict(&index, &m);
            let ruled_out: Vec<VulnMatch> = if verdict.several {
                let ids = verdict.covered.iter().map(|(id, _)| id.as_str());
                let covered = verdict.covered.len() + verdict.open.len();
                m.for_each_cve(ids, covered).collect()
            } else {
                verdict.covered.iter().map(|_| m.clone()).collect()
            };
            for (mut triaged, (_, statement)) in ruled_out.into_iter().zip(&verdict.covered) {
                triaged.status = "triaged".to_string();
                triaged.vex_status = statement.state.map(ToString::to_string);
                triaged.triage = Some(statement.triage.clone());
                result.triaged.push(triaged);
            }
            if verdict.open.is_empty() {
                let mut reasons: Vec<&str> = Vec::new();
                for (_, statement) in &verdict.covered {
                    if !reasons.contains(&statement.reason()) {
                        reasons.push(statement.reason());
                    }
                }
                let (id, reasons) = (finding_id(&m), reasons.join("; "));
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
            if !verdict.covered.is_empty() {
                notes.push(format!(
                    "VEX covers only some CVEs of {} on {}, so the finding stays; not covered: {}",
                    m.osv_id.as_deref().unwrap_or(finding_id(&m)),
                    m.purl,
                    verdict.open.join(", ")
                ));
                keep_open_cves(&mut m, &verdict.open);
            }
            let fixed: Vec<&str> = verdict
                .noted
                .iter()
                .filter(|(_, statement)| statement.status == Status::Fixed)
                .map(|(id, _)| id.as_str())
                .collect();
            if !fixed.is_empty() {
                notes.push(format!(
                    "VEX says that {} is fixed in {}, but the advisory still covers this version, so the finding stays open",
                    fixed.join(", "),
                    m.purl
                ));
            }
            note_status(&mut m, &verdict);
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
        ws.summary
            .count_findings(&ws.projects, ws.unread_inputs.len());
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
            triaged: vec![],
            skipped_components: vec![],
            unverified_components: vec![],
            warnings: vec![],
            kev_catalog: None,
        }
    }

    #[test]
    fn decisions_match_every_spelling_of_a_pypi_name() {
        let normalized = "pkg:pypi/zope-interface@1.0";
        assert_eq!(norm_purl("pkg:pypi/Zope.Interface@1.0?x=y"), normalized);
        assert_eq!(norm_purl(normalized), normalized);
        assert_eq!(
            norm_purl("pkg:pypi/zope_interface"),
            "pkg:pypi/zope-interface"
        );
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
        assert_eq!(res.matches[1].vex_status.as_deref(), Some("affected"));
        assert_eq!(res.matches[0].vex_status, None);
        assert_eq!(res.triaged.len(), 1);
        assert_eq!(res.triaged[0].purl, "pkg:cargo/a@1.0.0");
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
        assert_eq!(res.triaged[0].vex_status.as_deref(), Some("false_positive"));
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
            // Only `fixed` gets a note, because the advisory says otherwise.
            let notes: Vec<_> = warnings
                .iter()
                .filter(|w| !w.contains("is fixed in"))
                .collect();
            assert_eq!(notes.len(), suppressed, "{warnings:?}");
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
    fn a_status_is_carried_over_only_when_a_statement_gives_it() {
        let (jan, june) = (json!("2026-01-01T00:00:00Z"), json!("2026-06-01T00:00:00Z"));
        let id = "CVE-2024-1";
        let on = |purl: &str, status: &str, time: &Value| {
            let doc = json!({ "@context": "x", "statements": [{
                "vulnerability": { "name": id }, "status": status, "timestamp": time,
                "action_statement": "Update.", "products": [{ "@id": purl }] }] });
            VexInput::parse(&doc.to_string()).expect("parse")
        };
        let one = |status: &str, time: &Value| on(PURL, status, time);
        let none = Value::Null;
        for (files, expected) in [
            (vec![], None),
            (vec![one("affected", &none)], Some("affected")),
            (vec![one("fixed", &none)], Some("fixed")),
            (vec![one("typo", &none)], None),
            (
                vec![cyclonedx("resolved", "2026-01-01T00:00:00Z")],
                Some("resolved"),
            ),
            // The newer statement replaces the older one, whatever it says.
            (
                vec![one("affected", &jan), one("fixed", &june)],
                Some("fixed"),
            ),
            (
                vec![one("fixed", &jan), one("affected", &june)],
                Some("affected"),
            ),
            (
                vec![one("not_affected", &jan), one("fixed", &june)],
                Some("fixed"),
            ),
            // Without an order the finding counts as affected.
            (
                vec![one("affected", &none), one("fixed", &june)],
                Some("affected"),
            ),
            (
                vec![one("affected", &jan), one("under_investigation", &jan)],
                Some("affected"),
            ),
            // The finding stays open, with the status of the statement that keeps it open.
            (
                vec![one("not_affected", &jan), one("affected", &jan)],
                Some("affected"),
            ),
            (
                vec![
                    one("not_affected", &june),
                    one("under_investigation", &none),
                    one("affected", &jan),
                ],
                Some("under_investigation"),
            ),
            (vec![one("not_affected", &jan), one("typo", &jan)], None),
            // `fixed` without a version does not say that this one is.
            (vec![on("pkg:npm/lodash", "fixed", &none)], None),
            (
                vec![on("pkg:npm/lodash", "affected", &none)],
                Some("affected"),
            ),
        ] {
            for reversed in [false, true] {
                let mut files = files.clone();
                if reversed {
                    files.reverse();
                }
                let mut vex = VexInput::default();
                files.iter().for_each(|file| vex.extend(file.clone()));
                let mut res = result(vec![vuln(PURL, id)]);
                assert_eq!(vex.apply(&mut res), 0);
                assert!(res.triaged.is_empty());
                let found = &res.matches[0];
                assert_eq!(found.vex_status.as_deref(), expected, "{files:?}");
                assert_eq!(found.triage.is_some(), expected.is_some());
                if expected == Some("affected") {
                    let action = found
                        .triage
                        .as_ref()
                        .and_then(|t| t.action_statement.as_deref());
                    assert_eq!(action, Some("Update."));
                }
            }
        }
    }

    #[test]
    fn every_cve_of_a_partly_covered_advisory_gets_its_own_statement() {
        use crate::report::{render_csaf, render_openvex, render_vex};

        let found: VulnMatch = serde_json::from_value(json!({
            "purl": PURL, "osv_id": "DSA-1-1", "cve_id": "CVE-2024-0011", "in_kev": true,
            "aliases": ["CVE-2024-0011"], "severity": "HIGH",
            "upstream": ["CVE-2024-0011", "CVE-2024-0012", "CVE-2024-0013"],
            "cves": [{ "cve_id": "CVE-2024-0011", "in_kev": true, "euvd_id": "EUVD-1" },
                { "cve_id": "CVE-2024-0012" }, { "cve_id": "CVE-2024-0013" }],
        }))
        .expect("vuln");
        let doc = json!({ "@context": "x", "timestamp": "2026-01-01T00:00:00Z", "statements": [
            { "vulnerability": { "name": "CVE-2024-0011" }, "status": "not_affected",
                "justification": "inline_mitigations_already_exist",
                "impact_statement": "Blocked.", "products": [{ "@id": PURL }] },
            { "vulnerability": { "name": "CVE-2024-0012" }, "status": "affected",
                "action_statement": "Disable it.", "products": [{ "@id": PURL }] },
        ] });
        let mut res = result(vec![found]);
        assert_eq!(
            VexInput::parse(&doc.to_string())
                .expect("parse")
                .apply(&mut res),
            0
        );
        assert_eq!((res.matches.len(), res.triaged.len()), (1, 1));
        assert!(res.kev_hits().is_empty());
        assert!(!res.fails(crate::models::FailOn::Kev));
        // The CVEs left have different statuses, so the finding has none.
        assert_eq!(res.matches[0].vex_status, None);
        assert_eq!(res.triaged[0].cve_id.as_deref(), Some("CVE-2024-0011"));
        assert!(res.triaged[0].in_kev);

        // The same after a round trip through the stored report.
        let text = serde_json::to_string(&res).expect("JSON");
        let res: ScanResult = serde_json::from_str(&text).expect("report");

        let openvex = render_openvex(&res);
        let statements = openvex["statements"].as_array().expect("statements");
        assert_eq!(statements.len(), 3);
        assert_eq!(
            statements[0]["vulnerability"],
            json!({ "name": "CVE-2024-0011", "aliases": ["EUVD-1"] })
        );
        assert_eq!(statements[0]["status"], "not_affected");
        assert_eq!(
            statements[0]["justification"],
            "inline_mitigations_already_exist"
        );
        assert_eq!(statements[0]["impact_statement"], "Blocked.");
        assert_eq!(statements[0]["timestamp"], "2026-01-01T00:00:00Z");
        assert_eq!(
            statements[1]["vulnerability"],
            json!({ "name": "CVE-2024-0012" })
        );
        assert_eq!(statements[1]["status"], "affected");
        assert_eq!(statements[1]["action_statement"], "Disable it.");
        assert_eq!(
            statements[2]["vulnerability"],
            json!({ "name": "CVE-2024-0013" })
        );
        assert_eq!(statements[2]["status"], "under_investigation");
        assert_eq!(statements[2].get("timestamp"), None);

        let csaf = &render_csaf(&res)["vulnerabilities"];
        assert_eq!(
            csaf[0]["product_status"],
            json!({ "known_not_affected": ["CSAFPID-0001"] })
        );
        assert_eq!(
            csaf[0]["flags"][0]["label"],
            "inline_mitigations_already_exist"
        );
        assert_eq!(csaf[0]["threats"][0]["details"], "Blocked.");
        assert_eq!(
            csaf[1]["product_status"],
            json!({ "known_affected": ["CSAFPID-0001"] })
        );
        assert_eq!(csaf[1]["remediations"][0]["details"], "Disable it.");
        assert_eq!(
            csaf[2]["product_status"],
            json!({ "under_investigation": ["CSAFPID-0001"] })
        );

        let cdx = &render_vex(&res)["vulnerabilities"];
        assert_eq!(cdx[0]["analysis"]["state"], "not_affected");
        // CycloneDX has no code for this one.
        assert_eq!(cdx[0]["analysis"].get("justification"), None);
        assert_eq!(
            cdx[0]["analysis"]["detail"],
            "Blocked. Justification: inline_mitigations_already_exist."
        );
        assert_eq!(cdx[1]["analysis"]["state"], "exploitable");
        assert_eq!(cdx[1]["recommendation"], "Disable it.");
        assert_eq!(cdx[2]["analysis"], json!({ "state": "in_triage" }));

        // What Ward writes gives the same decisions when it is read again.
        for doc in [openvex, render_vex(&res)] {
            let mut again = result(vec![
                serde_json::from_value(json!({
                    "purl": PURL, "osv_id": "DSA-1-1", "cve_id": "CVE-2024-0011",
                    "upstream": ["CVE-2024-0011", "CVE-2024-0012", "CVE-2024-0013"],
                }))
                .expect("vuln"),
            ]);
            VexInput::parse(&doc.to_string())
                .expect("parse")
                .apply(&mut again);
            assert_eq!(again.triaged.len(), 1);
            assert!(again.warnings[0].ends_with("not covered: CVE-2024-0012, CVE-2024-0013"));
        }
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
    fn the_vex_formats_publish_the_status_that_wins_a_contradiction() {
        let jan = "2026-01-01T00:00:00Z";
        let doc = json!({ "@context": "x", "timestamp": jan, "statements": [
            { "vulnerability": { "name": "CVE-2024-1" }, "status": "affected",
                "action_statement": "Upgrade.", "products": [{ "@id": PURL }] },
            { "vulnerability": { "name": "CVE-2024-1" }, "status": "not_affected",
                "justification": "component_not_present", "products": [{ "@id": PURL }] },
        ] });
        let mut res = result(vec![vuln(PURL, "CVE-2024-1")]);
        let vex = VexInput::parse(&doc.to_string()).expect("parse");
        assert_eq!(vex.apply(&mut res), 0);
        assert!(res.warnings[0].contains("contradict each other"));
        let openvex = &crate::report::render_openvex(&res)["statements"][0];
        assert_eq!(openvex["status"], "affected");
        assert_eq!(openvex["action_statement"], "Upgrade.");
        assert_eq!(openvex["timestamp"], jan);
        let cdx = &crate::report::render_vex(&res)["vulnerabilities"][0];
        assert_eq!(cdx["analysis"]["state"], "exploitable");
        assert_eq!(cdx["recommendation"], "Upgrade.");
        let csaf = &crate::report::render_csaf(&res)["vulnerabilities"][0];
        assert_eq!(csaf["remediations"][0]["details"], "Upgrade.");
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
            let triaged = &res.triaged[0];
            assert_eq!(triaged.cve_id.as_deref(), Some(id));
            // Exploitation and EUVD ID are those of this CVE, not of the advisory.
            if let Some(status) = triaged.cves.first() {
                assert_eq!(triaged.in_kev, status.in_kev);
                assert_eq!(triaged.kev_due_date, status.kev_due_date);
                assert_eq!(triaged.euvd_id, status.euvd_id);
                assert_eq!(triaged.aliases.first(), status.euvd_id.as_ref());
            }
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
    fn the_entries_for_the_cves_of_an_advisory_do_not_repeat_all_of_them() {
        let size = |count: usize| {
            let ids: Vec<String> = (0..count)
                .map(|i| format!("CVE-2024-{}", 10000 + i))
                .collect();
            let statuses: Vec<Value> = ids.iter().map(|id| json!({ "cve_id": id })).collect();
            let found: VulnMatch = serde_json::from_value(json!({
                "purl": PURL, "osv_id": "DSA-1-1", "cve_id": ids[0],
                "upstream": ids, "cves": statuses,
            }))
            .expect("vuln");
            let vex = openvex(Value::Null, &[("DSA-1-1", "not_affected", Value::Null)]);
            let mut res = result(vec![found]);
            assert_eq!(vex.apply(&mut res), 1);
            assert_eq!(res.triaged.len(), count);
            assert_eq!(res.triaged[1].advisory_cves, Some(count));
            let exported = crate::report::triage::statements(res.triaged.iter());
            assert_eq!(exported.len(), count);
            [&res.triaged, &exported].map(|list| serde_json::to_string(list).expect("JSON").len())
        };
        for (small, large) in size(50).into_iter().zip(size(500)) {
            assert!(
                large < small * 11,
                "{small} bytes for 50 CVEs, {large} for 500"
            );
        }
    }

    #[test]
    fn unknown_documents_are_rejected() {
        assert!(VexInput::parse("{}").is_err());
        assert!(VexInput::parse("not json").is_err());
    }

    #[test]
    fn a_decision_on_a_vulnerability_leaves_malware_open() {
        let purl = "pkg:npm/x@1.0.0";
        let records = vec![
            json!({"id": "GHSA-aaaa-aaaa-aaaa", "aliases": ["CVE-2024-1111"]}),
            json!({"id": "MAL-2024-1", "aliases": ["CVE-2024-1111"]}),
        ];
        let vex = json!({
            "@context": "https://openvex.dev/ns/v0.2.0", "statements": [{
                "vulnerability": {"name": "GHSA-aaaa-aaaa-aaaa"}, "status": "not_affected",
                "justification": "vulnerable_code_not_present", "products": [{"@id": purl}],
            }],
        });
        let mut result = result(crate::matcher::findings(purl, records));
        let vex = VexInput::parse(&vex.to_string()).expect("vex");
        assert_eq!(vex.apply(&mut result), 1);
        assert!(result.matches.len() == 1 && result.matches[0].is_malicious());
    }

    #[test]
    fn a_decision_on_another_cve_does_not_count_through_an_alias_of_a_merged_advisory() {
        let purl = "pkg:pypi/x@1.0.0";
        let left = |name: &str, aliases: &[&str]| {
            let records = vec![
                json!({"id": "GHSA-aaaa-aaaa-aaaa", "aliases": ["CVE-2024-2222"]}),
                json!({"id": "PYSEC-2024-1", "aliases": ["CVE-2024-2222", "GHSA-bbbb-bbbb-bbbb"]}),
            ];
            let vex = json!({
                "@context": "https://openvex.dev/ns/v0.2.0", "statements": [{
                    "vulnerability": {"name": name, "aliases": aliases}, "status": "not_affected",
                    "justification": "vulnerable_code_not_present", "products": [{"@id": purl}],
                }],
            });
            let mut result = result(crate::matcher::findings(purl, records));
            assert_eq!(result.matches.len(), 1);
            let vex = VexInput::parse(&vex.to_string()).expect("vex");
            vex.apply(&mut result);
            result.matches.len()
        };
        assert_eq!(left("CVE-2024-1111", &["GHSA-bbbb-bbbb-bbbb"]), 1);
        assert_eq!(left("CVE-2024-2222", &["GHSA-bbbb-bbbb-bbbb"]), 0);
        assert_eq!(left("PYSEC-2024-1", &[]), 0);
    }

    #[test]
    fn a_decision_on_a_merged_advisory_counts_only_for_the_problem_it_names() {
        let purl = "pkg:deb/debian/x@1";
        let row = |cve: &str| -> VulnMatch {
            serde_json::from_value(json!({
                "purl": purl, "osv_id": format!("DEBIAN-{cve}"), "cve_id": cve, "upstream": [cve],
                "merged_advisories": [
                    {"id": "DSA-1", "covers_others": true}, {"id": format!("DLA-{cve}")},
                ],
            }))
            .expect("row")
        };
        let open_after = |name: &str, aliases: &[&str]| {
            let vex = json!({
                "@context": "https://openvex.dev/ns/v0.2.0", "statements": [{
                    "vulnerability": {"name": name, "aliases": aliases}, "status": "not_affected",
                    "justification": "vulnerable_code_not_present", "products": [{"@id": purl}],
                }],
            });
            let mut result = result(vec![row("CVE-2024-1"), row("CVE-2024-2")]);
            let vex = VexInput::parse(&vex.to_string()).expect("vex");
            vex.apply(&mut result);
            let open = result.matches.into_iter().filter_map(|m| m.cve_id);
            open.collect::<Vec<_>>()
        };
        // Nobody decided on the CVEs of an advisory that is about several.
        assert_eq!(open_after("DSA-1", &[]).len(), 2);
        assert!(open_after("DSA-1", &["CVE-2024-1", "CVE-2024-2"]).is_empty());
        assert_eq!(open_after("DLA-CVE-2024-1", &[]), ["CVE-2024-2"]);
        assert_eq!(open_after("DSA-1", &["CVE-2024-1"]), ["CVE-2024-2"]);
        assert_eq!(open_after("CVE-2024-1", &["DSA-1"]), ["CVE-2024-2"]);
        assert_eq!(open_after("DEBIAN-CVE-2024-2", &[]), ["CVE-2024-1"]);
        assert_eq!(open_after("CVE-2024-3", &["DSA-1"]).len(), 2);
    }

    #[test]
    fn a_statement_on_a_shared_advisory_reopens_but_does_not_call_every_cve_fixed() {
        let purl = "pkg:deb/debian/x@1";
        // Open CVEs, and what is said about them, after statements in the order of their dates.
        let after = |cves: &[&str], statements: &[(&str, &[&str], &str)]| {
            let found = json!({
                "purl": purl, "osv_id": "OSV-1", "cve_id": cves[0], "upstream": cves,
                "cves": cves.iter().map(|id| json!({"cve_id": id})).collect::<Vec<_>>(),
                "aliases": ["SHARED-1"], "merged_advisories": [{"id": "DSA-1", "covers_others": true}],
            });
            let statements: Vec<Value> = (1..)
                .zip(statements)
                .map(|(day, (name, aliases, status))| {
                    json!({
                        "vulnerability": {"name": name, "aliases": aliases}, "status": status,
                        "timestamp": format!("2026-01-0{day}T00:00:00Z"),
                        "justification": "vulnerable_code_not_present", "products": [{"@id": purl}],
                    })
                })
                .collect();
            let vex =
                json!({"@context": "https://openvex.dev/ns/v0.2.0", "statements": statements});
            let mut result = result(vec![serde_json::from_value(found).expect("finding")]);
            let vex = VexInput::parse(&vex.to_string()).expect("vex");
            vex.apply(&mut result);
            let open = result.matches.first();
            open.map(|m| {
                (
                    m.vex_status.clone(),
                    m.cves.iter().map(|c| c.vex_status.clone()).collect(),
                )
            })
        };
        type Said = Option<(Option<String>, Vec<Option<String>>)>;
        let said = |status: &str| Some(status.to_string());
        let one = ["CVE-2024-1"];
        let ruled_out = ("CVE-2024-1", &[][..], "not_affected");
        assert_eq!(after(&one, &[ruled_out]), None as Said);
        let reopened: Said = after(&one, &[ruled_out, ("DSA-1", &[], "affected")]);
        assert_eq!(reopened.expect("open").0, said("affected"));
        // This one is about another problem of the advisory.
        let other = ("CVE-2024-3", &["DSA-1"][..], "affected");
        assert_eq!(after(&one, &[ruled_out, other]), None as Said);

        let two = ["CVE-2024-1", "CVE-2024-2"];
        let affected = ("CVE-2024-1", &[][..], "affected");
        for fixed in [
            ("SHARED-1", &[][..], "fixed"),
            ("CVE-2024-9", &["SHARED-1"][..], "fixed"),
        ] {
            let open: Said = after(&two, &[affected, fixed]);
            assert_eq!(open.expect("open").1, [said("affected"), None], "{fixed:?}");
        }
    }
}
