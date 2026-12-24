//! Record triage decisions in an OpenVEX file, and list those it holds.
//!
//! A decision is added as a new statement with its own time. Earlier ones stay in the file as the
//! history: [`VexInput`] lets the newest one count. The module only works on text, and the caller
//! writes the file.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::{
    Assertion, ROOT_FILE, Status, Verdict, VexInput, norm_purl, separate_cves, without_version,
};
use crate::error::{Result, WardError};
use crate::models::{Triage, VulnMatch};
use crate::review::Report;
use crate::sbom::purl::normalize_purl;

/// The statuses of OpenVEX 0.2.0.
pub const STATUSES: [&str; 4] = ["not_affected", "affected", "fixed", "under_investigation"];

/// The justifications that OpenVEX 0.2.0 has for `not_affected`.
pub const JUSTIFICATIONS: [&str; 5] = [
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
];

const CONTEXT: &str = "https://openvex.dev/ns/v0.2.0";

/// Fields the schema allows in a document and in a statement.
const DOCUMENT_FIELDS: [&str; 9] = [
    "@context",
    "@id",
    "author",
    "last_updated",
    "role",
    "statements",
    "timestamp",
    "tooling",
    "version",
];
const STATEMENT_FIELDS: [&str; 13] = [
    "@id",
    "action_statement",
    "action_statement_timestamp",
    "impact_statement",
    "justification",
    "last_updated",
    "products",
    "status",
    "status_notes",
    "supplier",
    "timestamp",
    "version",
    "vulnerability",
];

/// What was decided about a vulnerability in some packages.
#[derive(Debug, Clone, Default)]
pub struct Decision {
    /// CVE or advisory ID, as the report or one of its aliases names it.
    pub id: String,
    /// One of [`STATUSES`].
    pub status: String,
    /// One of [`JUSTIFICATIONS`]; required for `not_affected`, and only allowed there.
    pub justification: Option<String>,
    /// Why the vulnerability has no impact, for `not_affected`.
    pub impact_statement: Option<String>,
    /// What to do about it; required for `affected`, and only allowed there.
    pub action_statement: Option<String>,
    /// How the decision was made.
    pub notes: Option<String>,
    /// PURLs of the packages. Without any, all those the report has the vulnerability for.
    pub products: Vec<String>,
    /// Accept an ID and products that the report does not have.
    pub force: bool,
}

/// A file with a new decision, and what was recorded.
#[derive(Debug, Clone)]
pub struct Recorded {
    /// The new content of the file.
    pub text: String,
    /// The new version of the document.
    pub version: u64,
    /// The name of the vulnerability in the statement.
    pub name: String,
    /// Its other names there.
    pub aliases: Vec<String>,
    /// The products, each with the projects of the report that have the finding.
    pub products: Vec<(String, Vec<String>)>,
    /// Every vulnerability of the report that the statement decides, with the advisories that name it
    /// there. Without `products`, as these are always packages of the statement.
    pub decides: Vec<(String, Vec<String>)>,
    /// Other CVEs of the same advisories, which it does not decide.
    pub not_decided: Vec<String>,
    /// The earlier decisions that the new one takes the place of. They are still in the file.
    pub replaced: Vec<Listed>,
    /// What the user should know.
    pub notes: Vec<String>,
}

/// How a statement relates to the findings of a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// There is nothing to compare with: no report, or it did not look up the packages.
    NotChecked,
    /// Ward cannot use the statement: it names no vulnerability, or no product by its PURL.
    Unusable,
    /// The report has no finding that the statement is about.
    NoFinding,
    /// It is about `findings`, but other statements decide all of them.
    Replaced {
        /// Number of findings.
        findings: usize,
    },
    /// It is about `findings`, and gives `decided` of them their status.
    Decides {
        /// Number of findings.
        findings: usize,
        /// Number of findings whose status is that of the statement.
        decided: usize,
        /// Number of those of which other statements decide some of the CVEs that it is about.
        in_part: usize,
    },
}

/// One statement of a file, for people.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// Name of the vulnerability, empty when there is none.
    pub name: String,
    /// The status as written.
    pub status: String,
    /// Justification and the texts of the statement.
    pub reason: Vec<String>,
    /// PURLs or other identifiers.
    pub products: Vec<String>,
    /// When it was decided, or that this cannot be read.
    pub time: Option<Timestamp>,
    /// Whether it still is about a finding.
    pub standing: Standing,
}

fn error(message: impl Into<String>) -> WardError {
    WardError::Config(message.into())
}

fn given(text: &Option<String>) -> Option<&str> {
    text.as_deref().map(str::trim).filter(|t| !t.is_empty())
}

/// The findings of a report, open or ruled out, with the path of their project.
fn findings(report: &Report) -> Vec<(&str, &VulnMatch)> {
    match report {
        Report::Single(scan) => scan.all_findings().map(|m| ("", m)).collect(),
        Report::Workspace(ws) => ws
            .projects
            .iter()
            .flat_map(|p| {
                let path = p.relative_path.as_str();
                p.result.all_findings().map(move |m| (path, m))
            })
            .collect(),
    }
}

/// Whether a statement on `id` would be one on the finding `m`. One that can close a finding has to
/// name it more exactly than others.
fn names(id: &str, m: &VulnMatch, status: Status) -> bool {
    let probe = VexInput {
        assertions: vec![Assertion {
            ids: vec![id.to_ascii_lowercase()],
            purls: vec![norm_purl(&m.purl)],
            status,
            state: Some("affected"),
            triage: Triage::default(),
        }],
    };
    let verdict = VexInput::verdict(&probe.by_purl(), m);
    !verdict.noted.is_empty() || !verdict.covered.is_empty()
}

/// The identifiers of the components that `report` did not look up, as [`norm_purl`] spells them, also
/// without the version. A decision on one of them that matches nothing was not checked.
fn unverified(report: &Report) -> BTreeSet<String> {
    let scans: Vec<_> = match report {
        Report::Single(scan) => vec![scan.as_ref()],
        Report::Workspace(ws) => ws.projects.iter().map(|p| &p.result).collect(),
    };
    let components = scans.into_iter().flat_map(|s| &s.unverified_components);
    components
        .filter_map(|c| c.purl.as_deref().map(norm_purl))
        .flat_map(|purl| [without_version(&purl).to_string(), purl])
        .collect()
}

/// The vulnerabilities whose status in `verdict` is that of `statement`.
fn decided_by(statement: &Assertion, verdict: &Verdict<'_>) -> BTreeSet<String> {
    let used = verdict.covered.iter().chain(&verdict.noted);
    used.filter(|(_, by)| std::ptr::eq(*by, statement))
        .map(|(id, _)| id.clone())
        .collect()
}

/// The vulnerabilities of `m` that `statement` is about: those it decides when it is the only one.
fn about(statement: &Assertion, m: &VulnMatch) -> BTreeSet<String> {
    let alone = VexInput {
        assertions: vec![statement.clone()],
    };
    let verdict = VexInput::verdict(&alone.by_purl(), m);
    decided_by(&alone.assertions[0], &verdict)
}

/// Refuse what OpenVEX does not allow, or has no place for.
fn check(decision: &Decision) -> Result<()> {
    let status = decision.status.as_str();
    if !STATUSES.contains(&status) {
        return Err(error(format!(
            "`{status}` is not a status of OpenVEX. Use one of: {}.",
            STATUSES.join(", ")
        )));
    }
    let id = decision.id.as_str();
    if id.is_empty() || id.contains(|c: char| c.is_whitespace() || c.is_control()) {
        return Err(error(format!("`{id}` is not a vulnerability ID.")));
    }
    let justification = given(&decision.justification);
    if status == "not_affected" {
        match justification {
            None => {
                return Err(error(format!(
                    "not_affected needs a justification. Use one of: {}.",
                    JUSTIFICATIONS.join(", ")
                )));
            }
            Some(code) if !JUSTIFICATIONS.contains(&code) => {
                return Err(error(format!(
                    "`{code}` is not a justification of OpenVEX. Use one of: {}.",
                    JUSTIFICATIONS.join(", ")
                )));
            }
            Some(_) => {}
        }
    } else if justification.is_some() || given(&decision.impact_statement).is_some() {
        return Err(error(format!(
            "A justification and an impact statement are only for not_affected, not for {status}. Use the notes for a reason."
        )));
    }
    let has_action = given(&decision.action_statement).is_some();
    match (status == "affected", has_action) {
        (true, false) => Err(error(
            "affected needs an action statement: OpenVEX requires what to do about the vulnerability.",
        )),
        (false, true) => Err(error(format!(
            "An action statement is only for affected, not for {status}. Use the notes instead."
        ))),
        _ => Ok(()),
    }
}

/// Why `statement` is no valid statement of OpenVEX 0.2.0, as far as Ward checks it.
fn statement_problem(statement: &Value) -> Option<String> {
    let Some(fields) = statement.as_object() else {
        return Some("it is not an object".to_string());
    };
    if let Some(field) = fields
        .keys()
        .find(|field| !STATEMENT_FIELDS.contains(&field.as_str()))
    {
        return Some(format!("the field `{field}` is not known"));
    }
    if !statement["vulnerability"]["name"].is_string() {
        return Some("`vulnerability` has no `name`".to_string());
    }
    let status = statement["status"].as_str().unwrap_or_default();
    if !STATUSES.contains(&status) {
        return Some(format!("the status `{status}` is not known"));
    }
    let code = fields.get("justification");
    if code.is_some_and(|code| !code.as_str().is_some_and(|c| JUSTIFICATIONS.contains(&c))) {
        return Some("the justification is not known".to_string());
    }
    if status == "not_affected" && code.is_none() && !statement["impact_statement"].is_string() {
        return Some("it has no justification and no impact statement".to_string());
    }
    if status == "affected" && !statement["action_statement"].is_string() {
        return Some("it has no action statement".to_string());
    }
    let products = fields.get("products").map(|products| products.as_array());
    let is_identified =
        |product: &Value| product["@id"].is_string() || product["identifiers"].is_object();
    match products {
        Some(None) => Some("`products` is not a list".to_string()),
        Some(Some(products)) if !products.iter().all(is_identified) => {
            Some("a product has no identifier".to_string())
        }
        _ => None,
    }
}

/// Read a file to add to. What cannot be a valid document afterwards is refused, not repaired: a
/// guess could change what others decided.
fn read_document(text: &str) -> Result<Map<String, Value>> {
    let refuse = |reason: String| {
        error(format!(
            "The existing file is not a valid OpenVEX 0.2.0 document: {reason}. Fix it first; nothing was written."
        ))
    };
    let document: Value = serde_json::from_str(text).map_err(|e| refuse(e.to_string()))?;
    let Value::Object(document) = document else {
        return Err(refuse("it is not an object".to_string()));
    };
    if let Some(field) = document
        .keys()
        .find(|field| !DOCUMENT_FIELDS.contains(&field.as_str()))
    {
        return Err(refuse(format!("the field `{field}` is not known")));
    }
    let context = document.get("@context").and_then(Value::as_str);
    if !context.is_some_and(|c| c == "https://openvex.dev/ns" || c.starts_with(CONTEXT)) {
        return Err(refuse(format!("its `@context` is not `{CONTEXT}`")));
    }
    for field in ["@id", "author", "timestamp"] {
        if !document.get(field).is_some_and(Value::is_string) {
            return Err(refuse(format!("`{field}` is missing")));
        }
    }
    if super::time_of(&json!(document), "timestamp")
        .flatten()
        .is_none()
    {
        return Err(refuse("`timestamp` cannot be read".to_string()));
    }
    let version = document.get("version").and_then(Value::as_u64);
    if version.is_none_or(|version| version == 0) {
        return Err(refuse("`version` is no positive integer".to_string()));
    }
    let Some(statements) = document.get("statements").and_then(Value::as_array) else {
        return Err(refuse("`statements` is not a list".to_string()));
    };
    for (at, statement) in statements.iter().enumerate() {
        if let Some(problem) = statement_problem(statement) {
            return Err(refuse(format!("statement {}: {problem}", at + 1)));
        }
    }
    Ok(document)
}

/// The name for a decision on `id` about `matched` findings, and the other names that stand for the
/// same vulnerability.
///
/// An advisory about several CVEs keeps its own name, as the decision is about all of them, and a
/// CVE of it gets no alias: that would extend the decision to the others. The same holds for an alias
/// that also names one of the `unmatched` findings of the packages.
fn names_for(
    id: &str,
    matched: &[(&str, &VulnMatch)],
    unmatched: &[&VulnMatch],
) -> (String, Vec<String>) {
    let spelled = matched.iter().find_map(|(_, m)| {
        let own = [&m.cve_id, &m.osv_id, &m.euvd_id].into_iter().flatten();
        let merged = m.merged_advisories.iter().map(|other| &other.id);
        own.chain(&m.aliases)
            .chain(&m.upstream)
            .chain(merged)
            .find(|other| other.eq_ignore_ascii_case(id))
            .cloned()
    });
    let is_cve = |id: &str| id.to_ascii_uppercase().starts_with("CVE-");
    let id = spelled.unwrap_or_else(|| match is_cve(id) {
        true => id.to_ascii_uppercase(),
        false => id.to_string(),
    });
    let is_single = |m: &VulnMatch| {
        separate_cves(m).is_empty() && m.advisory_cves.is_none_or(|covered| covered <= 1)
    };
    if matched.is_empty() || !matched.iter().all(|(_, m)| is_single(m)) {
        return (id, Vec::new());
    }
    let cves: BTreeSet<&String> = matched
        .iter()
        .filter_map(|(_, m)| m.cve_id.as_ref())
        .collect();
    let all_have_one = matched.iter().all(|(_, m)| m.cve_id.is_some());
    let name = match cves.first() {
        Some(cve) if !is_cve(&id) && cves.len() == 1 && all_have_one => (*cve).clone(),
        _ => id.clone(),
    };
    let own = matched.iter().filter_map(|(_, m)| m.osv_id.clone());
    let mut aliases: BTreeSet<String> = own.chain([id]).collect();
    aliases.retain(|alias| {
        *alias != name && !is_cve(alias) && !unmatched.iter().any(|m| names(alias, m, Status::Open))
    });
    (name, aliases.into_iter().collect())
}

/// Why the report has no finding for `id`, and what helps.
fn not_found(id: &str, report: Option<&Report>, all: &[(&str, &VulnMatch)]) -> WardError {
    let Some(report) = report else {
        return error(
            "There is no scan to take the packages from. Run `ward scan` first, name a report with --report, or use --force with --product.",
        );
    };
    if report.not_looked_up() {
        return error(format!(
            "The report of `{}` from {} only took the inventory (--sbom-only), so it has no findings to decide on. Run `ward scan` without --sbom-only, name another report with --report, or use --force with --product.",
            report.target(),
            report.scanned_at()
        ));
    }
    let covering: BTreeSet<String> = all
        .iter()
        .filter(|(_, m)| {
            let merged = m.merged_advisories.iter().map(|other| &other.id);
            let mut others = merged.chain(&m.aliases);
            others.any(|other| other.eq_ignore_ascii_case(id))
        })
        .flat_map(|(_, m)| match separate_cves(m) {
            cves if cves.is_empty() => m.cve_id.clone().into_iter().collect(),
            cves => cves,
        })
        .collect();
    if !covering.is_empty() {
        let covering: Vec<String> = covering.into_iter().take(10).collect();
        return error(format!(
            "{id} is an advisory about several vulnerabilities, which the report lists one by one. Decide on one of: {}.",
            covering.join(", ")
        ));
    }
    let incomplete = match unverified(report).is_empty() {
        true => "",
        false => " That scan could not look up every package, so the finding can be missing.",
    };
    error(format!(
        "The report of `{}` from {} has no finding {id}.{incomplete} Check the ID, or use --force with --product.",
        report.target(),
        report.scanned_at()
    ))
}

/// The products of the statement, by their normalized PURL, with the projects that have them.
type Products = BTreeMap<String, (String, BTreeSet<String>)>;

fn products_for(
    decision: &Decision,
    matched: &[(&str, &VulnMatch)],
    is_compared: bool,
    notes: &mut Vec<String>,
) -> Result<Products> {
    let mut found = Products::new();
    for (project, m) in matched {
        let known = found.entry(norm_purl(&m.purl));
        let (_, projects) = known.or_insert_with(|| (m.purl.clone(), BTreeSet::new()));
        if !project.is_empty() {
            projects.insert((*project).to_string());
        }
    }
    if decision.products.is_empty() {
        if found.is_empty() {
            return Err(error(format!(
                "The report has no package with {}, so name it with --product.",
                decision.id
            )));
        }
        return Ok(found);
    }
    let mut chosen = Products::new();
    for raw in &decision.products {
        let raw = raw.trim();
        let key = norm_purl(raw);
        if let Some(known) = found.get(&key) {
            chosen.insert(key, known.clone());
            continue;
        }
        if normalize_purl(Some(raw)).is_none() {
            return Err(error(format!("`{raw}` is not a package URL (PURL).")));
        }
        if !decision.force {
            let known: Vec<&str> = found.values().map(|(purl, _)| purl.as_str()).collect();
            let more = known.len().saturating_sub(10);
            let more = (more > 0).then(|| format!(" and {more} more"));
            return Err(error(format!(
                "The report does not have {} for {raw}, only for: {}{}. Use --force to record it anyway.",
                decision.id,
                known[..known.len().min(10)].join(", "),
                more.unwrap_or_default()
            )));
        }
        if without_version(&key) == key {
            notes.push(format!(
                "{raw} has no version. Ward uses such a statement only to reopen a finding, never to rule one out."
            ));
        }
        if is_compared {
            notes.push(format!(
                "The report does not have {} for {raw}.",
                decision.id
            ));
        }
        chosen.insert(key, (raw.to_string(), BTreeSet::new()));
    }
    Ok(chosen)
}

/// Add `decision` to the OpenVEX document `existing`, or to a new one, at the time `now`.
///
/// The products come from `report` unless the decision names them. Nothing is recorded that Ward
/// would not follow for the findings of the report, for example because an existing statement has a
/// later time. `author` is that of a new file; the one of an existing file must not differ.
pub fn record(
    existing: Option<&str>,
    report: Option<&Report>,
    decision: &Decision,
    author: Option<&str>,
    now: Timestamp,
) -> Result<Recorded> {
    check(decision)?;
    let id = decision.id.trim();
    let all = report.map(findings).unwrap_or_default();
    let is_compared = report.is_some_and(|report| !report.not_looked_up());
    let status = match decision.status.as_str() {
        "not_affected" => Status::NotAffected,
        "fixed" => Status::Fixed,
        _ => Status::Open,
    };
    let names_it = |m: &VulnMatch| names(id, m, status);
    let matched: Vec<(&str, &VulnMatch)> =
        all.iter().filter(|(_, m)| names_it(m)).copied().collect();
    if matched.is_empty() && !decision.force {
        return Err(not_found(id, report, &all));
    }
    let mut notes = Vec::new();
    if matched.is_empty() {
        notes.push(match report {
            Some(_) if is_compared => format!("The report has no finding {id}."),
            Some(_) => {
                "The report only took the inventory (--sbom-only), so nothing was compared with it."
                    .to_string()
            }
            None => "There is no report, so nothing was compared with it.".to_string(),
        });
    }
    let products = products_for(decision, &matched, is_compared, &mut notes)?;
    let chosen: Vec<(&str, &VulnMatch)> = matched
        .into_iter()
        .filter(|(_, m)| products.contains_key(&norm_purl(&m.purl)))
        .collect();
    let unmatched: Vec<&VulnMatch> = all
        .iter()
        .map(|(_, m)| *m)
        .filter(|m| products.contains_key(&norm_purl(&m.purl)) && !names_it(m))
        .collect();
    let (name, aliases) = names_for(id, &chosen, &unmatched);

    let author = author.map(str::trim).filter(|author| !author.is_empty());
    let mut document = match existing {
        Some(text) => {
            let mut document = read_document(text)?;
            let known = document.get("author").and_then(Value::as_str).unwrap_or("");
            if author.is_some_and(|author| author != known) {
                return Err(error(format!(
                    "The author of the existing file is `{known}`, which counts for all its statements. Leave out --author."
                )));
            }
            let version = document.get("version").and_then(Value::as_u64).unwrap_or(0);
            document.insert("version".to_string(), json!(version.saturating_add(1)));
            // The time of the document stays: it is that of the statements without their own.
            document.insert("last_updated".to_string(), json!(now.to_string()));
            document
        }
        None => {
            if author.is_none() {
                notes.push(
                    "The author of the new file is `Unknown Author`. Name yourself in its `author` field."
                        .to_string(),
                );
            }
            Map::from_iter([
                ("@context".to_string(), json!(CONTEXT)),
                (
                    "@id".to_string(),
                    json!(format!("urn:uuid:{}", Uuid::new_v4())),
                ),
                (
                    "author".to_string(),
                    json!(author.unwrap_or("Unknown Author")),
                ),
                ("timestamp".to_string(), json!(now.to_string())),
                ("version".to_string(), json!(1)),
                (
                    "tooling".to_string(),
                    json!(format!("ward {}", env!("CARGO_PKG_VERSION"))),
                ),
                ("statements".to_string(), json!([])),
            ])
        }
    };

    let mut vulnerability = json!({ "name": name });
    if !aliases.is_empty() {
        vulnerability["aliases"] = json!(aliases);
    }
    let purls: Vec<Value> = products
        .values()
        .map(|(purl, _)| json!({ "@id": purl }))
        .collect();
    let mut statement = json!({
        "vulnerability": vulnerability,
        "products": purls,
        "status": decision.status,
        "timestamp": now.to_string(),
    });
    for (field, text) in [
        ("justification", &decision.justification),
        ("impact_statement", &decision.impact_statement),
        ("action_statement", &decision.action_statement),
        ("status_notes", &decision.notes),
    ] {
        if let Some(text) = given(text) {
            statement[field] = json!(text);
        }
    }

    let ids: BTreeSet<String> = [&name]
        .into_iter()
        .chain(&aliases)
        .map(|id| id.to_ascii_lowercase())
        .collect();
    let earlier = list(&json!(document), None);
    let mut is_replaced = Vec::new();
    let mut version = 1;
    if let Some(Value::Number(number)) = document.get("version") {
        version = number.as_u64().unwrap_or(1);
    }
    if let Some(Value::Array(statements)) = document.get_mut("statements") {
        for old in statements.iter() {
            // Also without a finding to compare with.
            let is_same = single(old, None).is_some_and(|old| {
                old.ids.iter().any(|id| ids.contains(id))
                    && products.keys().any(|purl| {
                        old.purls
                            .iter()
                            .any(|old| old == purl || old == without_version(purl))
                    })
            });
            is_replaced.push(is_same);
        }
        statements.push(statement);
    }
    let document = Value::Object(document);

    // Ask the code that will apply the file.
    let input = VexInput::from_openvex(&document);
    let index = input.by_purl();
    // What it decides in the whole report, by whatever name, and the earlier statements about that.
    let mut decides: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut not_decided = BTreeSet::new();
    let (old, position) = read_statements(&document);
    let old_by_purl = old.by_purl();
    let at: HashMap<*const Assertion, usize> = position
        .iter()
        .enumerate()
        .filter_map(|(at, position)| Some((std::ptr::from_ref(&old.assertions[(*position)?]), at)))
        .collect();
    for (_, m) in &all {
        let Some(new) = input.assertions.last() else {
            break;
        };
        let purl = norm_purl(&m.purl);
        if !products.contains_key(&purl) && !products.contains_key(without_version(&purl)) {
            continue;
        }
        let verdict = VexInput::verdict(&index, m);
        let decided = decided_by(new, &verdict);
        if decided.is_empty() {
            continue;
        }
        let covered = verdict.covered.iter().map(|(id, _)| id);
        not_decided.extend(covered.chain(&verdict.open).cloned());
        let on_package = [purl.as_str(), without_version(&purl)];
        let on_package = on_package.iter().filter_map(|purl| old_by_purl.get(purl));
        for statement in on_package.flatten() {
            if let Some(at) = at.get(&std::ptr::from_ref(*statement))
                && let Some(is_replaced) = is_replaced.get_mut(*at)
                && !*is_replaced
            {
                *is_replaced = !about(statement, m).is_disjoint(&decided);
            }
        }
        let merged = m.merged_advisories.iter().filter(|o| !o.covers_others);
        let advisories: Vec<&String> = m.osv_id.iter().chain(merged.map(|o| &o.id)).collect();
        for id in decided {
            let known = decides.entry(id.clone()).or_default();
            known.extend(
                advisories
                    .iter()
                    .filter(|a| ***a != id)
                    .map(|a| (*a).clone()),
            );
        }
    }
    not_decided.retain(|id| !decides.contains_key(id));
    let replaced = earlier.into_iter().zip(&is_replaced);
    let replaced = replaced
        .filter(|(_, is)| **is)
        .map(|(old, _)| old)
        .collect();

    // What it is about, but other statements still decide, and whether that is everything.
    let undecided = |m: &VulnMatch| -> Option<(BTreeSet<String>, bool)> {
        let new = input.assertions.last()?;
        let about = about(new, m);
        let decided = decided_by(new, &VexInput::verdict(&index, m));
        let left: BTreeSet<String> = about.difference(&decided).cloned().collect();
        (decided.is_empty() || !left.is_empty()).then_some((left, decided.is_empty()))
    };
    let first = chosen
        .iter()
        .find_map(|(_, m)| undecided(m).map(|(left, is_all)| (m, left, is_all)));
    if let Some((m, left, is_all)) = first {
        let more = left.len().saturating_sub(10);
        let more = (more > 0).then(|| format!(" and {more} more"));
        let left: Vec<String> = left.into_iter().take(10).collect();
        let problem = format!(
            "an earlier statement on {} for {}{} is dated later than now, or has a time that cannot be read, and would still count",
            m.purl,
            left.join(", "),
            more.unwrap_or_default()
        );
        if !decision.force {
            return Err(error(format!("Nothing was written: {problem}.")));
        }
        notes.push(match is_all {
            true => format!("The decision has no effect yet: {problem}."),
            false => format!("The decision has only a part of its effect yet: {problem}."),
        });
    }

    let mut text = serde_json::to_string_pretty(&document)?;
    text.push('\n');
    Ok(Recorded {
        text,
        version,
        name,
        aliases,
        products: products
            .into_values()
            .map(|(purl, projects)| (purl, projects.into_iter().collect()))
            .collect(),
        decides: decides
            .into_iter()
            .map(|(id, advisories)| (id, advisories.into_iter().collect()))
            .collect(),
        not_decided: not_decided.into_iter().collect(),
        replaced,
        notes,
    })
}

/// What Ward reads from one statement of a document with this `timestamp`.
fn single(statement: &Value, timestamp: Option<&Value>) -> Option<Assertion> {
    let document = json!({ "timestamp": timestamp, "statements": [statement] });
    VexInput::from_openvex(&document).assertions.pop()
}

/// The statements of the OpenVEX file `text`, and whether they are still about a finding of `report`.
pub fn list_statements(text: &str, report: Option<&Report>) -> Result<Vec<Listed>> {
    let document: Value = serde_json::from_str(text)
        .map_err(|e| error(format!("{ROOT_FILE} is not valid JSON: {e}")))?;
    if document.get("@context").is_none() || !document["statements"].is_array() {
        return Err(error(format!("{ROOT_FILE} is not an OpenVEX document")));
    }
    Ok(list(&document, report))
}

/// The statements of `document`, and for each its position among them if Ward can use it.
fn read_statements(document: &Value) -> (VexInput, Vec<Option<usize>>) {
    let mut input = VexInput::default();
    let mut position = Vec::new();
    for statement in document["statements"].as_array().into_iter().flatten() {
        let assertion = single(statement, document.get("timestamp"));
        position.push(assertion.is_some().then_some(input.assertions.len()));
        input.assertions.extend(assertion);
    }
    (input, position)
}

fn list(document: &Value, report: Option<&Report>) -> Vec<Listed> {
    let statements = document["statements"].as_array();
    let statements = statements.map(Vec::as_slice).unwrap_or_default();
    let (input, position) = read_statements(document);

    // For each assertion, how many findings it is about, how many it decides, and how many of these
    // only in part.
    let mut counts = vec![(0, 0, 0); input.assertions.len()];
    if let Some(report) = report {
        let all = input.by_purl();
        let mut at: HashMap<*const Assertion, usize> = HashMap::new();
        for (index, assertion) in input.assertions.iter().enumerate() {
            at.insert(std::ptr::from_ref(assertion), index);
        }
        for (_, m) in findings(report) {
            let purl = norm_purl(&m.purl);
            let verdict = VexInput::verdict(&all, m);
            let on_package = all.get(purl.as_str()).into_iter();
            let on_package = on_package.chain(all.get(without_version(&purl))).flatten();
            let on_package: BTreeSet<usize> = on_package
                .filter_map(|by| at.get(&std::ptr::from_ref(*by)).copied())
                .collect();
            for index in on_package {
                let statement = &input.assertions[index];
                let about = about(statement, m);
                if !about.is_empty() {
                    let decided = decided_by(statement, &verdict);
                    let is_decided = !decided.is_empty();
                    counts[index].0 += 1;
                    counts[index].1 += usize::from(is_decided);
                    counts[index].2 += usize::from(is_decided && !about.is_subset(&decided));
                }
            }
        }
    }

    let not_looked_up = report.is_some_and(Report::not_looked_up);
    let unverified = report.map(unverified).unwrap_or_default();
    let is_unchecked = |at: usize| {
        let mut purls = input.assertions[at].purls.iter();
        not_looked_up || purls.any(|purl| unverified.contains(purl))
    };

    let text = |value: &Value, key: &str| super::text_of(value, key);
    statements
        .iter()
        .zip(position)
        .map(|(statement, position)| {
            let vulnerability = &statement["vulnerability"];
            let name = vulnerability.as_str().map(ToString::to_string);
            let name = name
                .or_else(|| text(vulnerability, "name"))
                .or_else(|| text(vulnerability, "@id"));
            let reason = [
                "justification",
                "impact_statement",
                "action_statement",
                "status_notes",
            ];
            let products = statement["products"].as_array().into_iter().flatten();
            let products = products
                .filter_map(|p| {
                    let purl = p["identifiers"]["purl"].as_str().map(ToString::to_string);
                    text(p, "@id").or(purl)
                })
                .collect();
            let time = position.and_then(|at| input.assertions[at].time());
            let standing = match (position.map(|at| (at, counts[at])), report) {
                (None, _) => Standing::Unusable,
                (_, None) => Standing::NotChecked,
                (Some((at, (0, ..))), _) if is_unchecked(at) => Standing::NotChecked,
                (Some((_, (0, ..))), _) => Standing::NoFinding,
                (Some((_, (findings, 0, _))), _) => Standing::Replaced { findings },
                (Some((_, (findings, decided, in_part))), _) => Standing::Decides {
                    findings,
                    decided,
                    in_part,
                },
            };
            Listed {
                name: name.unwrap_or_default(),
                status: text(statement, "status").unwrap_or_default(),
                reason: reason
                    .iter()
                    .filter_map(|key| text(statement, key))
                    .collect(),
                products,
                time,
                standing,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::ScanResult;

    const FLASK: &str = "pkg:pypi/flask@3.0.0";

    fn report(matches: Value) -> Report {
        let scan: ScanResult = serde_json::from_value(json!({
            "target": "demo", "scanned_at": "2026-01-01T00:00:00Z", "sbom": {},
            "matches": matches,
        }))
        .expect("scan");
        Report::Single(Box::new(scan))
    }

    fn flask() -> Report {
        report(
            json!([{"purl": FLASK, "cve_id": "CVE-2024-0001", "osv_id": "GHSA-aaaa",
            "aliases": ["CVE-2024-0001"]}]),
        )
    }

    fn decision(id: &str, status: &str) -> Decision {
        Decision {
            id: id.to_string(),
            status: status.to_string(),
            justification: (status == "not_affected")
                .then(|| "vulnerable_code_not_present".to_string()),
            action_statement: (status == "affected").then(|| "Update.".to_string()),
            ..Decision::default()
        }
    }

    fn at(hour: u32) -> Timestamp {
        format!("2026-02-01T{hour:02}:00:00Z")
            .parse()
            .expect("time")
    }

    fn message(result: Result<Recorded>) -> String {
        result.expect_err("refused").to_string()
    }

    fn standings(text: &str, report: &Report) -> Vec<Standing> {
        let rows = list_statements(text, Some(report)).expect("listed");
        rows.into_iter().map(|row| row.standing).collect()
    }

    #[test]
    fn a_new_decision_takes_effect_and_the_earlier_one_stays() {
        let report = flask();
        let first = record(
            None,
            Some(&report),
            &decision("ghsa-AAAA", "not_affected"),
            Some("Me"),
            at(1),
        )
        .expect("recorded");
        assert_eq!(first.name, "CVE-2024-0001");
        assert_eq!(first.aliases, ["GHSA-aaaa"]);
        assert_eq!(first.products, [(FLASK.to_string(), Vec::new())]);
        assert!(first.replaced.is_empty() && first.notes.is_empty());

        // Everything else of the file stays, also what Ward does not use.
        let mut document: Value = serde_json::from_str(&first.text).expect("JSON");
        document["role"] = json!("Maintainer");
        let foreign = json!({"vulnerability": {"name": "CVE-2020-1", "description": "Other"},
            "products": [{"@id": "https://example.com/thing"}], "status": "fixed"});
        document["statements"]
            .as_array_mut()
            .expect("list")
            .insert(0, foreign.clone());
        let text = document.to_string();
        let second = record(
            Some(&text),
            Some(&report),
            &decision("CVE-2024-0001", "affected"),
            None,
            at(2),
        )
        .expect("recorded");
        assert_eq!(second.version, 2);
        assert_eq!(second.replaced.len(), 1);
        assert_eq!(second.replaced[0].status, "not_affected");
        let after: Value = serde_json::from_str(&second.text).expect("JSON");
        assert_eq!(after["statements"][0], foreign);
        assert_eq!(after["statements"][1], document["statements"][1]);
        assert_eq!(after["statements"].as_array().map(Vec::len), Some(3));
        for field in ["@id", "author", "role", "timestamp"] {
            assert_eq!(after[field], document[field], "{field}");
        }
        assert_eq!(after["last_updated"], json!(at(2).to_string()));
        assert_eq!(
            standings(&second.text, &report),
            [
                Standing::Unusable,
                Standing::Replaced { findings: 1 },
                Standing::Decides {
                    findings: 1,
                    decided: 1,
                    in_part: 0,
                },
            ]
        );
    }

    #[test]
    fn list_tells_when_a_decision_matches_nothing_anymore() {
        let text = record(
            None,
            Some(&flask()),
            &decision("CVE-2024-0001", "not_affected"),
            None,
            at(1),
        )
        .expect("recorded")
        .text;
        let updated = report(json!([{"purl": "pkg:pypi/flask@3.0.1", "cve_id": "CVE-2024-0001"}]));
        assert_eq!(standings(&text, &updated), [Standing::NoFinding]);
        let rows = list_statements(&text, None).expect("listed");
        assert_eq!(rows[0].standing, Standing::NotChecked);
        assert!(list_statements("{}", None).is_err());
    }

    #[test]
    fn what_openvex_or_the_report_do_not_have_is_refused() {
        let report = flask();
        let try_it = |decision: &Decision| record(None, Some(&report), decision, None, at(1));
        assert!(message(try_it(&decision("CVE-2024-0001", "ignored"))).contains("not a status"));
        let mut bare = decision("CVE-2024-0001", "not_affected");
        bare.justification = None;
        assert!(message(try_it(&bare)).contains("needs a justification"));
        bare.justification = Some("we_say_so".to_string());
        assert!(message(try_it(&bare)).contains("not a justification"));
        let mut bare = decision("CVE-2024-0001", "affected");
        bare.action_statement = Some(" ".to_string());
        assert!(message(try_it(&bare)).contains("needs an action statement"));
        let mut mixed = decision("CVE-2024-0001", "fixed");
        mixed.justification = Some("component_not_present".to_string());
        assert!(message(try_it(&mixed)).contains("only for not_affected"));

        assert!(
            message(try_it(&decision("CVE-2024-9", "fixed"))).contains("no finding CVE-2024-9")
        );
        let mut other = decision("CVE-2024-0001", "fixed");
        other.products = vec!["pkg:pypi/django@1.0".to_string()];
        assert!(message(try_it(&other)).contains(FLASK));
        other.force = true;
        let forced = try_it(&other).expect("forced");
        assert_eq!(forced.products[0].0, "pkg:pypi/django@1.0");
        assert!(
            forced
                .notes
                .iter()
                .any(|note| note.contains("does not have"))
        );
        other.products = vec!["django".to_string()];
        assert!(message(try_it(&other)).contains("not a package URL"));

        let unknown = decision("CVE-2024-9", "fixed");
        assert!(message(record(None, None, &unknown, None, at(1))).contains("no scan"));
        let forced = Decision {
            force: true,
            ..unknown
        };
        assert!(message(record(None, None, &forced, None, at(1))).contains("--product"));
    }

    #[test]
    fn a_file_that_would_stay_invalid_or_win_anyway_is_refused() {
        let report = flask();
        let fixed = decision("CVE-2024-0001", "fixed");
        let valid = record(None, Some(&report), &fixed, None, at(5))
            .expect("recorded")
            .text;
        let add = |text: &str, hour| record(Some(text), Some(&report), &fixed, None, at(hour));
        let changed = |change: &dyn Fn(&mut Value)| {
            let mut document: Value = serde_json::from_str(&valid).expect("JSON");
            change(&mut document);
            document.to_string()
        };
        assert!(add(&valid, 6).is_ok());
        for text in [
            "not JSON".to_string(),
            "[]".to_string(),
            changed(&|d| d["@context"] = json!("https://example.com")),
            changed(&|d| d["author"] = Value::Null),
            changed(&|d| d["timestamp"] = json!("yesterday")),
            changed(&|d| d["version"] = json!("1")),
            changed(&|d| d["extra"] = json!(1)),
            changed(&|d| d["statements"] = json!({})),
            changed(&|d| d["statements"][0]["status"] = json!("wontfix")),
            changed(&|d| d["statements"][0]["status"] = json!("not_affected")),
            changed(&|d| d["statements"][0]["vulnerability"] = json!("CVE-1")),
        ] {
            assert!(
                message(add(&text, 6)).contains("nothing was written"),
                "{text}"
            );
        }
        // Written on a machine whose clock is ahead.
        let text = changed(&|d| {
            d["statements"][0]["status"] = json!("under_investigation");
            d["statements"][0]["timestamp"] = json!("2030-01-01T00:00:00Z");
        });
        assert!(message(add(&text, 6)).contains("dated later"));
    }

    #[test]
    fn a_decision_on_one_cve_of_an_advisory_does_not_reach_the_others() {
        let report = report(json!([{"purl": "pkg:deb/debian/libssl3@3.0.11-1",
            "osv_id": "DSA-1-1", "cve_id": "CVE-2024-0011",
            "upstream": ["CVE-2024-0011", "CVE-2024-0012"],
            "cves": [{"cve_id": "CVE-2024-0011"}, {"cve_id": "CVE-2024-0012"}]}]));
        let one = record(
            None,
            Some(&report),
            &decision("CVE-2024-0012", "not_affected"),
            None,
            at(1),
        )
        .expect("recorded");
        assert_eq!((one.name.as_str(), one.aliases.len()), ("CVE-2024-0012", 0));
        let all = record(
            None,
            Some(&report),
            &decision("DSA-1-1", "not_affected"),
            None,
            at(1),
        )
        .expect("recorded");
        assert_eq!((all.name.as_str(), all.aliases.len()), ("DSA-1-1", 0));
    }
    #[test]
    fn a_decision_that_counts_for_only_some_cves_of_an_advisory_is_no_full_one() {
        let report = report(
            json!([{"purl": FLASK, "osv_id": "DSA-1", "cve_id": "CVE-2024-1",
            "upstream": ["CVE-2024-1", "CVE-2024-2"],
            "cves": [{"cve_id": "CVE-2024-1"}, {"cve_id": "CVE-2024-2"}]}]),
        );
        let mut affected = decision("CVE-2024-1", "affected");
        let later = "2030-01-01T00:00:00Z".parse().expect("time");
        let text = record(None, Some(&report), &affected, None, later)
            .expect("recorded")
            .text;
        let mut all = decision("DSA-1", "not_affected");
        let refused = message(record(Some(&text), Some(&report), &all, None, at(1)));
        assert!(
            refused.contains("for CVE-2024-1 is dated later"),
            "{refused}"
        );
        all.force = true;
        let forced = record(Some(&text), Some(&report), &all, None, at(1)).expect("forced");
        let note = forced.notes.join(" ");
        assert!(note.contains("only a part of its effect"), "{note}");
        assert!(
            note.contains("CVE-2024-1") && !note.contains("CVE-2024-2"),
            "{note}"
        );
        let whole = Standing::Decides {
            findings: 1,
            decided: 1,
            in_part: 0,
        };
        let part = Standing::Decides {
            findings: 1,
            decided: 1,
            in_part: 1,
        };
        assert_eq!(standings(&forced.text, &report), [whole, part]);
        // The other CVE has no later statement.
        affected.id = "CVE-2024-2".to_string();
        assert!(record(Some(&text), Some(&report), &affected, None, at(1)).is_ok());
    }

    #[test]
    fn a_package_that_was_not_looked_up_is_not_called_free_of_the_finding() {
        let text = record(
            None,
            Some(&flask()),
            &decision("CVE-2024-0001", "not_affected"),
            None,
            at(1),
        )
        .expect("recorded")
        .text;
        let scan = |sbom: Value, unverified: &str| -> Report {
            serde_json::from_value(json!({
                "target": "demo", "scanned_at": "2026-01-01T00:00:00Z", "sbom": sbom,
                "matches": [],
                "unverified_components": [{"name": "x", "purl": unverified}],
            }))
            .expect("scan")
        };
        let inventory = scan(json!({"not_looked_up": true}), "pkg:pypi/other@1");
        assert_eq!(standings(&text, &inventory), [Standing::NotChecked]);
        let offline = scan(json!({}), "pkg:pypi/Flask@3.0.0");
        assert_eq!(standings(&text, &offline), [Standing::NotChecked]);
        let other = scan(json!({}), "pkg:pypi/other@1");
        assert_eq!(standings(&text, &other), [Standing::NoFinding]);

        let mut late = decision("CVE-2024-0001", "fixed");
        let try_it = |report: &Report, decision: &Decision| {
            record(None, Some(report), decision, None, at(1))
        };
        assert!(message(try_it(&inventory, &late)).contains("only took the inventory"));
        assert!(message(try_it(&offline, &late)).contains("can be missing"));
        late.force = true;
        late.products = vec![FLASK.to_string()];
        let notes = try_it(&inventory, &late).expect("forced").notes.join(" ");
        assert!(notes.contains("nothing was compared"), "{notes}");
        assert!(!notes.contains("does not have"), "{notes}");
    }

    /// The advisories of guzzle on two CVEs, which each list both and each other.
    fn guzzle() -> Report {
        let records = ["GHSA-f2wf-25xc-69c9", "GHSA-w248-ffj2-4v5q"];
        let records = records.map(crate::matcher::real_record).to_vec();
        report(json!(crate::matcher::findings(GUZZLE, records)))
    }

    const GUZZLE: &str = "pkg:composer/guzzlehttp/guzzle@7.4.3";

    fn applied(text: &str, report: &Report) -> ScanResult {
        let Report::Single(scan) = report else {
            panic!("a single scan");
        };
        let mut scan = scan.as_ref().clone();
        VexInput::parse(text).expect("parse").apply(&mut scan);
        scan
    }

    #[test]
    fn a_decision_on_one_cve_of_real_twin_advisories_keeps_the_other() {
        let report = guzzle();
        assert_eq!(findings(&report).len(), 2);
        let first = decision("CVE-2022-31042", "not_affected");
        let first = record(None, Some(&report), &first, None, at(1)).expect("recorded");
        assert_eq!(first.name, "CVE-2022-31042");
        assert!(first.aliases.is_empty(), "{:?}", first.aliases);
        let twins = ["GHSA-f2wf-25xc-69c9", "GHSA-w248-ffj2-4v5q"].map(String::from);
        assert_eq!(
            first.decides,
            [("CVE-2022-31042".to_string(), twins.to_vec())]
        );
        assert_eq!(first.not_decided, ["CVE-2022-31043"]);
        let scan = applied(&first.text, &report);
        assert_eq!(scan.matches.len(), 2);
        assert!(
            scan.triaged
                .iter()
                .all(|m| m.cve_id.as_deref() == Some("CVE-2022-31042"))
        );

        // Both CVEs, one by one, or each advisory.
        let second = decision("CVE-2022-31043", "not_affected");
        let second = record(Some(&first.text), Some(&report), &second, None, at(2));
        let second = second.expect("recorded");
        assert!(second.replaced.is_empty());
        assert!(applied(&second.text, &report).matches.is_empty());
        let one = decision("GHSA-f2wf-25xc-69c9", "not_affected");
        let one = record(None, Some(&report), &one, None, at(1)).expect("recorded");
        assert_eq!(one.decides.len(), 2);
        let left = applied(&one.text, &report).matches;
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].osv_id.as_deref(), Some("GHSA-w248-ffj2-4v5q"));
    }

    #[test]
    fn a_later_statement_on_a_shared_alias_reopens_every_cve() {
        let report = guzzle();
        let after = |name: &str, status: &str| {
            let statement = |id: &str, status: &str, day: u8| {
                json!({
                    "vulnerability": {"name": id}, "status": status,
                    "justification": "vulnerable_code_not_present", "action_statement": "Update.",
                    "timestamp": format!("2026-01-0{day}T00:00:00Z"), "products": [{"@id": GUZZLE}],
                })
            };
            let text = json!({
                "@context": "https://openvex.dev/ns/v0.2.0", "statements": [
                    statement("CVE-2022-31042", "not_affected", 1),
                    statement("CVE-2022-31043", "not_affected", 1),
                    statement(name, status, 2),
                ],
            });
            applied(&text.to_string(), &report).matches.len()
        };
        assert_eq!(after("CVE-2000-1", "affected"), 0);
        assert_eq!(after("DRUPAL-CORE-2022-011", "affected"), 2);
        assert_eq!(after("DRUPAL-CORE-2022-011", "under_investigation"), 2);
        assert_eq!(after("DRUPAL-CORE-2022-011", "not_affected"), 0);
    }

    #[test]
    fn a_decision_gets_no_alias_that_names_another_vulnerability() {
        let purl = "pkg:npm/a@1.0.0";
        let report = report(json!([
            {"purl": purl, "osv_id": "GHSA-1", "cve_id": "CVE-2024-11"},
            {"purl": purl, "osv_id": "GHSA-2", "cve_id": "CVE-2024-12", "aliases": ["GHSA-1"]},
        ]));
        let recorded = record(
            None,
            Some(&report),
            &decision("CVE-2024-11", "not_affected"),
            None,
            at(1),
        )
        .expect("recorded");
        assert!(recorded.aliases.is_empty(), "{:?}", recorded.aliases);
        assert_eq!(recorded.decides.len(), 1);
        // Nor does such a statement of another tool, in either order, rule out more.
        for vulnerability in [
            json!({"name": "CVE-2024-11", "aliases": ["GHSA-1"]}),
            json!({"name": "GHSA-1", "aliases": ["CVE-2024-11"]}),
        ] {
            let mut document: Value = serde_json::from_str(&recorded.text).expect("JSON");
            document["statements"][0]["vulnerability"] = vulnerability;
            let left = applied(&document.to_string(), &report).matches;
            assert_eq!(left.len(), 1);
            assert_eq!(left[0].cve_id.as_deref(), Some("CVE-2024-12"));
        }
        // The alias itself was decided on, and what that rules out is said.
        let both = decision("GHSA-1", "not_affected");
        let both = record(None, Some(&report), &both, None, at(1)).expect("recorded");
        let ids: Vec<&str> = both.decides.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(ids, ["CVE-2024-11", "CVE-2024-12"]);
        assert!(applied(&both.text, &report).matches.is_empty());
    }

    #[test]
    fn an_earlier_decision_under_another_id_is_shown_as_replaced() {
        let purl = "pkg:deb/debian/x@1";
        let report = report(json!([{
            "purl": purl, "osv_id": "DSA-1", "cve_id": "CVE-2024-1",
            "upstream": ["CVE-2024-1", "CVE-2024-2"],
        }]));
        let first = decision("CVE-2024-1", "affected");
        let first = record(None, Some(&report), &first, None, at(1)).expect("recorded");
        let second = decision("DSA-1", "not_affected");
        let second = record(Some(&first.text), Some(&report), &second, None, at(2));
        let replaced = second.expect("recorded").replaced;
        assert_eq!(replaced.len(), 1);
        assert_eq!(replaced[0].name, "CVE-2024-1");
    }
}
