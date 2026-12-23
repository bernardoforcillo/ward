//! OSV `querybatch` client with 100-item chunks, `/v1/vulns/{id}` hydration,
//! local SQLite caching, and explicit unverified component tracking.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use jiff::Timestamp;
use serde_json::{Value, json};

use crate::cache::Cache;
use crate::error::{Result, WardError};
use crate::fixes::GITHUB_ACTIONS;
use crate::http::{self, HTTP_TIMEOUT};
use crate::kev::extract_cves;
use crate::matcher::rate_from_cves;
use crate::models::VulnMatch;
use crate::providers::match_cves;
use crate::sbom::native::coverage::list_files;
use crate::sbom::purl::{
    OsSourcePackage, github_action_names, is_os_package_without_release, os_source_package,
    percent_decode, rolling_source, rpm_lookups,
};

/// OSV batch query endpoint.
pub const OSV_QUERYBATCH: &str = "https://api.osv.dev/v1/querybatch";

/// OSV single-vulnerability detail endpoint prefix.
pub const OSV_VULN: &str = "https://api.osv.dev/v1/vulns";

/// Maximum number of PURLs queried per `querybatch` request.
pub const BATCH_SIZE: usize = 100;

/// Maximum number of result pages followed for one batch. OSV pages hold about 1,000 advisories,
/// so reaching this means a broken answer rather than a large one.
const MAX_PAGES: usize = 50;

const HYDRATE_KEYS: [&str; 6] = [
    "affected",
    "aliases",
    "upstream",
    "summary",
    "severity",
    "database_specific",
];

/// Outcome of an OSV batch lookup, distinguishing verified advisories from unverified PURLs.
#[derive(Debug, Default, Clone)]
pub struct OsvBatchResult {
    /// Advisories keyed by verified PURL. Packages that share an advisory share its record: that of
    /// one kernel update alone can take several hundred kilobytes, for each of its packages.
    pub advisories: HashMap<String, Vec<Arc<Value>>>,
    /// PURLs whose vulnerability status could not be verified (network error or hydration failure).
    pub unverified_purls: Vec<String>,
    /// Human-readable warnings (e.g., OSV HTTP or hydration errors).
    pub warnings: Vec<String>,
}

fn vuln_id(vuln: &Value) -> &str {
    vuln.get("id").and_then(Value::as_str).unwrap_or("")
}

fn has_cve(vuln: &Value) -> bool {
    let aliases: Vec<String> = vuln
        .get("aliases")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    let vid = vuln_id(vuln);
    !extract_cves(&aliases, if vid.is_empty() { None } else { Some(vid) }).is_empty()
}

fn is_empty_json_value(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

fn merge_detail(vuln: &Value, mut detail: Value) -> Value {
    let mut merged = vuln.clone();
    let (Some(fields), Some(detail)) = (merged.as_object_mut(), detail.as_object_mut()) else {
        return merged;
    };
    for key in HYDRATE_KEYS {
        if let Some(value) = detail.remove(key)
            && fields.get(key).is_none_or(is_empty_json_value)
        {
            fields.insert(key.to_string(), value);
        }
    }
    merged
}

/// The advisories of all PURLs of one query, each kept once.
#[derive(Default)]
struct Advisories {
    /// Records as OSV or the cache listed them, often only an ID.
    listed: Vec<Arc<Value>>,
    /// Positions in `listed` by advisory ID.
    by_id: HashMap<String, Vec<usize>>,
}

impl Advisories {
    /// Keep `vulns` and return their positions. What is not a JSON object is left out.
    fn add(&mut self, vulns: Vec<Value>) -> Vec<usize> {
        let mut positions = Vec::with_capacity(vulns.len());
        for vuln in vulns.into_iter().filter(Value::is_object) {
            let same_id = self.by_id.entry(vuln_id(&vuln).to_string()).or_default();
            let known = same_id.iter().find(|at| *self.listed[**at] == vuln);
            positions.push(known.copied().unwrap_or_else(|| {
                same_id.push(self.listed.len());
                self.listed.push(Arc::new(vuln));
                self.listed.len() - 1
            }));
        }
        positions
    }
}

/// What OSV answers to the request for one record.
enum Record {
    Found(Value),
    /// OSV has no record with this ID.
    Missing,
    Failed,
}

/// Remembers during a scan that OSV cannot be reached, so that not every project and every batch
/// waits for the timeouts of its own requests.
#[derive(Debug, Default)]
pub(crate) struct Connection {
    /// How many requests got an answer. An error status is one, too.
    answers: AtomicUsize,
    is_lost: AtomicBool,
}

impl Connection {
    /// Send `request` with retries. When all of them fail to reach OSV, and no other request got an
    /// answer in the meantime, this and every later one fails without another attempt.
    fn send<T>(
        &self,
        mut request: impl FnMut() -> std::result::Result<T, ureq::Error>,
    ) -> std::result::Result<T, ureq::Error> {
        let before = self.answers.load(Ordering::Relaxed);
        let answer = http::with_retry(|| {
            if self.is_lost.load(Ordering::Relaxed) {
                let text = "OSV could not be reached before, so it was not asked again";
                return Err(ureq::Error::Other(text.into()));
            }
            request()
        });
        match &answer {
            Ok(_) | Err(ureq::Error::StatusCode(_)) => {
                self.answers.fetch_add(1, Ordering::Relaxed);
            }
            Err(err) if http::is_transient(err) => {
                if self.answers.load(Ordering::Relaxed) == before {
                    self.is_lost.store(true, Ordering::Relaxed);
                }
            }
            Err(_) => {}
        }
        answer
    }
}

fn fetch_record(osv: &Connection, agent: &ureq::Agent, id: &str) -> Record {
    let url = format!("{OSV_VULN}/{id}");
    match osv.send(|| agent.get(&url).call()) {
        Ok(mut answer) => match answer.body_mut().read_json::<Value>() {
            Ok(record) if record.is_object() => Record::Found(record),
            _ => Record::Failed,
        },
        Err(ureq::Error::StatusCode(404)) => Record::Missing,
        Err(_) => Record::Failed,
    }
}

/// Fetch advisory details in parallel, with retry. `None` for those that could not be fetched.
fn fetch_details(osv: &Connection, ids: &[String]) -> Vec<Option<Value>> {
    if ids.is_empty() {
        return Vec::new();
    }
    let agent = http::build_agent(HTTP_TIMEOUT);
    http::parallel_map(ids, |vid| match fetch_record(osv, &agent, vid) {
        Record::Found(record) => Some(record),
        Record::Missing | Record::Failed => None,
    })
}

/// Whether the OSV record of the CVE counts too: no advisory of the finding states a severity, or one
/// of several does not.
fn has_unrated_advisory(m: &VulnMatch) -> bool {
    m.is_unscored() || m.merged_advisories.iter().any(|a| a.severity.is_none())
}

/// Give the findings with an unrated advisory the severity of the OSV records of their CVEs, unless
/// theirs is higher, and return a warning when some of those could not be fetched. A CVE without a
/// rated record leaves a finding as it is.
pub(crate) fn rate_unscored(
    matches: &mut [VulnMatch],
    cache: &Cache,
    osv: &Connection,
) -> Result<Vec<String>> {
    rate_unscored_with(matches, cache, |ids| {
        let agent = http::build_agent(HTTP_TIMEOUT);
        http::parallel_map(ids, |id| fetch_record(osv, &agent, id))
    })
}

fn rate_unscored_with(
    matches: &mut [VulnMatch],
    cache: &Cache,
    fetch: impl FnOnce(&[String]) -> Vec<Record>,
) -> Result<Vec<String>> {
    // The ID becomes part of a URL.
    let is_id = |id: &String| id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let cves_of = |m: &VulnMatch| match_cves(m).into_iter().filter(is_id).collect::<Vec<_>>();
    let mut records: HashMap<String, Option<Value>> = HashMap::new();
    let mut missing: BTreeSet<String> = BTreeSet::new();
    let unrated = matches.iter().filter(|m| has_unrated_advisory(m));
    for cve in unrated.flat_map(cves_of) {
        if records.contains_key(&cve) || missing.contains(&cve) {
            continue;
        }
        match cache.get_osv_vuln(&cve)? {
            Some(record) => {
                records.insert(cve, Some(record));
            }
            None => {
                missing.insert(cve);
            }
        }
    }
    if records.is_empty() && missing.is_empty() {
        return Ok(Vec::new());
    }
    let missing: Vec<String> = missing.into_iter().collect();
    let fetched = if missing.is_empty() {
        Vec::new()
    } else {
        fetch(&missing)
    };
    let db = |e: rusqlite::Error| WardError::Cache(e.to_string());
    let tx = cache.conn.unchecked_transaction().map_err(db)?;
    let mut failed = 0usize;
    for (cve, answer) in missing.into_iter().zip(fetched) {
        let record = match answer {
            Record::Found(record) => Some(record),
            // Remember that there is none, so that the next scan does not ask again.
            Record::Missing => Some(json!({ "id": cve })),
            Record::Failed => None,
        };
        let record = match record {
            Some(record) => {
                cache.save_osv_vuln(&cve, &record)?;
                Some(record)
            }
            None => {
                failed += 1;
                // An expired rating is better than none.
                cache.get_osv_vuln_with_meta(&cve, true)?.map(|e| e.value)
            }
        };
        records.insert(cve, record);
    }
    tx.commit().map_err(db)?;
    for m in matches.iter_mut().filter(|m| has_unrated_advisory(m)) {
        let of_cves: Vec<(String, Option<&Value>)> = match_cves(m)
            .into_iter()
            .map(|cve| {
                let record = records.get(&cve).and_then(Option::as_ref);
                (cve, record)
            })
            .collect();
        rate_from_cves(m, &of_cves);
    }
    if failed == 0 {
        return Ok(Vec::new());
    }
    Ok(vec![format!(
        "The OSV records of {failed} CVE(s) could not be fetched, so findings may lack a severity or have one that is too low or out of date."
    )])
}

/// Complete the advisories at `stubs`, which all have the same ID, with its detail record.
fn fill(advisories: &mut [Arc<Value>], stubs: &[usize], detail: Value) {
    let Some((last, others)) = stubs.split_last() else {
        return;
    };
    for at in others {
        advisories[*at] = Arc::new(merge_detail(&advisories[*at], detail.clone()));
    }
    advisories[*last] = Arc::new(merge_detail(&advisories[*last], detail));
}

/// Answer of one `querybatch` chunk.
#[derive(Default)]
struct ChunkOutcome<'a> {
    /// PURLs whose advisory list is complete.
    complete: Vec<(&'a String, Vec<Value>)>,
    /// PURLs without a complete list, with the advisories received so far.
    incomplete: Vec<(&'a String, Vec<Value>)>,
    warnings: Vec<String>,
}

/// Build the OSV queries for `purl`: by source package and release for OS packages, else by PURL.
/// Some RPM distributions need a second one for the name of the binary package, Wolfi and Chainguard
/// for that of the source package, Go modules with an upper-case letter one for the name as it is
/// written, Swift packages on GitHub with one a query in lower case, and GitHub repositories one for
/// each name an action can have.
///
/// The query depends on the PURL alone, so the PURL (with its `distro` and `upstream` qualifiers)
/// is also a sufficient cache key.
fn osv_queries(purl: &str) -> Vec<Value> {
    let mut packages = rpm_lookups(purl);
    packages.extend(os_source_package(purl));
    if packages.is_empty() {
        let mut queries = vec![json!({ "package": { "purl": purl } })];
        queries.extend(rolling_source(purl).map(|source| json!({ "package": { "purl": source } })));
        queries.extend(go_query(purl).or_else(|| swift_query(purl)));
        // OSV does not compare the versions of actions: asked for one, it finds nothing. So ask for
        // all advisories; `fixes::rules_out_action` leaves out those for other versions.
        let actions = github_action_names(purl).into_iter();
        queries.extend(
            actions.map(|name| json!({ "package": { "ecosystem": GITHUB_ACTIONS, "name": name } })),
        );
        return queries;
    }
    let query = |source: OsSourcePackage| {
        json!({
            "package": { "ecosystem": source.ecosystem, "name": source.name },
            "version": source.version,
        })
    };
    packages.into_iter().map(query).collect()
}

/// The query by name for a Go module with an upper-case letter in its path.
///
/// OSV reads the module path of a PURL in lower case, but most of its records have the path as the
/// module spells it, and it does not find these. Other records have it in lower case, for which the
/// query by PURL is still needed.
fn go_query(purl: &str) -> Option<Value> {
    let path = purl.strip_prefix("pkg:golang/")?.split(['?', '#']).next()?;
    let (name, version) = path.rsplit_once('@').unwrap_or((path, ""));
    let name = percent_decode(name);
    if !name.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    let version = percent_decode(version);
    let mut query = json!({ "package": { "ecosystem": "Go", "name": name } });
    if !version.is_empty() {
        query["version"] = json!(version.strip_prefix('v').unwrap_or(&version));
    }
    Some(query)
}

/// The query in lower case for a Swift package on GitHub that has an upper-case letter in its name.
///
/// GitHub ignores the case of a repository, so projects spell it as they like. OSV does not, and most of
/// its records have it in lower case.
fn swift_query(purl: &str) -> Option<Value> {
    let (name, version) = purl.split_once('@')?;
    let is_other =
        name.starts_with("pkg:swift/github.com/") && name.bytes().any(|b| b.is_ascii_uppercase());
    let purl = format!("{}@{version}", name.to_ascii_lowercase());
    is_other.then(|| json!({ "package": { "purl": purl } }))
}

/// Why a `querybatch` request has no answer.
#[derive(Debug, Clone)]
struct QueryError {
    reason: String,
    /// OSV refuses the request as it is (HTTP 400), which one query in it is enough for.
    is_rejected: bool,
}

impl From<String> for QueryError {
    fn from(reason: String) -> Self {
        Self {
            reason,
            is_rejected: false,
        }
    }
}

type Answer = std::result::Result<Value, QueryError>;

/// Send one `querybatch` request and return its JSON body, or a description of the failure.
fn post_querybatch(osv: &Connection, agent: &ureq::Agent, payload: &Value) -> Answer {
    let mut answer = osv
        .send(|| agent.post(OSV_QUERYBATCH).send_json(payload))
        .map_err(|err| QueryError {
            reason: match &err {
                // Its own text, without the name of the variant.
                ureq::Error::Other(why) => format!("request failed: {why}"),
                err => format!("request failed: {err}"),
            },
            is_rejected: matches!(err, ureq::Error::StatusCode(400)),
        })?;
    let body = answer.body_mut().read_json();
    body.map_err(|err| format!("returned unreadable JSON: {err}").into())
}

/// Most requests of one chunk that OSV may refuse before the rest is given up. Finding one invalid
/// query among 100 takes 8.
const MAX_REJECTED: usize = 60;

/// The result of each query, where there is one.
type Results = Vec<Option<Value>>;

/// Ask for the results of `queries`. A request that OSV refuses is sent again in halves, so that only
/// the queries it cannot answer stay without a result. Also returns the last failure, and how many
/// queries were refused on their own.
fn ask(queries: &[&Value], post: impl Fn(&Value) -> Answer) -> (Results, Option<String>, usize) {
    let mut results: Results = vec![None; queries.len()];
    let (mut failure, mut refused, mut attempts) = (None, 0, 0);
    let mut parts = vec![(0, queries.len())];
    while let Some((start, end)) = parts.pop() {
        let part = start..end;
        let answer = post(&json!({ "queries": queries[part.clone()] })).and_then(|mut body| {
            match body.get_mut("results").map(Value::take) {
                Some(Value::Array(list)) => Ok(list),
                _ => Err(QueryError::from(
                    "response has no 'results' array".to_string(),
                )),
            }
        });
        match answer {
            Ok(list) => {
                for (slot, result) in results[part].iter_mut().zip(list) {
                    *slot = Some(result);
                }
            }
            Err(error) if error.is_rejected && part.len() == 1 => {
                refused += 1;
                attempts += 1;
            }
            Err(error) if error.is_rejected && attempts < MAX_REJECTED => {
                attempts += 1;
                let middle = start + part.len() / 2;
                parts.extend([(middle, end), (start, middle)]);
            }
            Err(error) => {
                failure = Some(error.reason);
                break;
            }
        }
    }
    (results, failure, refused)
}

/// Query one chunk, following `next_page_token` until every advisory list is complete.
fn query_chunk<'a>(chunk: &[&'a String], post: impl Fn(&Value) -> Answer) -> ChunkOutcome<'a> {
    let mut out = ChunkOutcome::default();
    let mut found: Vec<Vec<Value>> = vec![Vec::new(); chunk.len()];
    let mut pending: Vec<(usize, Value)> = chunk
        .iter()
        .enumerate()
        .flat_map(|(idx, purl)| osv_queries(purl).into_iter().map(move |q| (idx, q)))
        .collect();
    let mut incomplete: BTreeSet<usize> = BTreeSet::new();

    for _ in 0..MAX_PAGES {
        if pending.is_empty() {
            break;
        }
        let queries: Vec<&Value> = pending.iter().map(|(_, query)| query).collect();
        let (results, failure, refused) = ask(&queries, &post);
        let unanswered: BTreeSet<usize> = pending
            .iter()
            .zip(&results)
            .filter(|(_, result)| result.is_none())
            .map(|((idx, _), _)| *idx)
            .collect();
        if let Some(reason) = failure {
            out.warnings.push(format!(
                "OSV querybatch {reason} ({} component(s) affected).",
                unanswered.len()
            ));
        } else if refused > 0 {
            let refused: Vec<String> = unanswered.iter().map(|idx| chunk[*idx].clone()).collect();
            out.warnings.push(format!(
                "OSV does not accept the package URL of {} component(s), which were not checked: {}.",
                refused.len(),
                list_files(&refused)
            ));
        }
        let mut next = Vec::new();
        for ((idx, mut query), result) in std::mem::take(&mut pending).into_iter().zip(results) {
            let Some(Value::Object(mut item)) = result else {
                incomplete.insert(idx);
                continue;
            };
            match item.remove("vulns") {
                Some(Value::Array(vulns)) => found[idx].extend(vulns),
                None | Some(Value::Null) => {}
                Some(_) => {
                    incomplete.insert(idx);
                    continue;
                }
            }
            match item.remove("next_page_token") {
                None | Some(Value::Null) => {}
                Some(Value::String(token)) if token.is_empty() => {}
                Some(token) => {
                    query["page_token"] = token;
                    next.push((idx, query));
                }
            }
        }
        pending = next;
    }

    // What is still pending ran into the page limit.
    incomplete.extend(pending.into_iter().map(|(idx, _)| idx));
    if !incomplete.is_empty() && out.warnings.is_empty() {
        out.warnings.push(format!(
            "OSV querybatch returned an incomplete answer for {} component(s).",
            incomplete.len()
        ));
    }
    for (idx, (purl, vulns)) in chunk.iter().zip(found).enumerate() {
        let list = if incomplete.contains(&idx) {
            &mut out.incomplete
        } else {
            &mut out.complete
        };
        list.push((*purl, vulns));
    }
    out
}

/// Query OSV for a slice of validated PURLs, using the SQLite cache and 100-item batches.
///
/// Batches and advisory-detail lookups run in parallel (see [`http::concurrency`]) with retry
/// and backoff on transient failures. Network failures, unreadable responses, and hydration
/// failures are explicitly reported in [`OsvBatchResult::unverified_purls`] instead of being
/// treated as clean.
pub fn query_batch(purls: &[String], cache: &Cache) -> Result<OsvBatchResult> {
    query_batch_over(purls, cache, &Connection::default())
}

/// [`query_batch`] over the connection that the lookups of a scan share.
pub(crate) fn query_batch_over(
    purls: &[String],
    cache: &Cache,
    osv: &Connection,
) -> Result<OsvBatchResult> {
    let agent = http::build_agent(HTTP_TIMEOUT);
    let post = |payload: &Value| post_querybatch(osv, &agent, payload);
    query_batch_with(purls, cache, post, |ids| fetch_details(osv, ids))
}

/// [`query_batch`] with the `querybatch` and the detail requests as parameters.
fn query_batch_with(
    purls: &[String],
    cache: &Cache,
    post: impl Fn(&Value) -> Answer + Sync,
    fetch: impl FnOnce(&[String]) -> Vec<Option<Value>>,
) -> Result<OsvBatchResult> {
    let mut found = Advisories::default();
    let mut lists: HashMap<&String, Vec<usize>> = HashMap::new();
    let mut missing: Vec<&String> = Vec::new();
    let mut persist: HashSet<&String> = HashSet::new();
    let mut unverified_set: BTreeSet<String> = BTreeSet::new();
    let mut warnings: Vec<String> = Vec::new();

    for purl in purls {
        if let Some(cached) = cache.get_osv(purl)? {
            lists.insert(purl, found.add(cached));
            // A cache hit must not extend the freshness window.
        } else {
            missing.push(purl);
        }
    }

    if !missing.is_empty() {
        let chunks: Vec<&[&String]> = missing.chunks(BATCH_SIZE).collect();
        for outcome in http::parallel_map(&chunks, |chunk| query_chunk(chunk, &post)) {
            warnings.extend(outcome.warnings);
            for (purl, vulns) in outcome.complete {
                persist.insert(purl);
                lists.insert(purl, found.add(vulns));
            }
            // Report what was received, but neither trust nor cache it as the full list.
            for (purl, vulns) in outcome.incomplete {
                unverified_set.insert(purl.clone());
                if !vulns.is_empty() {
                    lists.insert(purl, found.add(vulns));
                }
            }
        }
    }

    let without_release: Vec<&String> = purls
        .iter()
        .filter(|purl| is_os_package_without_release(purl))
        .collect();
    if let Some(example) = without_release.first() {
        warnings.push(format!(
            "{} OS package(s) have an unknown or unsupported distribution release, e.g. {example}. They were looked up by binary package name, so advisories filed under the source package may be missing.",
            without_release.len()
        ));
    }

    // Look up every advisory detail once, across all components: first in the cache, then online.
    let mut hydrated = found.listed.clone();
    let mut to_fetch: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (vid, positions) in found.by_id {
        let stubs: Vec<usize> = positions
            .into_iter()
            .filter(|at| !has_cve(&found.listed[*at]))
            .collect();
        if vid.is_empty() || stubs.is_empty() {
            continue;
        }
        match cache.get_osv_vuln(&vid)? {
            Some(detail) => fill(&mut hydrated, &stubs, detail),
            None => {
                to_fetch.insert(vid, stubs);
            }
        }
    }
    let ids: Vec<String> = to_fetch.keys().cloned().collect();
    let fetched = fetch(&ids);

    let mut failed: HashSet<usize> = HashSet::new();
    let mut new_details = Vec::new();
    for ((vid, stubs), detail) in to_fetch.into_iter().zip(fetched) {
        if let Some(detail) = detail {
            new_details.push((vid, stubs, detail));
            continue;
        }
        // An expired record still says more about the finding, which stays unverified. OSV has just
        // reported it, so what could remove it is left out: the affected versions, and the CVEs, as
        // a VEX statement on those the record had says nothing about one added since.
        if let Some(mut expired) = cache.get_osv_vuln_with_meta(&vid, true)? {
            if let Some(fields) = expired.value.as_object_mut() {
                fields
                    .retain(|key, _| !matches!(key.as_str(), "affected" | "aliases" | "upstream"));
            }
            fill(&mut hydrated, &stubs, expired.value);
        }
        failed.extend(stubs);
    }

    // All requests and reads are done, so one short transaction takes the write lock.
    let db = |e: rusqlite::Error| WardError::Cache(e.to_string());
    let tx = if persist.is_empty() && new_details.is_empty() {
        None
    } else {
        Some(cache.conn.unchecked_transaction().map_err(db)?)
    };
    for (vid, stubs, detail) in new_details {
        cache.save_osv_vuln(&vid, &detail)?;
        fill(&mut hydrated, &stubs, detail);
    }
    let mut hydration_failures = 0usize;
    let mut advisories = HashMap::with_capacity(lists.len());
    for (purl, list) in lists {
        let missing: HashSet<&str> = list
            .iter()
            .filter(|at| failed.contains(at))
            .map(|at| vuln_id(&hydrated[*at]))
            .collect();
        if !missing.is_empty() {
            hydration_failures += missing.len();
            unverified_set.insert(purl.clone());
        } else if persist.contains(purl) {
            // Only an advisory with a CVE alias is read back without its detail record, so the
            // others are stored as listed. Each package would repeat the whole record otherwise.
            let stored: Vec<&Value> = list
                .iter()
                .map(|at| match has_cve(&hydrated[*at]) {
                    true => hydrated[*at].as_ref(),
                    false => found.listed[*at].as_ref(),
                })
                .collect();
            cache.save_osv_list(purl, &stored, Timestamp::now())?;
        }
        let list = list.into_iter().map(|at| hydrated[at].clone()).collect();
        advisories.insert(purl.clone(), list);
    }
    if let Some(tx) = tx {
        tx.commit().map_err(db)?;
    }

    if hydration_failures > 0 {
        warnings.push(format!(
            "Failed to hydrate {hydration_failures} OSV advisory detail record(s); affected components are marked unverified."
        ));
    }

    Ok(OsvBatchResult {
        advisories,
        unverified_purls: unverified_set.into_iter().collect(),
        warnings,
    })
}

/// Check whether the OSV API is reachable.
pub fn ping() -> bool {
    let agent = http::build_agent(HTTP_TIMEOUT);
    match agent.get(OSV_QUERYBATCH).call() {
        Ok(resp) => matches!(resp.status().as_u16(), 200 | 405 | 415),
        Err(ureq::Error::StatusCode(code)) => matches!(code, 200 | 405 | 415),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osv_is_not_asked_again_once_it_cannot_be_reached() {
        let osv = Connection::default();
        let calls = std::cell::Cell::new(0);
        let fail = |err: fn() -> ureq::Error| {
            calls.set(0);
            let answer: std::result::Result<(), _> = osv.send(|| {
                calls.set(calls.get() + 1);
                Err(err())
            });
            answer.expect_err("no answer").to_string()
        };
        // An answer, even a refusal, shows that OSV can be reached.
        fail(|| ureq::Error::StatusCode(400));
        assert_eq!(calls.get(), 1);
        fail(|| ureq::Error::StatusCode(404));
        assert_eq!(calls.get(), 1);
        fail(|| ureq::Error::ConnectionFailed);
        assert_eq!(calls.get(), http::MAX_ATTEMPTS);
        let reason = fail(|| ureq::Error::ConnectionFailed);
        assert_eq!(calls.get(), 0);
        assert!(reason.contains("was not asked again"), "{reason}");
    }

    #[test]
    fn one_lost_request_among_answered_ones_does_not_end_the_lookup() {
        let osv = Connection::default();
        let answer: std::result::Result<(), _> = osv.send(|| {
            // Another worker gets its answer meanwhile.
            osv.send(|| Ok(())).expect("answer");
            Err(ureq::Error::ConnectionFailed)
        });
        assert!(answer.is_err());
        assert!(osv.send(|| Ok(())).is_ok());
    }

    use std::sync::Mutex;

    fn open_cache() -> (tempfile::TempDir, Cache) {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::open(dir.path().join("cache.db")).unwrap();
        (dir, cache)
    }

    fn ids(result: &OsvBatchResult, purl: &str) -> Vec<String> {
        result.advisories[purl]
            .iter()
            .map(|v| vuln_id(v).to_string())
            .collect()
    }

    /// For answers whose advisories need no detail record.
    fn no_details(ids: &[String]) -> Vec<Option<Value>> {
        assert!(ids.is_empty(), "{ids:?}");
        Vec::new()
    }

    /// Two PURLs, of which `big` has a second page.
    fn first_page() -> Value {
        json!({"results": [
            {"vulns": [{"id": "CVE-2020-0001"}], "next_page_token": "p2"},
            {"vulns": [{"id": "CVE-2020-0009"}]},
        ]})
    }

    #[test]
    fn further_result_pages_are_followed_and_cached() {
        let (_dir, cache) = open_cache();
        let purls = [
            "pkg:npm/big@1.0.0".to_string(),
            "pkg:npm/small@1.0.0".to_string(),
        ];
        let requests = Mutex::new(Vec::new());
        let result = query_batch_with(
            &purls,
            &cache,
            |payload| {
                requests.lock().unwrap().push(payload.clone());
                if payload["queries"][0]["page_token"] == "p2" {
                    Ok(json!({"results": [{"vulns": [{"id": "CVE-2021-44228"}]}]}))
                } else {
                    Ok(first_page())
                }
            },
            no_details,
        )
        .unwrap();
        assert_eq!(ids(&result, &purls[0]), ["CVE-2020-0001", "CVE-2021-44228"]);
        assert_eq!(ids(&result, &purls[1]), ["CVE-2020-0009"]);
        assert!(result.unverified_purls.is_empty());
        assert!(result.warnings.is_empty());
        let requests = requests.into_inner().unwrap();
        assert_eq!(requests.len(), 2);
        // Only the query with a token is repeated.
        assert_eq!(
            requests[1]["queries"],
            json!([{"package": {"purl": purls[0]}, "page_token": "p2"}])
        );
        assert_eq!(cache.get_osv(&purls[0]).unwrap().unwrap().len(), 2);
    }

    #[test]
    fn both_names_of_an_rpm_package_are_looked_up() {
        let (_dir, cache) = open_cache();
        let purl =
            "pkg:rpm/rocky/openssl-libs@3.0.7-27.el9?distro=rocky-9.4&epoch=1&upstream=openssl";
        let purls = [purl.to_string(), "pkg:npm/a@1".to_string()];
        let result = query_batch_with(
            &purls,
            &cache,
            |payload| {
                let queries = payload["queries"].as_array().unwrap();
                let names: Vec<&Value> = queries.iter().map(|q| &q["package"]).collect();
                assert_eq!(names[0]["name"], "openssl-libs");
                assert_eq!(names[1]["name"], "openssl");
                assert_eq!(names[2]["purl"], "pkg:npm/a@1");
                let found = |id: &str| json!({"vulns": [{"id": id, "aliases": ["CVE-2024-1"]}]});
                Ok(json!({"results": [found("RLSA-1"), found("RLSA-2"), {}]}))
            },
            no_details,
        )
        .unwrap();
        let ids: Vec<&str> = result.advisories[purl].iter().map(|v| vuln_id(v)).collect();
        assert_eq!(ids, ["RLSA-1", "RLSA-2"]);
        assert!(result.advisories["pkg:npm/a@1"].is_empty());
        assert!(result.unverified_purls.is_empty());
    }

    #[test]
    fn an_unfinished_page_chain_is_unverified_and_not_cached() {
        let purls = [
            "pkg:npm/big@1.0.0".to_string(),
            "pkg:npm/small@1.0.0".to_string(),
        ];
        let failing = |payload: &Value| {
            if payload["queries"][0]["page_token"].is_null() {
                Ok(first_page())
            } else {
                Err("request failed: http status: 503".to_string().into())
            }
        };
        let endless = |payload: &Value| {
            let count = payload["queries"].as_array().map_or(0, Vec::len);
            let mut page = first_page();
            page["results"].as_array_mut().unwrap().truncate(count);
            Ok(page)
        };
        let run = |post: &(dyn Fn(&Value) -> Answer + Sync)| {
            let (_dir, cache) = open_cache();
            let result = query_batch_with(&purls, &cache, post, no_details).unwrap();
            assert_eq!(result.unverified_purls, [purls[0].clone()]);
            assert_eq!(result.warnings.len(), 1);
            // The advisories already received are still reported.
            assert_eq!(ids(&result, &purls[0])[0], "CVE-2020-0001");
            assert!(cache.get_osv(&purls[0]).unwrap().is_none());
            assert!(cache.get_osv(&purls[1]).unwrap().is_some());
        };
        run(&failing);
        run(&endless);
    }

    #[test]
    fn a_package_url_osv_refuses_leaves_the_others_verified() {
        let bad = "pkg:swift/vapor@4.84.1";
        // As OSV answers: one invalid query fails the whole request.
        let posts = Mutex::new(0usize);
        let post = |payload: &Value| {
            *posts.lock().unwrap() += 1;
            let queries = payload["queries"].as_array().unwrap();
            assert!(!queries.is_empty());
            if queries
                .iter()
                .any(|q| q["package"]["purl"].as_str().unwrap().starts_with(bad))
            {
                return Err(QueryError {
                    reason: "request failed: http status: 400".to_string(),
                    is_rejected: true,
                });
            }
            let found = |q: &Value| match q["package"]["purl"].as_str() {
                Some("pkg:npm/p98@1") => json!({"vulns": [{"id": "CVE-2021-23337"}]}),
                _ => json!({}),
            };
            Ok(json!({"results": queries.iter().map(found).collect::<Vec<_>>()}))
        };
        let run = |purls: &[String]| {
            let (_dir, cache) = open_cache();
            *posts.lock().unwrap() = 0;
            let result = query_batch_with(purls, &cache, post, no_details).unwrap();
            assert_eq!(result.warnings.len(), 1, "{:?}", result.warnings);
            for purl in purls {
                let is_cached = cache.get_osv(purl).unwrap().is_some();
                assert_eq!(is_cached, !result.unverified_purls.contains(purl));
            }
            (result, *posts.lock().unwrap())
        };
        let mut purls: Vec<String> = (0..99).map(|i| format!("pkg:npm/p{i}@1")).collect();
        purls.insert(40, bad.to_string());
        let (result, requests) = run(&purls);
        assert_eq!(result.unverified_purls, [bad]);
        assert_eq!(ids(&result, "pkg:npm/p98@1"), ["CVE-2021-23337"]);
        assert!(result.warnings[0].contains(bad), "{:?}", result.warnings);
        assert!(requests <= 16, "{requests}");
        // The number of requests is limited when all are refused.
        let all: Vec<String> = (0..100).map(|i| format!("{bad}{i}")).collect();
        let (result, requests) = run(&all);
        assert_eq!(result.unverified_purls.len(), 100);
        assert!(requests <= 2 * MAX_REJECTED + 1, "{requests}");
    }

    #[test]
    fn actions_are_looked_up_by_every_name_and_without_their_version() {
        let names = |purl: &str| -> Vec<Value> {
            let queries = osv_queries(purl);
            assert_eq!(queries[0], json!({"package": {"purl": purl}}));
            assert!(queries.iter().all(|q| q.get("version").is_none()));
            let queries = queries[1..].iter();
            queries.map(|q| q["package"]["name"].clone()).collect()
        };
        assert_eq!(
            names("pkg:github/azure/setup-kubectl@v2.1.0"),
            ["azure/setup-kubectl", "Azure/setup-kubectl"]
        );
        assert_eq!(
            names("pkg:github/Super-Linter/super-linter@v6.0.0#slim"),
            [
                "super-linter/super-linter",
                "Super-Linter/super-linter",
                "super-linter/super-linter/slim",
                "Super-Linter/super-linter/slim",
            ]
        );
    }

    #[test]
    fn swift_packages_on_github_are_also_looked_up_in_lower_case() {
        let purls = |purl: &str| -> Vec<Value> {
            let queries = osv_queries(purl);
            queries
                .iter()
                .map(|q| q["package"]["purl"].clone())
                .collect()
        };
        let spelled = "pkg:swift/github.com/Vapor/Vapor@4.84.1-Beta";
        let lower = "pkg:swift/github.com/vapor/vapor@4.84.1-Beta";
        assert_eq!(purls(spelled), [spelled, lower]);
        for other in [lower, "pkg:swift/git.example/A/B@1", "pkg:npm/Haraka@1"] {
            assert_eq!(purls(other), [other]);
        }
    }

    #[test]
    fn malformed_results_are_unverified() {
        let purls = ["pkg:npm/a@1.0.0".to_string()];
        for body in [
            json!({"results": []}),
            json!({"results": [null]}),
            json!({"results": [{"vulns": "x"}]}),
            json!({"code": 3}),
        ] {
            let (_dir, cache) = open_cache();
            let result =
                query_batch_with(&purls, &cache, |_| Ok(body.clone()), no_details).unwrap();
            assert_eq!(result.unverified_purls, purls, "{body}");
            assert!(cache.get_osv(&purls[0]).unwrap().is_none());
        }
    }

    #[test]
    fn os_packages_are_queried_by_source_and_reported_by_binary_purl() {
        let (_dir, cache) = open_cache();
        let known = "pkg:deb/debian/libssl3@3.0.11-1?arch=amd64&distro=debian-12&upstream=openssl";
        let unknown = "pkg:deb/debian/libssl3@3.0.11-1?arch=amd64";
        let purls = [known.to_string(), unknown.to_string()];
        let result = query_batch_with(
            &purls,
            &cache,
            |payload| {
                assert_eq!(
                    payload["queries"],
                    json!([
                        {"package": {"ecosystem": "Debian:12", "name": "openssl"},
                            "version": "3.0.11-1"},
                        {"package": {"purl": unknown}},
                    ])
                );
                Ok(json!({"results": [{"vulns": [{"id": "CVE-2023-5678"}]}, {}]}))
            },
            no_details,
        )
        .unwrap();
        assert_eq!(ids(&result, known), ["CVE-2023-5678"]);
        assert!(result.advisories[unknown].is_empty());
        assert_eq!(result.warnings.len(), 1, "{:?}", result.warnings);
        assert!(result.warnings[0].starts_with("1 OS package(s)"));
        // Both lookups are cached apart.
        assert_eq!(cache.get_osv(known).unwrap().unwrap().len(), 1);
        assert!(cache.get_osv(unknown).unwrap().unwrap().is_empty());
    }

    /// Two packages of one source package, with the same advisory of a distribution.
    fn kernel() -> ([String; 2], Value, Value) {
        let purls = ["kernel-core", "kernel-modules"].map(|name| {
            format!("pkg:rpm/rocky/{name}@5.14.0-1.el9?distro=rocky-9.4&upstream=kernel")
        });
        let found = json!({"vulns": [{"id": "RLSA-1", "modified": "2024-01-01T00:00:00Z"}]});
        // Each package is asked for by its own name and by that of its source.
        let answer = json!({"results": [found, {}, found, {}]});
        let detail = json!({"id": "RLSA-1", "summary": "Important: kernel security update",
            "upstream": ["CVE-2024-1"], "affected": [{"package": {"name": "kernel"}}]});
        (purls, answer, detail)
    }

    #[test]
    fn packages_share_the_record_of_an_advisory_in_memory_and_in_the_cache() {
        let (_dir, cache) = open_cache();
        let (purls, answer, detail) = kernel();
        let fetch = |ids: &[String]| {
            assert_eq!(ids, ["RLSA-1"]);
            vec![Some(detail.clone())]
        };
        let online = query_batch_with(&purls, &cache, |_| Ok(answer.clone()), fetch).unwrap();
        for purl in &purls {
            let listed = cache.get_osv(purl).unwrap().unwrap();
            assert_eq!(listed, [answer["results"][0]["vulns"][0].clone()]);
        }
        let offline = |_: &Value| Err("offline".to_string().into());
        let cached = query_batch_with(&purls, &cache, offline, no_details).unwrap();
        for result in [online, cached] {
            let [first, second] = purls.each_ref().map(|purl| &result.advisories[purl][0]);
            assert!(Arc::ptr_eq(first, second));
            assert_eq!(first["upstream"], detail["upstream"]);
            assert_eq!(first["affected"], detail["affected"]);
            assert_eq!(first["modified"], "2024-01-01T00:00:00Z");
            assert!(result.unverified_purls.is_empty());
        }
    }

    #[test]
    fn a_detail_that_cannot_be_fetched_leaves_its_packages_unverified() {
        let (_dir, cache) = open_cache();
        let (purls, answer, detail) = kernel();
        let query = || query_batch_with(&purls, &cache, |_| Ok(answer.clone()), |_| vec![None]);
        let check = |result: OsvBatchResult, summary: &Value| {
            assert_eq!(result.unverified_purls, purls);
            assert_eq!(result.warnings.len(), 1, "{:?}", result.warnings);
            for purl in &purls {
                assert_eq!(&result.advisories[purl][0]["summary"], summary);
                assert!(cache.get_osv(purl).unwrap().is_none());
            }
        };
        check(query().unwrap(), &Value::Null);
        // An expired record describes the finding, but does not make it verified.
        cache.save_osv_vuln("RLSA-1", &detail).unwrap();
        let expire = "UPDATE osv_vulns SET fetched_at = '2020-01-01T00:00:00Z'";
        cache.conn.execute(expire, []).unwrap();
        check(query().unwrap(), &detail["summary"]);
    }

    #[test]
    fn an_expired_record_cannot_remove_what_osv_reports() {
        let (_dir, cache) = open_cache();
        let purl = "pkg:rpm/rocky/curl@7.76.1-29.el9_4?arch=x86_64&distro=rocky-9.4&upstream=curl";
        // The old record says that this version is fixed, and does not know every CVE.
        let old = json!({"id": "RLSA-1", "summary": "Important: curl security update",
            "aliases": ["CVE-2024-1"], "upstream": ["CVE-2024-2"],
            "affected": [{"package": {"ecosystem": "Rocky Linux:9", "name": "curl"},
                "ranges": [{"type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "0:7.76.1-28.el9_4"}]}]}]});
        let component: crate::models::Component = serde_json::from_value(json!({
            "name": "curl", "version": "7.76.1-29.el9_4", "purl": purl}))
        .unwrap();
        let find = |advisories: &HashMap<String, Vec<Arc<Value>>>| {
            let components = std::slice::from_ref(&component);
            crate::matcher::merge_matches(components, advisories, &HashMap::new())
        };
        let known = HashMap::from([(purl.to_string(), vec![Arc::new(old.clone())])]);
        assert!(find(&known).is_empty(), "the record rules the package out");

        cache.save_osv_vuln("RLSA-1", &old).unwrap();
        let expire = "UPDATE osv_vulns SET fetched_at = '2020-01-01T00:00:00Z'";
        cache.conn.execute(expire, []).unwrap();
        let answer = json!({"results": [{"vulns": [{"id": "RLSA-1"}]}, {}]});
        let post = |_: &Value| Ok(answer.clone());
        let result = query_batch_with(&[purl.to_string()], &cache, post, |_| vec![None]).unwrap();
        assert_eq!(result.unverified_purls, [purl]);
        let found = find(&result.advisories);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].severity.as_deref(), Some("HIGH"));
        // A VEX statement on an old CVE must not cover the whole finding.
        assert_eq!(found[0].cve_id, None);
        assert!(found[0].aliases.is_empty() && found[0].upstream.is_empty());
    }

    #[test]
    fn the_answers_of_one_query_are_saved_as_a_whole() {
        let (_dir, cache) = open_cache();
        let (purls, answer, detail) = kernel();
        cache
            .conn
            .execute_batch(
                "CREATE TRIGGER reject_test BEFORE INSERT ON osv_cache
                 BEGIN SELECT RAISE(ABORT, 'test'); END;",
            )
            .unwrap();
        let fetch = |_: &[String]| vec![Some(detail)];
        assert!(query_batch_with(&purls, &cache, |_| Ok(answer.clone()), fetch).is_err());
        assert!(cache.get_osv_vuln("RLSA-1").unwrap().is_none());
    }

    #[test]
    fn hydration_keeps_upstream_cves() {
        let merged = merge_detail(
            &json!({"id": "DEBIAN-CVE-2021-44228"}),
            json!({"upstream": ["CVE-2021-44228"]}),
        );
        assert_eq!(merged["upstream"], json!(["CVE-2021-44228"]));
    }

    #[test]
    fn wolfi_packages_are_also_looked_up_by_their_source() {
        let purls = |purl: &str| -> Vec<String> {
            let queries = osv_queries(purl);
            let purl = |q: &Value| q["package"]["purl"].as_str().map(str::to_string);
            queries.iter().filter_map(purl).collect()
        };
        let libssl = "pkg:apk/wolfi/libssl3@3.3.0-r0?distro=wolfi-20230201&upstream=openssl";
        assert_eq!(purls(libssl), [libssl, "pkg:apk/wolfi/openssl@3.3.0-r0"]);
        let plus = "pkg:apk/chainguard/x@1-r0?upstream=libstdc%2B%2B";
        assert_eq!(purls(plus)[1], "pkg:apk/chainguard/libstdc%2B%2B@1-r0");
        for own in ["?distro=wolfi-20230201", "?upstream=openssl"] {
            assert_eq!(
                purls(&format!("pkg:apk/wolfi/openssl@3.3.0-r0{own}")).len(),
                1
            );
        }
    }

    #[test]
    fn go_modules_with_upper_case_letters_are_also_looked_up_by_name() {
        let by_name = |purl: &str| {
            let queries = osv_queries(purl);
            assert_eq!(queries[0], json!({"package": {"purl": purl}}));
            queries.get(1).cloned()
        };
        assert_eq!(
            by_name("pkg:golang/github.com/AdguardTeam/AdGuardHome@v0.95.0?type=module"),
            Some(json!({
                "package": {"ecosystem": "Go", "name": "github.com/AdguardTeam/AdGuardHome"},
                "version": "0.95.0",
            }))
        );
        assert_eq!(
            by_name("pkg:golang/github.com/%41zure/x@v1.0.0%2Bincompatible").unwrap()["version"],
            "1.0.0+incompatible"
        );
        assert_eq!(by_name("pkg:golang/golang.org/x/crypto@v0.1.0"), None);
        assert_eq!(by_name("pkg:npm/Haraka@1.0.0"), None);

        // What either query finds is reported.
        let (_dir, cache) = open_cache();
        let purl = "pkg:golang/github.com/Masterminds/goutils@v1.1.0".to_string();
        let post = |_: &Value| {
            Ok(
                json!({"results": [{}, {"vulns": [{"id": "GHSA-x", "aliases": ["CVE-2021-4238"]}]}]}),
            )
        };
        let result =
            query_batch_with(std::slice::from_ref(&purl), &cache, post, no_details).unwrap();
        assert_eq!(ids(&result, &purl), ["GHSA-x"]);
        assert!(result.unverified_purls.is_empty());
    }

    #[test]
    fn a_missing_severity_comes_from_the_record_of_the_cve() {
        use crate::matcher::{findings, real_record};
        let (_dir, cache) = open_cache();
        let stdlib = || {
            findings(
                "pkg:golang/stdlib@1.21.0",
                vec![real_record("GO-2024-2887")],
            )
        };
        let found = |ids: &[String]| {
            assert_eq!(ids, ["CVE-2024-24790"]);
            vec![Record::Found(real_record("CVE-2024-24790"))]
        };
        let mut rows = stdlib();
        assert!(rows[0].is_unscored());
        assert!(
            rate_unscored_with(&mut rows, &cache, found)
                .unwrap()
                .is_empty()
        );
        assert_eq!(rows[0].severity.as_deref(), Some("CRITICAL"));
        assert_eq!(rows[0].cvss_v3, Some(9.8));
        let source = rows[0].severity_source.as_deref();
        assert_eq!(source, Some("OSV record of CVE-2024-24790"));
        assert!(!rows[0].score_incomplete);
        // The cache answers the next time.
        let mut again = stdlib();
        rate_unscored_with(&mut again, &cache, |_| panic!("asked again")).unwrap();
        assert_eq!(again[0].severity.as_deref(), Some("CRITICAL"));
    }

    #[test]
    fn the_record_of_the_cve_raises_a_finding_with_an_unrated_advisory() {
        use crate::matcher::{findings, real_record};
        let after = |label: &str| {
            let (_dir, cache) = open_cache();
            let rated = json!({"id": "GHSA-1", "aliases": ["CVE-2024-24790"],
                "database_specific": {"severity": label}});
            let records = vec![rated, real_record("GO-2024-2887")];
            let mut rows = findings("pkg:golang/stdlib@1.21.0", records);
            assert_eq!(rows.len(), 1);
            let found = |_: &[String]| vec![Record::Found(real_record("CVE-2024-6119"))];
            rate_unscored_with(&mut rows, &cache, found).unwrap();
            let m = rows.remove(0);
            (m.severity.unwrap(), m.severity_source.is_some())
        };
        // The record is one with a high severity.
        assert_eq!(after("MEDIUM"), ("HIGH".to_string(), true));
        assert_eq!(after("CRITICAL"), ("CRITICAL".to_string(), false));
    }

    #[test]
    fn a_cve_without_a_rating_stays_visible() {
        use crate::matcher::{findings, real_record};
        let advisory = json!({"id": "SUSE-1", "upstream": ["CVE-2024-6119", "CVE-2024-0001"]});
        let rows = || findings("pkg:rpm/opensuse/x@1", vec![advisory.clone()]);
        // One of two is known: its rating is only a lower bound.
        for (other, warnings) in [(Record::Missing, 0), (Record::Failed, 1)] {
            let (_dir, cache) = open_cache();
            let mut rows = rows();
            let answer = vec![other, Record::Found(real_record("CVE-2024-6119"))];
            let warned = rate_unscored_with(&mut rows, &cache, |_| answer).unwrap();
            assert_eq!(warned.len(), warnings);
            assert_eq!(rows[0].severity.as_deref(), Some("HIGH"));
            assert!(rows[0].score_incomplete);
        }
        let (_dir, cache) = open_cache();
        let mut unrated = rows();
        let none = |_: &[String]| vec![Record::Failed, Record::Failed];
        assert_eq!(
            rate_unscored_with(&mut unrated, &cache, none)
                .unwrap()
                .len(),
            1
        );
        assert!(unrated[0].is_unscored() && unrated[0].severity_source.is_none());
        // A failure is not remembered, a missing record is.
        let mut ids = Vec::new();
        let missing = |asked: &[String]| {
            ids = asked.to_vec();
            vec![Record::Missing, Record::Missing]
        };
        assert!(
            rate_unscored_with(&mut unrated, &cache, missing)
                .unwrap()
                .is_empty()
        );
        assert_eq!(ids.len(), 2);
        rate_unscored_with(&mut unrated, &cache, |_| panic!("asked again")).unwrap();
        assert!(unrated[0].is_unscored());
    }
}

#[test]
fn hydration_keeps_the_affected_ranges_for_review() {
    let stub = json!({"id":"OSV-1"});
    let detail = json!({"affected":[{"package":{"purl":"pkg:npm/demo"},
        "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.0"}]}]}]});
    assert_eq!(
        merge_detail(&stub, detail.clone())["affected"],
        detail["affected"]
    );
}

#[test]
fn reading_cached_advisories_preserves_the_original_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::open(dir.path().join("cache.db")).unwrap();
    let purl = "pkg:npm/demo@1.2.3";
    let then = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(1);
    cache.save_osv_at(purl, &[], then).unwrap();
    let result = query_batch(&[purl.to_owned()], &cache).unwrap();
    assert!(result.advisories[purl].is_empty());
    assert_eq!(
        cache
            .get_osv_with_meta(purl, false)
            .unwrap()
            .unwrap()
            .fetched_at,
        then
    );
}
