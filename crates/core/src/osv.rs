//! OSV `querybatch` client with 100-item chunks, `/v1/vulns/{id}` hydration,
//! local SQLite caching, and explicit unverified component tracking.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use jiff::Timestamp;
use serde_json::{Value, json};

use crate::cache::Cache;
use crate::error::{Result, WardError};
use crate::http::{self, HTTP_TIMEOUT};
use crate::kev::extract_cves;
use crate::sbom::purl::{
    OsSourcePackage, is_os_package_without_release, os_source_package, rpm_lookups,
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

/// Fetch advisory details in parallel, with retry. `None` for those that could not be fetched.
fn fetch_details(ids: &[String]) -> Vec<Option<Value>> {
    if ids.is_empty() {
        return Vec::new();
    }
    let agent = http::build_agent(HTTP_TIMEOUT);
    http::parallel_map(ids, |vid| {
        let url = format!("{OSV_VULN}/{vid}");
        http::with_retry(|| agent.get(&url).call())
            .ok()
            .and_then(|mut resp| resp.body_mut().read_json::<Value>().ok())
            .filter(Value::is_object)
    })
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
/// Some RPM distributions need a second one for the name of the binary package.
///
/// The query depends on the PURL alone, so the PURL (with its `distro` and `upstream` qualifiers)
/// is also a sufficient cache key.
fn osv_queries(purl: &str) -> Vec<Value> {
    let mut packages = rpm_lookups(purl);
    packages.extend(os_source_package(purl));
    if packages.is_empty() {
        return vec![json!({ "package": { "purl": purl } })];
    }
    let query = |source: OsSourcePackage| {
        json!({
            "package": { "ecosystem": source.ecosystem, "name": source.name },
            "version": source.version,
        })
    };
    packages.into_iter().map(query).collect()
}

/// Send one `querybatch` request and return its JSON body, or a description of the failure.
fn post_querybatch(agent: &ureq::Agent, payload: &Value) -> std::result::Result<Value, String> {
    http::with_retry(|| agent.post(OSV_QUERYBATCH).send_json(payload))
        .map_err(|err| format!("request failed: {err}"))?
        .body_mut()
        .read_json()
        .map_err(|err| format!("returned unreadable JSON: {err}"))
}

/// Query one chunk, following `next_page_token` until every advisory list is complete.
fn query_chunk<'a>(
    chunk: &[&'a String],
    post: impl Fn(&Value) -> std::result::Result<Value, String>,
) -> ChunkOutcome<'a> {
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
        let answer = post(&json!({ "queries": queries })).and_then(|mut body| {
            match body.get_mut("results").map(Value::take) {
                Some(Value::Array(results)) => Ok(results),
                _ => Err("response has no 'results' array".to_string()),
            }
        });
        let results = match answer {
            Ok(results) => results,
            Err(reason) => {
                out.warnings.push(format!(
                    "OSV querybatch {reason} ({} component(s) affected).",
                    pending.len()
                ));
                break;
            }
        };

        let mut results = results.into_iter();
        let mut next = Vec::new();
        for (idx, mut query) in std::mem::take(&mut pending) {
            let Some(Value::Object(mut item)) = results.next() else {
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

    // What is still pending ran into an error or the page limit.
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
    let agent = http::build_agent(HTTP_TIMEOUT);
    let post = |payload: &Value| post_querybatch(&agent, payload);
    query_batch_with(purls, cache, post, fetch_details)
}

/// [`query_batch`] with the `querybatch` and the detail requests as parameters.
fn query_batch_with(
    purls: &[String],
    cache: &Cache,
    post: impl Fn(&Value) -> std::result::Result<Value, String> + Sync,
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
                Err("request failed: http status: 503".to_string())
            }
        };
        let endless = |payload: &Value| {
            let count = payload["queries"].as_array().map_or(0, Vec::len);
            let mut page = first_page();
            page["results"].as_array_mut().unwrap().truncate(count);
            Ok(page)
        };
        let run = |post: &(dyn Fn(&Value) -> std::result::Result<Value, String> + Sync)| {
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
        let offline = |_: &Value| Err("offline".to_string());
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
