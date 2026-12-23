//! OSV `querybatch` client with 100-item chunks, `/v1/vulns/{id}` hydration,
//! local SQLite caching, and explicit unverified component tracking.

use std::collections::{BTreeSet, HashMap, HashSet};

use serde_json::{Value, json};

use crate::cache::Cache;
use crate::error::Result;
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
    /// Advisories keyed by verified PURL.
    pub advisories: HashMap<String, Vec<Value>>,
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

fn merge_detail(vuln: &Value, detail: &Value) -> Value {
    let Some(mut merged) = vuln.as_object().cloned() else {
        return vuln.clone();
    };
    let Some(detail_obj) = detail.as_object() else {
        return Value::Object(merged);
    };
    for key in HYDRATE_KEYS {
        if let Some(detail_val) = detail_obj.get(key) {
            let needs_fill = merged.get(key).map(is_empty_json_value).unwrap_or(true);
            if needs_fill {
                merged.insert(key.to_string(), detail_val.clone());
            }
        }
    }
    Value::Object(merged)
}

/// Collect the unique IDs of stubs that still need a `/v1/vulns/{id}` lookup (no CVE alias
/// and no cached detail).
fn missing_detail_ids<'a>(
    vulns: impl IntoIterator<Item = &'a Value>,
    cache: &Cache,
    seen: &mut HashSet<String>,
) -> Result<Vec<String>> {
    let mut ids = Vec::new();
    for vuln in vulns {
        if !vuln.is_object() || has_cve(vuln) {
            continue;
        }
        let vid = vuln_id(vuln);
        if !vid.is_empty() && cache.get_osv_vuln(vid)?.is_none() && seen.insert(vid.to_string()) {
            ids.push(vid.to_string());
        }
    }
    Ok(ids)
}

/// Fetch advisory details in parallel (with retry), persist successes, and return failed IDs.
fn fetch_details(ids: Vec<String>, cache: &Cache) -> Result<HashSet<String>> {
    let mut failed = HashSet::new();
    if ids.is_empty() {
        return Ok(failed);
    }
    let agent = http::build_agent(HTTP_TIMEOUT);
    let fetched = http::parallel_map(&ids, |vid| {
        let url = format!("{OSV_VULN}/{vid}");
        let body = http::with_retry(|| agent.get(&url).call())
            .ok()
            .and_then(|mut resp| resp.body_mut().read_json::<Value>().ok())
            .filter(Value::is_object);
        (vid.clone(), body)
    });
    for (vid, body) in fetched {
        match body {
            Some(detail) => cache.save_osv_vuln(&vid, &detail)?,
            None => {
                failed.insert(vid);
            }
        }
    }
    Ok(failed)
}

/// Merge cached details into stubs. IDs in `failed` could not be fetched and are reported back.
fn hydrate_from_cache(
    vulns: &[Value],
    cache: &Cache,
    failed: &HashSet<String>,
) -> Result<(Vec<Value>, Vec<String>)> {
    let mut failed_ids = Vec::new();
    let mut hydrated = Vec::with_capacity(vulns.len());
    for vuln in vulns {
        if !vuln.is_object() {
            continue;
        }
        if has_cve(vuln) {
            hydrated.push(vuln.clone());
            continue;
        }
        let vid = vuln_id(vuln);
        let detail = if vid.is_empty() {
            None
        } else {
            cache
                .get_osv_vuln_with_meta(vid, false)?
                .map(|entry| entry.value)
        };
        match detail {
            Some(d) => hydrated.push(merge_detail(vuln, &d)),
            None => {
                if failed.contains(vid) && !failed_ids.iter().any(|f| f == vid) {
                    failed_ids.push(vid.to_string());
                }
                hydrated.push(vuln.clone());
            }
        }
    }
    Ok((hydrated, failed_ids))
}

/// Hydrate OSV vulnerability stubs with aliases, summary, and severity from `/v1/vulns/{id}`.
///
/// Returns `(hydrated_vulns, failed_ids)` so callers never silently swallow hydration failures.
pub fn hydrate_vulns(vulns: &[Value], cache: &Cache) -> Result<(Vec<Value>, Vec<String>)> {
    if vulns.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let ids = missing_detail_ids(vulns, cache, &mut HashSet::new())?;
    let failed = fetch_details(ids, cache)?;
    hydrate_from_cache(vulns, cache, &failed)
}

/// Answer of one `querybatch` chunk.
#[derive(Default)]
struct ChunkOutcome {
    /// PURLs whose advisory list is complete.
    complete: Vec<(String, Vec<Value>)>,
    /// PURLs without a complete list, with the advisories received so far.
    incomplete: Vec<(String, Vec<Value>)>,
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
fn query_chunk(
    chunk: &[String],
    post: impl Fn(&Value) -> std::result::Result<Value, String>,
) -> ChunkOutcome {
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
        list.push((purl.clone(), vulns));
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
    query_batch_with(purls, cache, |payload| post_querybatch(&agent, payload))
}

/// [`query_batch`] with the `querybatch` request as a parameter.
fn query_batch_with(
    purls: &[String],
    cache: &Cache,
    post: impl Fn(&Value) -> std::result::Result<Value, String> + Sync,
) -> Result<OsvBatchResult> {
    let mut advisories: HashMap<String, Vec<Value>> = HashMap::new();
    let mut missing: Vec<String> = Vec::new();
    let mut persist: HashSet<String> = HashSet::new();
    let mut unverified_set: BTreeSet<String> = BTreeSet::new();
    let mut warnings: Vec<String> = Vec::new();

    for purl in purls {
        if let Some(cached) = cache.get_osv(purl)? {
            advisories.insert(purl.clone(), cached);
            // A cache hit must not extend the freshness window.
        } else {
            missing.push(purl.clone());
        }
    }

    if !missing.is_empty() {
        let chunks: Vec<&[String]> = missing.chunks(BATCH_SIZE).collect();
        for outcome in http::parallel_map(&chunks, |chunk| query_chunk(chunk, &post)) {
            warnings.extend(outcome.warnings);
            for (purl, vulns) in outcome.complete {
                persist.insert(purl.clone());
                advisories.insert(purl, vulns);
            }
            // Report what was received, but neither trust nor cache it as the full list.
            for (purl, vulns) in outcome.incomplete {
                unverified_set.insert(purl.clone());
                if !vulns.is_empty() {
                    advisories.insert(purl, vulns);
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

    // Fetch every missing advisory detail once, across all components, in parallel.
    let mut seen = HashSet::new();
    let mut ids = Vec::new();
    for vulns in advisories.values() {
        ids.extend(missing_detail_ids(vulns, cache, &mut seen)?);
    }
    let failed = fetch_details(ids, cache)?;

    // Finish network requests before taking a write lock.
    let tx = if persist.is_empty() {
        None
    } else {
        Some(
            cache
                .conn
                .unchecked_transaction()
                .map_err(|e| crate::error::WardError::Cache(e.to_string()))?,
        )
    };
    let mut hydration_failures = 0usize;
    for (purl, vulns) in &mut advisories {
        let (hydrated, failed_ids) = hydrate_from_cache(vulns, cache, &failed)?;
        if !failed_ids.is_empty() {
            hydration_failures += failed_ids.len();
            unverified_set.insert(purl.clone());
        } else if persist.contains(purl) {
            cache.save_osv(purl, &hydrated)?;
        }
        *vulns = hydrated;
    }
    if let Some(tx) = tx {
        tx.commit()
            .map_err(|e| crate::error::WardError::Cache(e.to_string()))?;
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
        let result = query_batch_with(&purls, &cache, |payload| {
            requests.lock().unwrap().push(payload.clone());
            if payload["queries"][0]["page_token"] == "p2" {
                Ok(json!({"results": [{"vulns": [{"id": "CVE-2021-44228"}]}]}))
            } else {
                Ok(first_page())
            }
        })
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
        let result = query_batch_with(&purls, &cache, |payload| {
            let queries = payload["queries"].as_array().unwrap();
            let names: Vec<&Value> = queries.iter().map(|q| &q["package"]).collect();
            assert_eq!(names[0]["name"], "openssl-libs");
            assert_eq!(names[1]["name"], "openssl");
            assert_eq!(names[2]["purl"], "pkg:npm/a@1");
            let found = |id: &str| json!({"vulns": [{"id": id, "aliases": ["CVE-2024-1"]}]});
            Ok(json!({"results": [found("RLSA-1"), found("RLSA-2"), {}]}))
        })
        .unwrap();
        let ids: Vec<&str> = result.advisories[purl].iter().map(vuln_id).collect();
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
            let result = query_batch_with(&purls, &cache, post).unwrap();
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
            let result = query_batch_with(&purls, &cache, |_| Ok(body.clone())).unwrap();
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
        let result = query_batch_with(&purls, &cache, |payload| {
            assert_eq!(
                payload["queries"],
                json!([
                    {"package": {"ecosystem": "Debian:12", "name": "openssl"},
                        "version": "3.0.11-1"},
                    {"package": {"purl": unknown}},
                ])
            );
            Ok(json!({"results": [{"vulns": [{"id": "CVE-2023-5678"}]}, {}]}))
        })
        .unwrap();
        assert_eq!(ids(&result, known), ["CVE-2023-5678"]);
        assert!(result.advisories[unknown].is_empty());
        assert_eq!(result.warnings.len(), 1, "{:?}", result.warnings);
        assert!(result.warnings[0].starts_with("1 OS package(s)"));
        // Both lookups are cached apart.
        assert_eq!(cache.get_osv(known).unwrap().unwrap().len(), 1);
        assert!(cache.get_osv(unknown).unwrap().unwrap().is_empty());
    }

    #[test]
    fn hydration_keeps_upstream_cves() {
        let merged = merge_detail(
            &json!({"id": "DEBIAN-CVE-2021-44228"}),
            &json!({"upstream": ["CVE-2021-44228"]}),
        );
        assert_eq!(merged["upstream"], json!(["CVE-2021-44228"]));
    }
}

#[test]
fn hydration_keeps_the_affected_ranges_for_review() {
    let stub = json!({"id":"OSV-1"});
    let detail = json!({"affected":[{"package":{"purl":"pkg:npm/demo"},
        "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.0"}]}]}]});
    assert_eq!(merge_detail(&stub, &detail)["affected"], detail["affected"]);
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
