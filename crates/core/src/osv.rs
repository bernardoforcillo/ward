//! OSV `querybatch` client with 100-item chunks, `/v1/vulns/{id}` hydration,
//! local SQLite caching, and explicit unverified component tracking.

use std::collections::{BTreeSet, HashMap, HashSet};

use serde_json::{Value, json};

use crate::cache::Cache;
use crate::error::Result;
use crate::http::{self, HTTP_TIMEOUT};
use crate::kev::extract_cves;

/// OSV batch query endpoint.
pub const OSV_QUERYBATCH: &str = "https://api.osv.dev/v1/querybatch";

/// OSV single-vulnerability detail endpoint prefix.
pub const OSV_VULN: &str = "https://api.osv.dev/v1/vulns";

/// Maximum number of PURLs queried per `querybatch` request.
pub const BATCH_SIZE: usize = 100;

const HYDRATE_KEYS: [&str; 5] = [
    "affected",
    "aliases",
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

/// Result of one `querybatch` chunk request.
enum ChunkOutcome {
    Answered(Vec<(String, Vec<Value>)>, Vec<String>),
    Failed(String, Vec<String>),
}

fn query_chunk(agent: &ureq::Agent, chunk: &[String]) -> ChunkOutcome {
    let queries: Vec<Value> = chunk
        .iter()
        .map(|purl| json!({ "package": { "purl": purl } }))
        .collect();
    let payload = json!({ "queries": queries });
    let fail = |msg: String| ChunkOutcome::Failed(msg, chunk.to_vec());

    let mut response = match http::with_retry(|| agent.post(OSV_QUERYBATCH).send_json(&payload)) {
        Ok(resp) => resp,
        Err(err) => {
            return fail(format!(
                "OSV querybatch request failed for {} component(s): {err}",
                chunk.len()
            ));
        }
    };
    let body: Value = match response.body_mut().read_json() {
        Ok(v) => v,
        Err(err) => {
            return fail(format!(
                "OSV querybatch returned unreadable JSON for {} component(s): {err}",
                chunk.len()
            ));
        }
    };
    let Some(results_list) = body.get("results").and_then(Value::as_array) else {
        return fail(format!(
            "OSV querybatch response missing 'results' array for {} component(s).",
            chunk.len()
        ));
    };

    let mut answered = Vec::new();
    let mut unverified = Vec::new();
    for (idx, purl) in chunk.iter().enumerate() {
        match results_list.get(idx) {
            Some(item) => {
                let vulns = item
                    .get("vulns")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                answered.push((purl.clone(), vulns));
            }
            None => unverified.push(purl.clone()),
        }
    }
    ChunkOutcome::Answered(answered, unverified)
}

/// Query OSV for a slice of validated PURLs, using the SQLite cache and 100-item batches.
///
/// Batches and advisory-detail lookups run in parallel (see [`http::concurrency`]) with retry
/// and backoff on transient failures. Network failures, unreadable responses, and hydration
/// failures are explicitly reported in [`OsvBatchResult::unverified_purls`] instead of being
/// treated as clean.
pub fn query_batch(purls: &[String], cache: &Cache) -> Result<OsvBatchResult> {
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
        let agent = http::build_agent(HTTP_TIMEOUT);
        let chunks: Vec<&[String]> = missing.chunks(BATCH_SIZE).collect();
        for outcome in http::parallel_map(&chunks, |chunk| query_chunk(&agent, chunk)) {
            match outcome {
                ChunkOutcome::Answered(answered, unverified) => {
                    for (purl, vulns) in answered {
                        persist.insert(purl.clone());
                        advisories.insert(purl, vulns);
                    }
                    unverified_set.extend(unverified);
                }
                ChunkOutcome::Failed(warning, failed_purls) => {
                    warnings.push(warning);
                    unverified_set.extend(failed_purls);
                }
            }
        }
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
