//! FIRST.org Exploit Prediction Scoring System (EPSS) batch enrichment client.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use crate::http::{self, HTTP_TIMEOUT};

/// Public FIRST.org EPSS v1 API endpoint.
pub const EPSS_API_URL: &str = "https://api.first.org/data/v1/epss";

/// Maximum CVEs per batch query to stay well within URL length limits.
const EPSS_BATCH_SIZE: usize = 100;

/// Parsed EPSS probability and percentile for a single CVE.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EpssScore {
    /// Probability of exploitation in the next 30 days (`0.0..=1.0`).
    pub epss: f64,
    /// Relative percentile among all scored CVEs (`0.0..=1.0`).
    pub percentile: f64,
}

/// Parse a FIRST.org EPSS JSON payload into an uppercase CVE-ID -> [`EpssScore`] map.
pub fn parse_epss_response(payload: &Value) -> HashMap<String, EpssScore> {
    let mut out = HashMap::new();
    let Some(items) = payload.get("data").and_then(Value::as_array) else {
        return out;
    };
    for item in items {
        let Some(cve) = item.get("cve").and_then(Value::as_str) else {
            continue;
        };
        let epss = item
            .get("epss")
            .and_then(|v| v.as_f64().or_else(|| v.as_str()?.parse::<f64>().ok()));
        let percentile = item
            .get("percentile")
            .and_then(|v| v.as_f64().or_else(|| v.as_str()?.parse::<f64>().ok()));
        if let Some(score) = epss {
            out.insert(
                cve.trim().to_ascii_uppercase(),
                EpssScore {
                    epss: score,
                    percentile: percentile.unwrap_or(0.0),
                },
            );
        }
    }
    out
}

/// Query FIRST.org EPSS scores in batches for a list of CVE identifiers.
/// Network or parse failures degrade gracefully (returning any scores fetched).
pub fn fetch_epss_batch(cves: &[String]) -> HashMap<String, EpssScore> {
    fetch_epss_batch_reporting(cves).0
}

/// Like [`fetch_epss_batch`], also returning the (uppercase) CVEs that could not be looked up.
pub fn fetch_epss_batch_reporting(
    cves: &[String],
) -> (HashMap<String, EpssScore>, HashSet<String>) {
    let mut unique: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for cve in cves {
        let upper = cve.trim().to_ascii_uppercase();
        if upper.starts_with("CVE-") && seen.insert(upper.clone()) {
            unique.push(upper);
        }
    }
    if unique.is_empty() {
        return (HashMap::new(), HashSet::new());
    }

    let agent = http::build_agent(HTTP_TIMEOUT);
    let mut results = HashMap::new();
    let mut failed = HashSet::new();

    for chunk in unique.chunks(EPSS_BATCH_SIZE) {
        let joined = chunk.join(",");
        let url = format!("{EPSS_API_URL}?cve={joined}");
        let Ok(mut response) = http::with_retry(|| agent.get(&url).call()) else {
            failed.extend(chunk.iter().cloned());
            continue;
        };
        let Ok(payload) = response.body_mut().read_json::<Value>() else {
            failed.extend(chunk.iter().cloned());
            continue;
        };
        results.extend(parse_epss_response(&payload));
    }

    (results, failed)
}
