//! Optional NVD 2.0 CVSS enrichment (disabled by default to avoid rate limits).

use std::env;

use serde_json::Value;

use crate::http::{self, HTTP_TIMEOUT};

/// NVD 2.0 CVE REST API endpoint.
pub const NVD_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";

/// Fetch a CVE record from the NVD 2.0 API. Returns `None` on HTTP or parse failure.
pub fn enrich_cve(cve_id: &str) -> Option<Value> {
    enrich_cve_with(&http::build_agent(HTTP_TIMEOUT), cve_id)
}

/// [`enrich_cve`] over an existing agent, so that several lookups share its connections.
pub fn enrich_cve_with(agent: &ureq::Agent, cve_id: &str) -> Option<Value> {
    let api_key = env::var("NVD_API_KEY")
        .ok()
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty());
    // NVD's public rate limit is strict, so requests stay sequential; only retry transient errors.
    let mut resp = http::with_retry(|| {
        let mut req = agent.get(NVD_URL).query("cveId", cve_id);
        if let Some(key) = &api_key {
            req = req.header("apiKey", key);
        }
        req.call()
    })
    .ok()?;
    resp.body_mut().read_json().ok()
}

/// Extract the preferred CVSS base score (v3.1 -> v3.0 -> v2) from an NVD 2.0 response.
pub fn cvss_from_nvd(payload: &Value) -> Option<f64> {
    let metrics = payload
        .get("vulnerabilities")?
        .as_array()?
        .first()?
        .get("cve")?
        .get("metrics")?;

    for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"] {
        if let Some(score) = metrics
            .get(key)
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|item| item.get("cvssData"))
            .and_then(|data| data.get("baseScore"))
            .and_then(Value::as_f64)
        {
            return Some(score);
        }
    }
    None
}
