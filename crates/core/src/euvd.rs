//! ENISA European Vulnerability Database (EUVD) enrichment client.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Result, WardError};
use crate::http::{self, HTTP_TIMEOUT};

/// Public ENISA EUVD search API endpoint.
pub const EUVD_SEARCH_URL: &str = "https://euvdservices.enisa.europa.eu/api/search";

/// Parsed EUVD vulnerability record mapped from a CVE ID.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EuvdRecord {
    /// ENISA EUVD identifier (e.g. `EUVD-2025-11154`).
    pub euvd_id: String,
    /// Whether ENISA tracks this vulnerability as actively exploited.
    pub exploited: bool,
    /// Optional EPSS score reported by EUVD (`0.0..=1.0`).
    pub epss: Option<f64>,
    /// Optional CVSS base score reported by EUVD.
    pub base_score: Option<f64>,
}

/// Extract the matching [`EuvdRecord`] for `cve_id` from an EUVD search JSON response.
pub fn parse_euvd_response(payload: &Value, cve_id: &str) -> Option<EuvdRecord> {
    let target = cve_id.trim();
    let is_target = |alias: &str| alias.trim().eq_ignore_ascii_case(target);
    let items = payload
        .get("items")
        .and_then(Value::as_array)
        .or_else(|| payload.as_array())?;

    for item in items {
        let Some(id) = item.get("id").and_then(Value::as_str) else {
            continue;
        };
        // One text with all aliases, or a list of them. A part of an alias is another CVE.
        let has_alias = match item.get("aliases") {
            Some(Value::String(aliases)) => aliases
                .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';'))
                .any(is_target),
            Some(Value::Array(aliases)) => aliases.iter().filter_map(Value::as_str).any(is_target),
            _ => false,
        };
        let cve_matches = has_alias
            || item
                .get("cveId")
                .and_then(Value::as_str)
                .is_some_and(is_target);

        if !cve_matches {
            continue;
        }

        let exploited = item
            .get("exploited")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let epss = item
            .get("epssScore")
            .or_else(|| item.get("epss"))
            .and_then(|v| v.as_f64().or_else(|| v.as_str()?.parse::<f64>().ok()));
        let base_score = item
            .get("baseScore")
            .and_then(|v| v.as_f64().or_else(|| v.as_str()?.parse::<f64>().ok()));

        return Some(EuvdRecord {
            euvd_id: id.trim().to_string(),
            exploited,
            epss,
            base_score,
        });
    }
    None
}

/// Query ENISA EUVD for a single CVE identifier, distinguishing network errors from not-found.
pub fn fetch_cve(cve_id: &str) -> Result<Option<EuvdRecord>> {
    fetch_cve_with(&http::build_agent(HTTP_TIMEOUT), cve_id)
}

/// [`fetch_cve`] over an existing agent, so that several lookups share its connections.
pub fn fetch_cve_with(agent: &ureq::Agent, cve_id: &str) -> Result<Option<EuvdRecord>> {
    let trimmed = cve_id.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let url = format!("{EUVD_SEARCH_URL}?text={trimmed}&page=0&size=100");
    let mut response = http::with_retry(|| agent.get(&url).call())
        .map_err(|e| WardError::Http(format!("EUVD lookup failed for {trimmed}: {e}")))?;
    let payload: Value = response
        .body_mut()
        .read_json()
        .map_err(|e| WardError::Http(format!("Invalid EUVD JSON for {trimmed}: {e}")))?;
    Ok(parse_euvd_response(&payload, trimmed))
}

/// Query ENISA EUVD for a single CVE identifier.
/// Returns `None` on network errors or when no matching EUVD record exists.
pub fn lookup_cve(cve_id: &str) -> Option<EuvdRecord> {
    fetch_cve(cve_id).ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_cve_whose_number_starts_the_same_is_another_one() {
        let other =
            json!({"id": "EUVD-2024-9", "aliases": "CVE-2024-12345\nGHSA-x\n", "exploited": true});
        for aliases in [
            json!("CVE-2024-1234\n"),
            json!("GHSA-a-b\ncve-2024-1234"),
            json!("GHSA-a-b, CVE-2024-1234"),
            json!(["CVE-2024-1234"]),
        ] {
            let items = json!({"items": [other, {"id": "EUVD-2024-1", "aliases": aliases}]});
            let found = parse_euvd_response(&items, "CVE-2024-1234").expect("record");
            assert_eq!(found.euvd_id, "EUVD-2024-1");
            assert!(!found.exploited);
        }
        let only_other = json!({"items": [other]});
        assert_eq!(parse_euvd_response(&only_other, "CVE-2024-1234"), None);
    }
}
