//! ENISA European Vulnerability Database (EUVD) enrichment client.

use jiff::tz::TimeZone;
use jiff::{Timestamp, civil};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Result, WardError};
use crate::http::{self, HTTP_TIMEOUT};
use crate::nvd::CvssScores;

/// Public ENISA EUVD search API endpoint.
pub const EUVD_SEARCH_URL: &str = "https://euvdservices.enisa.europa.eu/api/search";

/// Parsed EUVD vulnerability record mapped from a CVE ID.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EuvdRecord {
    /// ENISA EUVD identifier (e.g. `EUVD-2025-11154`).
    pub euvd_id: String,
    /// Whether ENISA tracks this vulnerability as actively exploited.
    pub exploited: bool,
    /// Since when, as EUVD states it (`exploitedSince`). Often the day a catalog listed the CVE.
    #[serde(default)]
    pub exploited_since: Option<Timestamp>,
    /// Optional EPSS score reported by EUVD (`0.0..=1.0`).
    pub epss: Option<f64>,
    /// CVSS base scores reported by EUVD.
    #[serde(default)]
    pub scores: CvssScores,
}

/// `value` as a number, which may be given as text.
fn number(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.as_str()?.trim().parse().ok())
}

/// Whether EUVD marks `item` as exploited, and since when. The service has no flag, only the field
/// `exploitedSince`, such as `Oct 10, 2026, 12:00:00 AM`, which is null for all other records.
fn exploitation(item: &Value) -> (bool, Option<Timestamp>) {
    let since = match &item["exploitedSince"] {
        Value::Null | Value::Bool(false) => None,
        Value::String(text) if text.trim().is_empty() => None,
        // Any other value counts, also in a format Ward cannot read.
        stated => Some(stated.as_str().unwrap_or_default()),
    };
    // Newer Java versions put a narrow space before AM.
    let date = since.and_then(|text| {
        civil::DateTime::strptime(
            "%b %d, %Y, %I:%M:%S %p",
            text.trim().replace('\u{202f}', " "),
        )
        .ok()?
        .date()
        .to_zoned_datetime(TimeZone::UTC)
        .ok()
    });
    (
        since.is_some() || item["exploited"] == true,
        date.map(|date| date.timestamp()),
    )
}

/// CVSS score of `item`. Without a version or a vector EUVD states `0.0` for "no score".
fn cvss(item: &Value) -> CvssScores {
    let mut scores = CvssScores::default();
    let version = item["baseScoreVersion"].as_str().or_else(|| {
        let vector = item["baseScoreVector"].as_str()?;
        vector.strip_prefix("CVSS:")?.split('/').next()
    });
    if let (Some(version), Some(score)) = (version, number(&item["baseScore"])) {
        scores.add(version.trim(), score);
    }
    scores
}

/// Extract the [`EuvdRecord`] for `cve_id` from an EUVD search JSON response. When several records
/// have the CVE, the result has the ID of the first one, and the most urgent of what they state.
pub fn parse_euvd_response(payload: &Value, cve_id: &str) -> Option<EuvdRecord> {
    let target = cve_id.trim();
    let is_target = |alias: &str| alias.trim().eq_ignore_ascii_case(target);
    let items = payload
        .get("items")
        .and_then(Value::as_array)
        .or_else(|| payload.as_array())?;

    let mut found: Option<EuvdRecord> = None;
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

        let (exploited, exploited_since) = exploitation(item);
        // EUVD states percent: 0.96 where FIRST has 0.00959 for the same CVE.
        let epss = number(&item["epss"])
            .filter(|percent| (0.0..=100.0).contains(percent))
            .map(|percent| percent / 100.0);
        let scores = cvss(item);
        let Some(record) = &mut found else {
            found = Some(EuvdRecord {
                euvd_id: id.trim().to_string(),
                exploited,
                exploited_since,
                epss,
                scores,
            });
            continue;
        };
        record.exploited |= exploited;
        record.exploited_since = record
            .exploited_since
            .into_iter()
            .chain(exploited_since)
            .min();
        record.epss = record.epss.into_iter().chain(epss).reduce(f64::max);
        for (version, score) in [("2", scores.v2), ("3", scores.v3), ("4", scores.v4)] {
            if let Some(score) = score {
                record.scores.add(version, score);
            }
        }
    }
    found
}

/// Reject an answer without a result list. The service says `{"error":"Too many concurrent search
/// requests. Please try again shortly."}`, for example, which must not pass for "no record".
fn check_answer(payload: Value) -> std::result::Result<Value, ureq::Error> {
    if payload.get("items").is_some_and(Value::is_array) || payload.is_array() {
        return Ok(payload);
    }
    // An I/O error counts as transient, so the request is repeated.
    let reason = payload["error"].as_str().unwrap_or("no result list");
    let reason: String = reason.chars().take(200).collect();
    Err(std::io::Error::other(reason).into())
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
    let payload = http::with_retry(|| {
        let payload: Value = agent.get(&url).call()?.body_mut().read_json()?;
        check_answer(payload)
    })
    .map_err(|e| WardError::Http(format!("EUVD lookup failed for {trimmed}: {e}")))?;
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

    /// Real answers of 2026-12-23, without description, references, vendors and products.
    fn real(item: Value) -> EuvdRecord {
        let cve = item["aliases"]
            .as_str()
            .and_then(|a| a.lines().find(|id| id.starts_with("CVE-")))
            .expect("cve")
            .to_string();
        parse_euvd_response(&json!({"items": [item], "total": 1}), &cve).expect("record")
    }

    #[test]
    fn exploited_since_marks_an_exploited_cve() {
        let record = real(json!({
            "id": "EUVD-2026-23573", "enisaUuid": "00000000-0000-0000-0000-000000000000",
            "datePublished": "Apr 17, 2026, 9:57:01 PM", "dateUpdated": "Aug 18, 2026, 12:05:25 PM",
            "baseScore": 9.1, "baseScoreVersion": "3.1", "assigner": "GitHub_M", "epss": 1.23,
            "aliases": "CVE-2026-40478\nGHSA-xjw8-8c5c-9r79\n",
            "exploitedSince": "Oct 10, 2026, 12:00:00 AM",
        }));
        assert!(record.exploited);
        let since = |record: &EuvdRecord| record.exploited_since.map(|t| t.to_string());
        assert_eq!(since(&record).as_deref(), Some("2026-10-10T00:00:00Z"));
        assert_eq!(record.scores.v3, Some(9.1));

        for (stated, exploited, date) in [
            (
                json!("Aug 7, 2024, 12:00:00 AM"),
                true,
                Some("2024-08-07T00:00:00Z"),
            ),
            (
                json!("Aug 7, 2024, 12:00:00\u{202f}AM"),
                true,
                Some("2024-08-07T00:00:00Z"),
            ),
            // Exploited, although the date cannot be read.
            (json!("2024-08"), true, None),
            (json!(1723000000000_u64), true, None),
            (json!(""), false, None),
            (json!(null), false, None),
        ] {
            let record =
                real(json!({"id": "E", "aliases": "CVE-2024-1\n", "exploitedSince": stated}));
            assert_eq!(record.exploited, exploited, "{stated}");
            assert_eq!(since(&record).as_deref(), date, "{stated}");
        }
    }

    #[test]
    fn epss_is_stated_in_percent() {
        // What FIRST stated on the same day.
        for (percent, first) in [
            (100.0, 0.99999),
            (76.88, 0.76875),
            (3.8, 0.03796),
            (1.23, 0.01226),
            (0.96, 0.00959),
            (0.59, 0.00591),
            (0.3, 0.00302),
        ] {
            let epss = real(json!({"id": "E", "aliases": "CVE-2024-1\n", "epss": percent})).epss;
            assert!((epss.expect("epss") - first).abs() <= 0.0001, "{percent}");
        }
        for wrong in [json!(-1.0), json!(100.5), json!(null), json!("x")] {
            let record = real(json!({"id": "E", "aliases": "CVE-2024-1\n", "epss": wrong}));
            assert_eq!(record.epss, None);
        }
    }

    #[test]
    fn a_score_counts_only_with_its_version() {
        let scores = |cve: &str, score: Value, version: Value| {
            real(
                json!({"id": "E", "aliases": format!("{cve}\n"), "baseScore": score,
                "baseScoreVersion": version}),
            )
            .scores
        };
        let none = CvssScores::default();
        assert_eq!(scores("CVE-2023-39325", json!(0.0), json!(null)), none);
        assert_eq!(scores("CVE-2014-0474", json!(null), json!(null)), none);
        let v4 = scores("CVE-2026-34480", json!(6.9), json!("4.0"));
        assert_eq!((v4.v3, v4.v4), (None, Some(6.9)));
        // A real score of zero has a version.
        assert_eq!(scores("CVE-2024-1", json!(0.0), json!("3.1")).v3, Some(0.0));
        let vector = real(json!({"id": "E", "aliases": "CVE-2024-1", "baseScore": 7.5,
            "baseScoreVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}));
        assert_eq!(vector.scores.v3, Some(7.5));
    }

    #[test]
    fn several_records_of_a_cve_never_hide_the_exploitation() {
        let items = json!({"items": [
            {"id": "EUVD-1", "aliases": "CVE-2024-1\n", "epss": 1.0, "exploitedSince": null},
            {"id": "EUVD-2", "aliases": "CVE-2024-1\n", "epss": 5.0, "baseScore": 9.8,
                "baseScoreVersion": "3.1", "exploitedSince": "Aug 7, 2024, 12:00:00 AM"},
        ]});
        let record = parse_euvd_response(&items, "CVE-2024-1").expect("record");
        assert_eq!(record.euvd_id, "EUVD-1");
        assert!(record.exploited && record.exploited_since.is_some());
        assert_eq!((record.epss, record.scores.v3), (Some(0.05), Some(9.8)));
    }

    #[test]
    fn an_answer_without_a_result_list_is_a_failure() {
        let busy =
            json!({"error": "Too many concurrent search requests. Please try again shortly."});
        let error = check_answer(busy).expect_err("no answer");
        assert!(http::is_transient(&error));
        assert!(error.to_string().contains("Too many concurrent"), "{error}");
        assert!(check_answer(json!({"items": [], "total": 0})).is_ok());
        assert!(check_answer(json!({"items": null})).is_err());
    }
}
