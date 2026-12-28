//! CISA Known Exploited Vulnerabilities (KEV) catalog parsing, indexing, and sync.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp, civil};
use serde_json::Value;

use crate::cache::Cache;
use crate::error::{Result, WardError};
use crate::http::{self, HTTP_TIMEOUT};
use crate::models::{KevCatalogStatus, KevEntry};

/// Primary CISA KEV JSON feed URL.
pub const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

/// Mirror URL on GitHub maintained by CISA.
pub const KEV_FALLBACK_URL: &str = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json";

/// Sources tried in order when refreshing CISA KEV.
pub const KEV_SOURCES: [&str; 2] = [KEV_URL, KEV_FALLBACK_URL];

/// Time-to-live for cached KEV catalogs before automatic online refresh.
pub const KEV_TTL_HOURS: i64 = 24;

/// Oldest cached KEV catalog a scan relies on when it cannot be refreshed.
pub const KEV_MAX_AGE_DAYS: i64 = 7;

/// KEV entries by CVE, with the state of the catalog they come from.
#[derive(Debug, Default, Clone)]
pub struct KevIndex {
    /// Entries keyed by uppercase CVE ID, shared by the projects of a workspace scan.
    pub entries: Arc<HashMap<String, KevEntry>>,
    /// Age of the catalog, when the provider knows it.
    pub status: Option<KevCatalogStatus>,
    /// Problems to report with the scan, such as a failed refresh.
    pub warnings: Vec<String>,
}

impl KevIndex {
    /// The index of a scan that has no catalog, with the reason as a warning.
    pub(crate) fn unavailable(reason: &str) -> Self {
        Self {
            entries: Arc::default(),
            status: Some(KevCatalogStatus {
                fetched_at: None,
                outdated: true,
                unavailable: true,
            }),
            warnings: vec![format!(
                "There is no CISA KEV catalog, so no finding could be checked for known exploitation ({reason})."
            )],
        }
    }
}

/// Whether a catalog of this age (or of unknown age) is too old to rely on.
pub fn is_catalog_outdated(fetched_at: Option<Timestamp>) -> bool {
    fetched_at.is_none_or(|ts| {
        Timestamp::now().duration_since(ts) > SignedDuration::from_hours(KEV_MAX_AGE_DAYS * 24)
    })
}

fn parse_kev_date(value: Option<&Value>) -> Option<Timestamp> {
    let text = value?.as_str()?.trim();
    if text.is_empty() {
        return None;
    }
    if let Ok(timestamp) = text.parse::<Timestamp>() {
        return Some(timestamp);
    }
    // Without an offset (with or without a time of day) the date is read as UTC.
    let civil = text.parse::<civil::DateTime>().ok()?;
    civil
        .to_zoned_datetime(TimeZone::UTC)
        .ok()
        .map(|z| z.timestamp())
}

/// Parse a raw CISA KEV JSON payload into a list of [`KevEntry`] records.
pub fn parse_kev_catalog(payload: &Value) -> Vec<KevEntry> {
    let mut entries = Vec::new();
    let Some(vulns) = payload.get("vulnerabilities").and_then(Value::as_array) else {
        return entries;
    };
    for raw in vulns {
        let Some(obj) = raw.as_object() else {
            continue;
        };
        let Some(cve) = obj
            .get("cveID")
            .or_else(|| obj.get("cve_id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        entries.push(KevEntry {
            cve_id: cve.to_ascii_uppercase(),
            vendor: obj
                .get("vendorProject")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            product: obj
                .get("product")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            vulnerability_name: obj
                .get("vulnerabilityName")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            date_added: parse_kev_date(obj.get("dateAdded")),
            short_description: obj
                .get("shortDescription")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            required_action: obj
                .get("requiredAction")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            due_date: parse_kev_date(obj.get("dueDate")),
            known_ransomware: obj
                .get("knownRansomwareCampaignUse")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            notes: obj
                .get("notes")
                .and_then(Value::as_str)
                .map(ToString::to_string),
        });
    }
    entries
}

/// Build an uppercase CVE-ID lookup map from parsed KEV entries.
pub fn index_kev_by_cve(entries: Vec<KevEntry>) -> HashMap<String, KevEntry> {
    entries
        .into_iter()
        .map(|entry| (entry.cve_id.to_ascii_uppercase(), entry))
        .collect()
}

/// Collect unique uppercase CVE IDs from OSV aliases and the primary advisory ID.
pub fn extract_cves(aliases: &[String], osv_id: Option<&str>) -> Vec<String> {
    let mut seen = HashSet::new();
    aliases
        .iter()
        .map(String::as_str)
        .chain(osv_id)
        .map(str::to_ascii_uppercase)
        .filter(|id| id.starts_with("CVE-") && seen.insert(id.clone()))
        .collect()
}

fn fetch_kev_payload(agent: &ureq::Agent, url: &str) -> Result<Value> {
    let mut response = http::with_retry(|| {
        agent
            .get(url)
            .header("User-Agent", &http::user_agent())
            .call()
    })
    .map_err(|e| WardError::Kev(format!("request to {url} failed: {e}")))?;
    let payload: Value = response
        .body_mut()
        .read_json()
        .map_err(|e| WardError::Kev(format!("invalid KEV JSON from {url}: {e}")))?;
    check_catalog(&payload).map_err(|e| WardError::Kev(format!("{url}: {e}")))?;
    Ok(payload)
}

/// Reject a payload without any KEV entry: it must never replace a good catalog.
fn check_catalog(payload: &Value) -> std::result::Result<(), &'static str> {
    if parse_kev_catalog(payload).is_empty() {
        return Err("KEV catalog JSON contains no vulnerabilities.");
    }
    Ok(())
}

/// Download the latest CISA KEV catalog and persist it in the local SQLite cache.
pub fn refresh(cache: &Cache) -> Result<(usize, Timestamp)> {
    let agent = http::build_agent(HTTP_TIMEOUT);
    let mut last_error: Option<WardError> = None;
    let mut payload: Option<Value> = None;

    for url in KEV_SOURCES {
        match fetch_kev_payload(&agent, url) {
            Ok(body) => {
                payload = Some(body);
                break;
            }
            Err(err) => {
                last_error = Some(err);
            }
        }
    }

    let payload = match payload {
        Some(p) => p,
        None => {
            let reason = last_error
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".to_string());
            return Err(WardError::Kev(format!(
                "Failed to download CISA KEV catalog: {reason}"
            )));
        }
    };

    cache.save_kev_catalog(&payload)?;
    let entries = parse_kev_catalog(&payload);
    let fetched = cache.get_kev_fetched_at()?.unwrap_or_else(Timestamp::now);
    Ok((entries.len(), fetched))
}

/// Load the CISA KEV index, refreshing online when stale or when `force_refresh` is set.
///
/// This drops the catalog state; use [`load_catalog`] to learn about a failed refresh.
pub fn load_index(cache: &Cache, force_refresh: bool) -> Result<HashMap<String, KevEntry>> {
    load_catalog(cache, force_refresh).map(|index| Arc::unwrap_or_clone(index.entries))
}

/// Load the CISA KEV catalog, refreshing online when stale or when `force_refresh` is set.
///
/// When the refresh fails, the cached catalog is used with a warning that names its date, and is
/// marked outdated after [`KEV_MAX_AGE_DAYS`]. Without a usable cached catalog this is an error.
pub fn load_catalog(cache: &Cache, force_refresh: bool) -> Result<KevIndex> {
    load_catalog_with(cache, force_refresh, refresh_only)
}

/// [`refresh`] without its statistics.
pub(crate) fn refresh_only(cache: &Cache) -> Result<()> {
    refresh(cache).map(|_| ())
}

/// [`load_catalog`] with the download as a parameter.
pub(crate) fn load_catalog_with(
    cache: &Cache,
    force_refresh: bool,
    refresh: impl FnOnce(&Cache) -> Result<()>,
) -> Result<KevIndex> {
    let stale = cache.get_kev_fetched_at()?.is_none_or(|ts| {
        Timestamp::now().duration_since(ts) > SignedDuration::from_hours(KEV_TTL_HOURS)
    });
    let failure = if stale || force_refresh {
        refresh(cache).err()
    } else {
        None
    };

    let fetched_at = cache.get_kev_fetched_at()?;
    let entries = cache
        .get_kev_catalog()?
        .map(|body| index_kev_by_cve(parse_kev_catalog(&body)));
    let entries = match (entries, &failure) {
        (Some(entries), None) => entries,
        (Some(entries), Some(_)) if !entries.is_empty() => entries,
        _ => {
            return Err(failure.unwrap_or_else(|| {
                WardError::Kev("CISA KEV catalog is unavailable.".to_string())
            }));
        }
    };

    let mut warnings = Vec::new();
    let mut outdated = false;
    if let Some(err) = failure {
        outdated = is_catalog_outdated(fetched_at);
        let date = fetched_at.map_or_else(
            || "an unknown date".to_string(),
            |ts| ts.strftime("%Y-%m-%d").to_string(),
        );
        warnings.push(format!(
            "CISA KEV refresh failed; using the catalog of {date}, so CVEs exploited since then may be missing ({err})."
        ));
    }
    Ok(KevIndex {
        entries: Arc::new(entries),
        status: Some(KevCatalogStatus {
            fetched_at,
            outdated,
            unavailable: false,
        }),
        warnings,
    })
}

#[cfg(test)]
mod date_tests {
    use super::*;

    #[test]
    fn kev_dates_are_read_with_or_without_time_and_offset() {
        let parsed = |text: &str| parse_kev_date(Some(&Value::from(text))).map(|t| t.to_string());
        assert_eq!(
            parsed("2024-03-05").as_deref(),
            Some("2024-03-05T00:00:00Z")
        );
        assert_eq!(
            parsed("2024-03-05T10:20:30").as_deref(),
            Some("2024-03-05T10:20:30Z")
        );
        assert_eq!(
            parsed("2024-03-05T10:20:30+02:00").as_deref(),
            Some("2024-03-05T08:20:30Z")
        );
        assert_eq!(parsed("soon"), None);
    }
}

#[cfg(test)]
mod catalog_tests {
    use super::*;
    use serde_json::json;

    fn cache_aged(days: i64, catalog: &Value) -> (tempfile::TempDir, Cache) {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::open(dir.path().join("cache.db")).unwrap();
        let then = Timestamp::now() - SignedDuration::from_hours(days * 24);
        cache.save_kev_catalog_at(catalog, then).unwrap();
        (dir, cache)
    }

    fn offline(_: &Cache) -> Result<()> {
        Err(WardError::Kev("offline".to_string()))
    }

    #[test]
    fn a_failed_refresh_warns_and_an_old_catalog_is_outdated() {
        let catalog = json!({"vulnerabilities": [{"cveID": "CVE-2020-0001"}]});
        for (days, outdated) in [(2, false), (8, true)] {
            let (_dir, cache) = cache_aged(days, &catalog);
            let index = load_catalog_with(&cache, false, offline).unwrap();
            assert_eq!(index.entries.len(), 1);
            let status = index.status.unwrap();
            assert_eq!(status.outdated, outdated, "{days} days");
            let date = status.fetched_at.unwrap().strftime("%Y-%m-%d").to_string();
            assert_eq!(index.warnings.len(), 1);
            assert!(index.warnings[0].contains(&date), "{:?}", index.warnings);
        }
    }

    #[test]
    fn a_successful_refresh_clears_the_outdated_state() {
        let catalog = json!({"vulnerabilities": [{"cveID": "CVE-2020-0001"}]});
        let (_dir, cache) = cache_aged(30, &catalog);
        let index =
            load_catalog_with(&cache, false, |cache| cache.save_kev_catalog(&catalog)).unwrap();
        assert!(index.warnings.is_empty());
        assert!(!index.status.unwrap().outdated);
    }

    #[test]
    fn an_empty_catalog_is_never_accepted() {
        for payload in [
            json!({"vulnerabilities": null}),
            json!({"vulnerabilities": []}),
            json!({"vulnerabilities": [{"product": "x"}]}),
            json!([]),
        ] {
            assert!(check_catalog(&payload).is_err(), "{payload}");
        }
        assert!(check_catalog(&json!({"vulnerabilities": [{"cveID": "CVE-1-1"}]})).is_ok());
        let (_dir, cache) = cache_aged(2, &json!({"vulnerabilities": []}));
        assert!(load_catalog_with(&cache, false, offline).is_err());
    }
}
