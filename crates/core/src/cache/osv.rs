//! OSV query and vulnerability detail persistence with TTL and stale-offline support.

use jiff::{SignedDuration, Timestamp};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;
use serde_json::Value;

use crate::cache::{Cache, OSV_TTL_HOURS};
use crate::error::{Result, WardError};

/// A cached OSV entry together with its fetch timestamp and staleness flag.
#[derive(Debug, Clone)]
pub struct CachedEntry<T> {
    /// Cached payload value.
    pub value: T,
    /// UTC timestamp when the value was stored.
    pub fetched_at: Timestamp,
    /// `true` when the entry is older than [`OSV_TTL_HOURS`].
    pub stale: bool,
}

fn parse_fetched_at(fetched_raw: &str) -> Option<(Timestamp, bool)> {
    let dt = fetched_raw.parse::<Timestamp>().ok()?;
    let stale = Timestamp::now().duration_since(dt) > SignedDuration::from_hours(OSV_TTL_HOURS);
    Some((dt, stale))
}

impl Cache {
    /// Return cached OSV advisories for `purl` with fetch metadata.
    ///
    /// When `allow_stale` is `true` (used in `--offline` mode), expired entries are still returned
    /// with `stale = true` so offline builds do not silently turn blind after 12 hours.
    pub fn get_osv_with_meta(
        &self,
        purl: &str,
        allow_stale: bool,
    ) -> Result<Option<CachedEntry<Vec<Value>>>> {
        let row: Option<(String, String)> = self
            .conn
            .prepare_cached("SELECT fetched_at, vulns_json FROM osv_cache WHERE purl = ?1")
            .and_then(|mut query| {
                query
                    .query_row(params![purl], |row| Ok((row.get(0)?, row.get(1)?)))
                    .optional()
            })
            .map_err(|e| WardError::Cache(e.to_string()))?;

        let Some((fetched_raw, vulns_raw)) = row else {
            return Ok(None);
        };
        let Some((fetched_at, stale)) = parse_fetched_at(&fetched_raw) else {
            return Ok(None);
        };
        if stale && !allow_stale {
            return Ok(None);
        }
        let parsed: Vec<Value> = serde_json::from_str(&vulns_raw)?;
        Ok(Some(CachedEntry {
            value: parsed,
            fetched_at,
            stale,
        }))
    }

    /// Return fresh cached OSV advisories for `purl` if they have not expired.
    pub fn get_osv(&self, purl: &str) -> Result<Option<Vec<Value>>> {
        Ok(self.get_osv_with_meta(purl, false)?.map(|e| e.value))
    }

    /// Persist OSV advisories for `purl` with the current UTC timestamp.
    pub fn save_osv(&self, purl: &str, vulns: &[Value]) -> Result<()> {
        self.save_osv_at(purl, vulns, Timestamp::now())
    }

    /// Persist OSV advisories for `purl` with an explicit UTC timestamp.
    pub fn save_osv_at(&self, purl: &str, vulns: &[Value], fetched_at: Timestamp) -> Result<()> {
        self.save_osv_list(purl, vulns, fetched_at)
    }

    pub(crate) fn save_osv_list(
        &self,
        purl: &str,
        vulns: &[impl Serialize],
        fetched_at: Timestamp,
    ) -> Result<()> {
        let ts = fetched_at.to_string();
        let serialized = serde_json::to_string(vulns)?;
        self.conn
            .prepare_cached(
                "INSERT INTO osv_cache (purl, fetched_at, vulns_json)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(purl) DO UPDATE SET fetched_at = excluded.fetched_at,
                                                 vulns_json = excluded.vulns_json",
            )
            .and_then(|mut query| query.execute(params![purl, ts, serialized]))
            .map_err(|e| WardError::Cache(e.to_string()))?;
        Ok(())
    }

    /// Return a cached hydrated OSV vulnerability detail record with fetch metadata.
    pub fn get_osv_vuln_with_meta(
        &self,
        vuln_id: &str,
        allow_stale: bool,
    ) -> Result<Option<CachedEntry<Value>>> {
        let row: Option<(String, String)> = self
            .conn
            .prepare_cached("SELECT fetched_at, vuln_json FROM osv_vulns WHERE vuln_id = ?1")
            .and_then(|mut query| {
                query
                    .query_row(params![vuln_id], |row| Ok((row.get(0)?, row.get(1)?)))
                    .optional()
            })
            .map_err(|e| WardError::Cache(e.to_string()))?;

        let Some((fetched_raw, vuln_raw)) = row else {
            return Ok(None);
        };
        let Some((fetched_at, stale)) = parse_fetched_at(&fetched_raw) else {
            return Ok(None);
        };
        if stale && !allow_stale {
            return Ok(None);
        }
        let parsed: Value = serde_json::from_str(&vuln_raw)?;
        if parsed.is_object() {
            Ok(Some(CachedEntry {
                value: parsed,
                fetched_at,
                stale,
            }))
        } else {
            Ok(None)
        }
    }

    /// Return a fresh cached hydrated OSV vulnerability detail record if it has not expired.
    pub fn get_osv_vuln(&self, vuln_id: &str) -> Result<Option<Value>> {
        Ok(self
            .get_osv_vuln_with_meta(vuln_id, false)?
            .map(|e| e.value))
    }

    /// Persist a hydrated OSV vulnerability record.
    pub fn save_osv_vuln(&self, vuln_id: &str, vuln: &Value) -> Result<()> {
        let now = Timestamp::now().to_string();
        let serialized = serde_json::to_string(vuln)?;
        self.conn
            .prepare_cached(
                "INSERT INTO osv_vulns (vuln_id, fetched_at, vuln_json)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(vuln_id) DO UPDATE SET fetched_at = excluded.fetched_at,
                                                    vuln_json = excluded.vuln_json",
            )
            .and_then(|mut query| query.execute(params![vuln_id, now, serialized]))
            .map_err(|e| WardError::Cache(e.to_string()))?;
        Ok(())
    }
}
