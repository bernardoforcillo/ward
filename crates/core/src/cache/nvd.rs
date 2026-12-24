//! NVD score persistence, with old entries for when NVD does not answer.

use jiff::{SignedDuration, Timestamp};
use rusqlite::{OptionalExtension, params};

use crate::cache::osv::CachedEntry;
use crate::cache::{Cache, NVD_TTL_HOURS};
use crate::error::{Result, WardError};
use crate::nvd::CvssScores;

impl Cache {
    /// The cached NVD scores of `cve_id`, also when they are older than [`NVD_TTL_HOURS`] and marked
    /// as stale. Empty scores mean that NVD has none.
    pub fn get_nvd(&self, cve_id: &str) -> Result<Option<CachedEntry<CvssScores>>> {
        let row: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT fetched_at, scores_json FROM nvd_cache WHERE cve_id = ?1",
                params![cve_id.trim().to_ascii_uppercase()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| WardError::Cache(e.to_string()))?;
        let Some((fetched_raw, scores_raw)) = row else {
            return Ok(None);
        };
        let Ok(fetched_at) = fetched_raw.parse::<Timestamp>() else {
            return Ok(None);
        };
        let age = Timestamp::now().duration_since(fetched_at);
        Ok(Some(CachedEntry {
            value: serde_json::from_str(&scores_raw)?,
            fetched_at,
            stale: age > SignedDuration::from_hours(NVD_TTL_HOURS),
        }))
    }

    /// Store what NVD answered for `cve_id` at `fetched_at`.
    pub fn save_nvd_at(
        &self,
        cve_id: &str,
        scores: &CvssScores,
        fetched_at: Timestamp,
    ) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO nvd_cache (cve_id, fetched_at, scores_json) VALUES (?1, ?2, ?3)
                 ON CONFLICT(cve_id) DO UPDATE SET fetched_at = excluded.fetched_at,
                                                   scores_json = excluded.scores_json",
                params![
                    cve_id.trim().to_ascii_uppercase(),
                    fetched_at.to_string(),
                    serde_json::to_string(scores)?
                ],
            )
            .map_err(|e| WardError::Cache(e.to_string()))?;
        Ok(())
    }
}
