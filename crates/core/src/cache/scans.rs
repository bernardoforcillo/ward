//! The most recent scans, stored whole so `ward report` can render them again.

use rusqlite::{OptionalExtension, params};

use crate::cache::Cache;
use crate::error::{Result, WardError};
use crate::models::ScanResult;
use crate::review::Report;
use crate::workspace::WorkspaceScanResult;

/// Scans kept in the cache. Only the last one is read; older rows are deleted on every save.
pub const KEPT_SCANS: i64 = 5;

impl Cache {
    /// Persist a completed single-target scan and drop all but the last [`KEPT_SCANS`].
    pub fn save_scan(&self, result: &ScanResult) -> Result<i64> {
        self.save_outcome(
            &result.target,
            result.scanned_at,
            &serde_json::to_string(result)?,
        )
    }

    /// Persist a completed workspace scan, all projects together, as one row.
    pub fn save_workspace_scan(&self, result: &WorkspaceScanResult) -> Result<i64> {
        self.save_outcome(
            &result.root,
            result.scanned_at,
            &serde_json::to_string(result)?,
        )
    }

    fn save_outcome(&self, target: &str, scanned_at: jiff::Timestamp, json: &str) -> Result<i64> {
        let save = || -> rusqlite::Result<i64> {
            // The new row and the cleanup succeed or fail together.
            let tx = self.conn.unchecked_transaction()?;
            // `sbom_json` is unused (the result contains the SBOM) but NOT NULL in existing caches.
            tx.execute(
                "INSERT INTO scans (target, scanned_at, sbom_json, result_json)
                 VALUES (?1, ?2, '', ?3)",
                params![target, scanned_at.to_string(), json],
            )?;
            let id = tx.last_insert_rowid();
            // Tables of earlier versions that nothing reads. They reference `scans`, so they have
            // to go before its rows do.
            tx.execute_batch("DROP TABLE IF EXISTS components; DROP TABLE IF EXISTS matches;")?;
            tx.execute(
                "DELETE FROM scans WHERE id NOT IN
                 (SELECT id FROM scans ORDER BY id DESC LIMIT ?1)",
                [KEPT_SCANS],
            )?;
            tx.commit()?;
            Ok(id)
        };
        save().map_err(|e| WardError::Cache(e.to_string()))
    }

    /// Load the most recently saved scan, single-target or workspace, if any.
    pub fn last_scan(&self) -> Result<Option<Report>> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT result_json FROM scans ORDER BY id DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| WardError::Cache(e.to_string()))?;
        match raw {
            Some(text) => Ok(Some(serde_json::from_str(&text)?)),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(target: &str) -> ScanResult {
        serde_json::from_value(serde_json::json!({
            "target": target, "scanned_at": "2026-01-01T00:00:00Z",
            "sbom": {"components": [{"name": "demo"}]}
        }))
        .unwrap()
    }

    fn rows(cache: &Cache) -> i64 {
        cache
            .conn
            .query_row("SELECT count(*) FROM scans", [], |row| row.get(0))
            .unwrap()
    }

    #[test]
    fn keeps_the_last_scans_and_rolls_back_as_a_whole() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::open(dir.path().join("cache.db")).unwrap();
        assert!(cache.last_scan().unwrap().is_none());
        for n in 0..KEPT_SCANS + 3 {
            cache.save_scan(&scan(&n.to_string())).unwrap();
        }
        assert_eq!(rows(&cache), KEPT_SCANS);

        cache
            .conn
            .execute_batch(
                "CREATE TRIGGER reject_test BEFORE DELETE ON scans
                 BEGIN SELECT RAISE(ABORT, 'test'); END;",
            )
            .unwrap();
        assert!(cache.save_scan(&scan("failed")).is_err());
        assert_eq!(rows(&cache), KEPT_SCANS);
        let last = cache.last_scan().unwrap().unwrap();
        assert_eq!(last.target(), (KEPT_SCANS + 2).to_string());
    }

    #[test]
    fn reads_and_cleans_up_a_cache_of_an_earlier_version() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::open(dir.path().join("cache.db")).unwrap();
        cache
            .conn
            .execute_batch(
                "CREATE TABLE components (id INTEGER PRIMARY KEY, scan_id INTEGER NOT NULL,
                     name TEXT, FOREIGN KEY (scan_id) REFERENCES scans(id));
                 CREATE TABLE matches (id INTEGER PRIMARY KEY, scan_id INTEGER NOT NULL,
                     purl TEXT, FOREIGN KEY (scan_id) REFERENCES scans(id));",
            )
            .unwrap();
        for n in 1..=10 {
            cache
                .conn
                .execute(
                    "INSERT INTO scans (target, scanned_at, serial_number, sbom_json, result_json)
                     VALUES ('old', '2026-01-01T00:00:00Z', 'urn:uuid:1', '{}', ?1)",
                    [serde_json::to_string(&scan("old")).unwrap()],
                )
                .unwrap();
            cache
                .conn
                .execute(
                    "INSERT INTO components (scan_id, name) VALUES (?1, 'demo')",
                    [n],
                )
                .unwrap();
            cache
                .conn
                .execute("INSERT INTO matches (scan_id, purl) VALUES (?1, 'p')", [n])
                .unwrap();
        }
        let old = cache.last_scan().unwrap().unwrap();
        assert!(matches!(old, Report::Single(_)));

        cache.save_scan(&scan("new")).unwrap();
        assert_eq!(rows(&cache), KEPT_SCANS);
        let left: i64 = cache
            .conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name IN ('components', 'matches')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(left, 0);
    }
}
