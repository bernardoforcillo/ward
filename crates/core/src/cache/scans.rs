//! Scan history, components, and vulnerability match persistence.

use rusqlite::{OptionalExtension, params};

use crate::cache::Cache;
use crate::error::{Result, WardError};
use crate::models::ScanResult;

impl Cache {
    /// Persist a completed [`ScanResult`] along with its components and matches.
    pub fn save_scan(&self, result: &ScanResult) -> Result<i64> {
        let scanned_at = result.scanned_at.to_string();
        let sbom_json = serde_json::to_string(&result.sbom)?;
        let result_json = serde_json::to_string(result)?;

        // A report and its child rows must be visible together, even on failure.
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| WardError::Cache(e.to_string()))?;
        tx.execute(
            "INSERT INTO scans (target, scanned_at, serial_number, sbom_json, result_json)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                result.target,
                scanned_at,
                result.sbom.serial_number,
                sbom_json,
                result_json
            ],
        )
        .map_err(|e| WardError::Cache(e.to_string()))?;

        let scan_id = tx.last_insert_rowid();

        {
            let mut insert = tx
                .prepare(
                    "INSERT INTO components (scan_id, purl, name, version)
                     VALUES (?1, ?2, ?3, ?4)",
                )
                .map_err(|e| WardError::Cache(e.to_string()))?;
            for component in &result.sbom.components {
                insert
                    .execute(params![
                        scan_id,
                        component.purl,
                        component.name,
                        component.version
                    ])
                    .map_err(|e| WardError::Cache(e.to_string()))?;
            }
        }

        {
            let mut insert = tx
                .prepare(
                    "INSERT INTO matches (scan_id, purl, osv_id, cve_id, severity, in_kev, summary)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )
                .map_err(|e| WardError::Cache(e.to_string()))?;
            for m in &result.matches {
                insert
                    .execute(params![
                        scan_id,
                        m.purl,
                        m.osv_id,
                        m.cve_id,
                        m.severity,
                        if m.in_kev { 1i32 } else { 0i32 },
                        m.summary,
                    ])
                    .map_err(|e| WardError::Cache(e.to_string()))?;
            }
        }

        tx.commit().map_err(|e| WardError::Cache(e.to_string()))?;
        Ok(scan_id)
    }

    /// Load the most recently saved [`ScanResult`], if any.
    pub fn last_scan(&self) -> Result<Option<ScanResult>> {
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

#[test]
fn failed_component_insert_rolls_back_the_whole_scan() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::open(dir.path().join("cache.db")).unwrap();
    cache.conn.execute_batch("CREATE TRIGGER reject_test BEFORE INSERT ON components BEGIN SELECT RAISE(ABORT, 'test'); END;").unwrap();
    let scan: ScanResult = serde_json::from_value(serde_json::json!({
        "target":".","scanned_at":"2026-01-01T00:00:00Z",
        "sbom":{"components":[{"name":"demo"}]}
    }))
    .unwrap();
    assert!(cache.save_scan(&scan).is_err());
    assert!(cache.last_scan().unwrap().is_none());
}
