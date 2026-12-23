//! Local SQLite cache in WAL mode (`~/.ward/cache.db`).

mod euvd;
mod hashes;
mod kev;
mod licenses;
mod nvd;
mod osv;
mod scans;

use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::Connection;

use crate::error::{Result, WardError};
use crate::paths::default_db_path;

/// Time-to-live for cached OSV responses (12 hours).
pub const OSV_TTL_HOURS: i64 = 12;

/// Time-to-live for cached ENISA EUVD lookups (24 hours).
pub const EUVD_TTL_HOURS: i64 = 24;

/// Time-to-live for cached NVD scores (24 hours).
pub const NVD_TTL_HOURS: i64 = 24;

/// Version of the cached content, stored as SQLite `user_version`.
const CACHE_VERSION: i64 = 4;

/// Local SQLite cache for CISA KEV, OSV advisories, and scan history.
pub struct Cache {
    path: PathBuf,
    pub(super) conn: Connection,
}

impl Cache {
    /// Open or create the cache at the default path (`WARD_CACHE` or `~/.ward/cache.db`).
    pub fn open_default() -> Result<Self> {
        Self::open(default_db_path())
    }

    /// Open or create the cache at an explicit filesystem path.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(&path).map_err(|e| WardError::Cache(e.to_string()))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA foreign_keys=ON;",
        )
        .map_err(|e| WardError::Cache(e.to_string()))?;

        let cache = Self { path, conn };
        cache.init_schema()?;
        cache.migrate()?;
        Ok(cache)
    }

    /// Return the path to the underlying SQLite database file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Drop cached data written by versions that stored it incompletely.
    ///
    /// Version 1: advisories cached before had no `upstream` CVEs and could miss result pages,
    /// and an empty KEV catalog could have replaced a good one.
    /// Version 2: RPM packages were looked up by PURL, for which OSV has no Rocky Linux advisories
    /// and those of other distributions only under the source package.
    /// Version 3: Go modules with an upper-case letter were looked up by PURL only, which finds nothing
    /// for most of them.
    /// Version 4: GitHub repositories were looked up by PURL only, which finds no advisories for actions.
    fn migrate(&self) -> Result<()> {
        let db = |e: rusqlite::Error| WardError::Cache(e.to_string());
        let version: i64 = self
            .conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(db)?;
        if version >= CACHE_VERSION {
            return Ok(());
        }
        let usable_kev = self
            .get_kev_catalog()
            .ok()
            .flatten()
            .is_some_and(|payload| !crate::kev::parse_kev_catalog(&payload).is_empty());
        if !usable_kev {
            self.conn.execute("DELETE FROM kev_meta", []).map_err(db)?;
        }
        self.conn
            .execute_batch(&format!(
                "BEGIN IMMEDIATE;
                 DELETE FROM osv_cache;
                 PRAGMA user_version = {CACHE_VERSION};
                 COMMIT;"
            ))
            .map_err(db)
    }

    fn init_schema(&self) -> Result<()> {
        self.conn
            .execute_batch(
                "
                CREATE TABLE IF NOT EXISTS kev_meta (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    fetched_at TEXT NOT NULL,
                    catalog_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS osv_cache (
                    purl TEXT PRIMARY KEY,
                    fetched_at TEXT NOT NULL,
                    vulns_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS osv_vulns (
                    vuln_id TEXT PRIMARY KEY,
                    fetched_at TEXT NOT NULL,
                    vuln_json TEXT NOT NULL
                );
                -- Rows of versions that missed the exploitation flag and misread scores. A new
                -- table also keeps out what such a version writes into a shared cache later.
                DROP TABLE IF EXISTS euvd_cache;
                CREATE TABLE IF NOT EXISTS euvd_records (
                    cve_id TEXT PRIMARY KEY,
                    fetched_at TEXT NOT NULL,
                    record_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS nvd_cache (
                    cve_id TEXT PRIMARY KEY,
                    fetched_at TEXT NOT NULL,
                    scores_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS artifact_hashes (
                    purl TEXT PRIMARY KEY,
                    fetched_at TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    sha512 TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS license_cache (
                    purl TEXT PRIMARY KEY,
                    fetched_at TEXT NOT NULL,
                    licenses_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target TEXT NOT NULL,
                    scanned_at TEXT NOT NULL,
                    serial_number TEXT,
                    sbom_json TEXT NOT NULL,
                    result_json TEXT NOT NULL
                );
                ",
            )
            .map_err(|e| WardError::Cache(e.to_string()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn euvd_rows_of_older_versions_are_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.db");
        let cache = Cache::open(&path).unwrap();
        cache
            .conn
            .execute_batch(
                r#"CREATE TABLE euvd_cache (cve_id TEXT PRIMARY KEY, fetched_at TEXT NOT NULL,
                       record_json TEXT NOT NULL);
                   INSERT INTO euvd_cache VALUES ('CVE-2026-40478', '2999-01-01T00:00:00Z',
                       '{"euvd_id":"EUVD-2026-23573","exploited":false,"epss":1.23,"base_score":9.1}');"#,
            )
            .unwrap();
        drop(cache);
        let cache = Cache::open(&path).unwrap();
        assert!(
            cache
                .get_euvd_with_meta("CVE-2026-40478", true)
                .unwrap()
                .is_none()
        );
        let tables: i64 = cache
            .conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name = 'euvd_cache'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(tables, 0);
    }

    #[test]
    fn upgrading_drops_incomplete_advisories_and_an_empty_kev_catalog() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.db");
        let purl = "pkg:deb/debian/liblog4j2-java@2.0";
        let good = json!({"vulnerabilities": [{"cveID": "CVE-2021-44228"}]});
        let empty = json!({"vulnerabilities": null});
        for (version, catalog, kept) in [(0, &good, true), (0, &empty, false), (3, &good, true)] {
            let cache = Cache::open(&path).unwrap();
            cache.save_osv(purl, &[]).unwrap();
            cache.save_kev_catalog(catalog).unwrap();
            cache
                .conn
                .pragma_update(None, "user_version", version)
                .unwrap();
            drop(cache);
            let cache = Cache::open(&path).unwrap();
            assert!(cache.get_osv(purl).unwrap().is_none());
            assert_eq!(cache.get_kev_catalog().unwrap().is_some(), kept);
            // Opening the current version again keeps the cache.
            cache.save_osv(purl, &[]).unwrap();
            drop(cache);
            let cache = Cache::open(&path).unwrap();
            assert!(cache.get_osv(purl).unwrap().is_some());
        }
    }
}
