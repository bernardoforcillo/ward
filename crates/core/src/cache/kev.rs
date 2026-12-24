//! CISA KEV catalog persistence in the local SQLite cache.

use jiff::Timestamp;
use rusqlite::{OptionalExtension, params};
use serde_json::Value;

use crate::cache::Cache;
use crate::error::{Result, WardError};

impl Cache {
    /// Load the cached CISA KEV JSON payload, if present.
    pub fn get_kev_catalog(&self) -> Result<Option<Value>> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT catalog_json FROM kev_meta WHERE id = 1",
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

    /// Return the timestamp when the CISA KEV catalog was last cached.
    pub fn get_kev_fetched_at(&self) -> Result<Option<Timestamp>> {
        let raw: Option<String> = self
            .conn
            .query_row("SELECT fetched_at FROM kev_meta WHERE id = 1", [], |row| {
                row.get(0)
            })
            .optional()
            .map_err(|e| WardError::Cache(e.to_string()))?;
        Ok(raw.and_then(|s| s.parse::<Timestamp>().ok()))
    }

    /// Store the CISA KEV catalog JSON with the current UTC timestamp.
    pub fn save_kev_catalog(&self, payload: &Value) -> Result<()> {
        self.save_kev_catalog_at(payload, Timestamp::now())
    }

    /// Store the CISA KEV catalog JSON with an explicit UTC timestamp.
    pub fn save_kev_catalog_at(&self, payload: &Value, fetched_at: Timestamp) -> Result<()> {
        let now = fetched_at.to_string();
        let serialized = serde_json::to_string(payload)?;
        self.conn
            .execute(
                "INSERT INTO kev_meta (id, fetched_at, catalog_json)
                 VALUES (1, ?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET fetched_at = excluded.fetched_at,
                                               catalog_json = excluded.catalog_json",
                params![now, serialized],
            )
            .map_err(|e| WardError::Cache(e.to_string()))?;
        Ok(())
    }
}
