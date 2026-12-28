//! Observed output types in the store (TYP-004; rulings on #230): one row
//! per tool, keyed by `server.tool`, holding the pin its type was learned
//! under and the type as `callgate_catalog::Observed` writes it (types,
//! field names, hashes of keys seen once, and counts; never a value). A
//! row under another pin is replaced, so a change of pin resets the type
//! (criterion 8). The store keeps one random salt for the hashes.
//!
//! Each sample is merged in one transaction (`BEGIN IMMEDIATE`, as budget
//! counters are), so two processes on one store never lose each other's
//! samples (item 4).

use std::collections::HashMap;

use async_trait::async_trait;
use sqlx::Row;

use crate::store::{MemoryStore, SqliteStore, StoreError, sql};

pub(crate) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS observed_types (
        tool TEXT NOT NULL PRIMARY KEY,
        pin  TEXT NOT NULL,
        data TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS observed_salt (
        id   INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
        salt BLOB    NOT NULL
    )",
];

/// The salt of pending keys' hashes: 32 bytes.
pub type ObservedSalt = [u8; 32];

/// How one sample changes a tool's stored type: the stored text, when its
/// pin is the one sampled under, to the text to store.
pub type ObservedUpdate<'a> = &'a (dyn Fn(Option<&str>) -> String + Send + Sync);

/// Where observed types are kept.
#[async_trait]
pub trait ObservedTypes: Send + Sync {
    /// The store's salt: `fresh` when it has none yet, which is kept, else
    /// the one it has. Every process on the store gets the same salt.
    async fn observed_salt(&self, fresh: ObservedSalt) -> Result<ObservedSalt, StoreError>;

    /// Merges one sample into `tool`'s type under `pin`, in one transaction:
    /// `update` gets the stored text (none when there is none, or when it
    /// was learned under another pin) and gives the text to store.
    async fn update_observed(
        &self,
        tool: &str,
        pin: &str,
        update: ObservedUpdate<'_>,
    ) -> Result<(), StoreError>;

    /// `tool`'s stored type, when it was learned under `pin`.
    async fn observed(&self, tool: &str, pin: &str) -> Result<Option<String>, StoreError>;
}

/// [`MemoryStore`]'s observed types.
#[derive(Debug, Default)]
pub(crate) struct MemoryObserved {
    salt: Option<ObservedSalt>,
    /// By tool: its pin and its type.
    rows: HashMap<String, (String, String)>,
}

#[async_trait]
impl ObservedTypes for MemoryStore {
    async fn observed_salt(&self, fresh: ObservedSalt) -> Result<ObservedSalt, StoreError> {
        Ok(*self.observed_rows().salt.get_or_insert(fresh))
    }

    async fn update_observed(
        &self,
        tool: &str,
        pin: &str,
        update: ObservedUpdate<'_>,
    ) -> Result<(), StoreError> {
        let mut observed = self.observed_rows();
        let stored = observed
            .rows
            .get(tool)
            .filter(|(stored_pin, _)| stored_pin == pin)
            .map(|(_, data)| data.as_str());
        let data = update(stored);
        observed
            .rows
            .insert(tool.to_owned(), (pin.to_owned(), data));
        Ok(())
    }

    async fn observed(&self, tool: &str, pin: &str) -> Result<Option<String>, StoreError> {
        Ok(self
            .observed_rows()
            .rows
            .get(tool)
            .filter(|(stored_pin, _)| stored_pin == pin)
            .map(|(_, data)| data.clone()))
    }
}

#[async_trait]
impl ObservedTypes for SqliteStore {
    async fn observed_salt(&self, fresh: ObservedSalt) -> Result<ObservedSalt, StoreError> {
        let _turn = self.write_turn().await?;
        let mut tx = self
            .pool()
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(sql)?;
        sqlx::query("INSERT OR IGNORE INTO observed_salt (id, salt) VALUES (1, ?)")
            .bind(fresh.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(sql)?;
        let row = sqlx::query("SELECT salt FROM observed_salt WHERE id = 1")
            .fetch_one(&mut *tx)
            .await
            .map_err(sql)?;
        tx.commit().await.map_err(sql)?;
        let salt: Vec<u8> = row.try_get("salt").map_err(sql)?;
        salt.try_into()
            .map_err(|_| StoreError::new("the observed types' salt is not 32 bytes"))
    }

    async fn update_observed(
        &self,
        tool: &str,
        pin: &str,
        update: ObservedUpdate<'_>,
    ) -> Result<(), StoreError> {
        let _turn = self.write_turn().await?;
        // The write lock before the read, so a sample from another process
        // is never lost between them (item 4 on #230).
        let mut tx = self
            .pool()
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(sql)?;
        let row = sqlx::query("SELECT pin, data FROM observed_types WHERE tool = ?")
            .bind(tool)
            .fetch_optional(&mut *tx)
            .await
            .map_err(sql)?;
        let stored = match &row {
            Some(row) => {
                let stored_pin: String = row.try_get("pin").map_err(sql)?;
                let data: String = row.try_get("data").map_err(sql)?;
                (stored_pin == pin).then_some(data)
            }
            None => None,
        };
        let data = update(stored.as_deref());
        sqlx::query(
            "INSERT INTO observed_types (tool, pin, data) VALUES (?, ?, ?)
             ON CONFLICT (tool) DO UPDATE SET pin = excluded.pin, data = excluded.data",
        )
        .bind(tool)
        .bind(pin)
        .bind(&data)
        .execute(&mut *tx)
        .await
        .map_err(sql)?;
        tx.commit().await.map_err(sql)
    }

    async fn observed(&self, tool: &str, pin: &str) -> Result<Option<String>, StoreError> {
        let row = sqlx::query("SELECT data FROM observed_types WHERE tool = ? AND pin = ?")
            .bind(tool)
            .bind(pin)
            .fetch_optional(self.pool())
            .await
            .map_err(sql)?;
        row.map(|row| row.try_get("data").map_err(sql)).transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    async fn round_trip(store: &dyn ObservedTypes) {
        let salt = store.observed_salt([1; 32]).await.expect("salt");
        assert_eq!(salt, [1; 32]);
        assert_eq!(store.observed_salt([2; 32]).await.expect("salt"), [1; 32]);
        let append = |text: Option<&str>| format!("{}+", text.unwrap_or(""));
        store
            .update_observed("svc.t", "pin1", &append)
            .await
            .expect("update");
        store
            .update_observed("svc.t", "pin1", &append)
            .await
            .expect("update");
        assert_eq!(
            store.observed("svc.t", "pin1").await.expect("read"),
            Some("++".to_owned())
        );
        // Another pin: the type starts again (criterion 8).
        assert_eq!(store.observed("svc.t", "pin2").await.expect("read"), None);
        store
            .update_observed("svc.t", "pin2", &append)
            .await
            .expect("update");
        assert_eq!(
            store.observed("svc.t", "pin2").await.expect("read"),
            Some("+".to_owned())
        );
        assert_eq!(store.observed("svc.t", "pin1").await.expect("read"), None);
    }

    #[tokio::test]
    async fn typ_004_the_memory_store_keeps_types_by_pin() {
        round_trip(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn typ_004_sqlite_keeps_types_by_pin_across_opens() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let store = SqliteStore::open(&path).await.expect("open");
        round_trip(&store).await;
        store.close().await;
        let again = SqliteStore::open(&path).await.expect("open again");
        assert_eq!(again.observed_salt([9; 32]).await.expect("salt"), [1; 32]);
        assert_eq!(
            again.observed("svc.t", "pin2").await.expect("read"),
            Some("+".to_owned())
        );
    }
}
