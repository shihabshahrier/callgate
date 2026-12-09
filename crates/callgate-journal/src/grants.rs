//! Scoped grants (APP-004; gate.md, "Grants"; rulings on #216), kept in the
//! store so a conversation grant survives a restart and applies on every
//! replica on it. One row per grant: what it allows (one tool, equality
//! constraints, the rules whose ask it answered), where (its scope and the
//! keys it covers: the run id, or the conversation's store keys), until
//! when, who gave it, and, once revoked, who revoked it.
//!
//! A grant's id is made from the request it answered and its item, so the
//! process that sees the answer first makes it, and any other making it
//! again changes nothing (`insert_grant` keeps the first row).

use std::collections::BTreeMap;

use async_trait::async_trait;
use serde_json::{Map, Value, json};
use sqlx::Row as _;

use crate::{MemoryStore, SqliteStore, StoreError};

/// The `grants` table.
pub(crate) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS grants (
        grant_id      TEXT    NOT NULL PRIMARY KEY,
        tool          TEXT    NOT NULL,
        expires_at_ms INTEGER,
        revoked_ms    INTEGER,
        data          TEXT    NOT NULL
    )",
    // Each call reads the live grants of its tool.
    "CREATE INDEX IF NOT EXISTS grants_tool ON grants (tool)",
];

/// A grant as the store keeps it.
#[derive(Debug, Clone, PartialEq)]
pub struct GrantRow {
    /// Its id.
    pub grant_id: String,
    /// The request it answered.
    pub approval_id: String,
    /// The item of that request it answered.
    pub item: u32,
    /// The run that asked.
    pub run_id: String,
    /// The one tool it names, `server.tool`.
    pub tool: String,
    /// Equalities on top-level arguments.
    pub constraints: Map<String, Value>,
    /// The ids of the rules whose ask it answered.
    pub rules: Vec<String>,
    /// `run` or `conversation`.
    pub scope: String,
    /// What it covers: for `run`, the run's id; for `conversation`, the
    /// conversation's keys as the store keys them.
    pub keys: Vec<String>,
    /// When it expires, in ms since 1970; `None` for a run grant, which
    /// ends with its run.
    pub expires_at_ms: Option<u64>,
    /// Who gave it.
    pub approver: String,
    /// The channel it came through.
    pub channel: String,
    /// When it was made.
    pub created_ms: u64,
    /// When it was revoked, if it was.
    pub revoked_ms: Option<u64>,
    /// Who revoked it, if anyone did.
    pub revoker: Option<String>,
}

impl GrantRow {
    /// Whether it matches calls at `now_ms`: not revoked, not expired.
    pub fn live(&self, now_ms: u64) -> bool {
        self.revoked_ms.is_none() && self.expires_at_ms.is_none_or(|at| now_ms < at)
    }

    fn to_json(&self) -> String {
        json!({
            "grant_id": self.grant_id,
            "approval_id": self.approval_id,
            "item": self.item,
            "run_id": self.run_id,
            "tool": self.tool,
            "constraints": self.constraints,
            "rules": self.rules,
            "scope": self.scope,
            "keys": self.keys,
            "expires_at_ms": self.expires_at_ms,
            "approver": self.approver,
            "channel": self.channel,
            "created_ms": self.created_ms,
            "revoked_ms": self.revoked_ms,
            "revoker": self.revoker,
        })
        .to_string()
    }

    fn from_json(text: &str) -> Result<Self, StoreError> {
        let bad = || StoreError::new("a grant row in the store does not parse");
        let value: Value = serde_json::from_str(text).map_err(|_| bad())?;
        let text_of = |key: &str| value[key].as_str().map(str::to_owned).ok_or_else(bad);
        let strings = |key: &str| -> Result<Vec<String>, StoreError> {
            value[key]
                .as_array()
                .ok_or_else(bad)?
                .iter()
                .map(|v| v.as_str().map(str::to_owned).ok_or_else(bad))
                .collect()
        };
        Ok(GrantRow {
            grant_id: text_of("grant_id")?,
            approval_id: text_of("approval_id")?,
            item: value["item"]
                .as_u64()
                .and_then(|item| u32::try_from(item).ok())
                .ok_or_else(bad)?,
            run_id: text_of("run_id")?,
            tool: text_of("tool")?,
            constraints: value["constraints"].as_object().cloned().ok_or_else(bad)?,
            rules: strings("rules")?,
            scope: text_of("scope")?,
            keys: strings("keys")?,
            expires_at_ms: value["expires_at_ms"].as_u64(),
            approver: text_of("approver")?,
            channel: text_of("channel")?,
            created_ms: value["created_ms"].as_u64().ok_or_else(bad)?,
            revoked_ms: value["revoked_ms"].as_u64(),
            revoker: value["revoker"].as_str().map(str::to_owned),
        })
    }
}

/// Where grants are kept.
#[async_trait]
pub trait GrantStore: Send + Sync {
    /// Keeps `grant`, unless a grant with its id is kept already: `true`
    /// when this kept it.
    async fn insert_grant(&self, grant: &GrantRow) -> Result<bool, StoreError>;
    /// The grants of `tool` live at `now_ms`.
    async fn grants_for(&self, tool: &str, now_ms: u64) -> Result<Vec<GrantRow>, StoreError>;
    /// Every grant live at `now_ms`, by id.
    async fn live_grants(&self, now_ms: u64) -> Result<Vec<GrantRow>, StoreError>;
    /// Revokes grant `grant_id`, by `revoker` at `now_ms`, if it is live:
    /// the grant as revoked, or `None` when no live grant has the id.
    async fn revoke_grant(
        &self,
        grant_id: &str,
        revoker: &str,
        now_ms: u64,
    ) -> Result<Option<GrantRow>, StoreError>;
}

/// The memory store's grants.
#[derive(Debug, Default)]
pub(crate) struct MemoryGrants(BTreeMap<String, GrantRow>);

#[async_trait]
impl GrantStore for MemoryStore {
    async fn insert_grant(&self, grant: &GrantRow) -> Result<bool, StoreError> {
        let mut grants = self.grants();
        if grants.0.contains_key(&grant.grant_id) {
            return Ok(false);
        }
        grants.0.insert(grant.grant_id.clone(), grant.clone());
        Ok(true)
    }

    async fn grants_for(&self, tool: &str, now_ms: u64) -> Result<Vec<GrantRow>, StoreError> {
        Ok(self
            .grants()
            .0
            .values()
            .filter(|grant| grant.tool == tool && grant.live(now_ms))
            .cloned()
            .collect())
    }

    async fn live_grants(&self, now_ms: u64) -> Result<Vec<GrantRow>, StoreError> {
        Ok(self
            .grants()
            .0
            .values()
            .filter(|grant| grant.live(now_ms))
            .cloned()
            .collect())
    }

    async fn revoke_grant(
        &self,
        grant_id: &str,
        revoker: &str,
        now_ms: u64,
    ) -> Result<Option<GrantRow>, StoreError> {
        let mut grants = self.grants();
        let Some(grant) = grants.0.get_mut(grant_id).filter(|g| g.live(now_ms)) else {
            return Ok(None);
        };
        grant.revoked_ms = Some(now_ms);
        grant.revoker = Some(revoker.to_owned());
        Ok(Some(grant.clone()))
    }
}

fn millis(ms: u64) -> Result<i64, StoreError> {
    i64::try_from(ms).map_err(|_| StoreError::new("a time past what SQLite holds"))
}

#[async_trait]
impl GrantStore for SqliteStore {
    async fn insert_grant(&self, grant: &GrantRow) -> Result<bool, StoreError> {
        let expires = grant.expires_at_ms.map(millis).transpose()?;
        let done = sqlx::query(
            "INSERT OR IGNORE INTO grants (grant_id, tool, expires_at_ms, revoked_ms, data)
             VALUES (?1, ?2, ?3, NULL, ?4)",
        )
        .bind(&grant.grant_id)
        .bind(&grant.tool)
        .bind(expires)
        .bind(grant.to_json())
        .execute(self.pool())
        .await
        .map_err(crate::store::sql)?;
        Ok(done.rows_affected() == 1)
    }

    async fn grants_for(&self, tool: &str, now_ms: u64) -> Result<Vec<GrantRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT data FROM grants WHERE tool = ?1 AND revoked_ms IS NULL
             AND (expires_at_ms IS NULL OR expires_at_ms > ?2) ORDER BY grant_id",
        )
        .bind(tool)
        .bind(millis(now_ms)?)
        .fetch_all(self.pool())
        .await
        .map_err(crate::store::sql)?;
        rows.iter()
            .map(|row| GrantRow::from_json(&row.get::<String, _>("data")))
            .collect()
    }

    async fn live_grants(&self, now_ms: u64) -> Result<Vec<GrantRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT data FROM grants WHERE revoked_ms IS NULL
             AND (expires_at_ms IS NULL OR expires_at_ms > ?1) ORDER BY grant_id",
        )
        .bind(millis(now_ms)?)
        .fetch_all(self.pool())
        .await
        .map_err(crate::store::sql)?;
        rows.iter()
            .map(|row| GrantRow::from_json(&row.get::<String, _>("data")))
            .collect()
    }

    async fn revoke_grant(
        &self,
        grant_id: &str,
        revoker: &str,
        now_ms: u64,
    ) -> Result<Option<GrantRow>, StoreError> {
        let mut tx = self.pool().begin().await.map_err(crate::store::sql)?;
        let row = sqlx::query("SELECT data FROM grants WHERE grant_id = ?1")
            .bind(grant_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(crate::store::sql)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let mut grant = GrantRow::from_json(&row.get::<String, _>("data"))?;
        if !grant.live(now_ms) {
            return Ok(None);
        }
        grant.revoked_ms = Some(now_ms);
        grant.revoker = Some(revoker.to_owned());
        let done = sqlx::query(
            "UPDATE grants SET revoked_ms = ?2, data = ?3
             WHERE grant_id = ?1 AND revoked_ms IS NULL",
        )
        .bind(grant_id)
        .bind(millis(now_ms)?)
        .bind(grant.to_json())
        .execute(&mut *tx)
        .await
        .map_err(crate::store::sql)?;
        tx.commit().await.map_err(crate::store::sql)?;
        Ok((done.rows_affected() == 1).then_some(grant))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn grant(id: &str, tool: &str, expires_at_ms: Option<u64>) -> GrantRow {
        GrantRow {
            grant_id: id.to_owned(),
            approval_id: "apr_1".to_owned(),
            item: 1,
            run_id: "run_1".to_owned(),
            tool: tool.to_owned(),
            constraints: [("owner".to_owned(), json!("acme"))].into_iter().collect(),
            rules: vec!["prs".to_owned()],
            scope: "conversation".to_owned(),
            keys: vec!["conv_1".to_owned()],
            expires_at_ms,
            approver: "local".to_owned(),
            channel: "terminal".to_owned(),
            created_ms: 1_000,
            revoked_ms: None,
            revoker: None,
        }
    }

    /// APP-004: a grant is kept once by id, found by tool while live, and
    /// matches nothing once revoked or expired, in both stores.
    #[tokio::test]
    async fn app_004_grants_are_kept_once_and_end_when_revoked_or_expired() {
        let dir = tempfile::tempdir().expect("dir");
        let sqlite = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        let stores: [(&str, Arc<dyn GrantStore>); 2] = [
            ("memory", Arc::new(MemoryStore::new())),
            ("sqlite", Arc::new(sqlite)),
        ];
        for (name, store) in stores {
            let pr = grant("grt_1_1", "gh.create_pull_request", Some(10_000));
            assert_eq!(store.insert_grant(&pr).await, Ok(true), "{name}");
            let mut again = pr.clone();
            again.constraints.clear();
            assert_eq!(
                store.insert_grant(&again).await,
                Ok(false),
                "{name}: the first row stays"
            );
            store
                .insert_grant(&grant("grt_1_2", "gh.update_repo", None))
                .await
                .expect("insert");
            assert_eq!(
                store.grants_for("gh.create_pull_request", 2_000).await,
                Ok(vec![pr.clone()]),
                "{name}"
            );
            assert_eq!(
                store.grants_for("gh.create_pull_request", 10_000).await,
                Ok(vec![]),
                "{name}: expired at its time"
            );
            assert_eq!(
                store.live_grants(10_000).await.map(|live| live.len()),
                Ok(1),
                "{name}: the run-long grant is live"
            );
            let revoked = store
                .revoke_grant("grt_1_1", "local", 3_000)
                .await
                .expect("revoke")
                .expect("live");
            assert_eq!(revoked.revoked_ms, Some(3_000), "{name}");
            assert_eq!(revoked.revoker.as_deref(), Some("local"), "{name}");
            assert_eq!(
                store.grants_for("gh.create_pull_request", 3_000).await,
                Ok(vec![]),
                "{name}"
            );
            assert_eq!(
                store.revoke_grant("grt_1_1", "local", 4_000).await,
                Ok(None),
                "{name}: revoked once"
            );
            assert_eq!(
                store.revoke_grant("grt_none", "local", 4_000).await,
                Ok(None),
                "{name}"
            );
        }
    }
}
