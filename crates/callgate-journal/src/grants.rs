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
//!
//! Each row carries a MAC under the approval key ring (F3 of the review of
//! #289) over everything that decides what it allows
//! ([`GrantRow::sealed_bytes`]): a row a writer to the store made or
//! changed does not verify, and grants nothing. `serve` seals a grant as it
//! makes it, and whoever revokes one seals it again, so a cleared
//! revocation does not verify either. A run grant leaves the store when
//! its run ends (F7); the run's `grant` record keeps what it was.
//!
//! The columns `expires_at_ms` and `revoked_ms` are an index, outside the
//! seal (R1 of the re-check of #289): a grant is live only when they and
//! its parsed, sealed row (`data`) both say so, so clearing a column
//! brings nothing back. Revoking checks the seal first: a row that fails it
//! is revoked in its column alone and is never sealed again, so a forged
//! row cannot get a valid seal through an operator's `grants revoke`.

use std::collections::BTreeMap;

use async_trait::async_trait;
use serde_json::{Map, Value, json};
use sqlx::Row as _;

use crate::{MemoryStore, SqliteStore, StoreError};

/// How a grant is sealed again after a change the store makes (a
/// revocation): its MAC over the changed row.
pub type Reseal<'a> = &'a (dyn Fn(&GrantRow) -> String + Send + Sync);

/// What a revocation checks a row's seal with, and seals it again with:
/// the approval key ring.
#[derive(Clone, Copy)]
pub struct Sealing<'a> {
    /// Whether a row is sealed as `serve` made it.
    pub verify: &'a (dyn Fn(&GrantRow) -> bool + Send + Sync),
    /// Its seal once it is revoked.
    pub reseal: Reseal<'a>,
}

impl std::fmt::Debug for Sealing<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sealing").finish_non_exhaustive()
    }
}

/// What a read of the live grants found (N2 and N3 of the re-check of
/// #289 at `ca1ab657`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GrantsRead {
    /// The rows live by their columns and by their parsed rows.
    pub live: Vec<GrantRow>,
    /// The ids of rows that grant nothing whatever their seals: a row whose
    /// columns `grant_id`, `tool` or `run_id` are not its sealed `data`'s
    /// (copied under another key), by the column's id; a row that does not
    /// parse, as `grt_malformed`.
    pub invalid: Vec<String>,
}

/// The id a row that does not parse is named by.
pub const MALFORMED_GRANT: &str = "grt_malformed";

/// Whether a stored row's columns are its parsed row's (N2 of the
/// re-check of #289 at `ca1ab657`): a row copied under another key fails.
fn columns_match(grant: &GrantRow, grant_id: &str, tool: &str, run_id: &str) -> bool {
    grant.grant_id == grant_id && grant.tool == tool && grant.run_id == run_id
}

/// Whether a revoked grant's row was sealed again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeSeal {
    /// Its row says it is revoked, under a new seal.
    Sealed,
    /// Its row failed its seal (a writer to the store made or changed it):
    /// it is revoked in its column alone and never sealed again, and it
    /// grants nothing anyway.
    Forged,
    /// No key ring to seal with: revoked in its column alone, which a
    /// writer to the store could clear.
    Unsealed,
}

/// A grant as revoked.
#[derive(Debug, Clone, PartialEq)]
pub struct Revoked {
    /// The grant, as its row says now.
    pub grant: GrantRow,
    /// Whether its row was sealed again.
    pub seal: RevokeSeal,
    /// Whether this revoked it: `false` for a row revoked before in its
    /// column alone (R5 of the re-check of #289), which this sealed or
    /// left as it was.
    pub newly: bool,
}

/// A revocation of `grant` (its row as `data` holds it, live there) at
/// `now_ms` by `revoker`: the row to keep and whether it was sealed. A row
/// is sealed again only when it verifies first.
fn revoke_row(
    grant: &GrantRow,
    revoker: &str,
    now_ms: u64,
    sealing: Option<Sealing<'_>>,
) -> Revoked {
    match sealing {
        Some(sealing) if (sealing.verify)(grant) => {
            let mut revoked = grant.clone();
            revoked.revoked_ms = Some(now_ms);
            revoked.revoker = Some(revoker.to_owned());
            revoked.mac = (sealing.reseal)(&revoked);
            Revoked {
                grant: revoked,
                seal: RevokeSeal::Sealed,
                newly: true,
            }
        }
        Some(_) => Revoked {
            grant: grant.clone(),
            seal: RevokeSeal::Forged,
            newly: true,
        },
        None => Revoked {
            grant: grant.clone(),
            seal: RevokeSeal::Unsealed,
            newly: true,
        },
    }
}

/// The `grants` table.
pub(crate) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS grants (
        grant_id      TEXT    NOT NULL PRIMARY KEY,
        tool          TEXT    NOT NULL,
        run_id        TEXT    NOT NULL,
        expires_at_ms INTEGER,
        revoked_ms    INTEGER,
        data          TEXT    NOT NULL
    )",
    // Each call reads the live grants of its tool.
    "CREATE INDEX IF NOT EXISTS grants_tool ON grants (tool)",
    // Each run's end removes its run grants (R6 of the re-check of #289),
    // which in passthrough is every call's.
    "CREATE INDEX IF NOT EXISTS grants_run ON grants (run_id)",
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
    /// The labels of the call its approver saw, sorted: it covers a call
    /// only when the call's labels are among them (R4 of the re-check of
    /// #289).
    pub labels: Vec<String>,
    /// `run` or `conversation`.
    pub scope: String,
    /// What it covers: for `run`, the run's id; for `conversation`, the
    /// conversation's keys as the store keys them.
    pub keys: Vec<String>,
    /// When it expires, in ms since 1970, counted from when it was given
    /// (the answer's sealed time): for a conversation grant what the answer
    /// said, else the smaller of an hour and `conversation_ttl`; for a run
    /// grant at most a run's wall time and one wait for a person (R6 of the
    /// re-check of #289), and it leaves the store sooner when its run ends.
    pub expires_at_ms: Option<u64>,
    /// Who gave it.
    pub approver: String,
    /// The channel it came through.
    pub channel: String,
    /// When it was given: the time the approver answered (`decided_ms`,
    /// F8 of the review of #289), which its expiry counts from.
    pub created_ms: u64,
    /// When it was revoked, if it was.
    pub revoked_ms: Option<u64>,
    /// Who revoked it, if anyone did.
    pub revoker: Option<String>,
    /// The hash of the policy it was given under: it covers a call only
    /// while the policy in force has the same (F4 of the review of #289).
    pub policy_hash: String,
    /// The pinned definition hash of its tool when it was given: it covers
    /// a call only while the tool's is the same (F4).
    pub tool_hash: String,
    /// Its MAC under the approval key ring over [`GrantRow::sealed_bytes`]
    /// (F3); empty for none, which verifies under no key.
    pub mac: String,
}

impl GrantRow {
    /// Whether it matches calls at `now_ms`: not revoked, not expired.
    pub fn live(&self, now_ms: u64) -> bool {
        self.revoked_ms.is_none() && self.expires_at_ms.is_none_or(|at| now_ms < at)
    }

    /// Whether it has expired at `now_ms`, revoked or not: what the sweep
    /// removes it for (F1 of the review of #289 at `ad454994`).
    pub fn expired(&self, now_ms: u64) -> bool {
        self.expires_at_ms.is_some_and(|at| now_ms >= at)
    }

    /// What its MAC covers (F3 of the review of #289), as canonical JSON:
    /// everything that decides what it allows. Its id, tool, constraints,
    /// rules, scope and keys, its expiry, the policy and tool hashes, and
    /// whether it is revoked. Who gave it, through which channel, and when,
    /// are kept for people and decide nothing.
    pub fn sealed_bytes(&self) -> String {
        callgate_gate::canonical_json(&json!({
            "grant_id": self.grant_id,
            "approval_id": self.approval_id,
            "item": self.item,
            "run_id": self.run_id,
            "tool": self.tool,
            "constraints": self.constraints,
            "rules": self.rules,
            "labels": self.labels,
            "scope": self.scope,
            "keys": self.keys,
            "expires_at_ms": self.expires_at_ms,
            "policy_hash": self.policy_hash,
            "tool_hash": self.tool_hash,
            "revoked": self.revoked_ms.is_some(),
        }))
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
            "labels": self.labels,
            "scope": self.scope,
            "keys": self.keys,
            "expires_at_ms": self.expires_at_ms,
            "approver": self.approver,
            "channel": self.channel,
            "created_ms": self.created_ms,
            "revoked_ms": self.revoked_ms,
            "revoker": self.revoker,
            "policy_hash": self.policy_hash,
            "tool_hash": self.tool_hash,
            "mac": self.mac,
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
            // A row without them covers only calls with no labels, and its
            // seal, made without them, verifies under no key.
            labels: strings("labels").unwrap_or_default(),
            scope: text_of("scope")?,
            keys: strings("keys")?,
            expires_at_ms: value["expires_at_ms"].as_u64(),
            approver: text_of("approver")?,
            channel: text_of("channel")?,
            created_ms: value["created_ms"].as_u64().ok_or_else(bad)?,
            revoked_ms: value["revoked_ms"].as_u64(),
            revoker: value["revoker"].as_str().map(str::to_owned),
            // A row without them verifies under no key: it grants nothing.
            policy_hash: value["policy_hash"].as_str().unwrap_or_default().to_owned(),
            tool_hash: value["tool_hash"].as_str().unwrap_or_default().to_owned(),
            mac: value["mac"].as_str().unwrap_or_default().to_owned(),
        })
    }
}

/// Where grants are kept.
#[async_trait]
pub trait GrantStore: Send + Sync {
    /// Keeps `grant`, unless a grant with its id is kept already: `true`
    /// when this kept it.
    async fn insert_grant(&self, grant: &GrantRow) -> Result<bool, StoreError>;
    /// Whether a row with id `grant_id` is kept, live, revoked or expired
    /// but not yet swept: a grant that was ever made is never made again
    /// (F1 of the review of #289 at `ad454994`).
    async fn grant_known(&self, grant_id: &str) -> Result<bool, StoreError>;
    /// The row of grant `grant_id`, as kept, live, revoked or expired but
    /// not yet swept: `None` when no row has that id. Neither its seal nor
    /// that the row is `grant_id`'s own is checked here: whoever reads it
    /// for its expiry compares both (`callgate`'s `first_expiry`; item 1 of
    /// the architect's read of #508), as `grants_for` compares a row's
    /// columns. A store from before #449 seals a grant's expiry from its
    /// row's own (criterion 5 of the ruling).
    async fn grant(&self, grant_id: &str) -> Result<Option<GrantRow>, StoreError>;
    /// The grants of `tool` live at `now_ms`, by their columns and by
    /// their rows, and the rows of it that grant nothing ([`GrantsRead`]).
    async fn grants_for(&self, tool: &str, now_ms: u64) -> Result<GrantsRead, StoreError>;
    /// Every grant live at `now_ms`, by id, by their columns and by their
    /// rows, and the rows that grant nothing ([`GrantsRead`]).
    async fn live_grants(&self, now_ms: u64) -> Result<GrantsRead, StoreError>;
    /// Revokes grant `grant_id`, by `revoker` at `now_ms`, if its row says
    /// it is live: its column always, and its row too, sealed again, when
    /// `sealing` is given and the row verifies first. `None` when no row
    /// says a grant of that id is live.
    async fn revoke_grant(
        &self,
        grant_id: &str,
        revoker: &str,
        now_ms: u64,
        sealing: Option<Sealing<'_>>,
    ) -> Result<Option<Revoked>, StoreError>;
    /// Removes each live run grant of run `run_id` when the run ends (F7 of
    /// the review of #289): it covers that run alone, so it covers nothing
    /// after. A revoked one stays, granting nothing, until its own expiry,
    /// so a later claim of the run never makes its id again; the sweep
    /// removes it then (S4 of the read of #289 at `74205124`). The ids of
    /// the grants it removed.
    async fn end_run_grants(&self, run_id: &str) -> Result<Vec<String>, StoreError>;
    /// Removes every grant that has expired at `now_ms` by its columns or
    /// by its row, or whose row is not readable (R6 of the re-check of
    /// #289). A revoked grant stays, granting nothing, until its own
    /// expiry, so its id is never kept again meanwhile (F1 of the review
    /// at `ad454994`). How many it removed.
    async fn sweep_grants(&self, now_ms: u64) -> Result<usize, StoreError>;
}

/// Whether `grant` is a run grant of `run_id`.
fn run_grant_of(grant: &GrantRow, run_id: &str) -> bool {
    grant.scope == "run" && grant.run_id == run_id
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

    async fn grant_known(&self, grant_id: &str) -> Result<bool, StoreError> {
        Ok(self.grants().0.contains_key(grant_id))
    }

    async fn grant(&self, grant_id: &str) -> Result<Option<GrantRow>, StoreError> {
        Ok(self.grants().0.get(grant_id).cloned())
    }

    async fn grants_for(&self, tool: &str, now_ms: u64) -> Result<GrantsRead, StoreError> {
        Ok(GrantsRead {
            live: self
                .grants()
                .0
                .values()
                .filter(|grant| grant.tool == tool && grant.live(now_ms))
                .cloned()
                .collect(),
            invalid: Vec::new(),
        })
    }

    async fn live_grants(&self, now_ms: u64) -> Result<GrantsRead, StoreError> {
        Ok(GrantsRead {
            live: self
                .grants()
                .0
                .values()
                .filter(|grant| grant.live(now_ms))
                .cloned()
                .collect(),
            invalid: Vec::new(),
        })
    }

    async fn revoke_grant(
        &self,
        grant_id: &str,
        revoker: &str,
        now_ms: u64,
        sealing: Option<Sealing<'_>>,
    ) -> Result<Option<Revoked>, StoreError> {
        let mut grants = self.grants();
        let Some(grant) = grants.0.get_mut(grant_id).filter(|g| g.live(now_ms)) else {
            return Ok(None);
        };
        let revoked = revoke_row(grant, revoker, now_ms, sealing);
        // The memory store has no columns: a row not sealed again is
        // revoked in itself, as its column would be.
        *grant = revoked.grant.clone();
        grant.revoked_ms = Some(now_ms);
        grant.revoker.get_or_insert_with(|| revoker.to_owned());
        Ok(Some(revoked))
    }

    async fn end_run_grants(&self, run_id: &str) -> Result<Vec<String>, StoreError> {
        let mut grants = self.grants();
        let ended: Vec<String> = grants
            .0
            .values()
            .filter(|grant| run_grant_of(grant, run_id) && grant.revoked_ms.is_none())
            .map(|grant| grant.grant_id.clone())
            .collect();
        for id in &ended {
            grants.0.remove(id);
        }
        Ok(ended)
    }

    async fn sweep_grants(&self, now_ms: u64) -> Result<usize, StoreError> {
        let mut grants = self.grants();
        let before = grants.0.len();
        grants.0.retain(|_, grant| !grant.expired(now_ms));
        Ok(before - grants.0.len())
    }
}

/// Of `rows` (each with its `grant_id`, `tool`, `run_id` and `data`), those
/// live at `now_ms` by what their rows say, whatever the columns that
/// picked them said; and the rows that grant nothing: a row whose columns
/// are not its `data`'s (N2 of the re-check of #289 at `ca1ab657`), or that
/// does not parse (N3), never failing the whole read.
fn live_rows(rows: &[sqlx::sqlite::SqliteRow], now_ms: u64) -> GrantsRead {
    let mut read = GrantsRead::default();
    for row in rows {
        let id = row.get::<String, _>("grant_id");
        let Ok(grant) = GrantRow::from_json(&row.get::<String, _>("data")) else {
            read.invalid.push(MALFORMED_GRANT.to_owned());
            continue;
        };
        if !columns_match(
            &grant,
            &id,
            &row.get::<String, _>("tool"),
            &row.get::<String, _>("run_id"),
        ) {
            read.invalid.push(id);
        } else if grant.live(now_ms) {
            read.live.push(grant);
        }
    }
    read
}

fn millis(ms: u64) -> Result<i64, StoreError> {
    i64::try_from(ms).map_err(|_| StoreError::new("a time past what SQLite holds"))
}

#[async_trait]
impl GrantStore for SqliteStore {
    async fn insert_grant(&self, grant: &GrantRow) -> Result<bool, StoreError> {
        let expires = grant.expires_at_ms.map(millis).transpose()?;
        // This process's writers take turns (#373, #618), here and below.
        let _turn = self.write_turn().await?;
        let done = sqlx::query(
            "INSERT OR IGNORE INTO grants (grant_id, tool, run_id, expires_at_ms, revoked_ms, data)
             VALUES (?1, ?2, ?3, ?4, NULL, ?5)",
        )
        .bind(&grant.grant_id)
        .bind(&grant.tool)
        .bind(&grant.run_id)
        .bind(expires)
        .bind(grant.to_json())
        .execute(self.pool())
        .await
        .map_err(crate::store::sql)?;
        Ok(done.rows_affected() == 1)
    }

    async fn grant_known(&self, grant_id: &str) -> Result<bool, StoreError> {
        let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM grants WHERE grant_id = ?1")
            .bind(grant_id)
            .fetch_optional(self.pool())
            .await
            .map_err(crate::store::sql)?;
        Ok(found.is_some())
    }

    async fn grant(&self, grant_id: &str) -> Result<Option<GrantRow>, StoreError> {
        let found: Option<String> =
            sqlx::query_scalar("SELECT data FROM grants WHERE grant_id = ?1")
                .bind(grant_id)
                .fetch_optional(self.pool())
                .await
                .map_err(crate::store::sql)?;
        found.as_deref().map(GrantRow::from_json).transpose()
    }

    async fn grants_for(&self, tool: &str, now_ms: u64) -> Result<GrantsRead, StoreError> {
        let rows = sqlx::query(
            "SELECT grant_id, tool, run_id, data FROM grants WHERE tool = ?1
             AND revoked_ms IS NULL AND (expires_at_ms IS NULL OR expires_at_ms > ?2)
             ORDER BY grant_id",
        )
        .bind(tool)
        .bind(millis(now_ms)?)
        .fetch_all(self.pool())
        .await
        .map_err(crate::store::sql)?;
        Ok(live_rows(&rows, now_ms))
    }

    async fn live_grants(&self, now_ms: u64) -> Result<GrantsRead, StoreError> {
        let rows = sqlx::query(
            "SELECT grant_id, tool, run_id, data FROM grants WHERE revoked_ms IS NULL
             AND (expires_at_ms IS NULL OR expires_at_ms > ?1) ORDER BY grant_id",
        )
        .bind(millis(now_ms)?)
        .fetch_all(self.pool())
        .await
        .map_err(crate::store::sql)?;
        Ok(live_rows(&rows, now_ms))
    }

    async fn revoke_grant(
        &self,
        grant_id: &str,
        revoker: &str,
        now_ms: u64,
        sealing: Option<Sealing<'_>>,
    ) -> Result<Option<Revoked>, StoreError> {
        let _turn = self.write_turn().await?;
        // `BEGIN IMMEDIATE` takes the write lock before the read, as every
        // read-then-write transaction of this store does.
        let mut tx = self
            .pool()
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(crate::store::sql)?;
        let row =
            sqlx::query("SELECT tool, run_id, revoked_ms, data FROM grants WHERE grant_id = ?1")
                .bind(grant_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(crate::store::sql)?;
        let Some(row) = row else {
            // Ended at once, not left to the drop: the write lock is let go
            // before the turn is (#618).
            tx.rollback().await.map_err(crate::store::sql)?;
            return Ok(None);
        };
        let grant = GrantRow::from_json(&row.get::<String, _>("data"))?;
        if !grant.live(now_ms) {
            tx.rollback().await.map_err(crate::store::sql)?;
            return Ok(None);
        }
        // By the column, checked as a read checks it (N2 of the re-check
        // of #289 at `ca1ab657`): a row copied under this id is forged, so
        // its column is set and it is never sealed again.
        let copied = !columns_match(
            &grant,
            grant_id,
            &row.get::<String, _>("tool"),
            &row.get::<String, _>("run_id"),
        );
        let mut revoked = if copied {
            Revoked {
                grant: grant.clone(),
                seal: RevokeSeal::Forged,
                newly: true,
            }
        } else {
            revoke_row(&grant, revoker, now_ms, sealing)
        };
        // The column always; the row only as sealed again. A column already
        // set (a revocation without the key ring, R5) keeps its time.
        let before = row.get::<Option<i64>, _>("revoked_ms");
        revoked.newly = before.is_none();
        let column = before.map_or_else(|| millis(now_ms), Ok)?;
        sqlx::query("UPDATE grants SET revoked_ms = ?2, data = ?3 WHERE grant_id = ?1")
            .bind(grant_id)
            .bind(column)
            .bind(revoked.grant.to_json())
            .execute(&mut *tx)
            .await
            .map_err(crate::store::sql)?;
        tx.commit().await.map_err(crate::store::sql)?;
        Ok(Some(revoked))
    }

    async fn end_run_grants(&self, run_id: &str) -> Result<Vec<String>, StoreError> {
        let _turn = self.write_turn().await?;
        // `BEGIN IMMEDIATE`, as every read-then-write transaction of this
        // store (N7 of the re-check of #289 at `ca1ab657`).
        let mut tx = self
            .pool()
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(crate::store::sql)?;
        // A revoked row stays until its expiry, revoked in its index or in
        // its row (S4 of the read of #289 at `74205124`).
        let rows = sqlx::query(
            "SELECT grant_id, tool, run_id, data FROM grants \
             WHERE run_id = ?1 AND revoked_ms IS NULL ORDER BY grant_id",
        )
        .bind(run_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(crate::store::sql)?;
        let mut ended = Vec::new();
        for row in rows {
            // A row that does not parse, or whose columns are not its
            // row's, is left as it is: it grants nothing anyway, and reads
            // name it.
            let Ok(grant) = GrantRow::from_json(&row.get::<String, _>("data")) else {
                continue;
            };
            let id = row.get::<String, _>("grant_id");
            if !columns_match(&grant, &id, &row.get::<String, _>("tool"), run_id)
                || !run_grant_of(&grant, run_id)
                || grant.revoked_ms.is_some()
            {
                continue;
            }
            sqlx::query("DELETE FROM grants WHERE grant_id = ?1")
                .bind(&id)
                .execute(&mut *tx)
                .await
                .map_err(crate::store::sql)?;
            ended.push(id);
        }
        tx.commit().await.map_err(crate::store::sql)?;
        Ok(ended)
    }

    async fn sweep_grants(&self, now_ms: u64) -> Result<usize, StoreError> {
        let expired_by = millis(now_ms)?;
        let _turn = self.write_turn().await?;
        let mut tx = self
            .pool()
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(crate::store::sql)?;
        // Expired by their columns, then by their rows: a writer may have
        // changed a column, and a row that does not parse grants nothing.
        // A revoked grant stays until its own expiry, so its id is never
        // kept again meanwhile (F1 of the review of #289 at `ad454994`).
        let by_column = sqlx::query(
            "DELETE FROM grants WHERE expires_at_ms IS NOT NULL AND expires_at_ms <= ?1",
        )
        .bind(expired_by)
        .execute(&mut *tx)
        .await
        .map_err(crate::store::sql)?
        .rows_affected();
        let rows = sqlx::query("SELECT grant_id, data FROM grants")
            .fetch_all(&mut *tx)
            .await
            .map_err(crate::store::sql)?;
        let mut by_row = 0;
        for row in rows {
            let kept = GrantRow::from_json(&row.get::<String, _>("data"))
                .is_ok_and(|grant| !grant.expired(now_ms));
            if !kept {
                sqlx::query("DELETE FROM grants WHERE grant_id = ?1")
                    .bind(row.get::<String, _>("grant_id"))
                    .execute(&mut *tx)
                    .await
                    .map_err(crate::store::sql)?;
                by_row += 1;
            }
        }
        tx.commit().await.map_err(crate::store::sql)?;
        Ok(usize::try_from(by_column).unwrap_or(usize::MAX) + by_row)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    /// #618: every grant write takes the store's write turn, as every other
    /// write of this process does (#373). With the turn held, each fails
    /// within the busy time; with it free, each goes through.
    #[tokio::test]
    async fn jrn_001_618_every_grant_write_takes_the_stores_write_turn() {
        let dir = tempfile::tempdir().expect("dir");
        let store = crate::SqliteStore::open_busy(
            dir.path().join("journal.db"),
            crate::Durability::Process,
            std::time::Duration::from_millis(250),
        )
        .await
        .expect("open");
        let row = grant("grt_1", "svc.a", None);
        let mut went_on = Vec::new();
        {
            let _held = store.write_turn().await.expect("the turn");
            let begun = std::time::Instant::now();
            if store.insert_grant(&row).await.is_ok() {
                went_on.push("insert_grant");
            }
            if store
                .revoke_grant("grt_1", "local", 2_000, None)
                .await
                .is_ok()
            {
                went_on.push("revoke_grant");
            }
            if store.end_run_grants("run_1").await.is_ok() {
                went_on.push("end_run_grants");
            }
            if store.sweep_grants(5_000).await.is_ok() {
                went_on.push("sweep_grants");
            }
            let took = begun.elapsed();
            assert!(
                took < crate::store::REFUSED_WITHIN,
                "the writes waited past {:?}: {took:?}",
                crate::store::REFUSED_WITHIN
            );
        }
        assert!(
            went_on.is_empty(),
            "went on while the store's writer held the turn: {went_on:?}"
        );
        assert_eq!(store.insert_grant(&row).await, Ok(true), "the turn is free");
    }

    fn grant(id: &str, tool: &str, expires_at_ms: Option<u64>) -> GrantRow {
        GrantRow {
            grant_id: id.to_owned(),
            approval_id: "apr_1".to_owned(),
            item: 1,
            run_id: "run_1".to_owned(),
            tool: tool.to_owned(),
            constraints: [("owner".to_owned(), json!("acme"))].into_iter().collect(),
            rules: vec!["prs".to_owned()],
            labels: vec!["write".to_owned()],
            scope: "conversation".to_owned(),
            keys: vec!["conv_1".to_owned()],
            expires_at_ms,
            approver: "local".to_owned(),
            channel: "terminal".to_owned(),
            created_ms: 1_000,
            revoked_ms: None,
            revoker: None,
            policy_hash: "p".to_owned(),
            tool_hash: "t".to_owned(),
            mac: "m".to_owned(),
        }
    }

    fn reseal(grant: &GrantRow) -> String {
        format!("sealed {}", grant.sealed_bytes())
    }

    fn verify(_: &GrantRow) -> bool {
        true
    }

    fn sealing() -> Option<Sealing<'static>> {
        Some(Sealing {
            verify: &verify,
            reseal: &reseal,
        })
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
                store
                    .grants_for("gh.create_pull_request", 2_000)
                    .await
                    .map(|read| read.live),
                Ok(vec![pr.clone()]),
                "{name}"
            );
            assert_eq!(
                store
                    .grants_for("gh.create_pull_request", 10_000)
                    .await
                    .map(|read| read.live),
                Ok(vec![]),
                "{name}: expired at its time"
            );
            assert_eq!(
                store
                    .live_grants(10_000)
                    .await
                    .map(|read| read.live)
                    .map(|live| live.len()),
                Ok(1),
                "{name}: the run-long grant is live"
            );
            let revoked = store
                .revoke_grant("grt_1_1", "local", 3_000, sealing())
                .await
                .expect("revoke")
                .expect("live");
            assert_eq!(revoked.seal, RevokeSeal::Sealed, "{name}");
            let revoked = revoked.grant;
            assert_eq!(revoked.revoked_ms, Some(3_000), "{name}");
            assert_eq!(revoked.revoker.as_deref(), Some("local"), "{name}");
            assert_eq!(revoked.mac, reseal(&revoked), "{name}: sealed again");
            assert!(
                revoked.sealed_bytes().contains("\"revoked\":true"),
                "{name}"
            );
            assert_eq!(
                store
                    .grants_for("gh.create_pull_request", 3_000)
                    .await
                    .map(|read| read.live),
                Ok(vec![]),
                "{name}"
            );
            assert_eq!(
                store
                    .revoke_grant("grt_1_1", "local", 4_000, sealing())
                    .await,
                Ok(None),
                "{name}: revoked once"
            );
            assert_eq!(
                store
                    .revoke_grant("grt_none", "local", 4_000, sealing())
                    .await,
                Ok(None),
                "{name}"
            );
        }
    }

    /// F7 of the review of #289: a run grant leaves the store when its run
    /// ends; another run's, and a conversation grant, stay.
    #[tokio::test]
    async fn app_004_a_run_grant_ends_with_its_run() {
        let dir = tempfile::tempdir().expect("dir");
        let sqlite = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        let stores: [(&str, Arc<dyn GrantStore>); 2] = [
            ("memory", Arc::new(MemoryStore::new())),
            ("sqlite", Arc::new(sqlite)),
        ];
        for (name, store) in stores {
            let mut mine = grant("grt_1_1", "gh.create_pull_request", None);
            mine.scope = "run".to_owned();
            mine.keys = vec!["run_1".to_owned()];
            let mut other = mine.clone();
            other.grant_id = "grt_2_1".to_owned();
            other.run_id = "run_2".to_owned();
            other.keys = vec!["run_2".to_owned()];
            let conversation = grant("grt_3_1", "gh.create_pull_request", None);
            for row in [&mine, &other, &conversation] {
                store.insert_grant(row).await.expect("insert");
            }
            assert_eq!(
                store.end_run_grants("run_1").await,
                Ok(vec!["grt_1_1".to_owned()]),
                "{name}"
            );
            let live: Vec<String> = store
                .live_grants(0)
                .await
                .map(|read| read.live)
                .expect("live")
                .into_iter()
                .map(|grant| grant.grant_id)
                .collect();
            assert_eq!(live, ["grt_2_1", "grt_3_1"], "{name}");
            assert_eq!(
                store.end_run_grants("run_1").await,
                Ok(vec![]),
                "{name}: ended once"
            );
        }
    }

    /// R6 of the re-check of #289: as `serve` starts, every row that has
    /// expired, by its columns or by its row, or is not readable goes; a
    /// revoked one stays until its own expiry (F1 of the review at
    /// `ad454994`), and a live one stays. And a run's end finds its rows by
    /// an index.
    #[tokio::test]
    async fn app_004_ended_grants_are_swept_and_a_runs_rows_are_indexed() {
        let dir = tempfile::tempdir().expect("dir");
        let sqlite = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        // A revoked grant stays until its own expiry (F1 of the review of
        // #289 at `ad454994`), so the revoked rows expire after the sweep.
        let rows = [
            grant("grt_live", "gh.a", Some(10_000)),
            grant("grt_expired", "gh.a", Some(1_000)),
            grant("grt_revoked", "gh.a", Some(10_000)),
            grant("grt_row_revoked", "gh.a", Some(10_000)),
            grant("grt_unreadable", "gh.a", None),
            grant("grt_row_expired", "gh.a", Some(10_000)),
        ];
        for row in &rows {
            sqlite.insert_grant(row).await.expect("insert");
        }
        sqlite
            .revoke_grant("grt_revoked", "local", 2_000, sealing())
            .await
            .expect("revoke");
        for statement in [
            // Revoked in its row, the column cleared by a writer.
            "UPDATE grants SET data = json_set(data, '$.revoked_ms', 2000) \
             WHERE grant_id = 'grt_row_revoked'",
            "UPDATE grants SET data = 'not a grant' WHERE grant_id = 'grt_unreadable'",
            // Expired in its row, the expiry column cleared by a writer: only
            // the sweep's reading of each row finds it (N4 of the read of
            // #289 at `74205124`).
            "UPDATE grants SET expires_at_ms = NULL, \
             data = json_set(data, '$.expires_at_ms', 1000) WHERE grant_id = 'grt_row_expired'",
        ] {
            sqlx::query(statement)
                .execute(sqlite.pool())
                .await
                .expect(statement);
        }
        // The expired rows and the unreadable one go; the revoked ones stay,
        // granting nothing, until they expire.
        assert_eq!(sqlite.sweep_grants(5_000).await, Ok(3));
        let left: Vec<String> = sqlx::query_scalar("SELECT grant_id FROM grants ORDER BY grant_id")
            .fetch_all(sqlite.pool())
            .await
            .expect("rows");
        assert_eq!(left, ["grt_live", "grt_revoked", "grt_row_revoked"]);
        assert_eq!(
            sqlite.live_grants(5_000).await.map(|read| read.live.len()),
            Ok(1)
        );
        let indexes: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_index_list('grants')")
                .fetch_all(sqlite.pool())
                .await
                .expect("indexes");
        assert!(
            indexes.iter().any(|name| name == "grants_run"),
            "{indexes:?}"
        );

        let memory = MemoryStore::new();
        for row in &rows[..3] {
            memory.insert_grant(row).await.expect("insert");
        }
        memory
            .revoke_grant("grt_revoked", "local", 2_000, sealing())
            .await
            .expect("revoke");
        assert_eq!(memory.sweep_grants(5_000).await, Ok(1));
        assert_eq!(
            memory
                .live_grants(5_000)
                .await
                .map(|read| read.live)
                .map(|live| live.len()),
            Ok(1)
        );
    }

    /// F1 of the review of #289 at `ad454994`: a revoked grant stays in
    /// the store, granting nothing, until its own expiry, so its id is never
    /// kept again meanwhile (`insert_grant` is ignored, `grant_known` says
    /// it is there); the sweep removes it once it has expired. In both
    /// stores.
    #[tokio::test]
    async fn app_004_a_revoked_grant_stays_until_its_expiry_and_is_not_kept_again() {
        let dir = tempfile::tempdir().expect("dir");
        let sqlite = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        let stores: [(&str, Arc<dyn GrantStore>); 2] = [
            ("memory", Arc::new(MemoryStore::new())),
            ("sqlite", Arc::new(sqlite)),
        ];
        for (name, store) in stores {
            let pr = grant("grt_apr_1", "gh.create_pull_request", Some(10_000));
            assert_eq!(store.insert_grant(&pr).await, Ok(true), "{name}");
            assert_eq!(store.grant_known("grt_apr_1").await, Ok(true), "{name}");
            assert_eq!(store.grant_known("grt_apr_2").await, Ok(false), "{name}");
            store
                .revoke_grant("grt_apr_1", "local", 2_000, sealing())
                .await
                .expect("revoke");
            assert_eq!(
                store.sweep_grants(5_000).await,
                Ok(0),
                "{name}: swept early"
            );
            assert_eq!(
                store.grant_known("grt_apr_1").await,
                Ok(true),
                "{name}: a revoked grant's row went before its expiry"
            );
            assert_eq!(
                store.insert_grant(&pr).await,
                Ok(false),
                "{name}: a revoked grant was kept again"
            );
            assert_eq!(
                store
                    .grants_for("gh.create_pull_request", 5_000)
                    .await
                    .map(|read| read.live),
                Ok(Vec::new()),
                "{name}: a revoked grant grants"
            );
            assert_eq!(store.sweep_grants(10_000).await, Ok(1), "{name}");
            assert_eq!(store.grant_known("grt_apr_1").await, Ok(false), "{name}");
        }
    }

    /// S4 of the read of #289 at `74205124`: a run's end removes its live
    /// run grants only. A revoked one stays, granting nothing, until its own
    /// expiry, so a later claim of the run never makes its id again; the
    /// sweep removes it then. In both stores.
    #[tokio::test]
    async fn app_004_a_revoked_run_grant_outlives_its_runs_end_and_stays_known() {
        let dir = tempfile::tempdir().expect("dir");
        let sqlite = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        let stores: [(&str, Arc<dyn GrantStore>); 2] = [
            ("memory", Arc::new(MemoryStore::new())),
            ("sqlite", Arc::new(sqlite)),
        ];
        for (name, store) in stores {
            let mut live = grant("grt_1_1", "gh.create_pull_request", Some(10_000));
            live.scope = "run".to_owned();
            live.keys = vec!["run_1".to_owned()];
            let mut revoked = live.clone();
            revoked.grant_id = "grt_1_2".to_owned();
            for row in [&live, &revoked] {
                assert_eq!(store.insert_grant(row).await, Ok(true), "{name}");
            }
            store
                .revoke_grant("grt_1_2", "local", 2_000, sealing())
                .await
                .expect("revoke");
            assert_eq!(
                store.end_run_grants("run_1").await,
                Ok(vec!["grt_1_1".to_owned()]),
                "{name}: the run's end"
            );
            assert_eq!(store.grant_known("grt_1_1").await, Ok(false), "{name}");
            assert_eq!(
                store.grant_known("grt_1_2").await,
                Ok(true),
                "{name}: a revoked run grant went with its run"
            );
            assert_eq!(
                store.insert_grant(&revoked).await,
                Ok(false),
                "{name}: a revoked run grant was kept again"
            );
            assert_eq!(store.sweep_grants(10_000).await, Ok(1), "{name}");
            assert_eq!(store.grant_known("grt_1_2").await, Ok(false), "{name}");
        }
    }
}
