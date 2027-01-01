//! `callgate grants list` and `callgate grants revoke <id>` (APP-004,
//! ruling 5 on #216): the scoped grants live in the journal's store,
//! listed, and revoked through the store so a revoked grant matches no
//! later call on any replica. A revocation is journaled with its revoker
//! (`grant_revoked`), in a chain of its own keyed by the grant's id: this
//! process never writes a run's chain, which `serve` writes. A revoked
//! grant is sealed again under the approval key ring, so its seal covers
//! that it is revoked (F3 of the review of #289): clearing the revocation
//! in the store leaves a row that grants nothing.

use std::path::Path;
use std::sync::Arc;

use callgate_journal::{
    GrantRevoked, GrantStore as _, Journal, JournalConfig, Sealing, SqliteStore,
};
pub use callgate_journal::{GrantRow, RevokeSeal, Revoked};
use serde_json::{Value, json};

use crate::calls::{GRANT_PURPOSE, LOCAL_USER};
use crate::config::Loaded;

/// Why a `grants` command failed: a CLI code (cli.md, "callgate grants")
/// and what to say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantsError {
    /// `journal_missing`, `unknown_grant`, `store_newer`,
    /// `store_busy` or `io_error`.
    pub code: &'static str,
    /// What is wrong.
    pub message: String,
}

impl GrantsError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// The store did not do this command's work
    /// ([`store_failure`](crate::runs::store_failure)).
    fn store(error: &callgate_journal::StoreError, message: impl Into<String>) -> Self {
        let (code, message) = crate::runs::store_failure(error, message);
        Self::new(code, message)
    }
}

/// A grant as `grants list` shows it.
pub fn view(grant: &GrantRow) -> Value {
    json!({
        "grant_id": grant.grant_id,
        "tool": grant.tool,
        "scope": grant.scope,
        "constraints": grant.constraints,
        "rules": grant.rules,
        "labels": grant.labels,
        "expires_at": grant.expires_at_ms.and_then(crate::runs::rfc3339),
        "approver": grant.approver,
        "channel": grant.channel,
        "run_id": grant.run_id,
        "approval_id": grant.approval_id,
    })
}

/// The journal's store of `loaded`, which must exist: `grants` never
/// creates one.
async fn store(loaded: &Loaded) -> Result<Arc<SqliteStore>, GrantsError> {
    let path = loaded
        .journal
        .path
        .clone()
        .filter(|path| Path::new(path).exists())
        .ok_or_else(|| {
            GrantsError::new(
                "journal_missing",
                "there is no journal, so there are no grants; callgate serve writes it",
            )
        })?;
    SqliteStore::open(&path)
        .await
        .map(Arc::new)
        .map_err(|error| {
            GrantsError::store(
                &error,
                format!("cannot open the journal at {}: {error}", path.display()),
            )
        })
}

/// Now on the host's clock (the test clock in test builds; #266).
fn now_ms() -> u64 {
    crate::clock::now_ms(crate::clock::from_env().as_ref())
}

/// What `grants list` shows (R7 of the re-check of #289).
#[derive(Debug, Clone, PartialEq)]
pub struct Listing {
    /// The grants live now: neither revoked nor expired, and sealed as
    /// `serve` made them when `checked`.
    pub live: Vec<GrantRow>,
    /// The ids of rows otherwise live that fail their seal, so grant
    /// nothing: a writer to the store made or changed them.
    pub invalid: Vec<String>,
    /// Whether the seals were checked: the key ring could be read.
    pub checked: bool,
}

/// Every grant live now in `loaded`'s store: neither revoked nor expired,
/// with its seal checked when the approval key ring can be read. A row
/// that fails its seal covers nothing, so it is listed apart, never as live.
pub async fn list(loaded: &Loaded) -> Result<Listing, GrantsError> {
    let store = store(loaded).await?;
    let now = now_ms();
    let read = store
        .live_grants(now)
        .await
        .map_err(|error| GrantsError::store(&error, error.to_string()))?;
    // Rows copied under another key or that do not parse grant nothing,
    // with or without the ring (N2, N3 of the re-check of #289).
    let mut invalid = read.invalid;
    let Ok(ring) = crate::serve::read_approval_key_ring(loaded).await else {
        return Ok(Listing {
            live: read.live,
            invalid,
            checked: false,
        });
    };
    let (live, failed): (Vec<GrantRow>, Vec<GrantRow>) = read.live.into_iter().partition(|grant| {
        callgate_gate::approvals::check_for(
            &ring,
            GRANT_PURPOSE,
            &grant.mac,
            &grant.sealed_bytes(),
            now,
        )
        .is_ok()
    });
    invalid.extend(failed.into_iter().map(|grant| grant.grant_id));
    Ok(Listing {
        live,
        invalid,
        checked: true,
    })
}

/// Revokes live grant `grant_id` in `loaded`'s store, by the local user,
/// and journals it: the grant as revoked, and whether its row was sealed
/// again under the approval key ring. A row that fails its seal first (R1
/// of the re-check of #289) is revoked in its column alone and never
/// sealed again. Without the key ring it is revoked in its column alone,
/// which already ends it, and a second revoke with the ring seals it (R5).
pub async fn revoke(loaded: &Loaded, grant_id: &str) -> Result<Revoked, GrantsError> {
    let store = store(loaded).await?;
    let ring = match crate::serve::read_approval_key_ring(loaded).await {
        Ok(ring) => Some(ring),
        Err(error) => {
            tracing::warn!(error = %error, "the approval key ring cannot be read; the grant is revoked unsealed");
            None
        }
    };
    let now = now_ms();
    let reseal = |grant: &GrantRow| {
        ring.as_ref().map_or_else(String::new, |ring| {
            callgate_gate::approvals::sign_for(ring, GRANT_PURPOSE, &grant.sealed_bytes())
        })
    };
    let verify = |grant: &GrantRow| {
        ring.as_ref().is_some_and(|ring| {
            callgate_gate::approvals::check_for(
                ring,
                GRANT_PURPOSE,
                &grant.mac,
                &grant.sealed_bytes(),
                now,
            )
            .is_ok()
        })
    };
    let sealing = ring.as_ref().map(|_| Sealing {
        verify: &verify,
        reseal: &reseal,
    });
    let revoked = store
        .revoke_grant(grant_id, LOCAL_USER, now, sealing)
        .await
        .map_err(|error| GrantsError::store(&error, error.to_string()))?
        .ok_or_else(|| {
            GrantsError::new(
                "unknown_grant",
                "no live grant has that id: `callgate grants list` shows them",
            )
        })?;
    // A row revoked before, without the ring, and sealed now: its
    // revocation is journaled already.
    if !revoked.newly {
        return Ok(revoked);
    }
    // The test stage `grant_revoking`: the grant is revoked, and nothing of
    // it is journaled yet (#638).
    crate::approvals::terminal::hold_if_asked("grant_revoking").await;
    let journal = Journal::new(
        store,
        JournalConfig::default().clock(crate::clock::from_env()),
    );
    journal
        .grant_revoked(GrantRevoked {
            grant_id: revoked.grant.grant_id.clone(),
            revoker: LOCAL_USER.to_owned(),
            at_ms: now,
        })
        .await;
    // This command's own journal holds this one record.
    journal.flush().await.map_err(|error| {
        GrantsError::new(
            "io_error",
            format!("the grant is revoked, and its revocation could not be journaled: {error}"),
        )
    })?;
    Ok(revoked)
}
