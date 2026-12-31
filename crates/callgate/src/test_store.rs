//! `CALLGATE_TEST_STORE=fail:<operation>` (builds with the `test-hooks`
//! feature only; ruling 2 on #206): the store method named by its Rust name
//! fails, on its first call and every later one, so a test can show what a
//! failing store does. Several are separated by commas
//! (`fail:conversation_taint,fail:add_conversation_taint`).
//!
//! The conversation store's methods can fail this way (GAT-005):
//! `touch_conversation`, `conversation` and `add_conversation_taint`,
//! and its denial count's (APP-008): `conversation_denials`,
//! `add_conversation_denial` and `reset_conversation_denials`.
//! `conversation_taint`, the name #206 proposed for the read, names
//! `conversation` too: since #373 one read gives a conversation's taint
//! with its stored activity. `conversation_denials` fails `conversation`
//! as well as itself: since the single read on #291 that read gives the
//! denials too, so a store that cannot return the count cannot return it.
//!
//! The journal fails its own `approval_record` and `approval_record_once`
//! (`callgate-journal`), and the approval engine its `expire_approval`
//! ([`fails`]; item 4 of the delta read of #444 at `4d07f52c`).

use std::sync::Arc;

use async_trait::async_trait;
use callgate_journal::{ConversationRead, Conversations, StoreError};

/// The variable that names the operations to fail.
const VARIABLE: &str = "CALLGATE_TEST_STORE";

/// The operations the journal's own hook fails (`callgate-journal`), which
/// this one leaves to it: `approval_record` (F1 of the review of #444).
const JOURNAL_OPERATIONS: &[&str] = &["approval_record", "approval_record_once"];

/// The operations the approval engine fails itself ([`fails`]), which this
/// hook leaves to it: `expire_approval` (item 4 of the delta read of #444
/// at `4d07f52c`).
const ENGINE_OPERATIONS: &[&str] = &["expire_approval"];

/// Whether `CALLGATE_TEST_STORE` names `fail:<operation>`: for an
/// operation that is not the conversation store's ([`ENGINE_OPERATIONS`]).
pub(crate) fn fails(operation: &str) -> bool {
    std::env::var(VARIABLE).is_ok_and(|value| {
        value
            .split(',')
            .any(|item| item.strip_prefix("fail:") == Some(operation))
    })
}

/// The operations this hook can fail.
const OPERATIONS: &[&str] = &[
    "touch_conversation",
    "conversation",
    "conversation_taint",
    "add_conversation_taint",
    "conversation_denials",
    "add_conversation_denial",
    "reset_conversation_denials",
];

/// `store`, with the operations `CALLGATE_TEST_STORE` names failing. An
/// operation this hook cannot fail is warned of, so a typo in a test is
/// seen.
pub(crate) fn from_env(store: Arc<dyn Conversations>) -> Arc<dyn Conversations> {
    let Some(value) = std::env::var_os(VARIABLE) else {
        return store;
    };
    let value = value.to_string_lossy();
    let mut failing = Vec::new();
    for item in value.split(',').filter(|item| !item.is_empty()) {
        match item.strip_prefix("fail:") {
            Some(operation) if OPERATIONS.contains(&operation) => {
                failing.push(operation.to_owned())
            }
            Some(operation)
                if JOURNAL_OPERATIONS.contains(&operation)
                    || ENGINE_OPERATIONS.contains(&operation) => {}
            _ => tracing::warn!(
                item = %item,
                "{VARIABLE}: not `fail:<operation>` with an operation this hook can fail",
            ),
        }
    }
    if failing.is_empty() {
        return store;
    }
    Arc::new(Failing {
        inner: store,
        failing,
    })
}

/// A conversation store whose named operations fail.
struct Failing {
    inner: Arc<dyn Conversations>,
    failing: Vec<String>,
}

impl Failing {
    /// An error when `operation` is one to fail.
    fn check(&self, operation: &str) -> Result<(), StoreError> {
        if self.failing.iter().any(|failing| failing == operation) {
            return Err(StoreError::new(format!(
                "{operation} failed: {VARIABLE} says so"
            )));
        }
        Ok(())
    }
}

#[async_trait]
impl Conversations for Failing {
    async fn touch_conversation(
        &self,
        key: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<bool, StoreError> {
        self.check("touch_conversation")?;
        self.inner.touch_conversation(key, now_ms, ttl_ms).await
    }

    async fn conversation(
        &self,
        key: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<Option<ConversationRead>, StoreError> {
        self.check("conversation")?;
        self.check("conversation_taint")?;
        // The one read gives the denials as well (the single read on #291).
        self.check("conversation_denials")?;
        self.inner.conversation(key, now_ms, ttl_ms).await
    }

    async fn add_conversation_taint(
        &self,
        key: &str,
        labels: &[String],
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<(), StoreError> {
        self.check("add_conversation_taint")?;
        self.inner
            .add_conversation_taint(key, labels, now_ms, ttl_ms)
            .await
    }

    async fn conversation_denials(
        &self,
        key: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<callgate_journal::ConversationDenials, callgate_journal::StoreError> {
        self.check("conversation_denials")?;
        self.inner.conversation_denials(key, now_ms, ttl_ms).await
    }

    async fn add_conversation_denial(
        &self,
        key: &str,
        tool: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<(), callgate_journal::StoreError> {
        self.check("add_conversation_denial")?;
        self.inner
            .add_conversation_denial(key, tool, now_ms, ttl_ms)
            .await
    }

    async fn reset_conversation_denials(
        &self,
        key: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<(), callgate_journal::StoreError> {
        self.check("reset_conversation_denials")?;
        self.inner
            .reset_conversation_denials(key, now_ms, ttl_ms)
            .await
    }

    /// Fails as the count it would make fails: a denial's as
    /// `add_conversation_denial`, a reset's as
    /// `reset_conversation_denials`.
    async fn count_plan_answer(
        &self,
        approval_id: &str,
        key: Option<&str>,
        count: &callgate_journal::PlanCount,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<bool, StoreError> {
        self.check(match count {
            callgate_journal::PlanCount::Denial(_) => "add_conversation_denial",
            callgate_journal::PlanCount::Reset => "reset_conversation_denials",
        })?;
        self.inner
            .count_plan_answer(approval_id, key, count, now_ms, ttl_ms)
            .await
    }
}
