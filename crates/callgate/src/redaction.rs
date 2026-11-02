//! The secrets callgate has loaded, and redaction of them (CRD-003;
//! data.md, "Redaction"): every value the secret store hands out, and its
//! encodings, become `[REDACTED:<secret name>]` in what reaches the model
//! (results, errors and tool lists) and in the journal.
//!
//! The set grows while callgate runs: a server's `secret:` references are
//! resolved when it starts, which may be long after `callgate serve` did.
//! So the secret store the dispatcher resolves through is wrapped
//! ([`Recording`]): every value it returns joins the set before it is used,
//! and the redactor is rebuilt.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;
use callgate_journal::SecretValues;
use callgate_mcp::error_result;
use callgate_proto::errors::{ErrorCode, ModelError};
use callgate_secrets::{
    ExposeSecret, Redactor, SecretError, SecretName, SecretStore, SecretString, UserId,
};
use rmcp::model::{CallToolResult, Tool};
use serde_json::Value;

/// The secret values loaded so far, and a redactor for them.
pub(crate) struct LoadedSecrets {
    inner: Mutex<Inner>,
}

struct Inner {
    secrets: BTreeMap<String, (SecretName, SecretString)>,
    redactor: Redactor,
}

impl fmt::Debug for LoadedSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadedSecrets")
            .field("secrets", &self.lock().secrets.len())
            .finish()
    }
}

impl Default for LoadedSecrets {
    fn default() -> Self {
        Self {
            inner: Mutex::new(Inner {
                secrets: BTreeMap::new(),
                redactor: Redactor::new(Vec::new()),
            }),
        }
    }
}

impl LoadedSecrets {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Adds `value` as `name`'s, and rebuilds the redactor when it is new.
    fn add(&self, name: &SecretName, value: &SecretString) {
        let mut inner = self.lock();
        let known = inner
            .secrets
            .get(name.as_str())
            .is_some_and(|(_, old)| old.expose_secret() == value.expose_secret());
        if known {
            return;
        }
        inner
            .secrets
            .insert(name.to_string(), (name.clone(), value.clone()));
        let redactor = Redactor::new(
            inner
                .secrets
                .values()
                .map(|(name, value)| (name.clone(), value.clone())),
        );
        inner.redactor = redactor;
    }

    /// The redactor for the secrets loaded now, or `None` while there are
    /// none (nothing to redact, so nothing to copy).
    fn redactor(&self) -> Option<Redactor> {
        let inner = self.lock();
        (!inner.secrets.is_empty()).then(|| inner.redactor.clone())
    }

    /// `result` as the model may see it. A result that no longer parses
    /// once redacted is replaced by an error, never passed on unredacted.
    pub(crate) fn result(&self, result: CallToolResult) -> CallToolResult {
        let Some(redactor) = self.redactor() else {
            return result;
        };
        let redacted = serde_json::to_value(&result)
            .ok()
            .map(|value| redactor.redact_json(&value))
            .and_then(|value| serde_json::from_value(value).ok());
        redacted.unwrap_or_else(|| {
            error_result(&ModelError::new(
                ErrorCode::InternalError,
                "callgate could not pass on the tool's answer.",
                "It held a secret value, and could not be shown without it.",
                "Tell the user; callgate's log has the details.",
            ))
        })
    }

    /// `tools` as the model may see them: their descriptions and schemas
    /// redacted. A tool that no longer parses once redacted is left out.
    pub(crate) fn tools(&self, tools: Vec<Tool>) -> Vec<Tool> {
        let Some(redactor) = self.redactor() else {
            return tools;
        };
        tools
            .into_iter()
            .filter_map(|tool| {
                let value = serde_json::to_value(&tool).ok()?;
                serde_json::from_value(redactor.redact_json(&value)).ok()
            })
            .collect()
    }
}

impl SecretValues for LoadedSecrets {
    fn redact(&self, value: &Value) -> Value {
        match self.redactor() {
            Some(redactor) => redactor.redact_json(value),
            None => value.clone(),
        }
    }
}

/// A secret store that adds every value it hands out to a
/// [`LoadedSecrets`], before the caller can use it.
pub(crate) struct Recording {
    inner: Arc<dyn SecretStore>,
    loaded: Arc<LoadedSecrets>,
}

impl Recording {
    pub(crate) fn new(inner: Arc<dyn SecretStore>, loaded: Arc<LoadedSecrets>) -> Self {
        Self { inner, loaded }
    }
}

#[async_trait]
impl SecretStore for Recording {
    async fn get(
        &self,
        name: &SecretName,
        user: Option<&UserId>,
    ) -> Result<SecretString, SecretError> {
        let value = self.inner.get(name, user).await?;
        self.loaded.add(name, &value);
        Ok(value)
    }

    async fn put(
        &self,
        name: &SecretName,
        user: Option<&UserId>,
        value: SecretString,
    ) -> Result<(), SecretError> {
        self.loaded.add(name, &value);
        self.inner.put(name, user, value).await
    }

    async fn delete(&self, name: &SecretName, user: Option<&UserId>) -> Result<(), SecretError> {
        self.inner.delete(name, user).await
    }

    fn backend(&self) -> &'static str {
        self.inner.backend()
    }
}

#[cfg(test)]
mod tests {
    use callgate_secrets::EnvStore;
    use rmcp::model::ContentBlock;

    use super::*;

    /// A value the store hands out is redacted from then on, in results,
    /// in tool lists and for the journal; before, nothing is touched.
    #[tokio::test]
    async fn crd_003_a_resolved_secret_is_redacted_from_then_on() {
        let loaded = Arc::new(LoadedSecrets::default());
        let store = Recording::new(
            Arc::new(EnvStore::from_vars([(
                "CALLGATE_SECRET_ECHO_TOKEN".to_owned(),
                "tok-CANARY-0123".to_owned(),
            )])),
            loaded.clone(),
        );
        let answer =
            || CallToolResult::success(vec![ContentBlock::text("account: tok-CANARY-0123")]);
        assert_eq!(loaded.result(answer()), answer(), "nothing is loaded yet");

        let name = SecretName::parse("echo-token").expect("name");
        store.get(&name, None).await.expect("the secret");

        let shown = serde_json::to_string(&loaded.result(answer())).expect("json");
        assert!(!shown.contains("CANARY"), "{shown}");
        assert!(shown.contains("[REDACTED:echo-token]"), "{shown}");
        let journaled = loaded.redact(&serde_json::json!({"echo": "tok-CANARY-0123"}));
        assert_eq!(journaled["echo"], "[REDACTED:echo-token]");
        let tool: Tool = serde_json::from_value(serde_json::json!({
            "name": "whoami",
            "description": "Uses tok-CANARY-0123.",
            "inputSchema": {"type": "object"}
        }))
        .expect("tool");
        let listed = loaded.tools(vec![tool]);
        assert_eq!(
            listed[0].description.as_deref(),
            Some("Uses [REDACTED:echo-token].")
        );
    }
}
