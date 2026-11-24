//! Observed output types in `serve` (TYP-004; rulings on #230).
//!
//! - **Samples.** Every successful result of a tool without an
//!   `outputSchema` is a sample, whether a script, `call_tool` or a
//!   passthrough call made the call (item 3). The call queues it and goes
//!   on. One writer normalizes it (TYP-003) and redacts it (CRD-003), as a
//!   script gets it, then merges it into the tool's stored type in one
//!   store transaction (`callgate_catalog::Observed`). A full queue, or a
//!   result over [`MAX_SAMPLE_BYTES`], is not sampled. So no run ever waits
//!   for a type (criterion 4), and the type says it may be incomplete.
//! - **Reads.** `get_tool` and `search_tools` first wait for the samples
//!   already queued, so a stub after a result shows it. The type is the
//!   store's, keyed by the tool's pin, so it is the same for every process
//!   on the store, and a change of pin starts it again (criterion 8).
//! - **What a run starts with.** A script's own stubs keep the declared
//!   types only. A run never depends on what earlier results looked like.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use callgate_catalog::observed::Salt;
use callgate_catalog::{Normalized, Observed, ObservedType, normalize};
use callgate_journal::ObservedTypes;
use rmcp::model::CallToolResult;
use serde_json::Value;
use tokio::sync::{OnceCell, mpsc, watch};

use crate::redaction::LoadedSecrets;
use callgate_journal::SecretValues as _;

/// The largest result sampled, as the journal sizes it: a larger one is
/// returned as it is and leaves the type unchanged.
pub(crate) const MAX_SAMPLE_BYTES: usize = 1024 * 1024;

/// Samples waiting for the writer; past it, a sample is dropped.
const QUEUE: usize = 32;

/// One result to learn from.
struct Sample {
    tool: String,
    pin: String,
    result: CallToolResult,
}

/// Observed types: their samples, and the store that keeps them.
pub(crate) struct Observations {
    store: Arc<dyn ObservedTypes>,
    queue: mpsc::Sender<Sample>,
    /// Samples queued or dropped so far.
    queued: AtomicU64,
    /// Samples the writer has finished (merged, failed or dropped).
    done: watch::Sender<u64>,
}

impl std::fmt::Debug for Observations {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Observations")
            .field("queued", &self.queued.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Observations {
    /// Observations kept in `store`, samples redacted with `secrets`; its
    /// writer runs on the current runtime until the last handle is dropped.
    pub(crate) fn start(store: Arc<dyn ObservedTypes>, secrets: Arc<LoadedSecrets>) -> Arc<Self> {
        let (queue, mut samples) = mpsc::channel::<Sample>(QUEUE);
        let (done, _) = watch::channel(0u64);
        let observations = Arc::new(Self {
            store: store.clone(),
            queue,
            queued: AtomicU64::new(0),
            done: done.clone(),
        });
        tokio::spawn(async move {
            // The store's salt, read once (or made, by the first process).
            let salt = OnceCell::new();
            let mut batch = Vec::with_capacity(QUEUE);
            // Every sample waiting is taken at once, and each tool's merged
            // in one transaction: a burst of calls costs a few store writes,
            // not one each.
            while samples.recv_many(&mut batch, QUEUE).await > 0 {
                let taken = u64::try_from(batch.len()).unwrap_or(u64::MAX);
                merge(store.as_ref(), &salt, &secrets, std::mem::take(&mut batch)).await;
                done.send_modify(|count| *count += taken);
            }
        });
        observations
    }

    /// Queues `result`, a successful result of `tool` (`server.tool`) pinned
    /// at `pin`, as a sample. It never waits.
    pub(crate) fn sample(&self, tool: &str, pin: &str, result: &CallToolResult) {
        self.queued.fetch_add(1, Ordering::SeqCst);
        let sample = Sample {
            tool: tool.to_owned(),
            pin: pin.to_owned(),
            result: result.clone(),
        };
        if self.queue.try_send(sample).is_err() {
            tracing::debug!(
                tool,
                "the observed types' queue is full; a sample is dropped"
            );
            self.done.send_modify(|count| *count += 1);
        }
    }

    /// Waits until every sample queued before this call is merged.
    pub(crate) async fn settle(&self) {
        let target = self.queued.load(Ordering::SeqCst);
        let mut done = self.done.subscribe();
        // The writer stops only with the last handle, and this is one.
        let _ = done.wait_for(|count| *count >= target).await;
    }

    /// `tool`'s observed type under `pin`, once the samples queued before
    /// are merged; `None` before its first sample, or when the store cannot
    /// be read (logged).
    pub(crate) async fn observed(&self, tool: &str, pin: &str) -> Option<ObservedType> {
        self.settle().await;
        let text = match self.store.observed(tool, pin).await {
            Ok(text) => text?,
            Err(error) => {
                tracing::warn!(tool, error = %error, "the observed type cannot be read");
                return None;
            }
        };
        let observed = Observed::parse(&text)?;
        Some(ObservedType {
            schema: observed.schema()?,
            results: observed.results(),
            past_bound: observed.past_bound(),
        })
    }
}

/// Merges `samples` into their tools' stored types, in order, one
/// transaction per tool: each normalized and redacted as a script gets it.
/// A tool error is no sample (criterion 6).
async fn merge(
    store: &dyn ObservedTypes,
    salt: &OnceCell<Option<Salt>>,
    secrets: &LoadedSecrets,
    samples: Vec<Sample>,
) {
    let mut by_tool: BTreeMap<(String, String), Vec<Value>> = BTreeMap::new();
    for sample in samples {
        if let Normalized::Value(value) = normalize(&sample.result, None) {
            by_tool
                .entry((sample.tool, sample.pin))
                .or_default()
                .push(secrets.redact(&value));
        }
    }
    if by_tool.is_empty() {
        return;
    }
    let salt = salt
        .get_or_init(|| async {
            let mut fresh = [0u8; 32];
            if let Err(error) = getrandom::fill(&mut fresh) {
                tracing::warn!(error = %error, "no randomness for the observed types' salt");
                return None;
            }
            match store.observed_salt(fresh).await {
                Ok(salt) => Some(salt),
                Err(error) => {
                    tracing::warn!(error = %error, "the observed types' salt cannot be read");
                    None
                }
            }
        })
        .await;
    let Some(salt) = salt else {
        return;
    };
    for ((tool, pin), values) in by_tool {
        let update = |stored: Option<&str>| {
            let mut observed = stored.and_then(Observed::parse).unwrap_or_default();
            for value in &values {
                observed.sample(value, salt);
            }
            observed.text()
        };
        if let Err(error) = store.update_observed(&tool, &pin, &update).await {
            tracing::warn!(tool = %tool, error = %error, "an observed type cannot be stored");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use callgate_journal::MemoryStore;
    use rmcp::model::ContentBlock;
    use serde_json::json;

    fn result(value: serde_json::Value) -> CallToolResult {
        CallToolResult::success(vec![ContentBlock::text(value.to_string())])
    }

    #[tokio::test]
    async fn typ_004_a_stub_after_a_result_sees_it() {
        let store = Arc::new(MemoryStore::new());
        let observations = Observations::start(store, LoadedSecrets::shared());
        for n in 0..3 {
            observations.sample("svc.t", "pin", &result(json!({"n": n, "s": "x"})));
        }
        let observed = observations.observed("svc.t", "pin").await.expect("a type");
        assert_eq!(observed.results, 3);
        assert_eq!(observed.schema["required"], json!(["n", "s"]));
        assert!(observations.observed("svc.t", "other").await.is_none());
    }

    #[tokio::test]
    async fn typ_004_a_tool_error_is_no_sample() {
        let store = Arc::new(MemoryStore::new());
        let observations = Observations::start(store, LoadedSecrets::shared());
        observations.sample(
            "svc.t",
            "pin",
            &CallToolResult::error(vec![ContentBlock::text("nope")]),
        );
        observations.settle().await;
        assert!(observations.observed("svc.t", "pin").await.is_none());
    }
}
