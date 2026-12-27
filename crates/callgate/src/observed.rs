//! Observed output types in `serve` (TYP-004; rulings on #230).
//!
//! - **Samples.** Every successful result of a tool without an
//!   `outputSchema` is a sample, whether a script, `call_tool` or a
//!   passthrough call made the call (item 3). The call queues it and goes
//!   on. One writer gathers samples for up to [`WINDOW`], then normalizes
//!   each (TYP-003) and redacts it (CRD-003), as a script gets it, and
//!   merges each tool's samples into its stored type in one store
//!   transaction (`callgate_catalog::Observed`). So a script of many calls
//!   costs a few store writes, not one per call, and leaves the journal's
//!   writes room (H5 in the review of #278). A full queue, or a result over
//!   [`MAX_SAMPLE_BYTES`], is not sampled. So no run ever waits for a type
//!   (criterion 4), and the type says it may be incomplete.
//! - **Reads.** `get_tool` and `search_tools` first wait for the samples
//!   already queued, which ends the writer's window at once, so a stub
//!   after a result shows it. The type is the
//!   store's, keyed by the tool's pin, so it is the same for every process
//!   on the store, and a change of pin starts it again (criterion 8).
//! - **What a run starts with.** A script's own stubs keep the declared
//!   types only. A run never depends on what earlier results looked like.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use callgate_catalog::observed::Salt;
use callgate_catalog::{Normalized, Observed, ObservedType, normalize};
use callgate_journal::ObservedTypes;
use rmcp::model::CallToolResult;
use serde_json::Value;
use tokio::sync::{Notify, OnceCell, mpsc, watch};

use crate::redaction::LoadedSecrets;
use callgate_journal::SecretValues as _;

/// The largest result sampled, as the journal sizes it: a larger one is
/// returned as it is and leaves the type unchanged.
pub(crate) const MAX_SAMPLE_BYTES: usize = 1024 * 1024;

/// Samples waiting for the writer; past it, a sample is dropped.
const QUEUE: usize = 32;

/// How long the writer gathers samples before it merges them, unless a
/// read asks for them first (H5 in the review of #278).
const WINDOW: Duration = Duration::from_millis(150);

/// Most samples one window gathers before it is merged early.
const BATCH: usize = 512;

/// Most bytes of results one window gathers before it is merged early, so
/// a window holds at most this much beside the queue.
const BATCH_BYTES: usize = 8 * 1024 * 1024;

/// One result to learn from.
struct Sample {
    tool: String,
    pin: String,
    result: CallToolResult,
    /// Its size, as the journal measures it.
    bytes: usize,
}

/// Observed types: their samples, and the store that keeps them.
pub(crate) struct Observations {
    store: Arc<dyn ObservedTypes>,
    queue: mpsc::Sender<Sample>,
    /// Samples queued so far; a dropped one is not counted.
    queued: AtomicU64,
    /// Samples the writer has finished (merged or failed); never a dropped
    /// one, which was never queued (H6 in the review of #278).
    done: watch::Sender<u64>,
    /// A read waits: the writer ends its window and merges at once.
    flush: Arc<Notify>,
    /// The writer's end (#385, row 9): a member of `serve`'s set, and what
    /// `settle` stops waiting on once it is gone.
    writer: crate::lifetime::Ended,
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
        let flush = Arc::new(Notify::new());
        let (writing, merged, asked) = (store.clone(), done.clone(), flush.clone());
        let writer = tokio::spawn(async move {
            let (store, done, flush) = (writing, merged, asked);
            // The store's salt, read once (or made, by the first process).
            let salt = OnceCell::new();
            let mut batch = Vec::with_capacity(QUEUE);
            // A window opens with its first sample and gathers more until
            // `WINDOW` ends, a read asks, or the batch is full; then each
            // tool's samples are merged in one transaction.
            while samples.recv_many(&mut batch, QUEUE).await > 0 {
                let deadline = tokio::time::Instant::now() + WINDOW;
                let mut bytes: usize = batch.iter().map(|sample| sample.bytes).sum();
                let mut open = true;
                while open && batch.len() < BATCH && bytes < BATCH_BYTES {
                    let before = batch.len();
                    tokio::select! {
                        biased;
                        () = flush.notified() => {
                            // Every sample queued before the read is here
                            // or in the channel: take those too.
                            while let Ok(sample) = samples.try_recv() {
                                batch.push(sample);
                            }
                            break;
                        }
                        got = samples.recv_many(&mut batch, QUEUE) => {
                            open = got > 0;
                            bytes = batch[before..]
                                .iter()
                                .fold(bytes, |sum, sample| sum.saturating_add(sample.bytes));
                        }
                        () = tokio::time::sleep_until(deadline) => break,
                    }
                }
                let taken = u64::try_from(batch.len()).unwrap_or(u64::MAX);
                merge(store.as_ref(), &salt, &secrets, std::mem::take(&mut batch)).await;
                done.send_modify(|count| *count += taken);
                if !open {
                    break;
                }
            }
        });
        let (_, writer) = crate::lifetime::Ended::watch(writer);
        Arc::new(Self {
            store: store.clone(),
            queue,
            queued: AtomicU64::new(0),
            done: done.clone(),
            flush: flush.clone(),
            writer,
        })
    }

    /// The writer's end: `true` when it panicked (#385).
    pub(crate) fn writer_ended(&self) -> crate::lifetime::Ended {
        self.writer.clone()
    }

    /// Queues `result`, a successful result of `tool` (`server.tool`) pinned
    /// at `pin`, `bytes` long, as a sample. It never waits.
    pub(crate) fn sample(&self, tool: &str, pin: &str, result: &CallToolResult, bytes: usize) {
        let sample = Sample {
            tool: tool.to_owned(),
            pin: pin.to_owned(),
            result: result.clone(),
            bytes,
        };
        if self.queue.try_send(sample).is_ok() {
            self.queued.fetch_add(1, Ordering::SeqCst);
        } else {
            tracing::debug!(
                tool,
                "the observed types' queue is full; a sample is dropped"
            );
        }
    }

    /// Waits until every sample queued before this call is merged, asking
    /// the writer to merge at once.
    pub(crate) async fn settle(&self) {
        let target = self.queued.load(Ordering::SeqCst);
        let mut done = self.done.subscribe();
        if *done.borrow() >= target {
            return;
        }
        self.flush.notify_one();
        // The writer stops only with the last handle, and this is one,
        // unless it panicked: then what it held is never merged, and
        // nothing waits for it (#385, row 9).
        tokio::select! {
            _ = done.wait_for(|count| *count >= target) => {}
            _ = self.writer.clone().wait() => {}
        }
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
        if let Normalized::Value(value) = normalize(&sample.result) {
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
            observations.sample("svc.t", "pin", &result(json!({"n": n, "s": "x"})), 20);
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
            4,
        );
        observations.settle().await;
        assert!(observations.observed("svc.t", "pin").await.is_none());
    }

    /// A store whose merges panic, so the writer does.
    struct Panicking(MemoryStore);

    #[async_trait::async_trait]
    impl ObservedTypes for Panicking {
        async fn observed_salt(
            &self,
            fresh: callgate_journal::ObservedSalt,
        ) -> Result<callgate_journal::ObservedSalt, callgate_journal::StoreError> {
            self.0.observed_salt(fresh).await
        }

        async fn update_observed(
            &self,
            _tool: &str,
            _pin: &str,
            _update: callgate_journal::ObservedUpdate<'_>,
        ) -> Result<(), callgate_journal::StoreError> {
            panic!("the observed types' store panics in a merge");
        }

        async fn observed(
            &self,
            tool: &str,
            pin: &str,
        ) -> Result<Option<String>, callgate_journal::StoreError> {
            self.0.observed(tool, pin).await
        }
    }

    /// #385, row 9: once the writer has panicked, nothing waits for it. A
    /// sample it held is never merged, and `observed` (which settles first)
    /// returns at once instead of waiting for good.
    #[tokio::test]
    async fn typ_004_a_writer_that_panicked_is_not_waited_for() {
        let observations = Observations::start(
            Arc::new(Panicking(MemoryStore::new())),
            LoadedSecrets::shared(),
        );
        observations.sample("svc.t", "pin", &result(json!({"n": 1})), 8);
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            observations.observed("svc.t", "pin"),
        )
        .await;
        assert!(read.is_ok(), "`observed` waited on a writer that is gone");
    }

    /// A store whose merges wait for a permit.
    struct Gated {
        inner: MemoryStore,
        gate: Arc<tokio::sync::Semaphore>,
    }

    #[async_trait::async_trait]
    impl ObservedTypes for Gated {
        async fn observed_salt(
            &self,
            fresh: callgate_journal::ObservedSalt,
        ) -> Result<callgate_journal::ObservedSalt, callgate_journal::StoreError> {
            self.inner.observed_salt(fresh).await
        }

        async fn update_observed(
            &self,
            tool: &str,
            pin: &str,
            update: callgate_journal::ObservedUpdate<'_>,
        ) -> Result<(), callgate_journal::StoreError> {
            let _permit = self.gate.acquire().await.expect("permit");
            self.inner.update_observed(tool, pin, update).await
        }

        async fn observed(
            &self,
            tool: &str,
            pin: &str,
        ) -> Result<Option<String>, callgate_journal::StoreError> {
            self.inner.observed(tool, pin).await
        }
    }

    /// H6 of the architect's review of #278: `settle` waits for every
    /// sample queued before it, however many are dropped meanwhile. The
    /// writer holds one sample in a store that blocks; 32 more fill the
    /// queue; `settle` starts; a burst of 33 is dropped. `settle` must not
    /// return until the samples queued before it are merged.
    #[tokio::test]
    async fn typ_004_settle_waits_for_every_sample_queued_before_it() {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let store = Arc::new(Gated {
            inner: MemoryStore::new(),
            gate: gate.clone(),
        });
        let observations = Observations::start(store, LoadedSecrets::shared());
        observations.sample("svc.t", "pin", &result(json!({"n": 0})), 8);
        // Past the writer's window: it now waits in the store.
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        for n in 1..=32 {
            observations.sample("svc.t", "pin", &result(json!({"n": n})), 8);
        }
        let settled = {
            let observations = observations.clone();
            tokio::spawn(async move { observations.settle().await })
        };
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!settled.is_finished(), "33 samples are waiting");
        // A burst after `settle` began: the queue is full, so every one is
        // dropped.
        for n in 0..33 {
            observations.sample("svc.t", "pin", &result(json!({"n": n})), 8);
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let early = settled.is_finished();
        gate.add_permits(1000);
        tokio::time::timeout(std::time::Duration::from_secs(10), settled)
            .await
            .expect("settle ends once the samples are merged")
            .expect("joined");
        assert!(
            !early,
            "settle returned while the samples queued before it were unmerged"
        );
    }
}
