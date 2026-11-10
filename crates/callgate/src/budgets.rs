//! The host's side of budgets (GAT-007): counters in the journal's store,
//! read at the host's clock, as the gate's [`BudgetLedger`].

use std::sync::Arc;

use async_trait::async_trait;
use callgate_gate::{BudgetLedger, BudgetUse, Charge, LedgerError};
use callgate_journal::{CounterCharge, Counters};

use crate::clock::{Clock, rfc3339_ms, unix_ms};

/// Budget counters in a store, at a clock.
pub(crate) struct StoreLedger {
    counters: Arc<dyn Counters>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for StoreLedger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreLedger")
            .field("clock", &self.clock)
            .finish_non_exhaustive()
    }
}

impl StoreLedger {
    pub(crate) fn new(counters: Arc<dyn Counters>, clock: Arc<dyn Clock>) -> StoreLedger {
        StoreLedger { counters, clock }
    }
}

#[async_trait]
impl BudgetLedger for StoreLedger {
    async fn charge(&self, charges: &[Charge], take: bool) -> Result<Vec<BudgetUse>, LedgerError> {
        self.counted(charges, take).await.inspect_err(|error| {
            // Every call these budgets apply to is refused until the counters
            // can be read again: say which budgets, and why. Never a call's
            // arguments (#260).
            let ids: Vec<&str> = charges.iter().map(|charge| charge.id.as_str()).collect();
            tracing::warn!(
                budgets = %ids.join(", "),
                %error,
                "the budget counters could not be read; calls these budgets apply to are refused"
            );
        })
    }
}

impl StoreLedger {
    async fn counted(&self, charges: &[Charge], take: bool) -> Result<Vec<BudgetUse>, LedgerError> {
        let now = unix_ms(self.clock.now().map_err(LedgerError::new)?);
        let requests: Vec<CounterCharge> = charges
            .iter()
            .map(|charge| CounterCharge {
                counter: charge.counter.clone(),
                limit: charge.limit,
                window_ms: charge
                    .window_seconds
                    .map(|seconds| i64::try_from(seconds.saturating_mul(1000)).unwrap_or(i64::MAX)),
            })
            .collect();
        let states = self
            .counters
            .charge(&requests, take, now)
            .await
            .map_err(|error| LedgerError::new(error.to_string()))?;
        Ok(charges
            .iter()
            .zip(states)
            .map(|(charge, state)| BudgetUse {
                id: charge.id.clone(),
                limit: charge.limit,
                count: state.count,
                resets_at_ms: state.window_end_ms,
                resets_at: state.window_end_ms.map(rfc3339_ms),
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::Mutex;
    use std::time::SystemTime;

    use callgate_journal::{CounterState, StoreError};

    use super::*;

    #[derive(Debug)]
    struct Fixed;

    impl Clock for Fixed {
        fn now(&self) -> Result<SystemTime, String> {
            Ok(SystemTime::UNIX_EPOCH)
        }
    }

    struct Broken;

    #[async_trait]
    impl Counters for Broken {
        async fn charge(
            &self,
            _: &[CounterCharge],
            _: bool,
            _: i64,
        ) -> Result<Vec<CounterState>, StoreError> {
            Err(StoreError::new("database is locked"))
        }
    }

    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);

    impl Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("lines").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// GAT-007 (#260, the tester's Low finding): counters that cannot be read
    /// are logged at `warn`, with the budgets' ids and the store's error and
    /// never a call's arguments, so an operator can tell why calls are refused.
    #[test]
    fn gat_007_a_ledger_failure_is_logged_with_the_budget_ids() {
        let lines = Lines::default();
        let writer = lines.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let ledger = StoreLedger::new(Arc::new(Broken), Arc::new(Fixed));
        let charges = [Charge {
            id: "per-run".to_owned(),
            counter: "per-run/run/run_1".to_owned(),
            limit: 3,
            window_seconds: None,
        }];
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime");

        let result = tracing::subscriber::with_default(subscriber, || {
            runtime.block_on(ledger.charge(&charges, true))
        });

        assert!(result.is_err(), "a broken store gave counts");
        let text = String::from_utf8(lines.0.lock().expect("lines").clone()).expect("UTF-8");
        assert!(text.contains("WARN"), "no warning: {text:?}");
        assert!(
            text.contains("per-run"),
            "the warning names no budget: {text:?}"
        );
        assert!(
            text.contains("database is locked"),
            "the warning hides the store's error: {text:?}"
        );
    }
}
