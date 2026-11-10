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
