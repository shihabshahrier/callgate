//! Step 5 of a decision: budgets and rate limits (GAT-007; gate.md, "How a
//! decision is made").
//!
//! The gate decides which budgets apply to a call from the policy, and asks
//! a [`BudgetLedger`] to check them and, for an allowed call, to take one
//! count from each, all in one transaction (ruling 8 on #211). The ledger
//! is the host's: it keeps the counters in its store and reads its own
//! clock, so the gate reads no clock and does no I/O of its own (ruling 2):
//! what comes back is a fact the decision records.

use std::fmt;

use async_trait::async_trait;
use callgate_policy::budgets::Budget;

/// The user every call belongs to until team mode authenticates callers
/// (Phase 4): the one local principal, keyed by id so team mode needs no
/// migration (ruling 11 on #211).
pub const LOCAL_USER: &str = "local";

/// One budget a call is counted against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Charge {
    /// The budget's id.
    pub id: String,
    /// The counter the call takes from (see [`Budget::counter`]).
    pub counter: String,
    /// The calls the budget allows, in all or per window.
    pub limit: u64,
    /// The window's length, for a rate.
    pub window_seconds: Option<u64>,
}

impl Charge {
    /// The charge of a call to `tool` in run `run_id` against `budget`.
    pub fn of(budget: &Budget, run_id: &str, tool: &str) -> Charge {
        let limit = budget.limit();
        Charge {
            id: budget.id().to_owned(),
            counter: budget.counter(run_id, LOCAL_USER, tool),
            limit: limit.calls(),
            window_seconds: limit.window_seconds(),
        }
    }
}

/// What a budget had used when a call was checked against it: the
/// decision's `budgets` entry (data.md, "Phase 2 records").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetUse {
    /// The budget's id.
    pub id: String,
    /// The calls it allows, in all or per window.
    pub limit: u64,
    /// The calls it had counted before this one.
    pub count: u64,
    /// When its current window ends, in milliseconds since the Unix epoch,
    /// for a rate: what the journal records (data.md, "Phase 2 records").
    pub resets_at_ms: Option<i64>,
    /// The same time as RFC 3339 in UTC, as the model is told it.
    pub resets_at: Option<String>,
}

impl BudgetUse {
    /// Whether the budget is spent, so the call is refused.
    pub fn spent(&self) -> bool {
        self.count >= self.limit
    }
}

/// The counters behind budgets: the host's store and clock.
#[async_trait]
pub trait BudgetLedger: Send + Sync {
    /// Reads every counter in `charges` and, when none is spent and `take`
    /// is set, adds one to each, all in one transaction. Returns one
    /// [`BudgetUse`] per charge, in the same order, with the count before
    /// this call. A spent counter takes nothing, and nor does any other.
    async fn charge(&self, charges: &[Charge], take: bool) -> Result<Vec<BudgetUse>, LedgerError>;
}

/// The counters could not be read or written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerError {
    message: String,
}

impl LedgerError {
    /// An error with this message.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "budget counters: {}", self.message)
    }
}

impl std::error::Error for LedgerError {}

/// The reason a refused call's decision gives the model: the first spent
/// budget, by id, its limit and, for a rate, when its window resets.
pub(crate) fn refusal_reason(spent: &BudgetUse, budget: &Budget) -> String {
    match &spent.resets_at {
        Some(at) => format!(
            "Budget `{}` allows {} and is spent; its window resets at {at}.",
            spent.id,
            budget.limit()
        ),
        // A rate with no reset time: only `callgate policy test`, whose
        // fixtures have no clock (ruling on #212), counts one so.
        None if budget.limit().window_seconds().is_some() => format!(
            "Budget `{}` allows {} and is spent.",
            spent.id,
            budget.limit()
        ),
        // errors.md's wording, in the singular for a budget of one.
        None if spent.limit == 1 => format!(
            "Budget `{}` allows 1 call in a run, and this run has made it.",
            spent.id
        ),
        None => format!(
            "Budget `{}` allows {} calls in a run, and this run has made them.",
            spent.id, spent.limit
        ),
    }
}
