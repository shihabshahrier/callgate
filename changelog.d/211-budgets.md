### Added

- Budgets and rate limits (GAT-007): `[[budget]]` entries with an `id`, a `scope` (`run`,
  `user` or `tool`), `tools` patterns, and `max_calls` (a run's budget) or `per` (a rate such
  as `"100/h"`, in a fixed window from the first counted call). A call the rules allow, or
  would ask about, is refused with the new error code `budget_exceeded` when a budget that
  counts it is spent; a script catches it as `PermissionError`. Counters are kept in the
  journal's store, survive a restart, and are exact under concurrent calls, across `serve`
  processes on one store too. Each decision records the budgets that applied, and
  `callgate runs show --json` shows them with `resets_at` for a rate. When the counters
  cannot be read, a budgeted call is refused with `decision_log_unavailable` and the reason
  "the budget counters could not be read", and `serve` logs the store's error at `warn`. A rate's count
  has no leading zero. A clock that ran ahead and was set back locks a counter for one window
  at most. `callgate check` warns when a budget's tool pattern names no `[server.*]`.
