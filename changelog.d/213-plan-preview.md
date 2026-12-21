### Added

- Plan preview (APP-001): with an approval channel configured, `execute_code` reads a script's
  tool calls before any worker runs it, and decides each against the policy, with every source
  call in the script counted as run before every sink call. A call the policy certainly denies
  rejects the script with `denied`, naming the call's line, the rule and its reason. A script
  with calls that ask raises one approval request (`kind: "plan"`) listing its call
  sites (up to 64 that approving binds and 256 more, one line each; the rest are counted),
  each with its arguments (a value not known before the run shows as
  `dynamic("<expression>")`), its context (`once`, `conditional` or `in loop`) and its verdict,
  and "depends on runtime value" where a rule reads such a value. Approving it approves each
  call site whose verdict is `ask`, whose arguments are all literal and shown whole, and that is
  not in a loop, among the first 64 such, once; every other call is decided when it runs, and
  asks then if it must. A denied or expired plan makes no call. In the callback body,
  `approvals watch --json` and the journal, each site says which of its arguments are dynamic
  (`dynamic`) and whether all are literal (`literal`).
- A 2026-07-28 client's retry of a plan's `input_required` works on any `callgate serve` of the
  same store: that `serve` analyzes the retried script again and runs it under the plan only if
  it is the same script with the same plan, once.
- A script the plan reader cannot parse, or that nests deeper than 200 levels, chains more than
  10,000 operators in one statement or has more than 10,000 tool calls, is a `script_error`
  before any call.
- `callgate runs show` lists a run's states (`analyzing`, `awaiting_plan_approval`, `running`,
  …) with their times, and its current `state`; `callgate runs list` shows a run waiting for its
  plan's approval as `waiting`. With no approval channel, plan preview is skipped, and `runs show`
  says so (`plan: skipped (no_channel)`).
