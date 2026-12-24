# `callgate runs show --json` documents of real runs

Copied from runs of `crates/callgate-cli/tests/it/approval_flows.rs` on
2026-12-24 (builder 2, the ruling on #473), each a direct call of
`svc.refund` that a rule asks about:

- `denied.json`: a person denied it (`approvals deny`,
  `app_005_the_terminal_denies_a_waiting_call_and_it_is_never_made`);
- `expired.json`: nobody answered within the 2 s timeout
  (`app_005_a_call_nobody_answers_expires_at_the_timeout`);
- `unavailable.json`: no channel could ask (`channels = []`,
  `app_005_without_a_channel_an_ask_is_approval_unavailable_at_once`).
- `pending.json`: the same denied run, shown while its ask was still open
  (state `awaiting_call_approval`): the last decision is the `ask`, with no
  code, no result and no approval record yet.

- `plan-pending.json`: a script whose plan was not answered yet
  (`app_001_a_script_waits_for_its_plans_approval_before_any_call`, before
  the approve): `run.state` `awaiting_plan_approval`, no call. A run
  stored at its plan (`durable_resume.rs`, a 0 s short wait) showed the
  same state, so one file stands for both.

None of the calls was sent: each has `result: null`, and its last decision
is `deny` (denied, expired) or the `ask` itself (unavailable, with its
code; pending, with none). The bench's
timing tests read them as `callgate_time` reads a run's documents.
