### Added

- `[limits] denials_per_run` is in effect (APP-008, #219): a script's run ends at its Nth
  denied call, which returns `too_many_denials` with the partial-failure report. The worker is
  stopped, so the script cannot catch it, and no further call is made. A denial is a deny by
  rule or by no matching rule, `budget_exceeded`, `approval_denied`, `approval_expired` or
  `approval_unavailable`; a refusal before the gate, a server's failure, an unreadable gate
  input and a pending ask do not count. In a gathered batch, the certain denials count in `seq`
  order when the batch is decided, and an asking call counts when it is refused; no call waits
  for an ask. The calls before the one that ends the run keep their outcomes, and the calls
  after it are not sent (an allowed one ends `abandoned` with the new reason `not_sent`; an
  asking one is never asked, and an approval found after the end is not acted on). Once the
  run's end is certain it is the answer, whatever the script does meanwhile (finishes, fails,
  calls again, or hits another limit); the calls still out come back and are recorded first.
  The run's output is what the script had printed when it made the call that ended it; what it
  prints later, while other calls are out, is dropped. Each call is in the report once: the
  denial that ended the run is listed `denied`, even when the run's wall time came while it was
  held, and a denial after it is listed `abandoned`. A resumed run counts the denials it is
  served, with the limit it started with. `callgate replay` replays such a run to the same end
  and output, and does not need a read the run made after it sent the call that ended it. The
  answer names each refused tool once, never its arguments, and the run ends `denied`
  (`run_finished` has the code and no `limit`). Without the key, runs have no denial limit, as
  before.
- `[limits] denials_per_conversation` is in effect (APP-008, #219), default 5: every gate
  denial in a conversation counts, from direct calls and scripts alike, and the denial that
  reaches the limit keeps its own code. After it, every direct call and every new script in the
  conversation is refused with `too_many_denials`, whatever the policy says; a script is
  refused before any worker is used. The count is kept with the conversation's taint, so it
  survives a restart and expires after `[taint] conversation_ttl`; a person approving any
  request in the conversation sets it back to 0. A script whose plan (APP-001) a person denies,
  that expires, or that cannot be asked counts once, however many calls the plan lists, and an
  approved plan sets the count back to 0. The conversation is the one the request named, or the
  one minted for a stateless request that named none, so a stateless client that never sends a
  conversation id has no conversation denial limit (`serve` logs this once). `callgate check`
  no longer warns about the key. A run counts in the conversation it started in, whoever
  resumes it. A stored run whose requests were refused is ended without a resume: at once when
  `serve`'s own channel (`mcp`, `callback`) stores the denial, and within 10 s, by a sweep
  `serve` runs at its start and every 10 s, when the request expires or is denied through
  `callgate approvals`. The sweep never ends a run some process still runs, and it counts each
  denied or expired request of the run once. A `resume_run` or `requestState` retry that comes
  while `serve` is ending such a run waits for that end and answers with it, not
  `run_resuming`. If the count cannot be read, a new script is refused with
  `taint_unavailable`.
- A stored run's sealed state now holds `denials_per_run`. The state is read strictly
  (`deny_unknown_fields`), so a callgate from before this change cannot open a run stored by
  this one, and ends it with `journal_error` rather than run it.

### Fixed

- `callgate.read_output` with a handle longer than 128 bytes now raises `ValueError` in the
  script. Before, the worker sent it, and the host stopped the run as a broken sandbox protocol
  (`internal_error`), which also hid an end `denials_per_run` had made certain.
