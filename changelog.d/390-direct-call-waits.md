### Changed

- A direct or passthrough call that waits for a person past `[approvals] short_wait` no longer
  holds its request open. It is stored as a one-call run, in the same store as a script's run,
  and answers `approval_pending` with `approval_id`, `run_id` and `expires_at` (APP-002, #390).
  The same call (the same tool with the same canonical arguments, in the same conversation)
  joins the stored run: while the request is open it gets `approval_pending` again, once
  approved the call is sent once and its result answers, and once denied or expired the
  refusal answers the first such call. `resume_run` and a `requestState` retry resume it too.
  It is decided again with its request when it resumes, so its policy, budget and taint are
  what they would have been live. In passthrough, its `approval_pending`, its approval
  request's text ("then tell the assistant to make the same call again"), and its
  `run_resuming`, `approval_denied` and `approval_expired` name the same call, since
  passthrough offers no `resume_run`.
- A resumed one-call run takes its request's answer only within 60 seconds of its claim. Past
  that it sends nothing, gives the run back and answers `run_resuming`, and the next resume
  sends it at once. A call decided after that time is not sent, even to a free server, and a
  call that the server's concurrency slot or start held past it is not sent either: both fail
  with `server_unavailable`, cause `not_sent_in_time`. A resumed call's send waits for its
  answer no longer than the smaller of the server's timeout when it asked and the server's
  timeout now.
- A resumed script's run, and a live one whose plan is answered within the short wait, starts
  only within 60 seconds of its claim. With no worker free by then it runs nothing, gives the
  run back and answers `run_resuming`, and the next resume may start it at once. A script's
  run stored by an earlier callgate gets those 60 seconds at its first claim.
- When `serve` stops in order, a direct or passthrough call that waits live for a person is
  stored and released as `serve` stops, as a script's run is, so the next `serve` resumes it
  at once.
- A one-call run's `unknown_outcome`, its divergence (`internal_error`, cause
  `replay_diverged`), and the `journal_error` of a join the store cannot read are worded for
  a call, not a script, and name no `resume_run`.
- Passthrough keeps stored runs once `[approvals] channels` names a channel, as code mode
  does, whether or not the policy can ask now. So a passthrough config with a channel now needs
  `callgate.approval-key`, `callgate.resume-key` and `callgate.result-key`: the keychain
  creates them, and `callgate init` and `doctor` name them for the `env` and `file` backends.
- `doctor`'s warning of stored runs nothing can continue counts, in passthrough with a channel,
  only script runs, and says "suspended script runs": a stored one-call run continues when
  the same call is made again.
- A one-call run that `serve`'s stop catches before its call is sent ends nothing: the same
  call or a passthrough `requestState` retry that comes once the stop began claims nothing, and
  a claimer whose call was not sent because callgate is stopping gives the run back with its
  request still approved. A claimer is a resume, or the live call whose approval came within
  its short wait. Both answer `server_unavailable`, cause `stopping`, and the next
  `serve` sends the call once. A passthrough retry's resume is a run task, which the stop waits
  for, as a script's resume is.
- A `server_unavailable` call's `result` record keeps its `cause` when callgate names it
  (`listing_changed`, `listing_too_large`, `message_too_large`, `not_allowed`,
  `not_sent_in_time`, `stopping`). An `allow` whose result has cause `stopping` reads as not
  sent: nothing was written to the server. For a script this changes one case: a run killed
  after that result was stored and before the refusal the script saw was recorded used to stop
  with `unknown_outcome`. Its replay now decides the call again: it is sent once if a rule
  allows it, and a call that asks finds its approval spent and gets `approval_unavailable`.
- A one-call run's claimer (a resume, or the live call whose approval came within its short
  wait) whose send the dispatcher refused because callgate is stopping gives back the approval it
  spent, so the next `serve` sends the call once with the
  same approval. Only the decision that spent an approval can give it back (the store keeps the
  decision with the spend), and nothing read from the journal does. If the give-back does not
  happen (a crash, a store failure), the approval stays spent: the next resume answers
  `approval_unavailable` and sends nothing.
- `callgate runs list` and `runs show` read a stored run's status from its row, as `doctor`
  counts it. A run given back by its claimer, which waits for the next resume, is `waiting`
  (its state in `runs show` is `suspended`), not `running` and later `interrupted`. A claimed
  run is `interrupted` once its claim's lease has passed, not before: for a script, 60 seconds
  later than before. `doctor` counts a given-back run among the runs nothing can continue,
  and no longer counts a stored run that has ended.

### Fixed

- A stored run's end is kept only by the claim that took its row: a resume that outlived its
  claim, script or one call, journals no second end and does not overwrite the answer. A
  one-call resume whose send returns after another resume took the run journals no result
  either. A claimer that lost its claim drops what its process keeps for it, and only that.
- A live call whose stored run the same call ended meanwhile answers how the run ended, not
  `approval_pending`.
- A direct call stored past its short wait ends its telemetry span when it is stored, so a
  `serve` with telemetry no longer keeps one open span per stored call.
- A call whose time to answer is zero is not sent: it fails with `server_unavailable`, cause
  `not_sent_in_time`. Before, it could be sent and then reported as `timeout`.
- A worker that fails to start, or a script call that gives up while a worker starts for it,
  wakes the next script waiting for a worker. Before, that script waited until another worker
  came back, and a call that gave up mid-start left the pool counting a worker that never
  came, so a pool of one ran no more scripts.

### Security

- A one-call run's `requestState` opens only its own call: a retry with it on another tool,
  with other arguments, or on a meta-tool other than `call_tool` of that call, gets
  `invalid_answer` (cause `not_the_same_call`) before its answer is taken. Before, such a
  retry sent the stored call and answered the other tool with its result. A script's stored
  run's `requestState` likewise opens only `execute_code` of that same script.
- Two claimers of one stored run in one `serve`: a claimer that ran out of time no longer drops
  the run's conversations while another claimer of the same process holds the run, which let
  that claimer decide its call with no conversation taint. What a process keeps for a run now
  belongs to the claim that runs it: a resume taken over after its time ran out adds, removes,
  decides and delivers nothing more, and its calls and its answer get `taint_unavailable`. A
  resumed run whose conversations are not known fails its calls with `taint_unavailable` and
  withholds its answer.
- A resumed one-call run is decided on its conversation's taint as it is right before the
  decision, not as it was before the tool's lookup, which may take tens of seconds.

- A stored call's arguments are sealed in its run's state under `callgate.result-key`, and
  the call is found again by a keyed MAC over its tool and canonical arguments, never by the
  arguments or a plain hash of them, so a redacted argument stays redacted in the store.
