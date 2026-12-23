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
- A resumed one-call run is decided and sent within 60 seconds of its claim. Past that it
  sends nothing and answers `run_resuming`, and the next resume sends it. A call that the
  server's concurrency slot or start held past that time is not sent, and fails with
  `server_unavailable`, cause `not_sent_in_time`.
- Passthrough keeps stored runs once `[approvals] channels` names a channel, as code mode
  does, whether or not the policy can ask now. So a passthrough config with a channel now needs
  `callgate.approval-key`, `callgate.resume-key` and `callgate.result-key`: the keychain
  creates them, and `callgate init` and `doctor` name them for the `env` and `file` backends.
- `doctor`'s warning of stored runs nothing can continue counts, in passthrough with a channel,
  only script runs, and says "suspended script runs": a stored one-call run continues when
  the same call is made again.

### Fixed

- A stored run's end is kept only by the claim that took its row: a resume that outlived its
  claim, script or one call, journals no second end and does not overwrite the answer.

### Security

- A stored call's arguments are sealed in its run's state under `callgate.result-key`, and
  the call is found again by a keyed MAC over its tool and canonical arguments, never by the
  arguments or a plain hash of them, so a redacted argument stays redacted in the store.
