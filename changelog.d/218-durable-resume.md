### Added

- A script that waits for a person's approval survives restarts, and gives its worker back
  while it waits (APP-006). It is stored before its request goes out. Within `[approvals]
  short_wait` (default 30 s) an answer continues it live; past it, `execute_code` answers with
  the error `approval_pending`, whose `details` hold `approval_id`, `run_id` and `expires_at`,
  and `resume_run(run_id)` continues it once the request is answered, on any `serve` of the
  same store, by replaying it: calls it made are not made again, and the call that asked is
  decided again under the current policy.
- `[approvals] short_wait`, from `0s` to `5m`, and `[execute] pool_size`, from 1 to 256 (by
  default one worker per CPU).
- `callgate runs list` shows a run waiting for an approval as `waiting`, and `runs show`
  lists its changes of state.
- The model-facing codes `approval_pending`, for a run waiting past the short wait, and
  `unknown_run`, for a `resume_run` of no run of yours that waits.
- In code mode, an `[approvals] channels` entry is enough for `serve` to keep suspended runs and
  offer `resume_run`, so it then needs `callgate.approval-key` and `callgate.result-key` even
  when no rule can ask: a run stored before a policy change that stops it asking is resumed and
  gets the new verdict. `callgate doctor` warns of suspended runs that nothing can resume.
- A 2026-07-28 client's `requestState` retry resumes a run stored while it asked, on any
  `serve` of the store, once: its `requestState` names the run and its user, signed under the
  new secret `callgate.resume-key`, which `serve` needs wherever it needs
  `callgate.approval-key`, in the same form.
- `callgate init --secrets env|file` lists every key `serve` needs for the config it writes:
  with its default `[approvals] channels`, the approval, resume and result keys too. The
  README's quickstart adds them.
- A resumed run is claimed in one place at a time, under a lease of its wall-time limit plus 30 s:
  a second resume, or a `requestState` retry, meanwhile gets the new code `run_resuming`, with
  `details.retry_after_ms`. A
  run whose resume stopped mid-way shows as `interrupted` in `callgate runs list`, `doctor`
  counts such runs, and `resume_run` continues them.
- A replay decides the call that asked again only as that same call, serves what
  `callgate.read_output` gave from its record (the same handle, offset and `limit`, which
  `read_output` records now carry), and keeps a person's denial or an expiry final whatever the
  policy says now. A replay that ends before the call that asked stops with `replay_diverged`. A run whose request expired ends with `approval_expired` the
  first time `serve` sees it.
