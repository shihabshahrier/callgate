### Added

- A client whose `approval_pending` answer was lost, for example in a restart inside the
  short wait, finds its stored run again (APP-006, #341). The same script sent again with
  `execute_code` in the same conversation while the run waits joins it: it answers as
  `resume_run` of that run does, starts no run and makes no call. `resume_run` with no
  `run_id` lists the conversation's waiting runs and those whose answer is kept, at most
  16. Both reach only the caller's own conversation. A stored run keeps only a keyed MAC
  of its script, in the store's new `suspended_scripts` table; joins are in
  `suspended_joins`, and `runs show` shows them as `joined`.
- A stored run's approval request ends with `then tell the assistant: resume_run <run_id>`,
  and `serve` logs once that a client must name its conversation for its runs to be found
  again after a restart.

### Changed

- `unknown_run`'s text says where a run id can be found, and that `resume_run` with no
  `run_id` lists the conversation's runs, instead of assuming an answer named it.
