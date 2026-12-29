### Added

- `callgate runs stats [--since <WHEN>] [--until <WHEN>] [--json]` (APP-009, #698) counts the
  approvals in the journal: requests per run and how each ended, the approve rate, the time to
  decide, requests by tool and by rule, what grants covered, and denials. It also counts
  approvals given in under 2 seconds and the longest unbroken row of approvals, two signs of
  approval fatigue. It prints tool names, rule ids and numbers only, so a report is safe to
  paste. The exit status is 1 when the journal of a run does not verify; the run is still counted.
