### Added

- The partial-failure report (JRN-003): when a script fails (`script_error`,
  `limit_exceeded`, or `internal_error` for a worker that stopped), the answer lists how
  many calls completed and every call by `#<seq>`, with its tool, status, error code and
  the size of what the script got, redacted, never its content. A call is marked "outcome
  unknown" unless it completed or is known not to have been sent (refused before or by the
  gate, or failed before it left), and the report names the line the script failed at.
  When a call completed or is of unknown outcome, it ends with "Submitting this script
  again starts a new run and repeats these calls." The report is a text block of its own,
  after what the script printed, so printed text cannot pass for it.
- `details.calls` entries gain `size`, and `"outcome": "unknown"` where it applies;
  `details` gains `calls_total` and `calls_shown`.
  A long report keeps the first calls that fit and the last one, so `details` stays JSON
  within 4,096 bytes; `internal_error` from `execute_code` carries the same `details`.

### Fixed

- A script's failure message has its control characters escaped before it reaches the
  model.
