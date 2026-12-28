### Added

- The approval request body, which the callback receives and `callgate approvals watch --json`
  prints, has `arguments_json` on every call's item and every site a plan binds: the arguments
  as JSON values, redacted as the journal's are, never cut or escaped, so that a program can
  decide from a list or an empty list and check them against `args_hash`. Arguments past 8,192
  bytes of compact JSON are left out, with `"arguments_json_omitted": "too_large"` (#428).
