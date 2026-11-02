### Added

- Code mode (EXP-002): `callgate serve` with `[expose] mode = "code"` (the default) offers
  `search_tools`, `get_tool`, `call_tool` and `execute_code`, with closed input schemas and
  descriptions that tell the model when to use each. `call_tool` makes one gated,
  journaled call and returns the tool's normalized result. `execute_code` runs a Python
  script in the Tier 0 sandbox (EXE-002) as one run, each of its tool calls through the
  gate and the journal, and returns what it printed, its final value, the run id and each
  call's status.
- Errors for models gain `invalid_arguments`, `tool_error`, `executor_unavailable`,
  `script_error` and `limit_exceeded`.
