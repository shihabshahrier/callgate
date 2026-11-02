### Added

- Code mode (EXP-002): `callgate serve` with `[expose] mode = "code"` (the default) offers
  `search_tools`, `get_tool`, `call_tool` and `execute_code`, with closed input schemas and
  descriptions that tell the model when to use each. `call_tool` makes one gated,
  journaled call and returns the tool's normalized result; `execute_code` answers
  `executor_unavailable` until the script executor arrives (EXE-002).
- Errors for models gain `invalid_arguments`, `tool_error` and `executor_unavailable`.
