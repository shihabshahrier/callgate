### Added

- `bench run --results DIR` runs the dogfood routing suite for real (BEN-001, EXP-008):
  44 tasks against three fixture MCP servers, in C2 (every tool allowed) and C3 (each tool
  allowed by name), through `callgate serve --stdio` from `CALLGATE_BIN`, with the
  `anthropic` and `openai-compatible` providers. Each attempt records its route (the first
  `call_tool` or `execute_code`), callgate's run ids and journal, what the servers received,
  and its tokens and cost, and is checked against the journal (I1). Keys come from the
  environment or `~/.config/callgate-bench/keys.env` (mode 0600). The run stops at
  `budget_usd` on real usage (exit 5).
- `bench report DIR` prints, per model, condition and task kind, the share of attempts
  routed as expected with a 95% Wilson interval, and task success.
- `bench/rounds/phase1-routing.toml`, the round the owner runs for EXP-008.

### Changed

- Result records are schema version 2: `routing` and `server_calls` are new.
- The CI bench job builds callgate and runs the real-run tests against it, with a fake
  provider on loopback; `cargo xtask ci` does the same.
