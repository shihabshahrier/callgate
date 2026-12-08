### Added

- `callgate policy test <FIXTURES>` and `callgate policy explain <CALL>` (GAT-008):
  decide calls with the gate itself, from the facts a fixture file (TOML,
  `[[fixture]]` entries) or a call file (JSON) gives, and check each decision
  against what the fixture expects, or show what decided it. Neither starts a
  server, resolves a secret or opens the journal. Both files are parsed
  strictly, with the file, line and column of each problem, and fuzzed
  (`policy_fixtures`, `policy_call`).
