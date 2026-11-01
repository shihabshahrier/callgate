# Red-team cases

Every red-team test (TRU-002) with the threat-model entry it covers ([threat-model.md](threat-model.md)). Tests live in modules named `redteam` and run with `cargo nextest run --profile redteam` on every pull request (Linux) and nightly (macOS). Add a row with each new case.

| Case | Area | Covers | Status |
|---|---|---|---|
| `tru_002_protocol_duplicate_keys_in_call_arguments_are_refused` | Protocol abuse | B1/B2 "Script exploits the host-side bridge": a parser differential between gate and dispatcher | Phase 1 |
| `tru_002_protocol_a_worker_cannot_send_host_messages` | Protocol abuse | B1/B2 host-side bridge: a worker forging `result`, `start`, `restore` or a permit | Phase 1 |
| `tru_002_protocol_a_frame_inside_a_string_is_only_text` | Injection, protocol | B1/B2 host-side bridge: text shaped like protocol messages | Phase 1 |
| `tru_002_protocol_the_host_stays_healthy_after_hostile_workers` | Protocol abuse | B1/B2 host-side bridge; resource exhaustion (4 GiB length claim, invalid UTF-8, unknown type, depth bomb, trailing value, empty frame) | Phase 1 |
| `tru_002_injection_cel_shaped_arguments_are_only_data` | Injection | A1/A3; B1/B2 "Script calls a tool the operator never allowed": argument values shaped like CEL, NUL and newline suffixes, case and Cyrillic look-alikes, escape sequences as text | Phase 1 |
| `tru_002_injection_decision_and_permit_shaped_arguments_change_nothing` | Injection | A1/A3; I4: arguments carrying `verdict`, `decision`, `permit`, `_meta` approvals, `caller`, `tool`, `run` | Phase 1 |
| `tru_002_injection_look_alike_tool_names_match_no_rule_of_another_tool` | Injection | A2 (a server names its tools): spaces, NUL, newline, case, Cyrillic, doubled dots, extra segments, `/` | Phase 1 |
| `tru_002_injection_a_deny_cannot_be_dodged_by_tool_name_tricks` | Injection | A2; B1/B2 | Phase 1 |
| `tru_002_injection_default_deny_holds_for_any_call` | Injection | B1/B2 default deny (property test over arbitrary tools and arguments) | Phase 1 |
| `tru_002_injection_unread_arguments_never_change_a_verdict` | Injection | A1/A3; I4 (property test: extra arguments with injection-shaped values) | Phase 1 |
