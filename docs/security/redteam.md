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
| `tru_002_exhaustion_matches_decides_in_linear_time_on_hostile_arguments` | Resource exhaustion | A3; "Resource exhaustion" (B1/B2): ReDoS through a `matches()` pattern the operator wrote, over a 64 KiB argument the caller wrote (nested and overlapping repetition) | Phase 1 |
| `tru_002_exhaustion_matches_refuses_backreferences_at_load` | Resource exhaustion | A3; "Resource exhaustion": patterns that need a backtracking engine (backreferences) do not load | Phase 1 |
| `exe_003_wall_time_kills_a_script_that_runs_too_long` | Resource exhaustion | "Resource exhaustion" (B1/B2): a busy loop and a slow downstream call, `wall_ms = 500`; `limit_exceeded`, worker killed and reaped, pool back within 1 s; the call in flight is journaled `abandoned`, and its late answer never as its result | Phase 1 |
| `exe_003_cpu_time_kills_a_busy_loop` | Resource exhaustion | "Resource exhaustion": a busy loop with `cpu_ms = 1000` ends as `cpu_time`, not `wall_time` (Linux) | Phase 1 |
| `exe_003_memory_kills_a_script_that_allocates_too_much` | Resource exhaustion | "Resource exhaustion": a 512 MiB string and a growing list with `memory_mb = 64` | Phase 1 |
| `exe_003_tool_calls_stop_at_the_limit` | Resource exhaustion | "Resource exhaustion", I1: 101 calls with `calls_per_run = 100`; the 101st never reaches the server | Phase 1 |
| `exe_003_output_past_the_hard_cap_kills_the_run` | Resource exhaustion | "Resource exhaustion": 17 MiB of output, past the 16 MiB hard cap; what returns stays within `output_kb` | Phase 1 |
| `exe_003_recursion_kills_deep_recursion` | Resource exhaustion | "Resource exhaustion": unbounded recursion with `recursion = 100` | Phase 1 |
| `exe_003_message_size_refuses_an_oversized_call` | Resource exhaustion, protocol | B1/B2 host-side bridge: a call with a 10 MiB argument, over the 8 MiB message bound, never reaches the server | Phase 1 |
| `exe_003_limits_cannot_be_caught` | Resource exhaustion | "Resource exhaustion": `except Exception` and `except BaseException`, around the work and around each call, do not survive a memory, recursion or call limit | Phase 1 |
| `exe_003_pool_survives_1000_violations` | Resource exhaustion | "Resource exhaustion": 1,000 runs alternating good scripts and violations leave the pool its size, no zombies and no leaked descriptors | Phase 1 |

## Planned cases

Cases for features that do not exist yet. Each becomes a test, and a row above, with the feature.

- Terminal injection (JRN-002, DX-001 `tools`): a tool name, description, argument or result holding newlines, ANSI escape sequences or other control characters is shown escaped by `callgate runs show` and `callgate tools`, so it cannot forge a line or rewrite the screen.
- Approval text (APP-003): the same text in an approval request cannot forge or hide part of the request.
- Credential leaks (CRD-001, CRD-003): a downstream server that prints its token on stderr, which callgate inherits; a secret in a tool result, in each encoding the redactor covers.
- Sandbox escape and limit exhaustion (EXE-002, EXE-003): the probes designed on #27.
