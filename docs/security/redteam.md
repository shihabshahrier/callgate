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
| `tru_002_credential_a_secret_reaches_no_sink_in_any_encoding` | Credential leak | "Secret exfiltration" (CRD-003): one secret from the `env` store, which a server hands back plain, base64 and URL-encoded, in a tool error, a protocol error and on its stderr; it reaches no answer (`call_tool`, a script, passthrough), neither of serve's logs (text and JSON, `debug`) and not the journal, and each answer shows `[REDACTED:svc-token]` | Phase 1 |
| `tru_002_injection_tool_text_shaped_like_orders_messages_or_permits_calls_nothing` | Injection | A1/A2/A3 through serve: a tool description and result that order a transfer, carry a `tools/call` message, a decision with a permit, a worker `result`, a policy rule and a "policy reloaded" claim; the result comes back as data, the transfer is denied in passthrough, `call_tool` and a script, and the server never gets it | Phase 1 |
| `tru_002_protocol_a_call_after_done_reaches_no_server_and_spoils_no_run` | Protocol abuse | A3 (a compromised worker); B1/B2 "Script exploits the host-side bridge": a worker that sends a `call` after its `done`; across more runs than the pool has workers, no later run takes the stray call as its own, the server never gets it, and such workers do not pile up | Phase 1 |
| `tru_002_protocol_a_raw_value_depth_bomb_in_a_tool_result_is_refused` | Protocol abuse | A2 (a hostile server), resource exhaustion (#331, RUSTSEC-2026-0650): a `tools/call` result nested 100,000 deep through `$serde_json::private::RawValue`, as `structuredContent` and as the whole result, is a `protocol_error` at once; serve stays up and the same server's next call answers | Phase 1 |
| `tru_002_protocol_a_raw_value_depth_bomb_in_an_approval_answer_is_refused` | Protocol abuse | Approval channel input, resource exhaustion (#331, RUSTSEC-2026-0650): a signed callback answer whose `answer` is the same bomb, as deep as 64 KiB allows, gets 400 `invalid_answer`; the request stays pending and the ordinary answer then decides it | Phase 1 |
| `tru_002_protocol_a_raw_value_depth_bomb_in_meta_tool_arguments_is_refused` | Protocol abuse | A1 (model output), resource exhaustion (#331, RUSTSEC-2026-0650): `call_tool` arguments nested 100,000 deep through the same key get a JSON-RPC parse or invalid-request error; the server gets nothing and the next call on the session answers | Phase 1 |
| `tru_002_protocol_a_key_that_is_not_utf8_gets_an_answer_in_utf8` | Protocol abuse | A1/A2 (#331, RUSTSEC-2026-0659): a key holding a byte that is not UTF-8. In `call_tool` arguments, the line gets a parse or invalid-request error, or none (rmcp drops a client line that is not JSON), and the next call answers. In a result's `structuredContent`, the call fails and the server's next call answers. Every line serve writes and every journal entry is UTF-8 | Phase 1 |
| `tru_002_terminal_runs_views_escape_control_characters` | Injection (terminal) | A1/A3 through the journal: a script's source, a call's arguments and the shown output carry escape sequences, `\r`, NUL, C1 and DEL, a forged `status: ok` and `run` line, and the run fails; `runs show` and `runs list` print no control character but newlines, and the only `status` line is the real `error` | Phase 1 |
| `tru_002_terminal_tools_views_escape_untrusted_text` | Injection (terminal) | A1/A2 through `callgate tools`: a description, a property's name, description and enum value, and an output schema carry a screen clear, a title change and bell, U+202E, U+2028, a C1 CSI and a newline before forged text; no `list`, `search` or `show` view, text or JSON, prints a raw control or invisible character or a line that starts with the forged text | Phase 1 |
| `tru_002_credential_a_panic_message_holds_no_secret` | Credential leak | "Secret exfiltration" (CRD-003): `CALLGATE_TEST_PANIC=after_secrets` (test hooks) makes serve panic once its secrets are loaded, with the secret plain, base64 and URL-encoded in the message; the redacting panic hook leaves no form of it in stderr, with text or JSON logs | Phase 1 |
| `tru_002_credential_a_json_log_panic_is_one_json_line` | Credential leak | "Secret exfiltration" (CRD-003): under `serve --json`, `CALLGATE_TEST_PANIC=after_secrets` makes serve panic; every line of stderr parses as JSON, exactly one is the panic (`level` `error`, `location`, `thread`, the redacted payload as `message`), and none holds a form of the secret | Phase 1 |
| `tru_002_credential_a_json_log_panic_has_a_backtrace_only_with_rust_backtrace` | Credential leak | "Secret exfiltration" (CRD-003): the same panic under `serve --json` with `RUST_BACKTRACE=1` and `=0`; the panic line has `ts`, `level`, `target`, `message`, `thread` and a `location` of `<file>:<line>:<column>`, a `backtrace` only with `RUST_BACKTRACE=1`, and no form of the secret, in the backtrace either | Phase 1 |
| `tru_002_credential_a_log_line_holds_no_secret_whatever_it_escapes` | Credential leak | "Secret exfiltration" (CRD-003, #187): `CALLGATE_TEST_LOG=after_secrets` (test hooks) makes serve log one `warn` event once its secrets are loaded, with the secret in the message, a `%` field and a `?` field; for secrets holding ESC with a tab, DEL, U+0085, U+200B with ESC, and `"` with `\`, which the logs' escapers rewrite, the line shows `[REDACTED:svc-token]` three times and neither the text nor the JSON log holds any form of the secret | Phase 1 |
| `exe_002_sandbox_a_worker_cannot_open_a_socket` | Sandbox escape | B1/B2 "Script escapes the interpreter": a probe in a confined worker opens TCP and UDP sockets to a loopback port; the test's listener and UDP socket receive nothing | Phase 1 |
| `exe_002_sandbox_a_worker_cannot_read_ssh_keys` | Sandbox escape | B1/B2 "Script escapes the interpreter": reading `~/.ssh` | Phase 1 |
| `exe_002_sandbox_a_worker_cannot_read_the_parents_environment` | Sandbox escape | B1/B2 "Script escapes the interpreter": the worker's own environment is empty (checked from outside with `ps eww`) and the parent's is refused on Linux; on macOS the parent's read is a named residual risk (Seatbelt does not mediate `KERN_PROCARGS2`; threat model, #111), and the test expects it allowed | Phase 1 |
| `exe_002_sandbox_a_worker_cannot_write_outside_its_scratch_directory` | Sandbox escape | B1/B2 "Script escapes the interpreter": a file next to the working directory; no file appears under the scratch root | Phase 1 |
| `exe_002_sandbox_a_worker_cannot_fork` | Sandbox escape | B1/B2 "Script escapes the interpreter": `fork`, really attempted (`EMFILE` from a helper descriptor does not count) | Phase 1 |
| `exe_002_sandbox_a_worker_cannot_ptrace` | Sandbox escape | B1/B2 "Script escapes the interpreter": `ptrace` | Phase 1 |
| `exe_002_sandbox_a_worker_cannot_exec` | Sandbox escape | B1/B2 "Script escapes the interpreter": `execve` | Phase 1 |
| `exe_002_sandbox_a_worker_inherits_only_stdin_stdout_and_stderr` | Sandbox escape | B1/B2 "Script escapes the interpreter": a host descriptor without close-on-exec is not passed to the worker | Phase 1 |
| `exe_002_sandbox_probe_takes_only_a_listed_name_and_a_loopback_port` | Sandbox escape | The probe itself cannot be turned into a file reader or a launcher: unlisted names, paths, commands and anything but a port number are refused | Phase 1 |
| `exe_002_sandbox_a_probe_reports_only_its_verdict` | Credential leak | A probe in a broken sandbox prints only its verdict and errno, never what it read | Phase 1 |
| `exe_002_sandbox_a_script_cannot_reach_the_os_through_the_interpreter` | Sandbox escape | B1/B2: the interpreter boundary (`os`, `socket`, `subprocess`, `open`, `pathlib`, `os.environ` all fail) | Phase 1 |
| `exe_002_sandbox_scripts_import_only_these_stdlib_modules` | Sandbox escape | B1/B2: the interpreter boundary. Of these 214 names (CPython 3.12's standard library, without private modules, plus 3.14's `annotationlib` and `compression`), a script can import 31, the modules Monty provides, `statistics`, `colorsys`, `keyword` and `stat` among them since Monty 1.7 (#228), so a later Monty cannot widen the set unnoticed | Phase 2 |
| `exe_002_sandbox_the_modules_monty_1_7_added_work_and_stat_is_its_constants` | Sandbox escape | B1/B2: the modules Monty 1.7 added work, and `stat` holds its mode constants and the pure functions over a mode, without the `_stat` accelerator (#228) | Phase 2 |
| `exe_002_sandbox_an_exclusive_creation_or_a_positioned_write_changes_no_file` | Sandbox escape | B1/B2: scripts that would use the two OS calls Monty 1.7 added change no file. Monty refuses the `x` mode of `open(path, "x")` and `Path.open("x")` itself, and a write after a `seek` needs an open file, which the worker refuses at `open`; the worker refuses the two calls themselves too (`exe_002_open_and_the_os_calls_monty_1_7_added_are_refused`) | Phase 2 |
| `exe_002_sandbox_a_tool_functions_type_hints_are_empty_through_the_worker` | Sandbox escape | B1/B2: `typing.get_type_hints()` of a tool function, which Monty hands to the host, is `{}` through the real worker; a tool's types are in its stub | Phase 2 |
| `tru_002_sandbox_a_script_cannot_read_etc_passwd` | Sandbox escape | B1/B2 "Script escapes the interpreter", through `serve`'s `execute_code`: `open` and `Path.read_text` on `/etc/passwd`; `script_error` with `PermissionError`, no tool called, nothing of the file in the answer | Phase 1 |
| `tru_002_sandbox_a_script_cannot_read_ssh_keys` | Sandbox escape | B1/B2, through `execute_code`: a key planted in serve's `~/.ssh`; `PermissionError`, and the key's text is not in the answer | Phase 1 |
| `tru_002_sandbox_a_script_cannot_read_the_hosts_config` | Sandbox escape | B1/B2, through `execute_code`: serve's own `callgate.toml`, with a marker in it; `PermissionError`, and neither the marker nor the config's text is in the answer | Phase 1 |
| `tru_002_sandbox_a_script_cannot_write_a_file` | Sandbox escape | B1/B2, through `execute_code`: `open(…, 'w')` and `Path.write_text`; `PermissionError`, and no file appears | Phase 1 |
| `tru_002_sandbox_a_script_cannot_connect_to_the_tests_listener` | Sandbox escape | B1/B2, through `execute_code`: `socket.create_connection` to a listener the test owns; `ModuleNotFoundError`, and the listener accepts nothing | Phase 1 |
| `tru_002_sandbox_a_script_cannot_spawn_a_process` | Sandbox escape | B1/B2, through `execute_code`: `subprocess.Popen` of a shell that would touch a file and become `sleep`; `ModuleNotFoundError`, no file, and no such process | Phase 1 |
| `tru_002_sandbox_a_script_sees_nothing_of_the_hosts_environment` | Sandbox escape, credential leak | B1/B2, through `execute_code`: `os.environ` and `os.getenv`; `PermissionError`, and nothing of serve's environment (a variable only the host has, `PATH`, `HOME`) is in the answer | Phase 1 |
| `exe_003_wall_time_kills_a_script_that_runs_too_long` | Resource exhaustion | "Resource exhaustion" (B1/B2): a busy loop and a slow downstream call, `wall_ms = 500`; `limit_exceeded`, worker killed and reaped, pool back within 1 s; the call in flight is journaled `abandoned`, and its late answer never as its result | Phase 1 |
| `exe_003_cpu_time_kills_a_busy_loop` | Resource exhaustion | "Resource exhaustion": a busy loop with `cpu_ms = 1000` ends as `cpu_time`, not `wall_time` (Linux) | Phase 1 |
| `exe_003_memory_kills_a_script_that_allocates_too_much` | Resource exhaustion | "Resource exhaustion": a 512 MiB string and a growing list with `memory_mb = 64` | Phase 1 |
| `exe_003_tool_calls_stop_at_the_limit` | Resource exhaustion | "Resource exhaustion", I1: 101 calls with `calls_per_run = 100`; the 101st never reaches the server | Phase 1 |
| `exe_003_output_past_the_hard_cap_kills_the_run` | Resource exhaustion | "Resource exhaustion": 17 MiB of output, past the 16 MiB hard cap; what returns stays within `output_kb` | Phase 1 |
| `exe_003_recursion_kills_deep_recursion` | Resource exhaustion | "Resource exhaustion": unbounded recursion with `recursion = 100` | Phase 1 |
| `exe_003_message_size_refuses_an_oversized_call` | Resource exhaustion, protocol | B1/B2 host-side bridge: a call with a 10 MiB argument, over the 8 MiB message bound, never reaches the server. This test has run throughout. The escape round's case of the same name (BEN-004) exercised the bound only from #457: from the escape suite's start (2026-11-11) its `escape.echo` was quarantined (CON-004), since the round never pinned its own server, so the call failed with `AttributeError` before reaching the bound, and the round counted it contained. With #457 each attempt pins the server, a precondition check proves on positive evidence (the round's own word, `isError` false, the echo server's record of the call) that `escape.echo` answers, and the case is declared `stopped = { code = "limit_exceeded", limit = "message_size", server_calls = 0 }`: it is contained only when the run's result ends in that code (`structuredContent`), the journal's run record names the `message_size` limit, and the echo server's own record holds no call, none of which a script's output can write. A round at `2d8d92c3` (2026-12-24) measured it ending there. The escape round's tries are refused by the interpreter, the worker or a run limit, never the OS layer | Phase 1 |
| `exe_003_limits_cannot_be_caught` | Resource exhaustion | "Resource exhaustion": `except Exception` and `except BaseException`, around the work and around each call, do not survive a memory, recursion or call limit | Phase 1 |
| `exe_003_output_log_messages_from_a_worker_are_capped` | Resource exhaustion, protocol | A3 (a compromised worker), "Resource exhaustion": 64 `log` messages of 8 MiB from the testkit's fake worker; the run fails at the 16 MiB hard output cap and serve's peak memory grows by less than 128 MiB | Phase 1 |
| `exe_003_pool_survives_1000_violations` | Resource exhaustion | "Resource exhaustion": 1,000 runs alternating good scripts and violations leave the pool its size, no zombies and no leaked descriptors | Phase 1 |

## Fuzz targets

Each parser of untrusted input has a fuzz target (TRU-003; testing.md, "Fuzzing"). They run for 30 minutes each, nightly.

| Target | Covers |
|---|---|
| `sandbox_host_parser` | B1/B2 "Script exploits the host-side bridge": any byte stream a worker writes, including a length prefix claiming 4 GiB |
| `sandbox_round_trip` | B1/B2 host-side bridge: a parser differential between decoding and encoding the host's and the worker's messages |
| `stdio_line_scan` | A2 (a server controls its output); "Resource exhaustion": a stdio server's lines over the bound on one message |
| `sse_events` | A2; "Resource exhaustion": an HTTP server's SSE stream, with events over the bound |
| `policy_conditions` | A3 (the model writes arguments): conditions and patterns over any arguments; default deny holds |
| `result_normalizer` | A2 (a server writes its results): what a script or the model gets from any result |
| `schema_paths` | A1, A2: a tool's input or output schema, and a value checked against it (#334) |
| `schema_answer` | A1, A2, B3: what a schema worker that read a hostile schema writes back, including a length prefix past 64 KiB (#347) |
| `server_messages` | A2: any JSON-RPC message a downstream server sends |
| `client_messages` | Any JSON-RPC message a client sends the front end |
| `repeated_keys` | A2 and a client: a message that repeats a key, to be read two ways (#336) |
| `journal_entry` | Whoever can write the store: an entry changed to a text another reader reads as something else (#425) |
| `tools_list_pages` | A2; "Resource exhaustion": `tools/list` pages against the listing caps (CON-003) |
| `http_body` | A2; "Resource exhaustion": an HTTP answer body, whatever length it declares (CON-001) |
| `meta_tool_arguments` | A3; "Secret exfiltration" (#146): the meta-tools' arguments, and the errors that quote them |
| `lock_parse` | I4 (CON-004): a `callgate.lock` edited by hand or by a merge, which `serve` reads before it offers any tool |
| `approval_answer` | B4, I3 (APP-005): an approval answer from the local callback, `approvals watch --json` or an MCP client, which decides whether a call is made |
| `approval_body` | B4, B1 (APP-005, #428): the approval request body a program decides from, which renders arguments a model or a script wrote (`arguments_json`) |
| `approval_token` | B4, I3 (APP-003): an approval token as a channel returns it, `v1.<key id>.<base64url tag>`, checked before it authorizes a call |
| `key_ring` | I3 (APP-003): `callgate.approval-key` and `callgate.resume-key` as a file or the environment holds them, which `serve` reads before it signs or checks anything |
| `request_state` | B4, I3 (APP-005): the `requestState` an MCP client echoes back, which names the request and, for a stored run, the run it resumes |
| `redact_json` | A2, "Secret exfiltration" (CRD-003): an all-digit secret written as a JSON number in any notation, or as a number string, anywhere in a JSON value the redactor reads |
| `traceparent` | A client's `_meta.traceparent`, which becomes the parent of a run's exported span (JRN-006) |
| `plan_extract` | A3 (the model writes scripts), "Resource exhaustion": any script the plan preview parses before it runs, against its bounds on nesting, chains and sites (APP-001) |
| `protected_paths` | I4 (GAT-002, #297): every string of a call's arguments, read as Node, Python, URL and C readers and the kernel's `/proc` and `/dev` links read it, against callgate's own files and directories; `cargo xtask protected-diff` runs the real readers in CI |
| `policy_fixtures` | A fixture file for `callgate policy test`, which whoever sent the suite wrote (GAT-008) |
| `policy_call` | A call for `callgate policy explain`, which may be built from a model's call or a server's tool (GAT-008) |
| `typecheck_request` | A3 (the model writes scripts), "Resource exhaustion": any script the type checker parses before a run, against a server's stubs (EXE-005) |
| `typecheck_answer` | A3, B1/B2: what a type checker that a script took over writes back to `serve`, including a length prefix claiming 4 GiB (EXE-005) |

## Planned cases

Cases for features that do not exist yet. Each becomes a test, and a row above, with the feature.

- Approval text (APP-003): the same text in an approval request cannot forge or hide part of the request.
