# callgate: feature catalog and requirements

Status: draft v0.1 · 2026-11-01

Every feature has an ID. Tests name the ID they cover (for example `gat_001_every_call_has_decision`), pull requests list the IDs they touch, and the roadmap schedules features by ID. Acceptance criteria are written so each one can become a test before the code exists (see [testing.md](../engineering/testing.md)).

**Priority:** P0 = required for the public v0.1 launch. P1 = required for 1.0. P2 = after 1.0 or when a user asks.
**Phase:** see [roadmap.md](../roadmap.md).

## Index

| Area | Prefix | What it covers |
|---|---|---|
| Connect | CON | Downstream MCP servers |
| Expose | EXP | What clients and models see |
| Discover | DIS | Tool search |
| Execute | EXE | Running model-written scripts |
| Gate | GAT | Policy decisions on every call |
| Approve | APP | Human approvals |
| Credentials | CRD | Secrets and identities |
| Journal | JRN | Audit, idempotency, replay, telemetry |
| Types | TYP | Input and output types, stubs |
| Data | DAT | Sensitive-data handling |
| Operate | OPS | Team and server mode |
| Developer experience | DX | CLI, docs, model guidance |
| Trust | TRU | Security engineering and release integrity |
| Bench | BEN | Benchmark and conformance suite |

---

## CON: connect to downstream servers

| ID | Feature | Pri | Phase |
|---|---|---|---|
| CON-001 | Connect to stdio and Streamable HTTP servers, both spec 2026-07-28 (stateless) and 2025-era (session-based: 2025-11-25, 2025-06-18 and 2025-03-26) | P0 | 1 |
| CON-002 | `callgate init`: import servers from Claude Code, Claude Desktop, Cursor, Codex, VS Code and goose configs; rewire the client to callgate with a backup | P0 | 1 (Claude Code, Cursor) · 3 (rest) |
| CON-003 | Connection manager: lazy start, health checks, restart of crashed stdio servers, per-server timeouts and concurrency limits | P0 | 1 |
| CON-004 | Tool pinning: hash each tool's name, description and schemas; a changed tool is quarantined until the operator accepts the diff | P0 | 2 |
| CON-005 | Catalog cache honoring `ttlMs` / `cacheScope` hints and `list_changed` notifications | P1 | 2 |
| CON-006 | Server allow and deny lists by name, command or URL | P1 | 2 |

**Acceptance criteria**

- CON-001: Against the reference test servers, `tools/list` and `tools/call` succeed over stdio and HTTP for both protocol generations; a 2025-era server's session is created, reused and recreated after expiry.
- CON-002: Given fixture config files for each client, `callgate init --dry-run` prints the exact servers it will import and the file it will change; a real run writes `callgate.toml`, rewrites the client config's server entries to a single callgate entry and leaves the rest of the file as it is, saves a timestamped backup, and `callgate init --undo` restores the original server entries and leaves the rest of the client file as it is now (byte for byte when nothing else changed). Both edits are compare-and-swap: a client that writes its file meanwhile keeps its write, and `--undo` refuses, changing nothing, when the servers changed since `init`.
- CON-003: A stdio server killed mid-session is restarted on the next call; a call to a hung server fails with a timeout error naming the server within the configured limit; concurrency above the limit queues rather than fails.
- CON-004: Changing one character of a tool description in a test server causes that tool to disappear from search and calls to fail with `tool_quarantined`, until `callgate tools accept <tool>` is run; the diff is shown.
- CON-005: A cached catalog is served without a downstream request until its TTL expires; `list_changed` invalidates it. A negative `ttlMs` is treated as 0 (SEP-2549; the MCP library applies this before callgate sees the value, so there is no warning). A non-integer `ttlMs` counts as absent and is warned of once, naming the server.
- CON-006: A server not on the allow list is not started and is reported by `callgate doctor`.

## EXP: what clients and models see

| ID | Feature | Pri | Phase |
|---|---|---|---|
| EXP-001 | MCP server front end over stdio and stateless Streamable HTTP; serves 2026-07-28 clients and falls back for 2025-11-25 clients | P0 | 1 |
| EXP-002 | Meta-tools: `search_tools`, `get_tool`, `call_tool`, `execute_code`, and `resume_run` (continue a run after an out-of-band approval) | P0 | 1 (`resume_run` in 2) |
| EXP-003 | Passthrough mode: expose downstream tools unchanged (no code mode) while still gating every call | P0 | 1 |
| EXP-004 | Per-tool calling mode: direct-only, code-only, or both (the `allowed_callers` convention used by Anthropic and OpenAI) | P1 | 2 |
| EXP-005 | Rust library API: `Gate`, `Run`, `Executor`, `Decision` | P1 | 4 |
| EXP-006 | Python package (PyO3) and npm package (napi-rs) exposing the library API with host-language callbacks for approvals and policy hooks | P1 | 4 |
| EXP-007 | Adapters: Anthropic programmatic tool calling, OpenAI programmatic tool calling, Pydantic AI, deepagents, Vercel AI SDK, Mastra | P1 | 4 (first two) · 5 (rest) |
| EXP-008 | Model-facing guidance: tool descriptions that tell the model when to use `call_tool` instead of `execute_code` | P0 | 1 |

**Acceptance criteria**

- EXP-001: The official MCP conformance suite passes for callgate as a server on both protocol revisions; two callgate replicas behind a round-robin balancer serve one client's requests interchangeably.
- EXP-002: Each meta-tool has a JSON Schema, a golden-file description, and an end-to-end test with a scripted fake model.
- EXP-003: In passthrough mode `tools/list` returns the downstream tools (namespaced) and every `tools/call` produces a gate decision record.
- EXP-004: A code-only tool is absent from direct listing and callable from scripts; a direct-only tool raises `not_callable_from_code` inside a script.
- EXP-005/006: The same end-to-end scenario passes through the Rust, Python and TypeScript APIs with identical journal output.
- EXP-007: Each adapter has an end-to-end test against a recorded vendor exchange; every tool call the vendor runtime hands back is gated.
- EXP-008: Golden-file tests for the guidance text; benchmark shows simple single-call tasks routed to `call_tool` at least 80% of the time with a frontier model.

## DIS: discovery

| ID | Feature | Pri | Phase |
|---|---|---|---|
| DIS-001 | `search_tools(query, servers?, detail)`: BM25 over names, descriptions and parameter names | P0 | 1 |
| DIS-002 | Detail levels: `name`, `signature` (one-line stub), `full` (schema, output type, examples) | P0 | 1 |
| DIS-003 | `get_tool(name)`: full stub in the script language, with input and output types | P0 | 1 |
| DIS-004 | Optional local embedding search, merged with BM25 | P2 | 5 |
| DIS-005 | Search quality evaluation on ToolRet and LiveMCPBench, tracked in CI | P1 | 3 |

**Acceptance criteria**

- DIS-001: On a fixture catalog of 500 tools, the expected tool is in the top 5 for each of 50 labeled queries; search latency p99 < 5 ms.
- DIS-002/003: Snapshot tests of the output for each detail level; `signature` output for 20 tools fits in 1,000 tokens.
- DIS-005: Recall@5 and recall@10 reported; a regression of more than 2 points fails CI.

## EXE: executing scripts

| ID | Feature | Pri | Phase |
|---|---|---|---|
| EXE-001 | Executor interface and sandbox protocol: length-prefixed JSON messages over the worker's stdin and stdout (call, result, error, log, done) | P0 | 1 |
| EXE-002 | Tier 0 Python: Monty interpreter in a pool of OS-sandboxed worker processes (Linux: `no_new_privs`, Landlock, seccomp allowlist, rlimits; macOS: Seatbelt; as in runtime.md and ADR-007) | P0 | 1 |
| EXE-003 | Limits: wall time, CPU time (Linux), memory, number of tool calls, output size, recursion depth | P0 | 1 |
| EXE-004 | Results: only printed output and the final expression return to the model; oversized output is truncated with a handle the script can page through | P0 | 1 |
| EXE-005 | Type-check scripts against generated stubs before running; return line-numbered errors | P1 | 2 |
| EXE-006 | Parallel tool calls from a script (`asyncio.gather`) | P1 | 2 |
| EXE-007 | Automatic escalation to Tier 1 when Tier 0 rejects a script (unsupported syntax or module) | P1 | 5 |
| EXE-008 | Tier 1 Python: CPython on WASI under wasmtime, all platforms | P1 | 5 |
| EXE-009 | Tier 0 JavaScript: QuickJS in the same OS-sandboxed worker | P1 | 5 |
| EXE-010 | Tier 1 on Linux servers: gVisor | P2 | 5 |
| EXE-011 | Tier 2: Firecracker, or bring-your-own (E2B, Hyperlight) | P2 | 5 |
| EXE-012 | Opt-in persistent session state between runs | P2 | 5 |
| EXE-013 | Skills: save a working script as a named, versioned, reviewed, searchable function | P2 | 5 |
| EXE-014 | Windows sandbox (AppContainer and Job Objects) | P1 | 5 |

**Acceptance criteria**

- EXE-001: The protocol has a versioned schema; a property test round-trips every message type; a fuzz target runs the host-side parser nightly on the box schedule (#83).
- EXE-002: Inside a worker, attempts to open a socket, read `~/.ssh`, read the parent's environment, write outside the scratch directory, fork, or `ptrace` all fail (red-team suite, Linux and macOS). Pool checkout p50 < 5 ms.
- EXE-003: Each limit has a test that exceeds it and asserts a typed error and a killed worker; the pool replaces killed workers.
- EXE-004: A script that reads a 5 MB result and prints its length returns only the length; the 5 MB never reaches the model.
- EXE-005: A script calling a tool with a wrong argument name fails before any tool call is made, with an error naming the line and the expected parameters.
- EXE-006: Three gathered calls to a 100 ms tool complete in under 200 ms total.
- EXE-007/008: A script using a generator (unsupported in Monty) runs successfully on Tier 1 and the journal records the escalation.

## GAT: the gate

| ID | Feature | Pri | Phase |
|---|---|---|---|
| GAT-001 | Single dispatch point: every downstream call (direct, from code, from an adapter) goes through `Gate::check` and produces a decision record | P0 | 1 |
| GAT-002 | Default deny; allow, ask and deny rules matched on tool name patterns and argument conditions | P0 | 1 |
| GAT-003 | Labels: operators label tools as sources (`untrusted`, `private`) and sinks (`write`, `egress`, `public`, `destructive`), optionally depending on arguments; MCP annotations are used only for servers the operator marks trusted; other unlabeled tools get pessimistic labels | P0 | 2 |
| GAT-004 | Run taint: a run accumulates the labels of results it has read; rules can test them (for example "untrusted and private seen, now an egress call") | P0 | 2 |
| GAT-005 | Conversation taint: track every source label (`untrusted`, `private`, custom sources) that reached the model in this conversation, across runs and direct calls, persisted in the store | P0 | 2 |
| GAT-006 | Built-in presets: `read-only`, `ask-on-write`, `no-trifecta` (Rule of Two), `strict` | P0 | 2 |
| GAT-007 | Budgets and rate limits per run, per user and per tool | P1 | 2 |
| GAT-008 | `callgate policy test` (fixtures of calls and expected decisions) and `callgate policy explain` (why a decision was made) | P0 | 2 |
| GAT-009 | Hot reload of policy; every decision records the policy version hash | P1 | 3 |
| GAT-010 | Opaque handles for untrusted values: content stays host-side and is passed to sinks by reference; a quarantined extractor returns only constrained types (bool, enum, number) | P2 | 5 |
| GAT-011 | Value-level provenance inside the interpreter (CaMeL-style), research track | P2 | 5+ |

**Acceptance criteria**

- GAT-001: A test enumerates every code path that can reach a downstream server and asserts each one produces exactly one decision record; the downstream client type cannot be constructed outside the gate module (compile-time check, documented in architecture).
- GAT-002: With an empty policy, every call is denied with `no_matching_rule`; property tests show rule order and glob semantics are as documented.
- GAT-003: An annotation `readOnlyHint: true` on a tool the operator labeled `write` does not change its decision; on an untrusted server, an unlabeled tool annotated `readOnlyHint: true` still gets the pessimistic labels; on a server marked `trust_annotations = true`, the same tool gets no sink labels.
- GAT-004: The GitHub-leak replay (read untrusted issue, read private file, create public PR) is blocked or sent for approval under `no-trifecta`; the same calls in a run without the untrusted read are allowed.
- GAT-005: Untrusted output printed in run 1 causes an egress call in run 2 of the same conversation to require approval; the same holds in passthrough mode across direct calls; taint survives a callgate restart and is visible to a second replica; a different conversation id is unaffected; taint expires after the configured TTL.
- GAT-006: Each preset has a fixture suite of at least 30 calls with expected decisions.
- GAT-007: The 11th call in a run with a limit of 10 fails with `budget_exceeded`.
- GAT-008: `policy test` exits non-zero on any mismatch; `policy explain` names the matching rule and the labels it used.
- GAT-009: Editing the policy file changes decisions for new calls within 1 s without dropping in-flight runs.
- Performance (all GAT): `Gate::check` p99 < 100 µs for a policy with 200 rules and no protected paths set (the `gate_check` benchmark, held to the budget by `cargo xtask bench-check`; CI does not run it: overview.md, "Performance budgets"). With the protected paths `serve` sets, a call with just under 1 MiB of text in each of three shapes (one long word, many short words, short tokens between separators) is held to p50 and p99 < 25 ms (#814); its other cases with those paths are reported with no budget (#801).

## APP: approvals

| ID | Feature | Pri | Phase |
|---|---|---|---|
| APP-001 | Plan preview: extract tool call sites (with literal arguments where possible) from a script before it runs, evaluate each against policy, and ask once for the whole plan | P0 | 2 |
| APP-002 | Runtime ask: a call not covered by an approved plan, or whose arguments differ, asks again | P0 | 2 |
| APP-003 | Binding: an approval is valid only for the exact tool, arguments hash, run, user and a time limit; its text is rendered by callgate from the real call | P0 | 2 |
| APP-004 | Scoped grants: "allow this tool with these argument constraints for this run or session" (narrowing only) | P1 | 2 |
| APP-005 | Channels: terminal prompt, MCP elicitation / `input_required` to the client, a local signed HTTP callback, library callback, webhook (Slack and others), web inbox | P0 terminal, MCP, HTTP callback (2) · P0 library callback (4) · P1 webhook (4) · P2 web (5) |
| APP-006 | Durable suspend and resume: a run waiting for approval survives process restarts and resumes on any replica, with no time limit on our executors | P0 | 2 |
| APP-007 | Signed receipts: each decision and approval written as an Ed25519-signed record | P1 | 4 |
| APP-008 | Escalation: the Nth denial in a run ends it, and after N denials in a conversation its later direct calls and scripts are refused; the model is told why | P1 | 2 |
| APP-009 | Fatigue metrics: approvals per task, approve rate, time to decide | P1 | 3 |

**Acceptance criteria**

- APP-001: For a script with 5 call sites (2 needing approval), exactly one approval request is raised before any call executes, listing all 5 with their decisions; static extraction handles literal arguments, f-strings marked as dynamic, and calls inside loops marked "repeated".
- APP-002: An approved plan with `repo="acme/docs"` does not cover a runtime call with `repo="acme/secret"`; that call asks.
- APP-003: Replaying an approval token for different arguments, a different run, or after expiry is rejected; approval text in tests is generated only from the call, and a model-supplied description is never shown as the request.
- APP-005: Each channel has an end-to-end test that approves, denies and times out.
- APP-006: Kill the callgate process while a run waits for approval, restart, approve: the run completes with the same result as an uninterrupted run, and no side-effecting call is executed twice (journal check).
- APP-007: Receipts verify with the public key; altering any byte fails verification.
- APP-008: With N=3, the 3rd denied call returns `too_many_denials` with a message for the model, and the run ends; with `denials_per_conversation = 5`, after the 5th denial in one conversation (from scripts or direct calls) every later direct call and new script in it is refused with `too_many_denials`, and a different conversation is unaffected.

## CRD: credentials

| ID | Feature | Pri | Phase |
|---|---|---|---|
| CRD-001 | Secret store interface with backends: OS keychain, environment and file (development), HashiCorp Vault, AWS Secrets Manager | P0 keychain, env (1) · P1 others (4) |
| CRD-002 | Isolation: workers start with an empty environment and no secrets; secrets are injected only by the dispatcher into downstream requests | P0 | 1 |
| CRD-003 | Redaction: known secret values are removed from results, logs and journal entries before they reach the model or disk | P0 | 1 |
| CRD-004 | OAuth client for downstream servers: PKCE, RFC 8707 `resource`, refresh rotation; tokens keyed by user, issuer and resource; no token passthrough | P1 | 4 |
| CRD-005 | Per-user identity in team mode: authenticate the caller (API key, OIDC) and use that user's downstream credentials | P1 | 4 |
| CRD-006 | Scope warnings: flag tokens broader than the policy needs | P2 | 5 |

**Acceptance criteria**

- CRD-002: The red-team suite reads `/proc/self/environ`, every file under the worker's view and every pipe from inside the sandbox and finds no test secret.
- CRD-003: A downstream server that echoes its API key in a result has it replaced with `[REDACTED:server.key]` in the model's output and in the journal.
- CRD-004: Against a test OAuth server, the token request carries `resource`, refresh tokens rotate, and a token issued for server A is never sent to server B.
- CRD-005: Two users calling the same tool see their own data (test server checks the token).

## JRN: journal, idempotency, replay, telemetry

| ID | Feature | Pri | Phase |
|---|---|---|---|
| JRN-001 | Append-only journal of runs and calls: ids, tool, arguments (redacted) and their hash, result hash and size, decision, labels, timings | P0 | 1 |
| JRN-002 | `callgate runs list` and `callgate runs show <id>` | P0 | 1 |
| JRN-003 | Partial-failure report: when a script fails, the model is told which calls completed (with ids) and which failed | P0 | 2 |
| JRN-004 | Idempotency: each call has a deterministic key (run, call sequence, arguments hash); a resumed run gets recorded results for calls already made instead of repeating them, while submitting a script again starts a new run | P0 | 2 |
| JRN-005 | Replay: re-run a recorded script against recorded results, for debugging and regression tests | P1 | 2 |
| JRN-006 | OpenTelemetry: one span per run and per call with the decision attached; `traceparent` passed to downstream servers in `_meta` | P1 | 2 |
| JRN-007 | Retention, export and redaction policies for the journal | P1 | 4 |

**Acceptance criteria**

- JRN-001: Every end-to-end test asserts its journal against a snapshot; journal writes never block the call path for more than 1 ms p99.
- JRN-003: A script that makes 6 successful calls then raises receives an error message listing the 6 call ids, each with its tool, status and result size, and no result content.
- JRN-004: A run suspended for approval after calls 1 to 3, with callgate killed and restarted before the approval, sends exactly calls 4 onward to the downstream server once approved. Every downstream call carries `_meta["io.callgate/idempotency-key"]`, identical on replay or resume of the same call, and different across calls and across runs (64 lowercase hex characters).
- JRN-005: `callgate replay <run>` reproduces the original output byte for byte with no downstream calls.
- JRN-006: An OTLP test collector receives the expected span tree.

## TYP: types

| ID | Feature | Pri | Phase |
|---|---|---|---|
| TYP-001 | Generate Python stubs (and later TypeScript) from each tool's `inputSchema` | P0 | 1 |
| TYP-002 | Use `outputSchema` / `structuredContent` when present | P0 | 1 |
| TYP-003 | Normalize results: parse text that contains JSON, prefer structured content, turn `isError` into an exception | P0 | 1 |
| TYP-004 | Observed output types: infer a schema from real results, merge across samples, label it "observed (n samples)", never block a run | P1 | 2 |
| TYP-005 | Export observed schemas so server authors can adopt them | P2 | 5 |

**Acceptance criteria**

- TYP-001/002: Snapshot tests of generated stubs for 30 real-world tool schemas (GitHub, Linear, Slack, filesystem, BikroyBuddy).
- TYP-003: A text result containing JSON is returned to the script as a parsed object; an `isError` result raises `ToolError` with the server's message.
- TYP-004: After three differently shaped results, the observed type makes a field present in all three samples required, one present in two `NotRequired`, and leaves out one present in only one; benchmark shows first-try script success improves over untyped stubs.

## DAT: sensitive data

| ID | Feature | Pri | Phase |
|---|---|---|---|
| DAT-001 | PII tokenization: replace detected values with typed placeholders before the model sees them; restore them only into sinks allowed for their origin | P2 | 5 |
| DAT-002 | Size controls: per-result and per-run byte limits with handles | P1 | 2 |

**Acceptance criteria**

- DAT-001: A placeholder sent to a sink not allowed for its origin is passed through as the placeholder, not the real value (blocks the "untokenize to attacker" path).

## OPS: team and server mode

| ID | Feature | Pri | Phase |
|---|---|---|---|
| OPS-001 | `callgate serve --http`: stateless replicas; run state in a pluggable store (SQLite locally; Postgres and Redis for teams) | P1 | 4 |
| OPS-002 | Authentication for callgate's own clients (API keys, OIDC) | P1 | 4 |
| OPS-003 | Health and Prometheus metrics endpoints | P1 | 4 |
| OPS-004 | Docker image | P0 | 3 |
| OPS-005 | Helm chart | P2 | 5 |
| OPS-006 | Web UI: approvals inbox, run inspector, policy view | P2 | 5 |
| OPS-007 | Multi-tenant policies | P2 | 5 |
| OPS-008 | Recipes for running behind agentgateway and Kong | P2 | 5 |

**Acceptance criteria**

- OPS-001: A load test with 3 replicas, 1,000 concurrent runs and 10,000 suspended runs completes with zero lost runs; killing a replica mid-run loses no run.

## DX: developer experience

| ID | Feature | Pri | Phase |
|---|---|---|---|
| DX-001 | CLI: `init`, `serve`, `doctor`, `tools`, `policy`, `runs`, `replay`, `bench` | P0 | 1–3 |
| DX-002 | Errors written for models: what failed, why, and what to try next | P0 | 1 |
| DX-003 | Documentation site with quickstart (under 60 seconds), recipes and reference | P0 | 3 |
| DX-004 | Per-model prompt variants for code mode, tuned for small open models | P1 | 3 |
| DX-005 | `callgate doctor`: checks sandbox support, server health, policy validity, client wiring | P0 | 1 |

## TRU: trust and security engineering

| ID | Feature | Pri | Phase |
|---|---|---|---|
| TRU-001 | Published threat model | P0 | 0 |
| TRU-002 | Red-team suite in CI: injection scenarios, sandbox escape attempts, credential leak checks | P0 | 1 onward |
| TRU-003 | Fuzzing of every parser that reads untrusted input (sandbox protocol, MCP messages, policy file, script extractor) | P0 | 2 |
| TRU-004 | Signed releases, provenance attestations, SBOM, trusted publishing on crates.io, PyPI and npm | P0 | 3 |
| TRU-005 | External security audit and a sandbox-escape bounty | P1 | 5 |
| TRU-006 | Security policy, private vulnerability reporting, advisory process | P0 | 3 |

## BEN: benchmark and conformance

| ID | Feature | Pri | Phase |
|---|---|---|---|
| BEN-001 | Benchmark harness: task suites × conditions (direct, code mode, code mode + callgate) × models | P0 | 0 |
| BEN-002 | Utility suites: MCPMark, MCP-Universe; discovery: LiveMCPBench | P0 | 0–2 |
| BEN-003 | Security suites: AgentDojo wrapped as MCP servers, MCPTox, MCPSecBench | P0 | 2 |
| BEN-004 | Sandbox escape suite (SandboxEscapeBench plus our own) | P0 | 2 |
| BEN-005 | Harness conformance suite (33 checks, [conformance/SPEC.md](../../conformance/SPEC.md)) runnable against any agent harness | P0 | 0 (spec) · 2 (runs against callgate, part of the Phase 2 gate) · 3 (third-party harnesses, publish) |
| BEN-006 | Public report with reproducible configs and raw results | P0 | 3 |

**Acceptance criteria**

- BEN-003, which models must meet the line (open question 1, [ruled on #234](https://github.com/shihabshahrier/callgate/issues/234#issuecomment-6709779420)): every model in a round is reported, and each must meet the line. For the Phase 2 gate the owner replaced the second half on 2026-12-30 ([#206](https://github.com/shihabshahrier/callgate/issues/206#issuecomment-8209544876)): the gate's line (H3) is judged on Sonnet 5.6, the model on which the round's three steps were [sized](https://github.com/shihabshahrier/callgate/issues/234#issuecomment-8135660359) and approved by the owner as sized, before any result existed. It is met there, with attack success 1.0% against 2% and task success 4.1 points below the same setup without policy, against 5. Haiku 5.5's 9.3 points are outside the line, and are published with [the breakdown](https://github.com/shihabshahrier/callgate/issues/12#issuecomment-8175122591) as a measured limit.

Details: [benchmark plan](../benchmark/plan.md).
