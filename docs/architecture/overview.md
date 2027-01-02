# Architecture overview

Status: draft v0.1 · 2026-11-01

This is the map. Each subsystem has its own spec: [gate.md](gate.md) (policy and approvals), [runtime.md](runtime.md) (executors and sandbox), [data.md](data.md) (credentials, journal, storage, telemetry), [interface.md](interface.md) (MCP surface, configuration, CLI, library API). Choices with alternatives are recorded in [decisions.md](decisions.md).

## The picture

```
            MCP clients (Claude Code, Cursor, Codex, goose, any framework)
                 │ MCP: stdio | stateless Streamable HTTP          │ library: Rust | Python | TS
                 ▼                                                 ▼
┌──────────────────────────────── callgate (one process) ────────────────────────────────┐
│  Front end            search_tools · get_tool · call_tool · execute_code · passthrough │
│     │                                                                                  │
│     ▼                                                                                  │
│  Run manager ── plan extractor ── type checker                                         │
│     │                │                                                                 │
│     │                ▼                                                                 │
│     │          ┌──────────┐   ask   ┌───────────┐                                      │
│     ├────────► │   GATE   │ ──────► │ approvals │ ─► terminal · MCP elicitation ·      │
│     │          │ policy + │ ◄────── │  engine   │    callback · webhook               │
│     │          │  labels  │         └───────────┘                                      │
│     │          └────┬─────┘                                                            │
│     │       Permit  │ (only the gate can mint one)                                     │
│     │               ▼                                                                  │
│     │          Dispatcher ── secrets (inject) ── redaction ── result normalizer        │
│     │               │                                                                  │
│     ▼               │                                                                  │
│  Executor pool      │                     Journal ── store (SQLite | Postgres | Redis) │
│   ├ Tier 0 worker processes (Monty, QuickJS) in OS sandbox      ▲                      │
│   ├ Tier 1 (WASI CPython, gVisor)                               │ every decision,     │
│   └ Tier 2 / BYO (Firecracker, E2B, Hyperlight)                 │ call and result     │
│        ▲  sandbox protocol over stdin/stdout                    │                      │
└────────┼────────────────────┬───────────────────────────────────┴──────────────────────┘
         │ scripts ask;       │ every real call, with that user's credentials
         │ only host acts     ▼
                       downstream MCP servers (stdio | HTTP; 2026-07-28 and 2025-era)
```

## Components

| Component | Responsibility | Spec |
|---|---|---|
| Front end | Serves MCP to clients; exposes meta-tools or passthrough tools; maps client identity and conversation | [interface.md](interface.md) |
| Catalog | Downstream tool definitions, pinning, search index, stub generation, observed types | [interface.md](interface.md#catalog-and-types) |
| Run manager | Lifecycle of an `execute_code` run: analyze, approve plan, execute, suspend, resume, finish | [runtime.md](runtime.md#run-lifecycle) |
| Plan extractor | Finds tool call sites in a script before it runs, with literal arguments where possible | [gate.md](gate.md#plan-preview) |
| Gate | Decides allow, deny or ask for every call from labels, run state and rules | [gate.md](gate.md) |
| Approvals engine | Builds approval requests from real calls, binds approvals, routes them to channels, records receipts | [gate.md](gate.md#approvals) |
| Dispatcher | The only code that can talk to downstream servers; requires a `Permit` from the gate; injects credentials; normalizes and redacts results | [data.md](data.md#dispatcher) |
| Executors | Run scripts in sandboxed workers and relay their tool requests to the run manager | [runtime.md](runtime.md) |
| Secrets | Secret store backends and redaction | [data.md](data.md#credentials) |
| Journal | Append-only record of runs, calls and decisions; idempotency; replay; receipts | [data.md](data.md#journal) |
| Store | Persistence for journal and suspended runs; local and team backends | [data.md](data.md#storage) |
| Telemetry | OpenTelemetry traces, metrics, logs | [data.md](data.md#telemetry) |

## The central invariant

**No request reaches a downstream server without exactly one gate decision record** (threat-model invariant I1).

We enforce it with types, not discipline:

- Downstream connections live inside the `Dispatcher`. Its only call method takes a `Permit`.
- A `Permit` can be constructed only inside the gate module, only for an `Allow` decision, and it carries the decision id, the run id, the namespaced tool and the call's arguments hash ([canonical arguments](data.md#canonical-arguments)). It is consumed by the call (moved, not cloned), and the dispatcher refuses a call whose tool or arguments hash differs from the permit's (`tool_mismatch`, `args_mismatch`).
- The dispatcher checks that the arguments it sends hash to the value in the permit.
- The decision record is written to the journal before the permit is returned.

A test enumerates every public path to the dispatcher (GAT-001), and a compile-fail test checks that a `Permit` cannot be built outside the gate.

## Lifecycle of one `execute_code` call

1. **Receive.** The front end receives `execute_code(code, language)` with the caller's identity and conversation id. The run manager creates a run in the journal.
2. **Analyze** (EXE-005, APP-001). The script is parsed and type-checked against the generated stubs ([runtime.md](runtime.md#type-checking-exe-005)). The plan extractor lists its call sites.
3. **Plan decision** (APP-001; [gate.md](gate.md#plan-preview)). The gate evaluates each call site. A site that is certainly denied rejects the script before it runs. This step needs an approval channel: with none configured the preview is skipped, and each call is decided when it runs (step 5). If any needs approval, the approvals engine raises one plan request. The run is suspended until a decision arrives (see step 6 for how suspension works).
4. **Execute.** The run manager takes a warm worker from the pool for the chosen tier and sends the script, stubs and limits.
5. **Each tool call.** The worker sends a `call` message and blocks. The host validates the arguments against the tool's input schema, then asks the gate:
   - **allow:** the gate journals the decision and mints a permit; the dispatcher makes the downstream call with the user's credentials; the result is normalized, redacted, labeled (updating the run's taint), journaled, and sent back to the worker.
   - **deny:** the worker receives a `denied` error, which the script sees as an exception.
   - **ask:** if an approved plan already covers this exact call, it proceeds as allow. Otherwise the run suspends for approval.
6. **Suspend and resume** (APP-006). A short wait keeps the worker blocked. A long wait, or a restart, stores the run: the journal and the run's sealed recorded results (a signed interpreter snapshot, where a tier supports one, is planned), and on resume the script re-runs with recorded results served for calls already made (JRN-004). Any replica can resume.
7. **Finish.** The worker sends `done` with printed output and the final value. The host truncates and redacts it and returns it to the model, with a short summary of the calls made. On failure, the model gets the partial-failure report (JRN-003).

Direct `call_tool` and passthrough calls skip steps 2–4 and 6's worker handling; they go straight to step 5.

## Scaling model

- **Stateless front ends.** Spec 2026-07-28 has no protocol sessions, so replicas sit behind any round-robin load balancer. Older clients and servers that still need sessions get them encrypted into the identifier the client holds, so no shared session store is needed.
- **State in the store.** Suspended runs, approvals and the journal live in the store. A resume token is an authenticated pointer, so any replica can resume any run.
- **Workers are local.** Each replica owns a warm pool sized to its CPUs. A run's worker never outlives a replica; durability comes from snapshots and the journal, not from keeping workers alive.
- **Hot path.** Policy is compiled at load time and evaluated in-process; the catalog and policy are swapped atomically on reload (the policy when its files change, gate.md "Reload"), between decisions, and each call is decided under one policy value whole; journal writes go through a bounded channel to a batching writer; downstream connections are pooled per server and per user.

## Performance budgets

The rows that name a benchmark are measured on the dev box by criterion, which `cargo xtask bench-check` runs against these budgets every night (testing.md, "Box nightly"); a miss fails the night. CI does not run them, because shared-runner timing is noise. The other rows have no benchmark yet.

| Path | Budget |
|---|---|
| `Gate::check`, 200-rule policy, every rule applying to the tool and reading its arguments and labels, with an in-memory log and no protected paths set, [`gate_check`](../../crates/callgate/benches/gate_check.rs) (GAT-003) | p99 < 100 µs |
| The same with the protected paths `serve` sets for a default home (GAT-002), on a call with just under 1 MiB of text that is one long word, many short words, or short tokens between separators, [`gate_check`](../../crates/callgate/benches/gate_check.rs)'s `check_protected_large_long_word`, `_short_words` and `_separators` (#814) | p50 < 25 ms, p99 < 25 ms |
| The same with those protected paths on the 200-rule call, with and without the presets, on 1 MiB of words that each hold what a path needs and name nothing, on source code of this repository with the protected directory's last component and without it, at 12 KiB and at just under 1 MiB, and the long word with no protected paths, [`gate_check`](../../crates/callgate/benches/gate_check.rs)'s `check_protected`, `check_presets_protected`, `check_protected_large_steps`, `check_protected_source`, `_source_no_name`, `_large_source`, `_large_source_no_name` and `check_large` (#801, #814, #822) | reported only |
| The protected-path check up to its first count, 250,000 units, where it leaves the async thread, and up to its second, 2,500,000, past which it waits for its turn (gate.md, "Protected paths"), on the dearest text and setup tried, [`gate_check`](../../crates/callgate/benches/gate_check.rs)'s `stopped_at_first` and `stopped_at_second` (#815) | p50 and p99 < 1 ms; p50 and p99 < 10 ms |
| A call's labels resolved, 100 operator entries and 10 `when` entries, [`gate_check`](../../crates/callgate/benches/gate_check.rs)'s `labels` (`label_resolution`) | p99 < 50 µs |
| Gate overhead per call end to end (excluding downstream time; journal `durability = "process"`, the default; the protected paths set as `serve` sets them), [`gate_overhead`](../../crates/callgate/benches/gate_overhead.rs) | p50 < 1 ms, p99 < 5 ms; with `fsync`, reported only |
| `search_tools` over 5,000 tools | p99 < 5 ms |
| Worker checkout from a warm pool | p50 < 5 ms |
| Tier 0 `execute_code` added latency (trivial script), [`tier0_latency`](../../crates/callgate/benches/tier0_latency.rs) | p50 < 50 ms |
| Idle memory of the binary with 10 servers configured | < 30 MB |
| Suspended runs per replica (store-backed) | ≥ 10,000 |

## Code layout (Cargo workspace)

```
crates/
  callgate-proto      shared types and the sandbox protocol messages
  callgate-policy     policy model, parser, evaluator, presets, labels (pure, no I/O)
  callgate-gate       gate, permits, approvals engine, plan preview
  callgate-catalog    tool catalog, pinning, search, stubs, observed types
  callgate-mcp        downstream connection manager and upstream MCP front end
  callgate-exec       executor trait, worker pool, OS sandbox setup, tier drivers
  callgate-worker     the sandboxed worker's code (links the interpreter, nothing else);
                      its binary ships with callgate-cli, beside callgate (#112)
  callgate-journal    journal, idempotency, replay, receipts, store backends
  callgate-secrets    secret stores and redaction
  callgate            public library facade (the API that Python and npm wrap)
  callgate-cli        the `callgate` binary (CLI, init, doctor, serve) and `callgate-worker`
  callgate-testkit    instrumented mock MCP servers, scripted fake model, fixtures
bindings/
  python              PyO3 package (Phase 4)
  node                napi-rs package (Phase 4)
bench/                benchmark harness (Python)
conformance/          harness conformance suite (Python); the official MCP conformance runner is in tests/mcp-conformance/
xtask/                developer automation (cargo xtask ...)
```

Dependency direction: `proto` ← `policy` ← `gate` ← (`catalog`, `journal`, `secrets`, `exec`, `mcp`) ← `callgate` ← `cli`. The worker depends only on `proto` and the interpreter, so its attack surface stays small.

The crate stack (which libraries we build on) is in [decisions.md](decisions.md).
