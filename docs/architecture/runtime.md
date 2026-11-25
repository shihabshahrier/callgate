# Runtime: executors, workers and the sandbox

Status: draft v0.1 · 2026-11-01 · requirements EXE-*, APP-006, JRN-004

## Goals

- A script can only **ask** for tool calls; the host makes them. The worker holds no credentials, no network, no filesystem.
- Every tier speaks the same sandbox protocol, so the gate, journal and approvals never care which tier ran the code.
- Defense in depth: the interpreter is one boundary; an OS sandbox around the worker process is the second. Every in-process interpreter has had escapes (Monty, workerd, isolated-vm, vm2), so we never rely on the interpreter alone.
- Fast: a warm pool makes Tier 0 add under 50 ms per script.

## Tiers

| Tier | Engine | Isolation | Platforms | Use | Phase |
|---|---|---|---|---|---|
| 0 Python | Monty 1.7 (Rust interpreter for a Python subset) | Worker process + OS sandbox | Linux, macOS (Windows in Phase 5) | Default: scripts that call tools and transform data | 1 |
| 0 JavaScript | rquickjs 0.14 (quickjs-ng); TypeScript types stripped with oxc | Same worker process + OS sandbox | Same | JS/TS scripts | 5 |
| 1 Python | Full CPython 3.14 on WASI via eryx 0.12 (wasmtime 50) | WASM sandbox inside the OS-sandboxed worker | Linux, macOS, Windows | Scripts Monty cannot run (generators, classes with inheritance, more stdlib) | 5 (earlier if decision D2 says so) |
| 1 Linux servers | gVisor (`runsc`) | User-space kernel | Linux | Heavier stdlib work on shared servers | 5 |
| 2 | Firecracker (REST over a Unix socket), or bring-your-own: self-hosted E2B, Hyperlight | MicroVM | Linux with KVM | Third-party packages, hostile inputs on multi-tenant hosts | 5 |

The tier is chosen per run: `tier = "auto"` starts at Tier 0 and escalates when Monty rejects the script for an unsupported feature (EXE-007), recording the escalation in the journal. Policy can force a minimum tier for some tools or users.

## The worker

`callgate-worker` is a small, separate binary. It links the interpreters and `callgate-proto`, and nothing that can talk to a network or a secret store: its dependencies are a fixed allowlist (`cargo xtask worker-deps`, ADR-006). Its code is the `callgate-worker` crate; the binary ships with `callgate-cli`, beside `callgate`, in every package (decision on #112).

### Start-up sequence

1. The host spawns the worker with an empty environment, a fresh working directory that it never uses, and only three descriptors: stdin and stdout (protocol pipes) and stderr (logs).
2. The worker first closes every descriptor above stderr, whatever the host passed. It loads everything it needs (interpreter, type stubs arrive later over the pipe) and then **confines itself before reading any input**:
   - **Linux:** `PR_SET_NO_NEW_PRIVS`; Landlock with all filesystem access handled and nothing allowed (the worker needs no files after start-up); a seccomp allowlist built with `seccompiler` (read, write, memory management, futex, clock, exit; no `socket`, `connect`, `open*`, `execve`, `fork`, `ptrace`, `io_uring`, `AF_ALG` or `AF_VSOCK`); `RLIMIT_AS`, `RLIMIT_CPU`, `RLIMIT_NOFILE`, `RLIMIT_NPROC`.
   - **macOS:** the host launches the worker through `sandbox-exec` with a `(deny default)` Seatbelt profile that allows only what the process needs to run and use its inherited pipes: exec of its own binary; reading its binary, its scratch directory, `/usr/lib`, `/System`, `/Library/Apple`, the dyld shared cache and `/dev/urandom`; the metadata of those paths and of the directories above the binary and the scratch directory; the listing of `/` itself, without which start-up aborts (#104); a fixed list of `sysctl` names (CPU, page size, OS release; never `kern.proc.*` or `kern.procargs2`); and signals and process information for itself only. Seatbelt matches the paths the kernel resolves, so the host resolves the worker's path and the scratch root (`canonicalize`) before it builds the profile and starts the worker (#144); a path that cannot be resolved fails the start with an error naming it. The profile is written for callgate (`seatbelt_profile` in `callgate-exec`) and follows the pattern of Codex's Apache-2.0 `.sbpl` files; it copies none of their text.
   - **Windows (Phase 5):** a zero-capability AppContainer (LPAC) token plus a Job Object (memory cap, one process, kill on close), via `rappct` and `win32job`. This avoids the administrator setup that Codex and Anthropic's sandbox-runtime need.
   - `callgate doctor` reports which mechanisms are active on the machine; if confinement fails, the worker exits and the run fails closed.
3. The worker signals `ready` and waits for a `start` message.

Monty's own resource limits (memory with its allocator, recursion depth, durations, suspension count) apply inside the interpreter; the OS limits apply to the process. The host enforces wall time by killing the process, and sets each run's CPU budget on the worker at checkout (Linux; "Limits" below).

### Why our own worker instead of `monty-pool`

`monty-pool` offers subprocess workers, but takes only a binary path (no arguments or pre-exec hook) and speaks Monty's own protocol. A worker we own lets us confine the process before it reads input, use one protocol for every tier, and put the JavaScript engine in the same binary. We borrow `monty-pool`'s design (checkouts, recycling after N runs, dump and restore of suspended sessions). Recorded as ADR-006 in [decisions.md](decisions.md).

## Sandbox protocol

Length-prefixed (u32, big-endian) JSON messages on the worker's stdin and stdout. Versioned; the first message from each side carries the protocol version. The host-side parser is strict, bounded (maximum message size, maximum nesting) and fuzzed (TRU-003).

| Direction | Message | Fields |
|---|---|---|
| worker → host | `ready` | protocol version, engines available |
| host → worker | `start` | run id, language, code, stubs, limits, deterministic seed, the run's clock (`clock_ms`) |
| worker → host | `call` | sequence number, tool name, arguments, source position |
| host → worker | `result` | sequence number, value or error (`denied`, `tool_error`, `timeout`, `approval_denied`, `approval_expired`) |
| worker → host | `log` | stdout or stderr chunk (bounded) |
| host → worker | `snapshot_request` | — |
| worker → host | `snapshot` | opaque bytes (sealed by the host before storage) |
| host → worker | `restore` | snapshot bytes (after the host verified the seal) |
| worker → host | `done` | printed output, final value, interpreter stats |
| worker → host | `failed` | error kind, message, line, partial stdout, and the limit hit: set exactly when the kind is `limit` (a `failed` with any other pairing is a protocol violation, `malformed`) |

The worker never receives host objects; only JSON values cross the boundary. Tool arguments are validated against the tool's input schema on the host before the gate sees them (#113; interface.md, "Arguments"). An argument with no JSON form never becomes a string to fit: the worker refuses it before any `call` ("What the Tier 0 worker binds").

## How tools appear in a script (Python)

- The host provides a `tools` namespace. Monty suspends on an unknown `import` (`OsFunctionCall::Import`), so the worker can supply `tools` as a host-backed module; calls on it arrive as `RunProgress::FunctionCall` with the function name, arguments, a call id, and the source position. Bare server names (`github.create_pull_request(...)`) are also bound for convenience.
- Each `FunctionCall` becomes one `call` message. The worker resumes the interpreter with the `result`.
- Parallel calls: tool functions are awaitable; `asyncio.gather` over several calls lets Monty report them together (`ResolveFutures`), and the host checks and dispatches them concurrently. Each call still gets its own gate decision.
- The source position lets the run manager match runtime calls to plan-preview call sites.
- Time and randomness come from the host (seeded per run), so a replayed run takes the same path.

What the Tier 0 worker binds (EXE-002):
- **Modules.** The run's `stubs` are the servers' `python_stub` modules, joined. A module starts at its `# server: <name> · …` line and is bound under the server name's identifier (`callgate_proto::python::identifier`, the rule the stubs are written with); its functions are its top-level `def` lines. These names, `import <server>` and `import tools` (`tools.<server>`) are the only names the worker supplies: any other unknown name is a `NameError`, so nothing of an earlier run can be found.
- **Calls.** Functions take keyword arguments only, as the stubs declare them; a positional argument raises `TypeError` without a call. So does an argument with no JSON form: a non-finite float, bytes, a set, a dict with a key that is not a `str`, any other object, or nesting deeper than 64 levels; the message names the parameter (#113). The worker's `call` names the function as the script does (`module.function`); the executor maps it to `server.tool` with the run request's table (`RunRequest::tools(stubs, names)`, built with the stubs), and a name the table lacks is a protocol error.
- **`callgate`** (EXE-004). Every run also has callgate's own module, by name and as `import callgate`, never from the stubs and not in `tools`. Its one function, `read_output(handle, offset=0, limit=65536)`, takes positional or keyword arguments; the worker checks them (a `str`; whole numbers, 0 or more) and sends a `call` named `callgate.read_output` with exactly `handle`, `offset` and `limit`. The executor answers it through `ToolHost::read_output`, not `call`: it is no tool, so it does not count against `calls_per_run`, though it shares the run's `seq` numbering. A `callgate.read_output` call with any other arguments is a protocol violation (`malformed`). A host that keeps no outputs answers `unknown_handle`.
- **Results.** A `result` value becomes the call's return value. An error becomes an exception with the host's message: `denied`, `approval_denied` and `approval_expired` raise `PermissionError`, `tool_error` and `timeout` raise `RuntimeError`.
- **The operating system.** Every file, environment, network or process operation Monty hands to the worker fails with `PermissionError`; an import that is neither a server nor one of Monty's modules fails with `ModuleNotFoundError`. The clock is frozen at the run's start (`clock_ms`, Unix milliseconds): `time.time()`, `datetime.now()` and the monotonic clocks return it throughout, `time.process_time()` is 0, `sleep` returns at once, and `random` is seeded from the run's `seed`.
- **Output.** Printed text, stdout and stderr, goes to the host as `log` chunks of at most 16 KiB, sent as soon as a line is complete, before every suspension and at the end; the worker keeps none of it. So a worker the kernel ends for its CPU time (`SIGXCPU`), which can say nothing more, loses at most an unfinished last line, and every limit's answer carries what was printed before it (EXE-003). `done.output` and `failed.partial_output` carry only what was printed after the last chunk, which for this worker is nothing, and the host joins the chunks and that text into the run's output. A run that prints more than 16 MiB fails with the `output` limit ("Limits").
- **Awaiting several calls at once** (`asyncio.gather`, EXE-006) is not supported yet and fails with `NotImplementedError`.

Monty does not support class inheritance, metaclasses, `@property`/`@classmethod`/`@staticmethod`, generators (`yield`), `del`, `super`, user-defined exceptions, `async with`/`async for`, third-party packages, and several stdlib modules (`enum`, `contextlib`, `io`, `struct`, `logging`, `uuid`, `urllib`). The `execute_code` description tells the model this in one short paragraph; scripts that hit these limits escalate to Tier 1 when it is available.

## Type checking (EXE-005)

Before a worker runs a script, `serve` checks it against the stubs that worker gets (TYP-001/002), so what the check accepts binds in the worker. A mistake at a tool call site refuses the script with `type_error` before any tool call: the first mistake's line and what the tool expects, and in `details.errors` every mistake that fits in 4,096 bytes, with `errors_total` counting them all (errors.md). Observed (inferred) types never cause a type error; they only add hints.

What refuses a script (the rulings on #228): an unknown tool of a server (`repo.list_isues`), an argument the tool does not take, a required argument left out, a literal of the wrong type for its parameter, a positional argument, and a tool called by its bare name (`list_issues(...)`), which names the servers that offer it (at most 5, only where the script may call it). Anything else the checker reports, in the script's own code, is not a call site and refuses nothing: the interpreter reports it when the script runs. Line numbers count from line 1 of the script as sent.

**The checker process.** The checker is `monty-type-checking` (Astral's `ty` and `ruff`'s parser), a large parser and type engine that reads the model's text, so it runs in a process of its own, `callgate-typecheck`, installed beside `callgate` and `callgate-worker`. `serve` finds it next to its own executable, or at `CALLGATE_TYPECHECK`.
- **Confined as a worker.** It starts in the worker's sandbox (`callgate_exec::Sandbox`: no network, an empty environment, a scratch directory) and confines itself with `callgate-confine`, the confinement the worker uses: 2 GiB of address space and 600 s of CPU time (`RLIMIT_CPU`) over its life. It runs on one thread, opens no file (its typeshed is built in), then says `ready`. A bug in the checker lands in a process that holds nothing.
- **Its own allowlist.** Its dependencies are held to `xtask/data/typecheck-dependencies.txt` and the worker's forbidden list (no network, TLS, database, secret store or callgate host crate), checked in CI by `cargo xtask typecheck-deps`.
- **Protocol.** The worker protocol's frames (`callgate_proto::typecheck`): the host sends one `CheckRequest` (`script`, `stubs`, `callable`), the checker answers `checked` (findings, at most 200, and `findings_total`) or `unchecked` (`bounds` or `error`). The host reads every answer as untrusted, checks the bounds the types cannot say, and writes every word of `type_error` itself, redacted. Both directions are fuzzed (`typecheck_request`, `typecheck_answer`).
- **Pre-scan.** Before parsing, the checker scans the script's tokens: nesting past 200 brackets, or past 1,000 binary operators or 250 postfix operations (calls, attributes, subscripts) within one bracket, leaves the script unchecked (`bounds`), since the parser and the type engine recurse on them. Monty's own parser refuses scripts nested that deep anyway.
- **One script at a time.** A checker keeps one database and one script in it (`callgate-script.py`), replaced on each check; a check under new stubs starts a new database. So no script, and no part of a script, can be seen by another.
- **Pool.** At most one check per worker of the pool runs at a time. An idle checker is reused; one is replaced after 500 checks, past 512 MiB of resident memory (Linux), or after a timeout, a crash, a failure of its own or an answer the host refuses, and a new one is started in its place at once, as workers are, so the checkers keep their number. `serve` starts one at start-up, so the first script does not wait for it.
- **Fail open.** A script past the pre-scan's bounds, a check past its 10 s wall-time limit (the checker is killed), a checker that crashes or cannot start, or one that fails for a reason of its own leaves the script unchecked: it runs, and its run's journal has a `type_check` record with the cause (`bounds`, `timeout`, `crash` or `error`), shown by `callgate runs show`. The gate still decides every call, so a skipped check loses a convenience, not a control. A session's third unchecked script logs one warning.

## Executor interface (EXE-001)

```rust
// Return-position `impl Future + Send`, so callers can spawn runs on the multi-thread runtime.
// Implementations may still be written with `async fn`.
pub trait Executor: Send + Sync {
    fn run<H: ToolHost>(&self, request: RunRequest, host: &H)
        -> impl Future<Output = Result<RunOutcome, ExecError>> + Send;
}
pub trait ToolHost: Send + Sync {
    // Called concurrently for parallel calls (EXE-006); seq is assigned by the executor in request order.
    // `tool` is the namespaced `server.tool`, after the executor maps stub identifiers back to server
    // and tool names (interface.md, "Naming").
    fn call(&self, seq: u64, tool: &str, arguments: Map<String, Value>, position: Position)
        -> impl Future<Output = ToolOutcome> + Send;
    fn output(&self, stream: Stream, chunk: &str); // already bounded by the executor's output_kb limit
}
#[non_exhaustive] pub struct RunRequest { pub run_id, pub language, pub code, pub stubs, pub names, pub limits, pub seed, pub clock_ms, pub max_calls, pub cpu_ms }
#[non_exhaustive] pub enum ToolOutcome { Result(Value), Error(ModelError) }          // Phase 2 adds Suspend
#[non_exhaustive] pub enum RunOutcome { Done { output, value, stats }, Failed { kind, message, line, partial_output, limit, stats } } // Phase 2 adds Suspended
pub struct RunStats { pub duration_ms, pub calls, pub peak_memory_bytes: Option<u64> } // peak memory only from `done`
```

`ToolOutcome` (host side) is distinct from the wire's `callgate_proto::CallOutcome`. The executor maps a `ModelError` to the wire's `CallErrorKind`: codes `denied` and `approval_unavailable` → `denied`; a downstream tool error (`isError`) → `tool_error`; `timeout` → `timeout`; everything else → `tool_error` with the error's rendered message. The worker only ever sees wire kinds.

Failures: script problems (syntax, unsupported feature, runtime error, a limit) return `Ok(RunOutcome::Failed { kind })`; a worker that crashes or breaks the protocol returns `Ok(Failed { kind: Internal })`, and that worker is killed and never returned to the pool; `Err(ExecError)` means the executor could not run the script at all (no worker could start, the pool is closed).

The executor enforces wall time, CPU time, memory, output size and the number of calls (`max_calls`, from `[limits] calls_per_run`); a `Failed` with kind `limit` names the limit in `limit` (`callgate_proto::LimitKind`). Time and randomness come from the host (`clock_ms`, `seed`) so a script replays identically (ADR-008). The executor reads no clock: `RunRequest::new` starts `clock_ms` at 0, and the host sets it from the same `Clock` that dates the run's id and its journal (#266).

## Worker pool

- One pool per tier per replica, pre-warmed to the number of CPUs (a config key for the size is planned).
- Checkout target: p50 under 5 ms.
- A worker is recycled after 50 runs (a config key for it is planned) and killed and replaced after any limit violation, crash or protocol error.
- **Nothing outside a run (#135).** A worker sends nothing between its `done` or `failed` for one run and the host's `start` of the next. When a run ends, the host checks the channel before the worker may go back to the pool, and checks it again at checkout, right before `start`. Neither check waits. Anything found, whole message or part of a frame, is a protocol violation (`malformed`, or `oversized`), with `after_end` or `before_start`. The worker is killed and never serves another run. The run keeps its outcome: an `after_end` is journaled in the run that just ended, and a `before_start` in the run being started, which takes another worker. So no message a worker sent for one run is read as another's.
  - Messages carry no run id, so a worker that holds a message back and sends it only after the next `start` cannot be told from that run's own traffic. Such a worker has escaped its interpreter, and it can then act in the next run anyway: it reads that run's `start` and makes its calls, each gated as that run's. What bounds it is the sandbox, the gate, and recycling every 50 runs.
- The pool exposes metrics: size, busy, spawn latency, kills by reason.
- Wall time runs from checkout to the worker's `done` or `failed` and includes the tool calls, but not a call's wait for a person's approval (APP-005): the deadline moves on by the time the run has waited, and is read again when it passes. At the deadline a call in progress is abandoned and the worker killed; a worker that is computing gets 250 ms more to report the interpreter's own time limit before it is killed. Either way the run fails with the `wall_time` limit, with the output the worker had logged.

## Run lifecycle

```
created → analyzing → (awaiting_plan_approval) → running ⇄ (awaiting_call_approval) → done | failed | denied
                                         │                         │
                                         └──── suspended (stored) ─┘ → resumed on any replica
```

| State | Meaning |
|---|---|
| `analyzing` | Parse, extract and evaluate the plan (a certain deny rejects the script here, with no worker used), then type-check in the confined checker ("Type checking (EXE-005)"; a `type_error` refuses the script here too) |
| `awaiting_plan_approval` | One approval request for the whole plan |
| `running` | A worker is executing the script |
| `awaiting_call_approval` | A runtime call needs a decision |
| `suspended` | The run is stored and holds no worker |
| `done` / `failed` / `denied` | Final; the journal holds the full record |

## Suspend and resume

A run waiting for approval releases its worker after a short wait (default 30 s), so a person can take hours without holding memory, and a crash or deploy loses nothing.

Two mechanisms, chosen per tier:

1. **Replay (default, every tier).** Nothing but the store is needed: the journal and the run's sealed recorded results beside it (data.md, "Recorded results"). On resume, the script runs again from the start in a fresh worker with the same seed; for every call whose idempotency key is already recorded, the host returns the recorded result instead of calling the server (JRN-004). Execution reaches the pending call, which now has its approval. This works for any deterministic engine, and Monty is deterministic once time, randomness and tool results come from the host.
2. **Snapshot (fast path, Monty; a later phase: Phase 2 resumes by replay only, #218).** The worker serializes the suspended interpreter (`RunProgress` and session state implement serde; `monty` provides dump and load). The host **seals** the bytes with an AEAD (ChaCha20-Poly1305, key from the deployment's key ring) bound to the run id and user, stores them, and on resume verifies the seal before sending the bytes to a fresh sandboxed worker. Monty's snapshots are not authenticated and invalid ones may panic or hang, so unsealed bytes are never loaded, and loading happens only inside a sandboxed worker with limits. A snapshot is restored at most once (invariant I7).

The resume token handed to clients (MRTR `requestState`, or the `run_id` used with `resume_run`) is an authenticated pointer to the stored run, sealed with rmcp's `RequestStateCodec` (HMAC-SHA256 with key rotation).

## Limits (EXE-003)

| Limit | Default | Enforced by |
|---|---|---|
| Wall time per run | 30 s (excluding time waiting for approval) | Host kills the worker |
| CPU time | 30 s | `RLIMIT_CPU`, set by the host at checkout (Linux); wall time elsewhere |
| Memory | 256 MiB | Monty allocator limit and `RLIMIT_AS` |
| Tool calls per run | 100 | Host (`[limits] calls_per_run`) |
| Output printed per run | 16 MiB, fixed | Worker and host |
| Output returned to the model | 64 KB, then truncated with a handle | Host |
| Tool results per run, added up | 64 MiB (`[limits] run_results_mb`, DAT-002) | Host |
| Message size on the protocol | 8 MiB | Worker (refuses to send) and host parser |
| Recursion depth | 1,000 | Monty (catchable, as in CPython; #126) |
| Suspensions per run | `calls_per_run` + 1,000 | Worker |

All limits are configurable in `[execute.limits]` (`wall_ms`, `cpu_ms`, `memory_mb`, `output_kb`, `recursion`; calls per run in `[limits] calls_per_run`); tightening them per tool or user by policy is planned. Each `[execute.limits]` key is an integer from 1 to its hard maximum: 600,000 for `wall_ms` and `cpu_ms`, 4,096 for `memory_mb`, 1,024 for `output_kb` and 10,000 for `recursion`; `calls_per_run` is 0 or more (0: a script calls no tool); `callgate check` refuses anything else ([config.md](../reference/config.md)). The 16 MiB output cap and the 8 MiB message size are fixed.

How each limit ends a run:

- **Wall time.** The host's deadline (the worker pool, above); the run fails with `wall_time`.
- **CPU time.** At checkout the host reads the worker's used CPU time (`/proc/<pid>/stat`) and its hard `RLIMIT_CPU` (`/proc/<pid>/limits`), and sets the soft limit to the time used plus `cpu_ms`, rounded up to whole seconds and never above the hard limit (`prlimit`). Past it the kernel sends `SIGXCPU`, the worker dies, and the run fails with `cpu_time`. A worker whose CPU limit cannot be set is killed and the run does not start (fail closed). On macOS and Windows wall time bounds CPU time.
- **Memory.** Monty's allocator raises `MemoryError` at `memory_mb` (`memory`). Past the allocator's hard ceiling the worker exits with code 65 (`OOM_EXIT_CODE`), which the host reads as `memory` too.
- **Tool results.** The host counts each result it receives as its JSON, as the server sent it. The result that passes `[limits] run_results_mb` is not sent to the worker: the host ends the run (`ToolOutcome::Stop`), the worker is killed as after any limit, and the run fails with `limit_exceeded`, journaled as `results` (DAT-002).
- **Tool calls.** The executor counts the worker's tool calls (`callgate.read_output` is none); the call past `max_calls` is never made, the worker is killed, and the run fails with `tool_calls`.
- **Output.** The worker counts what the script prints; past 16 MiB the print raises an error, and at the script's next step the run fails with `output`, whether or not the script caught the error. The host counts the `log` bytes against the same cap, so a worker that ignores it is killed and the run fails the same way.
- **Message size.** A tool call whose arguments, or a final value, would not fit in one 8 MiB protocol message is not sent; the worker ends the run with `message_size`. A larger frame from the worker is a protocol violation (threat model A3).
- **Suspensions.** Every tool call, `callgate.read_output` and name lookup suspends the interpreter, and the worker counts them all. Past `calls_per_run` + 1,000 the run fails with `suspensions`, its own limit (decision on #109), not `tool_calls`: a script that stays within its tool calls can still loop on reads or lookups, and this bounds it. The worker is killed and replaced, as for every limit.
- **Recursion.** Monty raises `RecursionError` at `recursion` nested calls, and a script that does not catch it fails with `recursion`. Unlike the other limits, a script may catch it, as in CPython: Monty makes it catchable on purpose (1.4 and 1.5), and callgate has no hook to change that (decision on #107; #126 asks Monty for an option). A script that catches it and recurses again stays bounded by its wall time, CPU time and memory, so a caught `RecursionError` lets nothing escape (`exe_003_caught_recursion_stays_bounded`).

The model gets `limit_exceeded` (errors.md), naming the limit and its configured value, with what the script printed cut at `output_kb`, and a handle to the rest (EXE-004, interface.md). The journal's `run_finished` record carries the limit's name in `limit`, and each call still waiting for its answer gets a result with `status: abandoned` (data.md, "Journal"). The worker that hit a limit is killed and replaced, never returned to the pool.

## Testing the runtime

- Red-team suite from inside the sandbox on Linux and macOS: sockets of every family, file opens, `/proc` reads, `execve`, `fork`, `ptrace`, `io_uring`, reading inherited descriptors, memory bombs, CPU loops, output floods, oversized protocol messages.
- Protocol property tests (round trip) and fuzzing of the host parser.
- Replay equivalence: for every end-to-end scenario, a run suspended and resumed at each call gives the same output and the same downstream request log as an uninterrupted run.
- Snapshot tampering: flipped bits, truncated bytes, swapped run ids, reused snapshots are all rejected.
- Pool behaviour under load: 1,000 sequential runs with no leaked processes or descriptors.
