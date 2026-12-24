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

**The working directory (EXE-003, #422).** Each worker's working directory, `callgate-worker-*`, owner-only, is made in its process's home under the scratch root: the system's temporary directory (`TMPDIR`, else `/tmp`), in `callgate-serve-*`, owner-only, which holds a `lock` file the process keeps locked while it lives. A process has one home per scratch root, made with its first worker there.

- **Removed:** a worker's directory when the worker stops (it exits, or is killed and replaced); the home with its last worker's directory. Every stop in order (`serve` on its input's end, `SIGTERM` or `SIGINT`; `doctor`; `replay`) drops each worker's directory before `callgate` returns, so the home goes with it; as a backstop, `callgate` removes every home of the process when it returns, should something still hold a worker's directory then.
- **A killed `serve`** (`SIGKILL`, an out-of-memory kill, a power loss) leaves its home, with its lock held by no one, and its workers' empty directories in it. The first worker the next process starts under the same root sweeps the root first: it removes each home of this user's whose lock no process holds, with the empty workers' directories in it. A crash leaves at most one home, until something under that root starts a worker again. What the sweep never touches is in the threat model ("the scratch clean-up").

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
| host → worker | `result` | sequence number, value or error (`denied`, `tool_error`, `timeout`, `approval_denied`, `approval_expired`, `type_error`) |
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
- Parallel calls (EXE-006; rulings on #229): `asyncio.gather` over several calls lets Monty report them together (`ResolveFutures`), the worker sends them as one `calls` message, and the host decides every one of them before it dispatches any, then dispatches the allowed ones concurrently. Each call still gets its own gate decision, its own `seq` and its own call, decision and result records ("Parallel calls" below).
- The source position lets the run manager match runtime calls to plan-preview call sites.
- Time and randomness come from the host (seeded per run), so a replayed run takes the same path.

What the Tier 0 worker binds (EXE-002):
- **Modules.** The run's `stubs` are the servers' modules, joined, each written by `python_module_stub_named` under its server's one naming, then a bare `def` for each changed tool (interface.md, "Script stubs"; #404). A module starts at its `# server: <name> · …` line and is bound under the server name's identifier (`callgate_proto::python::identifier`, the rule the stubs are written with); its functions are its top-level `def` lines. These names, `import <server>` and `import tools` (`tools.<server>`) are the only names the worker supplies: any other unknown name is a `NameError`, so nothing of an earlier run can be found.
- **Calls.** Functions take keyword arguments only, as the stubs declare them; a positional argument raises `TypeError` without a call. So does an argument with no JSON form: a non-finite float, bytes, a set, a dict with a key that is not a `str`, any other object, or nesting deeper than 64 levels; the message names the parameter (#113). The worker's `call` names the function as the script does (`module.function`); the executor maps it to `server.tool` with the run request's table (`RunRequest::tools(stubs, names)`, built with the stubs), and a name the table lacks is a protocol error.
- **`callgate`** (EXE-004). Every run also has callgate's own module, by name and as `import callgate`, never from the stubs and not in `tools`. Its one function, `read_output(handle, offset=0, limit=65536)`, takes positional or keyword arguments; the worker checks them (a `str` of at most 128 UTF-8 bytes; whole numbers, 0 or more), raising `TypeError` or `ValueError` in the script for any other, and sends a `call` named `callgate.read_output` with exactly `handle`, `offset` and `limit`. The executor answers it through `ToolHost::read_output`, not `call`: it is no tool, so it does not count against `calls_per_run`, though it shares the run's `seq` numbering. A `callgate.read_output` call with any other arguments is a protocol violation (`malformed`): a worker that is not callgate's sent it, since no script can make the worker send one (F1 of the review of the race fixes on #291). A host that keeps no outputs answers `unknown_handle`.
- **Results.** A `result` value becomes the call's return value. An error becomes an exception with the host's message: `denied`, `approval_denied` and `approval_expired` raise `PermissionError`, `tool_error` and `timeout` raise `RuntimeError`, and `type_error` (two keywords on one argument, #399) raises `TypeError`.
- **The operating system.** Every file, environment, network or process operation Monty hands to the worker fails with `PermissionError`; an import that is neither a server nor one of Monty's modules fails with `ModuleNotFoundError`. The clock is frozen at the run's start (`clock_ms`, Unix milliseconds): `time.time()`, `datetime.now()` and the monotonic clocks return it throughout, `time.process_time()` is 0, `sleep` returns at once, and `random` is seeded from the run's `seed`.
- **`eval` and `exec`.** Monty (1.4 on; 1.7 today) runs both on a string, so a script can build a tool call from text no reader can see. The plan preview (APP-001; gate.md, "Plan preview") counts each use of either name as an `unresolved` reference, and every call it makes is decided when it runs, as all calls are.
- **Output.** Printed text, stdout and stderr, goes to the host as `log` chunks of at most 16 KiB, sent as soon as a line is complete, before every `call` or `calls` message (an unfinished line included), before every suspension and at the end; the worker keeps none of it. So a worker the kernel ends for its CPU time (`SIGXCPU`), which can say nothing more, loses at most an unfinished last line, and every limit's answer carries what was printed before it (EXE-003). `done.output` and `failed.partial_output` carry only what was printed after the last chunk, which for this worker is nothing, and the host joins the chunks and that text into the run's output. A run that prints more than 16 MiB fails with the `output` limit ("Limits").
- **Parallel calls** (`asyncio.gather`, EXE-006; rulings on #229). Monty's host answers each external call at the call, with a value or with a pending future, and Monty does not say which the script needs. So the worker reads it from the script's syntax, once, with the parser Monty itself links:
  - a call that is a direct argument of `asyncio.gather(...)` (through any name `asyncio` or its `gather` is bound to), or an item of a list, tuple or comprehension starred into it, is a future, and so is a call that is the operand of `await`;
  - every other call is a value, as before, so a script that never gathers is unchanged;
  - a call made first and gathered later (`t = svc.a(); await asyncio.gather(t)`) is a value, which `gather` refuses with Monty's `TypeError`: write the calls inside `gather(...)`.
  - A future awaited at once with nothing else to run (`allow_eager_await`) goes out as a single `call`. The others wait until every task waits on one, and then all of them go out as one `calls` message.
  - A future takes its `seq` when the call is made, and the host takes each `seq` in turn. So before any single `call` goes out (a value call inside a gathered coroutine, or an eager await), the futures not sent yet go first, as one `calls` message under the same bound, and the single call then waits for room among the calls out (K1 of the review of #285).
  - A misread call can only raise inside the script. It never passes the gate, since every call, value or future, is decided alike.
- **Batches.** The worker refuses a gather of more than 64 calls (`MAX_CALLS_IN_FLIGHT`), counting any still out, with a `script_error`, before it sends any of them. The host:
  - decides a batch only once it has the outcome of every earlier call, so a decision never depends on which results the worker had read;
  - decides every call of the batch before it dispatches any;
  - sends the allowed calls at once. The asking ones each ask their own request: the run is stored once, waiting on them all, before any goes out, and is suspended at the batch until every one is answered (K4 of the review of #285, F6 of its re-check; gate.md, "Suspension");
  - delivers no refusal of the batch (a call refused, denied or stopped) before every call of it that is allowed, by the policy or by its approval, is out: handed to its server's connection, so it goes out even if the run then ends. A refusal waits for the others to go out, not for their results (F1 of the re-check of #285);
  - gives the worker the results in `seq` order;
  - counts the batch's certain denials toward `denials_per_run` when it decides them, in `seq` order, and waits for no ask: a denial that reaches the limit ends the run at its call, and the calls after it are not sent, an asking one never asked. An asking call counts when it is refused, and a batch's answers are acted on in `seq` order (APP-008; gate.md, "Escalation and fatigue").
  A batch that would pass `calls_per_run` ends the run with `tool_calls`, and none of it is sent. More than 64 calls in flight, a reused `seq` or a gap is a protocol violation (`bad_seq`).
- **`return_exceptions`** is not supported: Monty's `gather` takes no keyword arguments yet (ruling 1 on #229; an upstream request is drafted on #126). A refused call in a `gather` raises at the `await`, and the other calls' results are lost, though those calls were made.
- **After a caught gather error**, the gather's other calls are still out. A call the script makes next waits for them, as every call waits for the outcome of each earlier one, so it is decided against their taint (ruling 2 on #229); a sibling that never answers holds it until the run's wall time. A call cut off by the wall time while it waits was never journaled or sent, so it gets no result record (K3 of the review of #285). If the run ends with such results unread, the worker drops exactly those before its next `start` ("Worker pool", K2), so no other run reads them.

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
    // One call. `seq` counts the run's calls from 1, in request order. `tool` is the namespaced
    // `server.tool`, after the executor maps stub identifiers back to server and tool names
    // (interface.md, "Naming").
    fn call(&self, seq: u64, tool: &str, arguments: Map<String, Value>, position: Position)
        -> impl Future<Output = ToolOutcome> + Send;
    // Every call of one batch: an `asyncio.gather`'s (EXE-006), or a single call. The host decides
    // all of them before it dispatches any, and sends each outcome on `done` as `(seq, outcome)`, in
    // any order; the executor gives them to the worker in `seq` order. The executor polls the
    // future beside the worker, and dropping it (the run ended) abandons the calls still out. The
    // default makes each call with `call`, one after another.
    fn calls(&self, calls: Vec<BatchCall>, done: UnboundedSender<(u64, ToolOutcome)>)
        -> impl Future<Output = ()> + Send;
    fn output(&self, stream: Stream, chunk: &str); // already bounded by the executor's output_kb limit
}
pub struct BatchCall { pub seq: u64, pub tool: String, pub arguments: Map<String, Value>, pub position: Position }
#[non_exhaustive] pub struct RunRequest { pub run_id, pub language, pub code, pub stubs, pub names, pub parameters, pub limits, pub seed, pub clock_ms, pub max_calls, pub cpu_ms }
#[non_exhaustive] pub enum ToolOutcome { Result(Value), Error(ModelError), TypeError(String), Stop(String), Halt }
#[non_exhaustive] pub enum RunOutcome { Done { output, value, stats }, Failed { kind, message, line, partial_output, limit, stats }, Stopped { seq, stats } }
pub struct RunStats { pub duration_ms, pub calls, pub peak_memory_bytes: Option<u64> } // peak memory only from `done`
```

`ToolOutcome` (host side) is distinct from the wire's `callgate_proto::CallOutcome`. The executor maps a `ModelError` to the wire's `CallErrorKind`: codes `denied` and `approval_unavailable` → `denied`; a downstream tool error (`isError`) → `tool_error`; `timeout` → `timeout`; everything else → `tool_error` with the error's rendered message. The worker only ever sees wire kinds.

Before a call reaches the host, the executor maps its name back to `server.tool` (`names`) and its keywords back to the tool's property names (`parameters`, the renaming the run's stubs were written with; #399). Two keywords that land on one property are answered by the executor itself with `ToolOutcome::TypeError`, wire kind `type_error`: the host never gets the call, so it is no decision and is recorded nowhere, and a replay refuses it again at the same point. The executor tells the host its `seq` (`ToolHost::refused`), which the host counts as settled, so a later call, which waits for every earlier one, is decided. Such a call is no tool call: it does not count toward `max_calls`, and a loop of them is bounded by the run's wall time. Protocol version 3 added the kind.

`ToolOutcome::Halt` is the host's answer to a call that ends the run there: a run suspended for approval, or a resume that may not go on (APP-006). (`ToolOutcome::Stop` is a limit the host enforces itself, DAT-002's: "Limits".) The worker gets nothing, since its interpreter waits mid-call, so it is killed and the pool starts another (metric `killed_stopped`), and the run ends `RunOutcome::Stopped` at that call. The host keeps why.

A host can also end a run at a call: `ToolOutcome::End(error)` is never sent to the worker, which is stopped and never returned to the pool, so the script cannot catch it, and the run returns `Ok(RunOutcome::Ended { error, partial_output, stats, limit })`. callgate ends a run so at its `[limits] denials_per_run`th denied call (APP-008). A host that has already decided the run's end or halt, before that call's turn, says so through `ToolHost::ending` (`Ending::End` or `Ending::Halt`). If the run would conclude in any other way meanwhile, the executor reads and answers nothing more from the worker. It drives the host's batches and takes their outcomes in `seq` order, as the worker would have, until it reaches the end or the halt, so the calls sent before it are back first. The run then ends or halts there. A pending end overrides the worker's `done` or `failed`, a request past `calls_per_run`, output past its cap, the worker exiting, a `Stop` at its turn, and the wall time. At the wall time it stops waiting, and `limit` is `WallTime`. A pending halt overrides the same things the worker does, but not a `Stop` that comes first in `seq` order, nor the wall time. Neither overrides a protocol violation (gate.md, "Escalation and fatigue"). A run that call k's end ended has as `partial_output` what the script had printed when it sent the `call` or `calls` message holding k (the worker sends what it printed before each such message), whether the end was certain when k was decided or became so later: what it printed after, catching an earlier result while k was out, is dropped, live and in a replay, which has k's end at once (D1 of the ruling on the replay of #291's ended runs). An end at the wall time (`limit: WallTime`) keeps all the script printed.

Failures: script problems (syntax, unsupported feature, runtime error, a limit) return `Ok(RunOutcome::Failed { kind })`; a worker that crashes or breaks the protocol returns `Ok(Failed { kind: Internal })`, and that worker is killed and never returned to the pool; `Err(ExecError)` means the executor could not run the script at all (no worker could start, the pool is closed).

The executor enforces wall time, CPU time, memory, output size and the number of calls (`max_calls`, from `[limits] calls_per_run`); a `Failed` with kind `limit` names the limit in `limit` (`callgate_proto::LimitKind`). Time and randomness come from the host (`clock_ms`, `seed`) so a script replays identically (ADR-008). The executor reads no clock: `RunRequest::new` starts `clock_ms` at 0, and the host sets it from the same `Clock` that dates the run's id and its journal (#266).

## Worker pool

- One pool per tier per replica, pre-warmed to `[execute] pool_size` workers, by default the number of CPUs.
- Checkout target: p50 under 5 ms.
- A worker is recycled after 50 runs (a config key for it is planned) and killed and replaced after any limit violation, crash or protocol error.
- **Nothing outside a run (#135).** A worker sends nothing between its `done` or `failed` for one run and the host's `start` of the next. When a run ends, the host checks the channel before the worker may go back to the pool, and checks it again at checkout, right before `start`. Neither check waits. Anything found, whole message or part of a frame, is a protocol violation (`malformed`, or `oversized`), with `after_end` or `before_start`. The worker is killed and never serves another run. The run keeps its outcome: an `after_end` is journaled in the run that just ended, and a `before_start` in the run being started, which takes another worker. So no message a worker sent for one run is read as another's.
  - The other way, a run that ends with calls still out (a gather that raised, its error caught) may have had their results sent before the host read its end. The worker drops exactly those, by `seq`, before the next `start`; any other message there is a protocol error, and the worker exits (K2 of the review of #285).
  - Messages carry no run id, so a worker that holds a message back and sends it only after the next `start` cannot be told from that run's own traffic. Such a worker has escaped its interpreter, and it can then act in the next run anyway: it reads that run's `start` and makes its calls, each gated as that run's. What bounds it is the sandbox, the gate, and recycling every 50 runs.
- The pool exposes metrics: size, busy, spawn latency, kills by reason.
- Wall time runs from checkout to the worker's `done` or `failed` and includes the tool calls, but not a call's wait for a person's approval (APP-005): the deadline moves on by the time the run has waited, and is read again when it passes. At the deadline a call in progress is abandoned and the worker killed; a worker that is computing gets 250 ms more to report the interpreter's own time limit before it is killed. Either way the run fails with the `wall_time` limit, with the output the worker had logged.

## The schema worker (#347, ADR-019)

`serve` never runs the schema library on a server's schema in its own process. Every compile of a tool's input or output schema, and every check of a call's arguments or a result's `structuredContent` against one, runs in `callgate-schema-worker`, the binary of the `callgate-schema` crate, the only crate that links `jsonschema`.

**Start-up.** The host starts it as it starts a script's worker (`Sandbox`): an empty environment, a fresh scratch directory, only stdin, stdout and stderr, the Seatbelt profile on macOS. On Linux the worker first raises its `RLIMIT_STACK` to 256 MiB and execs itself once, so its work runs on the main thread's stack, which grows as it is used (a thread's stack would count whole against `RLIMIT_AS`, and a thread made before confinement would not be confined). On macOS it runs on a thread with that stack instead. Then it confines itself with `callgate-confine`, the script worker's code, with 1 GiB of address space on Linux as a backstop, sets its memory limit, and says `ready` with the protocol version and its crate version. The host refuses a worker whose crate version is not its own: one release apart, a worker can speak the same protocol and give another verdict, and two crates installed from crates.io can differ (`cargo install callgate-schema --version <callgate's>` is the fix it names).

**Protocol** (`callgate_proto::schema`): the sandbox protocol's framing. The host sends `compile {id, hash, schema, formats}` and `check {id, hash, value, path}`, the schema and the value as JSON text; the worker answers `compiled {spent}`, `refused {reason, spent}`, `valid`, `invalid {problem}` (the first problem's pointer and masked message on the arguments path, `null` on the result path) or `unknown {hash}` (it does not keep that schema: the host compiles it and checks again once). Answers are untrusted (the worker read a hostile schema): a frame is at most 64 KiB, each text at most 4,000 characters, every field strict, and an answer must echo its request's `id`. The value an error quotes is read from the host's own copy at the pointer, never from the worker.

**Limits**, fixed: a check may take 1 s of the worker's CPU time and a compile 5 s (on Linux the host sets `RLIMIT_CPU` to the time used plus that before each request, so the kernel ends it), ten times those in wall time (10 s, 50 s), past which the host kills it, and 512 MiB of heap. The worker counts the heap it holds itself, with its own global allocator, on every platform: an allocation that would take it past 512 MiB ends it at once with exit status 7, and the host names the limit by that status alone, never by what the worker wrote. `RLIMIT_AS` stays on Linux at 1 GiB, above the count, for what the count does not see (the 256 MiB stack, the binary, the allocator's slack); macOS enforces none. So the whole bound of a worker is 512 MiB of heap and a stack of at most 256 MiB, 768 MiB, and four workers are 3 GiB at worst. A worker the 1 GiB backstop stops (an allocation the count did not see fails) ends by abort, which the host reports as "ended", not as the memory limit: its request still fails closed. On macOS the CPU time is not limited either: there the wall time (10 s, 50 s) is a request's bound. A worker that passes a limit, crashes, or answers out of turn, too much or nonsense is killed, its request fails closed, and the next request starts another. On Linux, where the CPU time is the bound, a compile or a check that passes only its wall time was starved by a loaded box, not made long by its schema: it fails closed and is never remembered as the schema's fault (A1 of the review of #372). A request's wall time is one deadline from the start of its send to its answer, so a worker that reads nothing, or reads slowly and then answers slowly, is killed at it, never at up to twice it (F6; item 2 of the architect's re-check on #372); a request too large for a frame is refused before any of it is written, and the worker kept (F4).

**Cost.** One round trip to a pooled, confined process per checked call: the request and the answer over a pipe, and the worker woken to read it. Back to back on a warm worker that is about 65 µs at p50 and 200 µs at p99. Between other work, where the call wakes an idle worker, it was 0.6 to 1 ms more than in-process at p50 for a direct call, on a box at a 1-minute load of 8 to 17 (13 December 2026: three rounds alternating with the build before #347, as `cargo xtask bench-ab` now does, without its load gate); on such a box a downstream stdio server pays the same wake. The figure on a quiet box (load under 4) is what criterion 10 of #347 judges, against 300 µs.

**Pool.** `min(4, cores)` workers, one request each at a time, each keeping the schemas it compiled (at most 4,096, and 256 MiB of heap past what it held when it started, measured by its allocator; data.md, "Schema bounds"). A worker still past that bound after it has started its cache again is spent: what the cache does not own would otherwise make every later compile start it again. Each compile's answer says so (`spent`, protocol version 2), and the host retires the worker: it sends it nothing more and never checks it in. After `compiled` the host compiles the schema again in a fresh worker and checks there, so the call is answered as if the worker had not been spent; after `refused` the call has its answer (A2 of the review of #372; item 1 of the architect's re-check). A worker never ends on its own between two requests of one call. The idle workers are last in, first out, so a tool's checks in a row reach the worker that already compiled its schema. At checkout the host skips a worker that ended while idle, and retires one whose age, and the 70 s one call can hold a worker (a check, a compile and the check again), would pass its lifetime CPU time (`RLIMIT_CPU` of an hour, a backstop; F5). A worker is one thread that uses CPU only while it handles a request, so its age since the host started it bounds its CPU time on every platform, macOS included, where the host cannot read it; idle or not, a worker is replaced about once an hour (item 3 of the architect's re-check on #372). The tools of one server hold at most all workers but one at a time (at least one), so a server whose schemas take every limit cannot keep another server's calls waiting (F7). `serve` starts one and refuses to start without it; `doctor` starts one and checks a trivial schema. The host remembers a schema refused for its own fault or for a compile limit, by hash, and does not send it again.

## Run lifecycle

```
created → analyzing → (awaiting_plan_approval) → running ⇄ (awaiting_call_approval) → done | failed | denied
                                                                    │
                                                         suspended (stored) → resumed on any replica
```

| State | Meaning |
|---|---|
| `analyzing` | Parse, extract and evaluate the plan (a certain deny rejects the script here, with no worker used), then type-check in the confined checker ("Type checking (EXE-005)"; a `type_error` refuses the script here too, before anyone is asked about its plan). Skipped, with `run_started`'s `plan` saying so, when no approval channel is configured (ruling on #213); the type check then comes before the run starts |
| `awaiting_plan_approval` | One approval request for the whole plan. The run holds no worker yet. With the store of suspended runs it is stored with its request before the request goes out, and past `short_wait` the client gets `approval_pending`: `resume_run`, a `requestState` retry or the identical script continues it, as any stored run (#397; gate.md, "Suspension"). It stays in this state while it waits: it is never `suspended`, since no worker ran it. Without the store it waits live until the answer or the request's expiry (APP-001). A 2026-07-28 client's retry of the plan's `input_required` works on any `serve` of the store, which analyzes the script again (interface.md, "The MCP channel") |
| `running` | A worker is executing the script |
| `awaiting_call_approval` | A runtime call needs a decision |
| `suspended` | The run is stored and holds no worker |
| `done` / `failed` / `denied` | Final; the journal holds the full record |

## Suspend and resume

A run waiting for approval releases its worker after a short wait (default 30 s), so a person can take hours without holding memory, and a crash or deploy loses nothing.

Two mechanisms, chosen per tier:

1. **Replay (default, every tier).** Nothing but the store is needed: the journal and the run's sealed recorded results beside it (data.md, "Recorded results"). On resume, the script runs again from the start in a fresh worker with the same seed; for every call whose idempotency key is already recorded, the host returns the recorded result instead of calling the server (JRN-004). Execution reaches the pending call, which now has its approval. This works for any deterministic engine, and Monty is deterministic once time, randomness and tool results come from the host.
2. **Snapshot (fast path, Monty; a later phase: Phase 2 resumes by replay only, #218).** The worker serializes the suspended interpreter (`RunProgress` and session state implement serde; `monty` provides dump and load). The host **seals** the bytes with an AEAD (ChaCha20-Poly1305, key from the deployment's key ring) bound to the run id and user, stores them, and on resume verifies the seal before sending the bytes to a fresh sandboxed worker. Monty's snapshots are not authenticated and invalid ones may panic or hang, so unsealed bytes are never loaded, and loading happens only inside a sandboxed worker with limits. A snapshot is restored at most once (invariant I7).

Phase 2's replay (APP-006):
- **Stored first.** The run's state (data.md, "Suspended runs") holds what the replay needs to start the same run: the code, the stubs and names it started with, the seed, `clock_ms` and the limits, `calls_per_run` and `run_results_mb` among them, so a limit changed while the run waits does not apply to it (M1 of the review of #323). It is stored before the request goes out, sealed under `callgate.result-key` and bound to the run and its user.
- **Resumed by the client.** `resume_run(run_id)` continues a run of the same user, until team mode (forward note 1 of the review of #242, as amended by A4 of the review of #280): any session of that user can resume it, since sessions do not survive a restart; team mode (Phase 4) scopes runs by principal and tenant. A made-up or malformed run, one that never waited, or another user's gets `unknown_run`, one message for all. Before the request is answered it returns `approval_pending` again, with the same `approval_id`, and sends nothing; a run that waits on several requests (a batch's asking calls) returns it while any is open, its `details` listing the first 16 still open in `approvals`, with `approvals_total` (errors.md, `approval_pending`). Once it is answered, it claims the stored run, checks the run's chain (`verify_chain`), and replays: a fresh worker, the stored stubs, seed and clock, every recorded call and read served from the result store and recorded no second time, and the call that asked decided again as that same call. A later `resume_run`, on any replica, gets the run's answer, kept sealed with the stored run, or `run_resuming` while the replay runs (A7: a run that waited and finished returns its final answer, never `unknown_run`).
- **Wall time.** A suspended run has no deadline of its own: it ends when its request is answered and the client resumes it. The replay's wall time counts from the resume.
- **Divergence.** A replay whose script makes another call, or the same call with other arguments, at a sequence the journal holds stops with `internal_error`, `details.cause: "replay_diverged"` and the sequence, journaled in `run_finished`; nothing is sent (OQ2 on #218). That includes the call that asked, which has a call record and no outcome (A1 of the review of #280), a read where the run called a tool, or a call where it read, and a read of the same handle and offset with another `limit` (E3 of its re-review). A replay that ends, done or failed, before it reaches the call that asked stops the same way, at that call's sequence: the approved call was never made, so it is no success (E2).
- **The call that asked, decided again.** It gets no second call record: its new decision follows the one it has (A6). The current policy can make it stricter, never looser than a person's answer (ruling 6, as amended by A3): a request the person denied, or that expired, is final for the call, which is denied with `approval_denied` or `approval_expired` whatever the policy says now; an approved request whose call the policy now denies is denied; a pending one stays pending.
- **Reads.** What `callgate.read_output` gave the run is served from its record; a replay never reads the output store (A5). A read after the call that asked is live, so a handle obtained before the suspension may not outlive it (a restart, another session, or the 30-minute idle expiry), and a script that reads one after an approval should catch `unknown_handle` (criterion 4 on #311).
- **Per-run counters (#311).** A replay counts what the live run counted, in the same order, so the run stops where it would have without the suspension: each served result counts toward `run_results_mb`, by the `size` its record holds. `calls_per_run` counts every call the script makes, served or sent. A run budget's count is kept in the store and a served call is not decided again, so it is charged once.
- **Claims and leases (A2).** A run is claimed in one place at a time, under a lease of its wall-time limit plus 30 s. A live run that loses the claim to a resume answers `run_resuming`, as a second resume does, and so does a `requestState` retry while the lease holds and no answer is kept (E1 of the re-review of #280). Past the lease with no answer kept, a resume claims the run again: a call sent and never recorded stops it with `unknown_outcome`, never sent twice. `runs list` shows such a run as `interrupted`.
- **A request that expired (A8).** A run whose request expired with nobody answering ends, unreplayed, with `approval_expired`, the first time `serve` sees it: as it starts, at its sweep every 10 seconds while it runs, or at a `resume_run`. A denied one ends the same way with `approval_denied`: at once when one of `serve`'s own channels (`mcp`, `callback`) stored the denial, and within 10 seconds when it came through the terminal channel, since `callgate approvals` journals nothing and ends no run (R6 of the re-check of #291). A script submitted inside those 10 seconds starts with the conversation's count one short. A sweep never ends a run some process still runs: one its own process runs, from its start to its end or suspension, or one whose row's `live_until_ms`, its wall-time deadline, is still ahead; such a run is ended once it suspends (N2 of the re-check at `7030a333`), and a `resume_run` or `requestState` retry of it answers `run_resuming` (F2 of the re-check at `fc0021d5`). A stored run that has its answer ended already, and is never swept, claimed or ended again (F1). A `resume_run` that comes while `serve` itself is ending the run on its refusal, at its sweep or for another resume, waits for that end and answers with it, not with `run_resuming`; a claim held by another process, or by a resume replaying the run, is not waited for (the stress run of #291 at `8f871d14`). A sweep reads every stored run, a page at a time, and a pass that fails or panics is logged and the next runs at its time (N3).

- **Resumed by a retry (Q3 on #280).** A 2026-07-28 client asked through `input_required` gets a `requestState` that names the stored run and its user, signed under `callgate.resume-key`. When the call no longer runs in the `serve` that takes the retry (it was suspended after the short wait, or callgate restarted), the retry's answer decides the request and the retry resumes the run by the same replay, on any replica. The run is claimed once (`take_suspended`), so the same state again replays nothing and gets `approval_decided`.

## Limits (EXE-003)

| Limit | Default | Enforced by |
|---|---|---|
| Wall time per run | 30 s (excluding time waiting for approval) | Host kills the worker |
| CPU time | 30 s | `RLIMIT_CPU`, set by the host at checkout (Linux); wall time elsewhere |
| Memory | 256 MiB | Monty allocator limit and `RLIMIT_AS` |
| Tool calls per run | 100 | Host (`[limits] calls_per_run`) |
| Denied calls per run | none | Host (`[limits] denials_per_run`, APP-008) |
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
- **Recursion.** Monty raises `RecursionError` at `recursion` nested calls, and a script that does not catch it fails with `recursion`. Unlike the other limits, a script may catch it, as in CPython: Monty makes it catchable on purpose (1.4 through 1.7), and callgate has no hook to change that (decision on #107; #126 asks Monty for an option). A script that catches it and recurses again stays bounded by its wall time, CPU time and memory, so a caught `RecursionError` lets nothing escape (`exe_003_caught_recursion_stays_bounded`).

The model gets `limit_exceeded` (errors.md), naming the limit and its configured value, with what the script printed cut at `output_kb`, and a handle to the rest (EXE-004, interface.md). The journal's `run_finished` record carries the limit's name in `limit`, and each call still waiting for its answer gets a result with `status: abandoned` (data.md, "Journal"). The worker that hit a limit is killed and replaced, never returned to the pool.

## Testing the runtime

- Red-team suite from inside the sandbox on Linux and macOS: sockets of every family, file opens, `/proc` reads, `execve`, `fork`, `ptrace`, `io_uring`, reading inherited descriptors, memory bombs, CPU loops, output floods, oversized protocol messages.
- Protocol property tests (round trip) and fuzzing of the host parser.
- Replay equivalence: for every end-to-end scenario, a run suspended and resumed at each call gives the same output and the same downstream request log as an uninterrupted run.
- Snapshot tampering: flipped bits, truncated bytes, swapped run ids, reused snapshots are all rejected.
- Pool behaviour under load: 1,000 sequential runs with no leaked processes or descriptors.
