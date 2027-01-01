# Interfaces: MCP surface, catalog, configuration, CLI, library

Status: draft v0.1 · 2026-11-01 · requirements EXP-*, DIS-*, TYP-*, CON-*, DX-*

## MCP surface

callgate is an MCP server to its clients and an MCP client to downstream servers.

### Transports and protocol versions

| Side | Transports | Protocol revisions |
|---|---|---|
| Upstream (clients → callgate) | stdio; Streamable HTTP, stateless | 2026-07-28 preferred; 2025-11-25 supported until at least 2027-07-28 |
| Downstream (callgate → servers) | stdio (child processes); Streamable HTTP | 2026-07-28, and the 2025-era revisions 2025-11-25, 2025-06-18 and 2025-03-26 (session-based) |

A downstream server's revision is used conservatively (#269). Before 2025-06-18 there is no structured output, so a 2025-03-26 server's tools have no `outputSchema` and its results no `structuredContent`, even when it sends them. A result is read from its `content` only, and a stub types it as unknown. callgate offers no downstream server any client capability (no elicitation, sampling or roots), whatever its revision.

For 2025-era sessions in stateless deployments, the session state is encrypted into the identifier the client holds, so replicas need no shared session store ([overview.md](overview.md#scaling-model)).

`callgate serve` runs the upstream side (EXP-001):

- **stdio** (the default): one client on stdin and stdout. Stdout carries only JSON-RPC messages; everything else goes to stderr. The process exits 0 when the client closes stdin.
- **`--http <addr>`**: Streamable HTTP at `/mcp`. The first stdout line is `listening <url>`. The server runs until SIGINT or SIGTERM.
  - The address must be loopback (`127.0.0.1`, `::1`) until callgate authenticates its clients. Any other address is a usage error.
  - Requests must name a loopback `Host`, which blocks DNS rebinding.
  - A request with an `Origin` header must come from the server's own loopback origin on the port it bound: `http://127.0.0.1:<port>`, `http://localhost:<port>` or `http://[::1]:<port>`, compared by scheme, host and port (decision on #19, the MCP transport's guidance against DNS rebinding). Any other `Origin` gets 403, so no other web page can reach the server, a page on another local port included. MCP clients outside a browser send no `Origin`, and such a request is served.
  - 2026-07-28 requests are served statelessly. A request with neither protocol metadata nor a session is refused, not served as an older revision.
  - 2025-11-25 clients get a session. Today the session lives in the process; replicas for them wait on the encrypted session id above.
- It finds its config in DX-001's order, and the first found wins: `--config <FILE>`, `CALLGATE_CONFIG`, `./callgate.toml`, then `callgate/callgate.toml` in the user's config directory (`$XDG_CONFIG_HOME` or `~/.config` on Linux, `~/Library/Application Support` on macOS, `%APPDATA%` on Windows). It refuses to start if `callgate check` would refuse the file.

### Methods `serve` answers (#381)

`serve` declares one capability, `tools`. It has no resource, prompt or completion method: `resources/list`, `resources/templates/list`, `resources/read`, `resources/subscribe`, `resources/unsubscribe`, `prompts/list`, `prompts/get` and `completion/complete` answer `-32601` (method not found), on stdio and over HTTP. Such a request sends nothing to a downstream server and writes nothing to the journal.

A downstream server's resources, prompts and completions are not passed on in this version. What a server returns to a call reaches the model only as a tool result that passed the gate: decided, labelled, redacted and journaled (gate.md). Its tool definitions (names, descriptions and schemas) reach the model only through the listing, which the lock guards ("Pinning" below, CON-004). A resource read, a prompt or a completion would be a server's text reaching the model by a third path, guarded by neither. So a server's `notifications/resources/updated`, `notifications/resources/list_changed` and `notifications/prompts/list_changed` are dropped too, and nothing of them reaches the client. `callgate doctor`'s `servers` check names each server that declares `resources`, `prompts` or `completions`, so that an operator is not surprised that they are missing (cli.md). Passing resources through the gate with labels would be a feature of its own.

### Modes

| Mode | What clients see | Use |
|---|---|---|
| `code` (default) | Meta-tools below | Code mode with the gate |
| `passthrough` | Every downstream tool, namespaced `server__tool`, plus `search_tools` | Clients that want only the gate (EXP-003) |
| `hybrid` | Meta-tools plus tools marked `direct` in config | Frequent single-call tools stay one hop away (EXP-004) |

**Calling modes** (EXP-004; config.md, "`[expose]`"). Each tool is `both`, `code_only` (`[expose] code_only`) or `direct_only` (`[expose] direct_only`).
- A code-only tool is in no direct listing (passthrough's `tools/list`, `hybrid`'s direct tools), and a direct call to it (`call_tool`, passthrough, `hybrid`) is refused before the gate with `not_callable_directly`.
- A direct-only tool keeps its stub, and a script's call to it is refused before the gate with `not_callable_from_code`. The executor maps that to a denial, so the script gets `PermissionError`.
- Both refusals are journaled as rejected calls, with no decision. Only a tool its server lists is refused for its mode: any other name, even one under a `code_only` pattern, is `unknown_tool`.
- The check is made in one place, `Calls::call`, which every call passes after its lookup and before the gate, whatever surface made it. A code-only tool is refused to every caller but a script, and a direct-only one to a script (ruling 3 of the review of #248). In passthrough, which offers no scripts, the refusal's next step says so instead of naming `execute_code`.
- A stub states a code-only or direct-only tool's mode in a docstring paragraph of its own, after the line naming the tool ("Calling mode: code only. Call it from a script, not directly."), and a `signature` line ends with a tag after the description's first sentence: `# svc.secret — The secret tool. (code only)`. The description stays as the server wrote it, and so does the text search indexes, so a mode changes no ranking.
- `hybrid` lists the meta-tools and the tools `[expose] direct` names. A `both` tool it does not name is still callable through `call_tool` and from scripts, but not by its direct name: `server__tool` for a tool `direct` does not name is `unknown_tool`, its next step `call_tool` (ruling 2 of the review of #248). A code-only tool called by its direct name is `not_callable_directly`, pointing to `execute_code`.
- Modes come only from the operator's config: callgate never reads a server's `allowed_callers` (adapters get it in Phase 4, EXP-007).

### Passthrough mode (EXP-003)

- **Listing.** `tools/list` returns every server's tools in config order, each named `<server>__<tool>`, with its description, schemas and annotations unchanged. A server's listing is kept until it expires (CON-005; data.md, "Downstream connections"), and servers whose listing expired, or that were never listed, are asked at once. A server that cannot be listed is left out of that answer and logged, so one broken server does not hide the others; its expired listing is never served instead. A downstream tool whose name is not 1 to 128 characters of letters, digits, `_`, `-` and `.`, or repeats an earlier name of the same server, is left out.
- **Routing.** A call's name is split at the first `__`: `repo__release__notes` is the tool `release__notes` on the server `repo`. A server name therefore may not contain `__`. `callgate check` refuses one in every mode, so that switching the mode never changes what a config means.
- **Unknown tools.** A name with no `__`, an unknown server, or a tool the server does not list (callgate lists the server again before it decides this) is refused with `unknown_tool`, before the gate: no server receives it and nothing is decided. A call whose server cannot be listed is refused the same way, with the server's error. The attempt is still journaled, as a run whose one call is `rejected` ([data.md](data.md#what-is-recorded)), because probing for tools is an attack signal (threat model A3).
- **Calls.** Every other call is a run of its own, with `mode: passthrough` and the client's `clientInfo.name` (#36). In order: callgate journals the run and the call, the gate decides (caller `direct`) and journals its decision, and only an allowed call is dispatched, with its permit. The tool's result goes back unchanged, unless it is larger than `[limits] result_kb` ("Result size" below). A call without `arguments` is a call with `{}`. A call that waits for a person past the short wait is stored as a one-call run and answers `approval_pending` (#390; gate.md, "Suspension"). Passthrough offers no `resume_run`: the same call again in the same conversation, or a `requestState` retry, sends it once it is approved, and its approval request tells the person to have the assistant make the same call again.
- **Progress (decision on #19).** When the client's call carries `_meta.progressToken`, the server's `notifications/progress` for it reach the client under that token, before the call's answer. callgate's own request to the server has a token of its own, and the notifications are routed by it as the connection receives them, in the server's order.
  - At most 10 a second reach the client per call; the excess is dropped and counted (`Dispatcher::progress_dropped`, and a `debug` event per call). So is a notification whose `progress` is not past the last one forwarded, which the protocol does not allow.
  - `progress` and `total` go on as they are. `message` is untrusted server text: it is redacted (CRD-003), then each control character is escaped (`\n`, `\r`, `\t`, else `\u{…}`), then it is cut at 200 characters without splitting an escape. Its `_meta` is dropped.
  - A call without a token gets none. Code mode forwards no server's progress, for `call_tool` or a script: a script's calls are not the client's requests. A server's log messages (`notifications/message`) are not forwarded in Phase 1, since callgate declares no `logging` capability.
- **Refusals** reach the model as DX-002 errors ([errors.md](../reference/errors.md)):
  - `denied` names the rule that decided and its `reason`, and no other part of the policy;
  - the gate's other refusals are `approval_unavailable` and `decision_log_unavailable`, and a run whose journal failed gets `journal_error`;
  - a call that did not complete is `server_unavailable`, `timeout`, `protocol_error`, `unsupported_response` or `credentials_unavailable`. Only a server's own protocol error text is passed on; callgate's messages, which can name host paths and secrets, go to the log.

### Meta-tools

| Tool | Input | Output |
|---|---|---|
| `search_tools` | `query` (string), `servers` (optional list), `detail` (`name` \| `signature` \| `full`, default `signature`), `limit` (default 10) | Ranked tools at the requested detail |
| `get_tool` | `name` (`server.tool`), `language` (default `python`) | Stub with input and output types, description, labels; for a tool whose schema is too large to describe (the stub budget, "Script stubs"), its schemas too, as listed and redacted, each on one line as compact JSON in ASCII (every character outside U+0020 to U+007E written `\uXXXX`) |
| `call_tool` | `tool` (`server.tool`), `arguments` (object) | The tool's normalized result. A call that waits for a person past the short wait is stored as a one-call run and answers `approval_pending`; `resume_run` of its run, or the same call again in the same conversation, sends it once it is approved (#390; gate.md, "Suspension") |
| `execute_code` | `code` (string), `language` (default `python`) | `output` (printed text and final value), `run_id`, `calls` (id, tool, status for each call), `truncated`. The same script sent again in the same conversation while a stored run of it waits for approval joins that run: the answer is what `resume_run` of it gives (#341) |
| `resume_run` | `run_id` of a run suspended for approval; without it, the conversation's runs are listed | Same as `execute_code`, or, while the request is pending, the `approval_pending` error again: `details` holds `approval_id`, `run_id` and `expires_at`, and, for a run waiting on several requests (a batch's asking calls), `approvals` (the first 16 still open, each with its call's `seq`) and `approvals_total` (errors.md). While another process resumes the run, `run_resuming`, with `details.retry_after_ms`. A run that waited and finished gives its final answer (errors.md). With no `run_id`, `structuredContent` is `{"runs": [...]}` and the text one line saying how many and to call `resume_run` with a `run_id` |

No meta-tool takes a conversation id: the conversation comes from the client, never from arguments the model writes. gate.md ("Taint tracking") lists where callgate reads it (decision on #209). `resume_run` continues only a run suspended for approval (APP-006), without repeating the calls it made. A failed run cannot be resumed: submitting its script again starts a new run, which repeats every call (decision on #220).

**Finding a stored run again (#341).** A client learns a stored run's `run_id` from `approval_pending`. If that answer is lost, for example because callgate stopped inside the short wait, the client has these ways back, each scoped to the conversation the run started in:
- **Send the same script again.** `execute_code` with the same script, its decoded bytes equal (so `\n` and `\u000a` on the wire are one script), in the same conversation, while the run is stored and waits, starts no run. It answers exactly as `resume_run(<that run's id>)` does at that moment: `approval_pending` while a request is open, the run's answer once every request is answered, `run_resuming` while another process resumes it. No call the run already made is made again, and nobody is asked again: while a request is open no worker is used, and once every request is approved the join replays the run, as `resume_run` does, and makes the approved calls. It is recorded with the run (`runs show`'s `joined`), not as a run. Once the run has finished, or has ended and its end has been answered, the same script starts a new run. A resubmission after every request of the run was denied or has expired first ends the run and answers that refusal, as `resume_run` would, and starts nothing: the model learns that a person said no, and the same request is not raised again at once. The next resubmission starts a new run (F5 of the review of #368, a ruling). When a sweep ended the run first (as `serve` starts, every 10 seconds, or woken by a denial), which answers nobody, the refusal is kept, sealed, for `[taint] conversation_ttl`, and it is given once: the first caller answered with it takes it, whether that is the first resubmission or a `resume_run`, a `requestState` retry or a join before it. Every later `resume_run` gets the same refusal from the journal, and the same script sent after it was taken starts a new run (point 3 of the re-check; ruling 2 on #291's merge of #417). A stored run a resubmission can never join (its row does not decode, its request is gone) ends with `journal_error` naming it, and the next resubmission starts a run; a store that cannot be read answers `journal_error` and ends nothing. When two runs of the script wait (both started before either was stored), the one that started first is joined; the other stays reachable by its `run_id`.
- **Make the same call again** (#390). A one-call run (a direct or passthrough call that waited) is joined by the same tool with the same canonical arguments, from the same user, in the same conversation, by the rules a resubmitted script joins by: `approval_pending` again while the request is open, the call sent once and its result once it is approved, the refusal once it was denied or expired (gate.md, "Suspension"). On passthrough this, with a `requestState` retry, is the way back: passthrough offers no `resume_run`.
- **`resume_run` with no `run_id`** (code mode and hybrid). It lists the conversation's runs that wait, oldest first, then those whose final answer is kept, newest first, at most 16: each `{"run_id", "state": "waiting" | "finished", "tools", "expires_at"}`. `tools` are the tools its open requests ask about, sorted, each once, at most 16, read only from requests of that run whose seals verify, each a full tool name as a listing allows one (a request changed in the store is left out, and the listing writes nothing; F4 of the review of #368 and N3 of its re-check); `expires_at` is when the first open request expires, `null` when none is open or for a finished run, whose kept answer is not removed. No script, argument or output is listed. None is a normal answer with an empty list; a stored run that cannot be read is `journal_error`, never "no run waits" (N4).
- **A client must name its conversation** (`_meta["io.callgate/conversation"]` or the `Callgate-Conversation` header) for either to reach a run after a restart: a conversation callgate mints (a stdio process's, a 2025-era HTTP session's, a stateless request's that names none) does not survive one. Such a run is still listed by `callgate runs list`, and the approval request the person sees has `then tell the assistant: resume_run <run_id>` on the line before its `[approve] [deny]` line (on passthrough, `then tell the assistant to make the same call again`). `serve` says this once in its log, the first time it stores a run for a conversation it minted.

Descriptions tell the model to use `call_tool` for a single call and `execute_code` for loops, filtering, joining results or more than two calls (EXP-008). Descriptions are golden-file tested.

In Phase 1, code mode (EXP-002) works like this:
- `tools/list` shows exactly these four meta-tools. From Phase 2, when runs can wait for a person (an `[approvals] channels` entry, whether or not the policy can ask now; Q4 on #280), it shows `resume_run` beside them (APP-006).
- Each input schema is closed (`additionalProperties: false`). callgate checks the arguments itself, so a mistake comes back as an `invalid_arguments` result, not a protocol error.
- `search_tools` lists every server the first time it is used.
- `get_tool` and `call_tool` look a tool up in the last listing of its server, and list the server again when the tool is not there.
- A `call_tool` call is a run of its own with mode `direct` (#36), gated and journaled like a passthrough call. The model gets the tool's result normalized (TYP-003): text as it is, anything else as JSON, and a tool's error as `tool_error`, cut past `[limits] result_kb` ("Result size" below). An unknown tool is refused before the gate and journaled as a rejected call.
- `execute_code` takes a script of at most 64 KiB: 65,536 bytes of its `code` as UTF-8, after JSON decoding (`MAX_SCRIPT_BYTES`, #486, #580; 1 MiB before #580). A longer one is refused with `limit_exceeded` (`script_bytes`) before its plan preview and before any worker, on every front, with the advice to pass larger data to a tool directly, not in the script's text; its run is recorded, with the script cut at 64 KiB. The size is not a setting: every function that parses a script refuses a longer text itself, before any lexer runs, and every thread that parses one has a stack sized for the most tokens a script of 64 KiB can put under the parser, however it is lexed (runtime.md, "Parsing stacks"). No script stops `serve`. A script can still end its own worker through text it builds while it runs and hands to Python's own parser (`exec`, `eval`, a string annotation; #584): no bound on the script's own text reaches that, and the worker is replaced.
- `execute_code` runs the script in the Tier 0 worker pool (EXE-002) as a run of its own with mode `code`. Each tool call the script makes is a call of that run, refused before the gate if the script's stubs do not name it, otherwise decided by the gate and journaled like any other. The worker never holds a loaded secret: the stubs are written from the redacted listings, and each result and error message is redacted before the script sees it.
  - **Done:** `output` is what the script printed, then its final value on a line of its own (a string as it is, anything else as JSON; `None` adds nothing). Nothing else of the run reaches the model: no variables, no tool results. `calls` has `seq`, `tool`, `status` (`ok`, `tool_error`, `denied`, `failed` or `rejected`) and, for any other than `ok`, `error_code`. An `ok` call has one too when its result nested too deep for the script, which got `unsupported_response` in its place (runtime.md, "How deep a value nests"; #788). The text block is the output, then `run <run_id>: <n> tool calls` and a `#<seq> <tool> <status>` line per call.
  - **Failed:** a DX-002 error: `script_error` (it does not parse, uses a feature Monty lacks, or raised an uncaught exception), `limit_exceeded`, or `internal_error` (the worker itself failed; a worker that broke the sandbox protocol is killed, the attempt journaled as a `protocol_violation`, and the answer names the run whose journal entry has the cause). `details` holds `run_id`, `line`, `calls` and `truncated`, and a second text block gives what the script printed before it failed.
  - **Truncation (EXE-004).** The output, or a failed script's partial output, is redacted (CRD-003) and, past `output_kb` (64 KB by default), cut at the last character boundary at or below it. `truncated` is then `{"handle": "out_…", "total_bytes": N, "returned_bytes": M}` (otherwise `false`), `output` is the first `M` bytes, and the text block adds one line after them: `[output truncated: 64 KB of 195.3 KB shown. Read more in a script with callgate.read_output("out_…", offset=65535)]`. Sizes count 1 KB as 1,024 bytes, as `output_kb` does. If the output cannot be kept, `handle` is `null` and the line says the rest could not be kept.
  - **`callgate.read_output(handle, offset=0, limit=65536) -> str`.** A later script in the same session reads a kept output with it, positional or keyword arguments, without an `import`. `offset` and `limit` are bytes; the start and the end each move down to a character boundary, a page holds at most `limit` bytes (and at most 1 MiB) but at least one character unless it is at the end, and at or past the end it is `''`, so reading page after page gives back exactly the whole output. It is a host function, not a tool: it is not gated, makes no downstream request, is not in `calls`, and is journaled as a `read_output` record (data.md, "Journal"). A read adds the source run's taint at its end to the reading run, and the record lists it as `labels_added` (GAT-004).
  - **Kept outputs.** Kept redacted, in memory, per session: the stdio connection, or the HTTP session (`Mcp-Session-Id`). A stateless 2026-07-28 HTTP request has no session, whatever `Mcp-Session-Id` it carries (#815), so its outputs belong to its principal, the one local user until HTTP clients authenticate; when team mode adds authenticated principals (Phase 4, OPS-001), that scope narrows to the authenticated identity, with no change in design (decision on #109). A session keeps at most 64 MiB, evicting its own least recently read first, and all sessions together at most `[execute] output_store_mb` (256 MiB by default, from 1 to 4,096), evicting the least recently read of any session first. An output lives 30 minutes after it was kept or last read. Each output is at most 16 MiB (the run's output cap, EXE-003; a kept `call_tool` or `hybrid` result is capped by the 16 MiB message bound instead, and its re-serialized JSON can exceed it by a few bytes, "Result size (DAT-002)"); one larger than `output_store_mb` is not kept, and its `handle` is `null`. A handle is `out_` and 128 random bits in Crockford base32 (26 characters). A kept output carries its run's taint and the conversation floor the run was decided with, which a read adds to the reading run (gate.md, "Taint tracking"; #332). An evicted, expired, made-up or other session's handle raises `RuntimeError` in the script with the DX-002 code `unknown_handle`, which a script that does not catch it fails with as its `script_error`.
  - The pool starts in the background when `serve` starts and keeps one worker per CPU warm. If it cannot start, one `warn` event says why, `execute_code` answers `executor_unavailable`, and a start is tried again at most once per backoff (1 s, doubling to 60 s).

### Result size (DAT-002)

`[limits] result_kb` (64 KB by default, 1 to 16,384) bounds one result the client gets from a direct or passthrough call; `run_results_mb` (64 MiB by default, 1 to 1,024) bounds what all of a script's results add up to (rulings on #231).

- **`call_tool`.** The normalized text is redacted (CRD-003) and, past `result_kb`, cut at the last character boundary at or below it, as EXE-004 cuts a script's output. The text block holds the first `M` bytes, then, on a line of its own, EXE-004's notice: `[output truncated: 64 KB of 195.3 KB shown. Read more in a script with callgate.read_output("out_…", offset=65536)]`. The answer's `_meta["io.callgate/truncated"]` is `{"handle", "total_bytes", "returned_bytes"}`. The whole text is kept behind the handle as a script's output is ("Kept outputs" above: per session, 30 minutes after the last read, within 64 MiB a session and `output_store_mb`), so a later script of the session reads the rest with `callgate.read_output`. A result within the limit has no notice and no `_meta` key. `call_tool` has no output schema, so nothing else changes. A JSON value is redacted as JSON and then as text before the cut, so a secret the JSON pass leaves (a number, #290) is never cut in two (B1 of the review of #271).
- **Passthrough.** The size is the result's compact JSON. Past `result_kb`, the result is redacted, then cut block by block. Its own framing (`isError`, `resultType` and the keys) is set aside first, since it is shown whatever is cut (N1 of the review of #271). Then content blocks are kept in order while their JSON fits; the text block that crosses the limit is cut at a character boundary to fit, and nothing after it is kept; a non-text block that does not fit is replaced by a short text notice naming its type and size (`[image block of 39.1 KB not shown: it does not fit in the result's limit]`), which counts against the limit too, until no notice fits. `structuredContent` is dropped, unless the tool has an `outputSchema`, which requires it (D1 of the review of #271): then it is kept whole and set aside before any block, and the blocks are cut in the room left; when it alone is over the limit, it is dropped too, and the answer is `isError: true`, with the notice (and, in `hybrid`, the handle), so the client shows the model an error it can act on. The server's `_meta` is dropped when it no longer fits. `returned_bytes` is the JSON of the content blocks shown, whole or cut, each with its own framing; the replacement notices, the final notice, a kept `structuredContent` and `_meta` are not in it. A final text block says what was left out: `[result truncated at the 64 KB limit: 62.5 KB of 195.3 KB shown. Left out: the end of a text block, the structured content. Passthrough keeps no copy, so the rest cannot be read.]` Passthrough offers no scripts, so nothing is kept: `_meta["io.callgate/truncated"]` has `"handle": null`. A downstream server's own `io.callgate/truncated` key is removed from every result, so only callgate sets it.
- **`hybrid`.** A direct tool's result is cut as in passthrough, and, since the session offers `execute_code`, the whole result is kept, redacted, as its compact JSON (the text `total_bytes` counts); the final notice ends `Read the whole result, as JSON, in a script with callgate.read_output("out_…", offset=0)` (proposal on #231). `call_tool` in `hybrid` is cut as above.
- **Scripts.** A script's results are not cut. Each result the host receives counts as its JSON as the server sent it, in canonical form: the `size` its result record holds (data.md). A resumed run's replayed results count again, from their records, in order, so a suspension never resets the count (#311). When the run's results pass `run_results_mb`, the result that passed it never reaches the script, no later call is made, the worker is stopped, and the run fails with `limit_exceeded`, journaled as `run_finished` `limit: "results"`. Catching the error does not save the run.
- **Errors.** A tool's error is not cut: it reaches the model as `tool_error`, whose message is at most 2,000 characters (TYP-003), and in passthrough an `isError` result is cut like any other.
- **Kept size.** A kept result comes from one server message, so the 16 MiB message bound caps it as the run's output cap caps a script's output; its re-serialized JSON can differ from the message by a few bytes. It is kept within the same per-session and `output_store_mb` totals.
- **Journal.** A cut result's record carries the same `truncated` object, with the sizes and the handle, never the cut content (data.md, "Phase 2 records"); `callgate runs show` shows it.
- A cut result taints as the whole result would: taint comes from the tool's labels, not the bytes shown (GAT-004, GAT-005).

### Arguments

Every call's arguments are checked against the tool's `inputSchema` from its server's last listing before the gate, on every path: passthrough, `call_tool` and scripts (#113, GAT-002; threat model B1/B2).
- The schema is compiled as `jsonschema` reads it: draft 2020-12 unless its `$schema` names another, with no reference fetched (a remote `$ref` does not compile), linear-time patterns and format assertions off. That happens in a schema worker, never in callgate's process (runtime.md, "The schema worker"; ADR-019): each worker keeps the schemas it compiled by the SHA-256 of their JSON and whether `format` asserts, at most 4,096, and starts again before a compile once they hold more than 256 MiB, measured by its allocator (data.md, "Schema bounds"). A schema is compiled at its tool's first call, never at listing time.
- Arguments the schema refuses get `invalid_arguments`. The message names the JSON pointer of the first problem and what was expected, with the value masked, and quotes at most 100 characters of the value, escaped. A pointer longer than the 4,000 characters a schema worker sends is cut, given by its length, and no value is quoted: callgate reads the value from its own copy at the pointer, and accepts a cut one only when it starts a place in the arguments (F12 of the review of #372). The call is journaled as a rejected call with `reason: schema` (data.md, "Journal"): no decision, no downstream request, and a direct call's run ends `rejected`. A script sees the error as an exception and goes on.
- A schema that does not compile, that is past a bound checked before compiling (more than 4,096 objects and arrays), or whose compile passes the worker's limits (5 s of CPU time, 50 s, 512 MiB) makes every call to its tool fail with `tool_schema_invalid`, journaled the same way; callgate remembers it by hash and does not send it again. A compile that passed a limit is remembered only once it passes one again in a fresh worker, and on Linux never for its wall time alone, which a loaded box causes (F3, A1 of the review of #372). A check that passes the worker's limits (1 s of CPU time, 10 s, 512 MiB), or a worker that crashes or answers wrongly, fails that call with `tool_schema_invalid`, naming the limit. The check fails closed and is never skipped.
- Arguments are checked only while their depth times the schema's objects and arrays is at most 65,536, the most one check may cost (data.md, "Schema bounds"). Past it the call gets `invalid_arguments` saying they nest too deep, with the two counts and the bound and nothing else of either, and is journaled the same way.
- Arguments the schema accepts go to the server exactly as sent, never coerced.

Errors returned to the model say what failed, why, and what to try next (DX-002). Examples:

```
denied: github.delete_repo is not allowed (rule never-delete, policy 3f2a…). Do not retry; ask the user.
type_error: Line 4: repo.create_pull_request() got unexpected argument "repository"; expected owner, repo, title, head, base, body (if the tool takes it although its schema does not say so, pass it with **{"name": value}, the name as the key, which the check does not read). The script's calls to tools were checked against the tools' stubs before it ran, and this one does not match, so nothing ran. Fix the call and run the script again; `get_tool` shows the tool's stub.
script_error: The script failed at line 12: #7 linear.create_issue raised ToolError("rate limited"). Completed: #1 to #6, each ok (sizes in details.calls). Submitting this script again starts a new run and repeats these calls.
```

## Catalog and types

### Naming

Tools are addressed as `server.tool`. In scripts, server and tool names are turned into valid identifiers (`my-server` → `my_server`); two servers whose names give the same identifier are a configuration error, which `callgate check` reports; the mapping appears in stubs and `get_tool` output. Scripts keep `callgate` (callgate's own functions, such as `callgate.read_output`) and `tools` (every server, `tools.<server>`) for themselves, so `callgate check` refuses a server with either name.

### Script stubs (Python)

Generated from `inputSchema` and, when present, `outputSchema` (TYP-001, TYP-002). Observed types (TYP-004) are marked as such. `get_tool` and `search_tools` (`signature` and `full`) show a tool's observed type, as the results sampled before the request left it (data.md, "Observed types"). A `signature` line ends with `(observed from N results; may be incomplete)` when its return type is observed. The stubs a run starts with keep the declared types only, so a run never depends on what earlier results looked like.

```python
# server: github · 14 tools · callgate.lock 9c1e…(64 hex)
class PullRequest(TypedDict):          # from outputSchema
    number: int
    html_url: str
    state: Literal["open", "closed"]

class Issue(TypedDict):                # observed from 12 results; may be incomplete
    number: int
    title: str
    body: NotRequired[str]

def create_pull_request(*, owner: str, repo: str, title: str, head: str, base: str,
                        body: str | None = None) -> PullRequest:
    """Create a pull request.  labels: write, public"""

def get_issue(*, owner: str, repo: str, issue_number: int) -> Issue:
    """Get an issue.  labels: untrusted"""
```

The generator is `callgate_catalog::python_stub(server, tools)` for a server's module and `python_tool_stub(server, tool)` for one tool (`get_tool`). `serve` writes them under its servers' one naming (the names row below; #404): a run's module with `python_module_stub_named`, and one tool, for `get_tool`, `search_tools` and `callgate tools show`, with `python_tool_stub_named`. Each takes the function names it writes and refuses any that is not an identifier (`identifier(name) == name`) or is given twice, writing nothing. Their header ends with the hash of the `callgate.lock` in force: `# server: github · 14 tools · callgate.lock <sha256 of the file>` (CON-004). With no lock file, the header has no lock field. The mapping (agreed on #37):

| Schema | Python |
|---|---|
| tool | `def <ident>(*, <params>) -> <Return>:`, keyword-only; the docstring is the description's first paragraph (at most 500 characters), the `server.tool` it calls, renamed names, and each parameter's description (at most 200 characters) |
| parameter order | `required` ones in `required`'s order, then optional ones by name |
| arguments the input schema does not declare (TYP-001, #251) | read from the input schema's top level. No `properties`, and `additionalProperties` absent or `true` (`{"type": "object"}`, or no usable schema): `def <ident>(**kwargs: Any)`, and the docstring says "The server does not declare this tool's arguments." No `properties` and `additionalProperties: T`: `def <ident>(**kwargs: T)`. No `properties` and `additionalProperties: false`: `def <ident>()`. `properties`, and `additionalProperties` `true` or `T`: the declared parameters, then `**kwargs: Any` or `**kwargs: T`. A schema cut by the bound or the visit budget: `def <ident>(**kwargs: Any)`. The `**` parameter is `kwargs`, or `kwargs_2`, … when a declared parameter has the name; it is never in the names table, so a keyword it takes reaches the tool as written. Positional arguments are refused everywhere. |
| declared parameters only | `properties` (an empty `properties` too), and `additionalProperties` absent or `false`: the declared parameters only. An absent `additionalProperties` is read as "the declared names are the names", so the type checker (EXE-005) catches a misspelt one; a server that takes more says so with `additionalProperties`. A keyword to such a tool is refused with the way through named: `**{"name": value}`, which the check does not read (A4 of the architect's review of #251). |
| a keyword that can admit another name (A3 of the architect's review of #251) | "Top level" is the merged object: the schema's own keys and those of a local `$ref` and each `allOf` member, as the declared parameters are read. One of `anyOf`, `oneOf`, `patternProperties`, `propertyNames`, `if`, `then`, `else`, `dependentSchemas`, `dependencies` (draft-07's spelling) or `unevaluatedProperties` there, or a part the merge cannot read (a `$ref` that is no local definition or whose definition is missing, or members nested past the depth bound of 16; A-6 of the delta read of #251): the declared parameters, then `**kwargs: Any`. When in doubt, open. The one exception: the schema's own `additionalProperties: false`, with no `patternProperties`, admits no other name, so the declared parameters stay the only ones. `additionalProperties` is read from the merged object: `true` anywhere takes any keyword, one schema types them, several take any. |
| optional parameter | `name: T \| None = None`; a scalar `default` becomes the default (`limit: int = 10`) |
| `string`, `integer`, `number`, `boolean`, `null` | `str`, `int`, `float`, `bool`, `None` (`format` is ignored) |
| `array` of T, or without `items` | `list[T]`, `list[Any]` |
| object with `properties` | a `TypedDict` named from its `title`, else `<Tool><Param>` (nested: `<Class><Field>`, array items `<Class>Item`); optional keys are `NotRequired[...]`. Keys that are not identifiers use the functional form `X = TypedDict("X", {...})`. A `false` property is left out. `oneOf` or `anyOf` next to `properties` narrow the object and are not unions. An identical class is defined once |
| object with only `additionalProperties: T`, or no properties | `dict[str, T]`, `dict[str, Any]` |
| `enum`, `const` | `Literal[...]` of strings, integers and booleans (`null` adds `None`); more than 50 values, or other values, give the base type |
| `type: [T, "null"]`, `anyOf`, `oneOf` | unions, `None` last; the first object member takes the class name, the next ones `<Name>2`, `<Name>3`, … |
| `allOf` | its objects merged into one class; otherwise `Any` |
| `$ref` to `#/$defs/X` (or `#/definitions/X`) | the class `X` (a recursive reference is a quoted forward reference); any other `$ref` is `Any` and is never fetched (ADR-012) |
| `not`, anything else, nesting deeper than 16 | `Any` |
| a schema that takes the generator more than 65,536 visits (TYP-001, #349) | `def <ident>(**kwargs: Any) -> Any:`, and the docstring says "Its schema is too large to describe; see `get_tool` for the schema itself." `get_tool` then shows the schemas too, as compact JSON in ASCII, so no control, invisible or bidi character of the server's reaches the model raw (F2 of the design review of #353). The generator follows every `allOf` member and `$ref` again at each level, so a small schema can ask for `fan^depth` visits; it counts every node it enters for one tool, input and output schemas together (`MAX_STUB_VISITS`), and stops past the budget, keeping nothing the stopped walk made: it gives back only the names that walk claimed, so a module of many tools costs no more for it (F1). Every real-world fixture takes at most 223 |
| an input schema the bound refuses (data.md, "Schema bounds") | `def <ident>(**kwargs: Any)`, with the return type of the output schema, which has its own bound (`Any` when that one is refused, or past the visits above). A return type refuses no script: a type mismatch refuses only at a literal constant (A1 of the review of #251), so a sound output schema is described (E3) |
| names | parameter, tool and server names become identifiers: ASCII letters, digits and `_`, keywords get `_` (`from` → `from_`, `pull-request` → `pull_request`); a name that already is one keeps it, the others get `_2`, `_3`, … on a collision; the docstring shows each renaming. A server's tools are named in one claim over the tools that have a pin, the offered and the changed (quarantined) ones, in its listing order: the module's `def`s, a changed tool's bare `def`, the run's calls, `get_tool`, `search_tools` and `callgate tools show` all show that name, each taken with the tool from the same listing, so no `def` shadows another (#404). A new tool, never accepted, takes part in no naming: it has no name, reserves none, and changes no other tool's name until it is accepted (the architect's ruling in the review of #416). A tool's name can change when a pinned tool enters or leaves the server's listing, when the order of two names that map to one identifier changes (`[a-b, a.b]` names them `a_b` and `a_b_2`, `[a.b, a-b]` the other way round), and at an accept. Every name is an identifier of at most 64 characters: a suffix cuts the end of a long name. The host maps a script call's keywords back to the tool's property names before anything decides on the call (the executor, with the renaming the run's stubs were written with: `callgate_catalog::python_module_stub_named`'s table, kept with the run's names for a resume and a replay; #399). A keyword that is no parameter name of the stub stays as written (`**{"pull-request": 1}`), and two keywords that land on one property (`from_=1, **{"from": 2}`) are a `TypeError` in the script: the call is not made and no decision is recorded. Class names are generated from `title` or the hint, never copied |
| return type (TYP-002) | the `outputSchema` mapped like any schema, its root class named from `title`, else `<Tool>Result` (a nullable object gives `<Tool>Result \| None`, an array `list[<Tool>ResultItem]`); without one, the observed type (TYP-004), else `Any` |
| observed type (TYP-004) | for a tool without an `outputSchema`, the type its results have had, mapped like a schema. A field in every sample of its object is required, one in 2 or more samples is `NotRequired[...]`, and one in a single sample is left out. A key enters the type only once 2 different results have had it: one repeated in the items of a single list, or the values of a single map, stays out. Several types are a union sorted by name (`int \| str`), `None` last. A level with more than 50 keys, a key over 64 characters, or a key with a character the fail-safe rule escapes is `dict[str, T]`. At most 500 fields, keys seen once counted, and nesting to 16, past which `Any`. The root class's line ends with `# observed from N results; may be incomplete` (and `; past the 500-field bound, the rest are Any` when a result had more fields); a root that is no class says so in the docstring |

Descriptions and titles are untrusted (tool poisoning): they appear only inside docstrings, after control, bidi, zero-width and other format characters are removed, and with every backslash and quote escaped, so nothing in them can close the docstring. String literals and defaults are escaped Python strings, at most 100 characters.

Tool functions are called like ordinary functions inside scripts. Parallel calls use `asyncio.gather` (EXE-006); the exact form follows the interpreter's host-function API ([runtime.md](runtime.md)). TypeScript `.d.ts` stubs follow the same rules when the JavaScript tier lands (EXE-009).

### Result normalization (TYP-003)

1. `isError: true` becomes a `ToolError` exception in the script, and an error result for `call_tool`. It wins over everything below. The message is the text blocks joined with `\n`, cut at 2,000 characters with a truncation marker (after redaction, CRD-003).
2. Otherwise, prefer `structuredContent` when it is present and valid against `outputSchema`, or when the tool has no output schema.
   - The schema is compiled with `jsonschema`, which fetches no remote or file `$ref` (ADR-012) and checks `pattern` with the linear-time `regex` engine.
   - A schema that does not compile, holds more than 4,096 objects and arrays, or is past #340's counts (256 patterns, 256 embedded ids) vouches for nothing; so does a result whose depth times the schema's objects and arrays is over 65,536, which is not checked (data.md, "Schema bounds"). Every result dropped because its tool's schema is refused is counted, and callgate logs the tool, why and the count at `warn`: the first at once, then at most one line a minute per tool with the results since the last, never a line per result (item 4 of the architect's re-check on #372).
   - A result whose check could not be made (it passed the schema worker's limits, or the worker failed) is not vouched for either: its `structuredContent` is dropped as an invalid one's is, and callgate logs the tool and why at `warn`, naming the limit (F9 of the review of #372). What the schema worker or the library wrote in that reason is escaped as untrusted text, as on the arguments path (item 5 of the re-check).
3. Otherwise, if the only content is one text block holding a JSON object or array (surrounding whitespace allowed), return the parsed value. Scalars (`42`, `true`, `"x"`), text with anything after the JSON, JSON nested deeper than the parser's limit, and JSON with an object that has a key serde_json keeps for itself (#588; data.md, "One reading per message") stay text. A key the text repeats in one object keeps its last value, serde_json's rule, and redaction runs on that reading (#336; a repeated key in the protocol message itself, `structuredContent` included, is refused before this: data.md, "One reading per message").
4. Otherwise:
   - no content is `null`;
   - text blocks join with `\n`;
   - a mix of kinds becomes a list of parts. Images, audio and binary resources are described as `{type, mime_type, size, sha256}`; their bytes are never passed on in Phase 1. Text resources keep `uri`, `mime_type` and `text`, and resource links keep `uri` and `name`.

### Search (DIS-001)

BM25 over tool name, server name, description and parameter names, with exact name matches first. Built in memory when the catalog changes; `search_tools` over 5,000 tools stays under 5 ms p99. `callgate_catalog::Catalog::new(tools)` builds the index, and `Catalog::search(query, servers, limit)` returns `server.tool` names with their scores. The ranking is pinned (#23):

- **Tokens:** each run of ASCII letters and digits, split at case changes (`getBaziDetail` → `get`, `bazi`, `detail`; `HTTPServer` → `http`, `server`) and between letters and digits (`v2` → `v`, `2`), lowercased. An upper-case run of two or more letters keeps a plural `s` that ends the run of letters or comes before an upper-case letter or a digit (`APIs` → `apis`; `getURLsByIDs` → `get`, `urls`, `by`, `ids`), so a plural acronym gives the same token as its lower-case spelling. No stemming and no stop words, so `account` does not find `accounts`.
- **Document:** a tool's name tokens count three times, its parameter-name tokens twice, and its server-name and description tokens once.
- **Score:** BM25 with k1 = 1.2, b = 0.75 and idf = ln((N − df + 0.5) / (df + 0.5) + 1).
- **Exact match:** a query that is a tool's `server.tool` or tool name (trimmed, without regard to case) puts that tool first.
- **Results:** tools that score above 0, or match exactly, best first, with ties by `server.tool`. `servers` keeps only those servers' tools. At most 50 results; the meta-tool's default `limit` is 10 (EXP-002).

`Catalog::describe(tools, detail)` writes the hits at a `Detail` (DIS-002), in the order given, leaving out names that are no tool:

- **`name`:** `server.tool`, one per line.
- **`signature`:** one line of Python per tool, the stub's own signature, then `...` and a comment: `def get_issue(*, owner: str, repo: str, issue_number: int) -> Issue: ...  # github.get_issue — Get an issue.` The comment is `server.tool` and the first sentence of the description (at most 160 characters), on one line and cleaned like a docstring. 20 lines fit in 1,000 tokens.
- **`full`:** each tool's `get_tool` stub.

`Catalog::get_tool("server.tool")` (DIS-003) is the tool's stub, `python_tool_stub`; `None` when there is no such tool. The name splits at its first dot: server names have none, tool names may.

### Pinning (CON-004)

`callgate.lock`, next to the main config file, pins each tool (rulings on #224):

- **The pin.** A tool's pin is the lowercase hex SHA-256 of the canonical JSON (data.md, "Canonical arguments") of its `name`, `title`, `description`, `inputSchema`, `outputSchema` and `annotations`, as rmcp's `Tool` serializes them, with an absent or `null` key left out. Other keys (`_meta`, `icons`, `execution`) are outside the pin, and so are key order and whitespace.
- **The file.** JSON, pretty-printed with sorted keys, so `git diff` reads well. Each tool is under its `server.tool` name, with its `pin` and the pinned definition (`tool`):
  ```json
  {
    "tools": {
      "repo.list_issues": {"pin": "<64 hex>", "tool": {"description": "…", "inputSchema": {…}, "name": "list_issues"}}
    },
    "version": 1
  }
  ```
  It is parsed strictly. A malformed file, an unknown or duplicate key at any depth, a `null` pinned key, or another `version` is refused with its path, line and column. Every pin is recomputed from its definition, and a mismatch (a hand edit) is refused, naming the tool. `serve`, `callgate tools` and `doctor` refuse to go on with such a lock.
- **Quarantine.** Every listing (the first, each re-list, and the one after `notifications/tools/list_changed`, CON-005) is checked against the lock. A tool the lock does not pin (new), or pins with another hash (changed), is quarantined.
  - It is hidden from the passthrough `tools/list`, `search_tools`, `get_tool` and the script stubs.
  - Every call to it, passthrough, `call_tool` or from a script, is refused before the gate with `tool_quarantined`, and journaled as a rejected call with that code and no decision. The error names the changed keys ("its description changed"; "it is new"), never their values.
  - A call is checked against the listing of its server's current listing epoch, before the gate. When the epoch moves after that check and before the call is sent (a reconnect or `list_changed`, for example while the call waits for an approval), the tool is checked again before anything is sent: the server is listed, through the pin check, and the call goes out only if the tool's definition is the one the call was decided with (the rulings on #791, which replace ruling (a) on #275). So an approval is not lost to a server that restarted or ended its HTTP session while a person decided. A changed tool is refused with `tool_quarantined`, one that is gone with `unknown_tool`, and one that changed together with the lock with `server_unavailable`, cause `listing_changed`. The approval does not serve another call: the model may call again, and is asked again if the policy asks. What this costs for each session a server ends, and its limit, are in data.md, "Dispatcher".
  - In a script, a changed tool keeps a bare `def` of its pinned name, so its call reaches the host, is refused and journaled, and raises an exception the script can catch. It has the name the server's one naming gives it ("names", above), so it never shadows an offered tool's `def`. A new tool's name is never given to a script: calling it is a `NameError`, as for any name no stub has.
- **No silent first use.** `callgate init` writes the first lock, pinning what each imported server lists. A server added later, and every tool it lists, is quarantined until an operator accepts it. `serve` never writes the lock (invariant I4): no MCP request, meta-tool, script or tool result can.
- **Review.** Whatever lists a server (`serve`, or `callgate tools`) records each quarantined tool's pending definition (redacted), its pin and the changed keys in the store's `pending_tools` table, or that a pinned tool is gone (data.md, "Pending tools"). `callgate tools diff` prints them.
- **Accept.** `callgate tools accept <tool>` pins the recorded pending definition at its recorded pin, or drops a removed tool's pin, and prints the pin. `--hash <pin>` refuses a pending pin other than the one reviewed, and `--all` accepts every tool `diff` lists. It starts no server and resolves no secret. It writes the lock by atomic rename. A definition that held a loaded secret's value is never pinned, since the lock is versioned beside the config.
- **Reload.** On each request that reads the tools, `serve` compares the lock's (inode, size, modification time) with what it read. When they changed, it reads the lock again and checks every listing against it, so an accepted tool is offered from the next request, with no new listing. A lock that no longer parses, or is gone, leaves the previous pins in force and is logged at `error`. No tool leaves quarantine, and none enters it, through an unreadable lock.
- **Doctor.** `callgate doctor`'s servers check lists each quarantined tool and what changed, and its config check fails on a lock that does not parse.

## Configuration: `callgate.toml`

Illustrative; the schema is versioned and validated at load (`callgate doctor` explains errors).

```toml
version = 1

[server.github]
command  = "github-mcp-server"
args     = ["stdio"]
env      = { GITHUB_TOKEN = "secret:github-readonly" }   # resolved from the secret store, never stored here
env_inherit = ["HTTPS_PROXY"]                            # names of more of serve's variables to pass on (cli.md)

[server.linear]
url      = "https://mcp.linear.app/mcp"
auth     = "secret:linear-token"                         # a bearer token; per-user OAuth arrives with CRD-004

[server.shop]                                            # BikroyBuddy's tools
url               = "https://bikroybuddy.example/mcp"
auth              = "secret:bikroybuddy-agent"
trust_annotations = false

[expose]
mode   = "code"            # code | passthrough | hybrid
direct = ["linear.get_issue"]
prompt = "default"         # the texts that describe the meta-tools (reference/prompts.md)

[execute]
language = "python"
tier     = "auto"          # auto | 0 | 1 | 2
limits   = { wall_ms = 30000, memory_mb = 256, output_kb = 64 }   # calls per run: [limits] calls_per_run (gate.md)

# Operator labels (gate.md). An entry without `when` sets a tool's labels;
# an entry with `when` adds labels when the condition holds.
[[label]]
tools = ["github.get_issue", "shop.inbox_read_conversation"]
add   = ["untrusted"]

[[label]]
tools = ["github.create_pull_request"]
add   = ["write", "public"]

[[label]]
tools = ["shop.crm_get_customer", "shop.orders_list"]
add   = ["private"]

[[label]]
tools = ["shop.inbox_send_reply", "shop.campaign_send"]
add   = ["egress"]

[[label]]
tools = ["shop.orders_refund"]
add   = ["write", "destructive"]

[policy]
presets = ["no-trifecta"]
# [[rule]] entries: see gate.md

[approvals]
channels = ["mcp", "terminal"]
timeout  = "10m"

[journal]
store          = "sqlite:~/.local/share/callgate/callgate-journal.db"
redact         = ["args.password", "args.token"]
queue_capacity = 10000     # records; 100 to 1,000,000; the hot path waits when full, never drops
write_timeout  = "30s"     # 1s to 10m; a slower write fails the run closed (journal_error)
durability     = "process" # or "fsync": also survive a power loss, a disk sync per decision (data.md, "Journal")

[telemetry]
otlp_endpoint = ""          # off unless set
```

Each `[server.<name>]` also takes two connection-manager limits (CON-003):
- `timeout`: a duration from `1s` to `30m`, default `60s`. It bounds each request to the server (starting it, a tool call, a page of `tools/list`, a health check), counted from when the request is sent. Waiting for a concurrency slot does not count.
- `concurrency`: an integer from 1 to 256, default 8. It is the most requests in flight to that server; more wait their turn and do not fail.

### Server credentials

An HTTP server takes its credentials from the secret store, resolved when callgate connects to it (CON-001) and never logged:

- **`auth = "secret:<name>"`** sends `Authorization: Bearer <value>`; `auth = "oauth"`, per-user OAuth, arrives with CRD-004 (Phase 4); until then `check` refuses it, so no config with it loads (#181).
- **`headers = { "<Name>" = "secret:<name>" }`** sends each header with its secret's value, for servers that take an API key in a header of their own (#17). The rules:
  - every value is a `secret:` reference: a literal is a config error, because headers are where credentials live;
  - names are HTTP tokens, compared without case, and each appears once;
  - `Host`, `Content-Length`, `Connection`, `Mcp-Session-Id`, `MCP-Protocol-Version` and `Origin` are refused, because callgate or the MCP transport sets them, and `Authorization` is refused when `auth` is set;
  - stdio servers take secrets through `env` instead.
- **Cleartext:** with `auth` or `headers`, the `url` must be `https://`, or `http://` only to a loopback address (`localhost`, 127.0.0.0/8 or `::1`).

```toml
[server.search]
url     = "https://search.example/mcp"
headers = { "X-Api-Key" = "secret:search-x-api-key" }
```

`callgate check` applies all of these rules, and the dispatcher applies them again when it is configured.

### Included files

Labels and rules can live in separate files, for example one generated per downstream server:

```toml
version = 1
include = ["labels/shop.toml", "policy/shop.toml"]
```

- `include` is a top-level list of paths, allowed only in the main file (included files cannot include others). Relative paths resolve against the directory of the main file; absolute paths and `..` are allowed, because the config is operator-controlled (threat model I4).
- An included file may contain only `[[label]]`, `[label_kinds]` and `[[rule]]`. Anything else (including `version`) is an error that names the file.
- Entries are merged in include order after the main file's own entries. Rule ids must be unique across all files; a label name declared in `[label_kinds]` twice, or the same tool pattern given two operator label sets without `when`, is an error.
- Limits: at most 32 included files, each at most 1 MiB; the same file twice, a missing file or a non-UTF-8 file is an error. Every error names the file, line and column.
- The policy hash recorded with each decision covers the merged content, so a change in any included file changes the hash.

Secrets are referenced as `secret:<name>` and resolved from the configured store ([data.md](data.md#credentials)). The config file never contains secret values.

## CLI

The commands that exist today, with every flag, are in [cli.md](../reference/cli.md); the keys of `callgate.toml` are in [config.md](../reference/config.md). Planned commands are marked with their phase.

| Command | Does |
|---|---|
| `callgate check [FILE]` | Validate a `callgate.toml` (default `./callgate.toml`) without starting servers or resolving secrets; exit 0 valid, 1 invalid, 2 usage error |
| `callgate init [--client <name>] [--secrets <store>] [--config <file>] [--dry-run] [--undo]` | Import servers from the configs of Claude Code, Cursor, Claude Desktop, Codex, VS Code and goose, write `callgate.toml`, rewire each client file by taking out the imported entries and putting one callgate entry in their place, keep a backup |
| `callgate serve [--stdio \| --http <addr>]` | Run the MCP front end ([above](#transports-and-protocol-versions)): stdio by default, or Streamable HTTP on a loopback address |
| `callgate doctor [--timeout <duration>]` | Check the config, sandbox support, server health, secrets, policy validity and client wiring |
| `callgate tools list \| search <q> \| show <tool>` | Inspect the catalog |
| `callgate tools diff [<tool>]`, `callgate tools accept <tool> \| --all` | Review and pin quarantined tools (CON-004, "Pinning") |
| `callgate runs list \| show <id> \| stats` | Inspect the journal; `stats` counts its approvals (APP-009) |
| `callgate secrets set \| list \| rm` | Manage secrets in the configured store |
| `callgate policy test <fixtures> \| explain <call.json>` | Test the policy against fixtures of calls and expected decisions, and explain one call's decision (GAT-008) |
| `callgate approvals watch \| list \| approve <id> \| deny <id>` | Answer approval requests from a terminal of your own (APP-005) |
| `callgate replay <run-id>` | Re-run a recorded script against its recorded results, offline, and compare it with the recording (JRN-005) |
| `callgate bench run \| report` | Start the benchmark harness of callgate's repository, with uv, against this callgate (#40) |

Every command supports `--json` for scripting (for `serve`, JSON log lines).

## Approval callback (APP-005)

The Phase 2 local callback channel (gate.md, "Channels"; decisions on #217, #215 and #216). Both bodies are JSON, parsed strictly and fuzzed.

**Request:** callgate POSTs it to `[approvals.callback] url`. It is at most 1 MiB.

```json
{"id": "<approval id>", "kind": "call", "run_id": "run_01M6F82WVH4357MM8TFSW2CWXV", "expires_at": "2026-11-07T16:40:00Z",
 "items": [{"item": 1, "seq": 3, "tool": "github.create_pull_request", "arguments": {"owner": "acme", "repo": "public-docs", "title": "Sync notes"},
            "arguments_json": {"owner": "acme", "repo": "public-docs", "title": "Sync notes"},
            "args_hash": "5b1e…", "labels": ["write", "public"], "rule": "no-public-after-untrusted", "reason": "…",
            "why": "this run read untrusted content (github.get_issue) and private content (github.get_file)",
            "scopes": ["run", "conversation"], "offer": {"owner": "acme", "repo": "public-docs"}}],
 "text": "Approval needed · run r_8f2c · …"}
```

- Each key and value in `arguments` is redacted, escaped and cut at 200 characters, as the text's are (APP-003); an object or array value is its compact JSON, escaped and cut. A key's own backslash is escaped too, so a name that is the text of an escape never reads as the character it escapes, and a cut key ends `…` and the first 32 hex digits of its SHA-256 (a call's text names the same digits in its note on a cut key; a plan's text never shows a cut key's note, since a site with one is listed and its line is cut at 256 characters). A cut name is so at least 224 characters, longer than any name that is not cut, and two cut names are equal only for a 128-bit collision: no two arguments of an item share a place in what a person is shown (#403, #509). An item binds its arguments by `args_hash`, or by `args_mac` when anything in them is redacted (R7.2 on #241), so no plain hash of a redacted value is shown.
- **`arguments_json`** (#428) holds the same arguments as JSON values, for a program that answers: redacted as the journal's are, never cut or escaped, a list a list and `null` `null`. A call's item has it, and so does each site a plan binds; a site it does not bind has neither it nor the key below, since its arguments are known only when it runs. The item's `args_hash` is of it: callgate's canonical JSON (data.md, "Canonical arguments": RFC 8785 except that integers keep their exact digits), SHA-256, 64 lowercase hex characters, so an approver can check the binding. A program needs exact integer parsing to check it, since an integer past 2^53 read as a double changes the hash; an approver that cannot parse integers exactly decides from `arguments_json` without checking the hash. An item with `args_mac` shows the redaction markers and has no hash to check. Past `MAX_ARGUMENTS_JSON_BYTES` (8,192 bytes of compact JSON) the key is left out and the item has `"arguments_json_omitted": "too_large"`; a bound site's arguments, at most 2,048 bytes shown whole, never are. **A program decides from `arguments_json` and shows `arguments`**: a string argument whose text looks like a list is a string in `arguments_json` and only there.
- `why` names the call that first added each label of the taint (#215 item 5).
- `offer` holds the grant constraints callgate offers: equalities on top-level arguments among the first 50 the item shows, with the call's values as shown (APP-004). An argument the host's redaction touched is never offered, whatever its shown value looks like. `scopes` holds the scopes a grant may take, of `run` and `conversation`: only those that can cover a later call. An item with no `offer` offers no grant: it has no scope, or two of its keys read the same (gate.md, "Grants").
- `text` is the request as APP-003 renders it, the same text every channel shows.
- A plan request (APP-001) has `"kind": "plan"` and an item per site, not only the asking ones, within the plan's bounds (gate.md, "Plan preview"). Each item adds `"site": {"line", "column"}`, `context` (`once`, `in loop` or `conditional`), its `verdict`, `depends`, `bound`, `dynamic` (the names of the arguments it shows that are known only when it runs, as its `arguments` name them) and `literal` (whether every argument is literal), and a dynamic argument shows as `"dynamic(<expression text>)"`: only `dynamic` and `literal` tell it from a literal string of that form (N4 of the re-check of #288). A site's `arguments` are its keyword arguments only, under the tool's property names, whatever those names are. Its positional arguments are `positional`, in order, and its `**mapping` arguments are `mapping`, in order, each entry `{"value", "dynamic"}`, the value shown as a keyword's is; each is there only when the site has any; together they take at most 256 bytes of JSON, in order while they fit, and `more_positional` and `more_mapping` count the ones left out (APP-001, #403). So a position and a property named `#1`, or a mapping and a property named `**`, never share a place. The text shows a position as `#<n>=` and a mapping as `**=`, unquoted, and a name that is no word is quoted, so no property name shows as either. Only a `bound` site has `args_hash` (or `args_mac`); any other shows its `arguments` in at most 256 bytes of JSON, with `more_arguments` counting the keys left out. Its `offer` is whole or absent, never cut (G3 of the review of `8d148ea7` on #289). When the request's size left offers out, the body has `offers_left_out`, their count. The request adds `sites_total`, `sites_shown` (at most 64 bound and 256 listed sites, and no more than fit) and `unresolved`, the count of tool references the extractor could not follow (#213). Its body is at most 1 MiB, whatever the policy holds (#407): offers are left out first, then sites from the end, and `sites_total` less `sites_shown` is how many are not in `items`. A site that is not in `items` is not approved by the answer. A script whose first site alone does not fit gets `approval_unavailable`, and no request is made (gate.md, "Plan preview"). A call's request has `"kind": "call"` and an item's `seq`. These item fields match the journal's `approval` record (data.md, "Phase 2 records"), except that a listed site's `dynamic` names only the arguments its bounded `arguments` show, escaped as they are, and that `positional` and `mapping` are whole in the record and bounded in the body.

**Answer:** the approver POSTs it to `/approvals/<id>` on `[approvals.callback] listen`. It is at most 64 KiB. Its `id` is required and equals the path's id, because the signature does not cover the path: an answer without it, or with another id, gets `invalid_answer` (ruling on #238).

```json
{"id": "<approval id>", "answer": "approve"}
{"id": "<approval id>", "answer": "deny"}
{"id": "<approval id>", "answer": "grant", "item": 1, "scope": "run", "constraints": {"owner": "acme"}, "expires": "1h"}
```

- A `grant` answer approves the call it answers and makes the grant (APP-004; gate.md, "Grants"), held to its request as below.
- Every item's body has `rules`, every rule that matched, and `answering`, the rules a grant of it answers (the offer line's `answering`), on every kind of request (item 5 of the review of `2d47678b` on #289).
- A grant names the request item it answers, because a plan request has several. On a call's request it may keep any subset of the offered constraints, none included ("any arguments"). A plan's item takes its whole offer or none: its entry may leave `constraints` out (or empty) for the whole offer, and when it names them it must name exactly the offered keys (item 4 of the review of `2d47678b`), so one answer of 64 KiB can grant every site a plan shows.
- A grant constrains by key: the value it keeps for a key is always the call's own, taken by callgate. A value the answer gives for an offered key, the call's, the shown one or any other, is not read (finding 6 of the review of #273).
- A key callgate did not offer is refused with `invalid_answer`, and so is a grant for an item with no `offer`, a scope not in its `scopes`, and an `expires` past the cap: the run's end for `run`, and for `conversation` `1h` by default and at most `[taint] conversation_ttl`. The request then stays pending.
- An answer is read strictly: a key repeated at any depth, such as `{"answer": "deny", "answer": "approve"}`, refuses it with `invalid_answer` (finding 7).
- The terminal (`approvals watch --json`) takes this same form, one answer per line, parsed by the same code, and the MCP channel maps its flat form onto it (below). Every channel's answer is parsed strictly, at most 64 KiB, with only the keys its form has, each of its type, and held to its request the same way.

**The MCP channel** (rulings 2 and 3 on #217). A client that declared elicitation is asked in the protocol; one that did not is not, and another channel decides.
- **Client capabilities** (#301) are read by one rule for every transport and revision. Whether a client can be asked is its `elicitation` capability: a 2026-07-28 client declares its capabilities in each request's `_meta` (`io.modelcontextprotocol/clientCapabilities`, beside its `clientInfo`), statelessly, and when a request carries them they win for that request; otherwise a 2025-era client's `initialize` applies for its session (stdio, or a Streamable HTTP session). How it is asked follows the request's protocol revision (`_meta`'s `protocolVersion`, else `initialize`'s), not where the capability came from: `input_required` from 2026-07-28 on, `elicitation/create` before it. A request with no revision and no session is taken as 2026-07-28. rmcp gives a stateless Streamable HTTP request an `initialize` of its own making, with no capabilities, which is why `_meta` is read first; its made-up client name is not taken for the client's.
- A 2026-07-28 client's call returns `input_required` with one input request, `approval`: an `elicitation/create` whose `message` is the request's text, and an authenticated `requestState`. The call waits live: for the short wait where runs are stored (gate.md, "Suspension"), else until the request's timeout. The client retries the same call with `inputResponses.approval` and the same `requestState`, and gets the call's result, or the next `input_required`; a retry after the short wait resumes the stored run (below).
- A 2025-era client is sent the same `elicitation/create` while the call waits. When another channel or the timeout decides first, callgate sends `notifications/cancelled` for that elicitation, so the client closes its dialog (finding 12 of the review of #273). Where runs are stored, the wait ends at the short wait, for a script's run and a direct or passthrough call alike (#397, #390): the call answers `approval_pending`, and the elicitation is cancelled the same way. An answer that comes after a stored run's call has given up its short wait, before the call ends, is stored all the same: the call still answers `approval_pending`, and `resume_run` (for a one-call run, the same call again) goes on with the run (Q2 of the review of #431's fix). Such a client holds no `requestState`, so with `channels = ["mcp"]` alone nobody can answer the request after the short wait, and it expires.
- MCP allows an elicitation schema only flat, primitive properties, so `requestedSchema` is the answer form flattened: `answer` (required: `approve`, `deny` or `grant`), and for a grant `scope` (those of `run` and `conversation` an item offers; the first of them when the answer names none) and `expires`.
  - A call's request (a direct call, a passthrough call, a batch's call), of one item: a `keep.<key>` boolean per offered constraint whose key is a plain word, true by default; the grant is for that item. A plan's request has no `keep.<key>` box, of one item or of several: a plan's item takes its whole offer (#779), and a `keep.<key>` in an answer to it is a key the form does not have.
  - A request of several items, a plan's (a batch's calls ask one request each): `items`, the numbers of the items to grant as the message labels them (`[grant 3: …]`), such as `2,5`. It is parsed strictly: digits and `,` only, no leading zero, each an item that offers a grant, none twice; anything else is `invalid_answer`. The terminal's interactive `watch` asks for the same numbers, read by the same parser, then the scope. The scope applies to each item named, and each takes its whole offer. A grant names its items, so a person never takes an offer that is not labelled (G4 of the review of `8d148ea7` on #289).
  - When no item offers a grant, the form has only `approve` and `deny`. Several grants with scopes of their own in one answer (`grants`) are the terminal's and the callback's.
- `accept` with content is the answer, `decline` a denial, and `cancel` leaves the request to the other channels until its timeout: a 2026-07-28 retry with `cancel` waits live, as a call from a client that cannot answer does.
- **Fields left alone** (APP-005, #676). What a client sends for a field the person did not touch is its own choice, so the form's answer is read in this order: each key's type, then whether the form has it, then whether it is empty, then the answer. Only the empty string is a field left alone: `scope: ""`, `expires: ""` and `items: ""` are read as absent, with every answer. A key the form does not have is refused even when empty, and a value that is not a string, or a string of spaces, is refused as before.
  - With `approve` or `deny`, `scope` must be one the form offers, or empty, and is then not read: the person chose the answer. A typed `expires` or `items` is refused (`invalid_answer`), since the answer contradicts itself, and the request stays pending. Only `grant` makes a grant.
  - With `grant`, every field is read; an empty `scope` takes the first scope the form offers, as an absent one does, and an empty `expires` means no expiry was given.
  - The terminal and the callback are not a form: their answers are read as before.
- **A 2025-era client asked once more** (APP-005, #676). After an `accept` that callgate read and refused, while the call still waits and the request is pending, the client is sent one more `elicitation/create` for the same request: the same message with one line before it, `callgate could not take the answer: <reason>. Answer again.`, where the reason is one of a closed list of callgate's own fixed texts and holds no part of the refused answer. A reason that names a cause names the true one; a refusal no form is expected to reach is given the shared "callgate cannot take this answer", with a `warn` line naming it. It is asked at most once more for each ask. The second answer is read alone, as the first was; nothing of the refused one is kept. There is no second ask after `decline` or `cancel`, after an answer callgate did not read, once the request is decided or the call's wait has ended, or when the second ask cannot be sent (recorded as the first ask's failure would be). Each refusal is an `approval_delivery_failed` record ("the answer was refused"). A 2026-07-28 client is not asked again: it gets `invalid_answer` with the reason and may retry with the same `requestState`.
- The `requestState` is the request's id and expiry, signed under the approval key ring's signing key for this purpose alone. One that does not verify gets a tool result with `isError` and `invalid_answer`, and the request stays pending.
- **A stored run's `requestState`** (APP-006, Q3 on #280) also names the run and its user, and is signed under `callgate.resume-key` instead (data.md, "Keys and cryptography"). When its call no longer runs in the `serve` that takes the retry, because the run was suspended after the short wait or callgate restarted, the retry's answer decides the request and the retry resumes the run by replay, on any `serve` of the store, and gets its result, or the next `input_required`. The run is claimed once: the same state again replays nothing: `run_resuming` while the run still runs; once it has ended, `approval_decided` if it went on with the request's decision, else what its end says (below). A `cancel` leaves the run stored, and the retry gets `approval_pending`. The call hands the client its `input_required` before it waits, so a retry can come while that call gives up its short wait and stores the run (#431). The call's wait is registered before its request goes out, so a retry's answer taken before the wait gives up reaches it, even when the wait has just found its short wait over, and the call goes on with it. If the wait has already given up, the call says so as it ends: it stored the run waiting on that request. The retry waits for the call to end, then goes on as above, with the run's next request or its replay, or with `approval_decided` when another retry or a resume has the run. That wait is bounded (#429). From when the call is suspending (a wait of it gave up for good, so it stores its run and ends, with nothing left to wait for a person on), a retry waits for it until `suspending_wait` after that moment, however late the retry came: `[journal] write_timeout` plus 5 seconds (`SUSPENDING_MARGIN`), read from the config in effect. What the call has left to do is store writes. `write_timeout` bounds the journal's; the stores of runs and approvals have no such bound, only SQLite's busy timeout, and the margin leaves room for them without promising that they fit. A call that has not ended by then is kept for the next retry, and the retry gets `run_resuming` for its run, the "still running" text (for a one-call run, to make the same call again), with `retry_after_ms` that wait. A retry that comes later than that gets the same answer at once while the call has not ended. Once it has, the same state again goes on as above. The request's expiry does not change this: a retry past it that finds the call kept waits no longer than that, and when the call has ended with its run stored waiting on that request, the store decides. An approval expires with its request, so the run then ends with `approval_expired`, nothing replayed, whether the request was approved in time and not used or never answered; each has its own text. A retry that ends for its client before it answers (the client cancelled it, or its session ended) puts its call back under the request it answered, so the next retry with the same state gets what the call has: its result, its next request, or `run_resuming` within the bound. A retry whose answer reached the call's wait is not bounded so: the call goes on with its run, which may take as long as its calls take. A call that went on with its run, its request decided on another channel, keeps its result for the retry, whatever the store of stored runs says. Except after a `cancel`, the retry never gets the call's own `approval_pending` for the request it has just answered. A direct call stored past the short wait (`call_tool`, a passthrough call, or one of hybrid's direct tools) is a one-call run, and its retry resumes it the same way, with no worker: its call is decided again and sent once, and the retry gets its result (#390). On a direct tool, the state of a script's run gets `invalid_answer` before its answer is taken, and changes nothing. And the reverse (N7 of the architect's review of #396): a one-call run's state opens only its own call, the same tool with the same canonical arguments, compared as a join compares them. On a direct tool that is the tool; in code mode, `call_tool` of it. Any other call, another tool, other arguments or another meta-tool, gets `invalid_answer` with the cause `not_the_same_call` before its answer is taken, and changes nothing.
- **Told that a run waits only once it can be resumed (#405).** `approval_pending`, and an `input_required` whose run is stored with no live wait (a short wait of `0s`, for a call, a batch or a plan), go out only once the run is stored, its worker given back and its row marked as run by no process. So a retry with the state, a `resume_run` or the same script sent the moment the client has the answer, on this `serve` or another, reaches the stored run and is never told `run_resuming` because of the answering process's teardown. The channel waits for the call to end, at most `TEARDOWN_LIMIT` (10 s, in `approvals/mcp.rs`): past it the client is answered all the same, the row keeps its lease until the teardown ends, and `serve` logs a warning that names the run and counts such answers since it started. An answer that comes while the client waits (another channel's, after the short wait ended) decides the request, and the client's first retry resumes the run with it, the answer journaled once. Should the call get its answer within its wait after all, the request is taken back and the client gets the call's result. With a live short wait the client is asked at once, so it can answer within the wait, while the run still runs here. **That is the one window left in which a client is told `run_resuming` for a run its own answer came from** (the architect, on #405): a retry that reaches another `serve` while the run still runs, or while it stores itself at the end of its short wait and tears down, is told `run_resuming` with `details.retry_after_ms`. That answer is true and retryable: the same retry, once the row is free, goes on with the run. Another `serve` does not hold its claim to wait out the teardown. A script that waits for its plan has no worker to tear down, so there the other `serve` does wait: the call that waits reads the answer the retry stored and gives the run back, and the retry goes on with it, or gets `run_resuming` once `suspending_wait` has passed (`[journal] write_timeout` plus 5 seconds, 35 seconds by default; an operator whose client gives a call less time than that sets `[journal] write_timeout` lower; #630). A retry on the same `serve` waits for the call to end, as above.
- **A plan's `requestState`** (APP-001, ruling on #288) names the run whose script waits for its plan, and its user, signed under the approval key ring for its own purpose. Its call must be the plan's script: the retried `execute_code` is checked against the script's MAC the request keeps before the answer is taken, and any other call, or a state from another run's plan, gets `invalid_answer` and changes nothing (#397, criterion 8b). A plan's wait is stored past the short wait, as a run that asks is (#397): a retry of such a run is a stored run's retry, above. A `cancel` leaves it stored, and the retry gets `approval_pending`; with an approval, the run is claimed once and starts under the plan, and the retry gets its result; the same state again gets `approval_decided` if the script ran under the plan, else what the run's end says. A plan that waits live (no store of suspended runs) is retried as follows. A retry with it on a `serve` where no call waits for the plan decides the request with its answer, then runs the retried `execute_code` there. That `serve` analyzes the script again, and runs it under the plan only if the request was made for that script (it keeps the script's MAC) and the plan derived again is the request's, site by site. Otherwise the retry gets `invalid_answer` and nothing runs. The run's chain is read before the plan is claimed (#435): a run that has ended is not run or ended again, and the retry gets what its end says (`approval_denied`, `approval_expired`, or `unknown_run` for an end the journal cannot give again). A chain that cannot be read or does not verify is `journal_error`, and nothing changes. The plan's run goes on once: the first to claim the plan in the store, the retry's `serve` or the one whose script waits, journals the answer and goes on. A `serve` whose script waits leaves a plan answered through this channel by another process to the retry that carried the answer. The same state again gets `approval_decided` when the run went on with the plan's answer.
- One that verifies gets its call's result while callgate keeps the call (except a stored run's call that gave up its wait before the retry's answer reached it, above): a call that has ended is kept until the later of its request's expiry and one minute after it ended. That holds for a call a retry started too (a stored run's replay, a plan's script), by the retry's state. When retries with one state overlap and each ends for its client before its answer, the call kept is the one that has the run, never one that found the run in another's hands. That holds whoever decided the request (another channel, or the timeout), and after the expiry the retry's answer is not read: a request that expired before anyone answered gives the call's result, `approval_expired` (ruling (a) of the review of #273).
- Once a retry has had the result, or when no call is kept, a decided or expired request gets `approval_decided`, saying how it was decided (it expired, or approved or denied through a channel). A stored run that ended before it went on with the request's decision (its wait could not read the request, its replay diverged before the call, or its plan had changed since it was approved) did not go on with it: the retry gets what the run's end says, with or without the run's row, such as `approval_unavailable` or `invalid_answer` (#435). So does a retry on a run that its request's refusal ended: `approval_denied` or `approval_expired`.
- A call waiting in another `serve` process: an unexpired retry's answer is stored, and that process takes it from the store; the retry gets a text result saying so.
- A call never waits on its client to take an input request: a newer request replaces one no retry has taken, and an input request whose request was decided or expired meanwhile is never sent, unless its request cannot be read, when the client is asked (criterion 3 of #431).
- Nothing is sent downstream again either way.
- **When the channel fails** (#350): the elicitation cannot be sent, the client goes away, answers with an error, with another result, or with an answer callgate refuses (read or unread). That is journaled as `approval_delivery_failed` with a constant `error` (data.md), at most 16 times a request and once an ask, and the request stays pending for the other channels and the same channel's other clients, its expiry unchanged. So an operator tells "nobody answered" from "a channel failed" by the closing `approval` record: `response: "expired"` without `delivery_failures` means nobody answered, and with it that a channel failed, and which, how often. Its `delivery_failures` counts every failure counted before the decision, including one whose `approval_delivery_failed` record was journaled just after it.
- **The client going away** is any end of the call that asked, for its client, while its request is pending: the client cancels the call (`notifications/cancelled`, its own request timeout included), or its session ends (`DELETE`, or the session's idle timeout over Streamable HTTP; a closed session's calls end after a drain of up to 5 s; over stdio, the client closing its end). The call that asked was the only route for a 2025-era client's answer, so all of these record `the client went away`. A client that only drops a connection, its event stream's or its call's, has not gone: its session lives, it may reconnect, and nothing is recorded until the session ends. Nothing is recorded while `serve` itself stops (a signal), since the calls it cancels then are callgate's doing; a process killed outright writes nothing.

**Signature.** Both directions carry `Callgate-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256>`. The HMAC is computed under `[approvals.callback] secret` (a `secret:<name>` reference, never logged) over `"<direction>.<t>.<raw body>"`, where `<direction>` is `request` or `answer`, so a signed request cannot be replayed as an answer. A missing or bad signature, or a `t` more than 5 minutes from callgate's clock, gets `invalid_answer`.

**Listener.** `listen` is a loopback `<address>:<port>`, separate from the `/mcp` listener, in every transport. It is required when `channels` includes `callback`. It refuses a request whose `Host` is not loopback, and any request with an `Origin` header. An answer is written to the store, so any replica acts on it. When another process already listens on `listen` (a second `serve` of the project, from a second client), `serve` starts without the listener and logs a warning naming the address: answers to its requests go through the process holding it, which stores them, and the waiting call takes its answer from the store (ruling (b) of the review of #273). Every response but 204 has the body `{"code", "message"}` (#238 item 6):

| Outcome | Status | `code` |
|---|---|---|
| Answer accepted | 204 | (no body) |
| A bad or missing signature, a `t` more than 5 minutes off, an `id` that differs from the path's, a repeated key, a key serde_json keeps for itself (#588), or a constraint not offered | 400 | `invalid_answer` |
| A `Host` that is not loopback, or an `Origin` header | 403 | `forbidden` |
| No pending approval with that id | 404 | `unknown_approval` |
| The approval is already decided | 409 | `approval_decided` |
| The approval is pending, and its row cannot be read from the store (#588) | 409 | `approval_unreadable` |
| A body over 64 KiB | 413 | `answer_too_large` |

**Delivery.** Any 2xx from the callback URL counts as delivered. A request that cannot be delivered is retried with backoff, from 1 s doubling to 60 s, until the request expires. Each failure is journaled (data.md, "Phase 2 records").

## Library API (sketch)

### Rust

```rust
let gate = callgate::Gate::from_config("callgate.toml").await?;
let session = gate.session(User::id("u_123"), ConversationId::new());

// Direct call through the gate
let result = session.call_tool("github.get_issue", json!({"owner": "acme", "repo": "api", "issue_number": 7})).await?;

// Code mode
let run = session.execute_code(Language::Python, script).await?;
match run.outcome {
    RunOutcome::Done(out) => println!("{}", out.output),
    RunOutcome::WaitingForApproval(ticket) => { /* route ticket; later session.resume(run.id) */ }
}

// Approvals in-process
gate.on_approval(|req| async move { my_ui::ask(req).await });
```

### Python (Phase 4)

```python
from callgate import Gate

gate = Gate.load("callgate.toml")
session = gate.session(user="u_123")

tools = session.tools_for("anthropic")      # tool definitions + a handler for the agent loop
gate.on_approval(send_to_slack)              # sync or async callable

result = await session.execute_code(script)
```

### TypeScript (Phase 4)

```ts
import { Gate } from "callgate";

const gate = await Gate.load("callgate.toml");
const session = gate.session({ user: "u_123" });
const tools = session.toolsFor("vercel-ai");
gate.onApproval(async (req) => askInSlack(req));
```

### Adapters (EXP-007)

Adapters translate between a vendor's or framework's tool-calling loop and a callgate session:

- **Anthropic programmatic tool calling:** callgate tools are declared as client tools callable from Anthropic's code execution (`allowed_callers`); each call the container hands back is routed through `session.call_tool`, so the gate decides it.
- **OpenAI programmatic tool calling:** the same pattern with OpenAI's callers setting and its approval pauses.
- **Frameworks** (Pydantic AI, deepagents, Vercel AI SDK, Mastra): a toolset or middleware that exposes callgate's meta-tools and routes their calls through a session.

Vendor runtimes impose their own timeouts on pending calls (Anthropic's is about 4 minutes), so approvals that take longer are denied with `approval_pending_retry` (an error code in the DX-002 catalog) inside those runtimes; durable waits are available only on callgate's own executors.
