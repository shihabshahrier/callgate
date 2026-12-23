# callgate threat model

Status: draft v0.1 · 2026-11-01 · requirement TRU-001

This document says what callgate protects, against whom, how, and what it does **not** protect. It is a living document: every security-relevant pull request either cites the threat it addresses or updates this file.

## What we protect

| Asset | Why it matters |
|---|---|
| Downstream credentials (API keys, OAuth tokens) | Whoever holds them acts as the user on every connected service |
| Data inside connected tools (repositories, inboxes, CRMs, databases) | Leaks are the main harm in real MCP incidents |
| Integrity of actions (writes, sends, deletes, payments) | An unauthorized action can be irreversible |
| Integrity of approvals | An approval that can be forged, replayed or misrepresented is worse than none |
| Integrity of the journal and receipts | Audits and incident response depend on it |
| The host running callgate | A sandbox escape gives the attacker everything above |
| Policy and configuration | Whoever can change them controls the gate |

## Who attacks

| ID | Attacker | Capability | Likelihood |
|---|---|---|---|
| A1 | **Injected-content author** | Writes text that a tool later returns: an email, issue, web page, ticket, document | Very high; the most common real attack |
| A2 | **Malicious or compromised MCP server** | Controls tool descriptions and results; may change them over time ("rug pull"); acts with whatever permissions its own token has | Medium (postmark-mcp, tool-poisoning research) |
| A3 | **Adversarial script** | A model steered by A1, or simply wrong, writes code that tries to escape the sandbox, exhaust resources, or abuse tool calls | High once A1 succeeds; Check Point showed injection can deliver exploit code |
| A4 | **Supply-chain attacker** | Compromises one of our dependencies, our CI, a release, or a package registry account | Medium (LiteLLM was compromised twice in 2026) |
| A5 | **Another user in team mode** | Authenticated to the same callgate deployment; tries to use someone else's credentials, runs or approvals | Medium in team deployments |
| A6 | **Network attacker** | Sits between callgate and a remote server or approval channel | Low with TLS |

Out of scope: an attacker who already controls the host operating system or the operator's account, and physical access.

## Trust boundaries

```
           (untrusted)                (untrusted)                   (untrusted)
   model output ──B1──► callgate host ◄──B2──► sandbox worker
                          │    ▲
                    B3    │    │ B4: approvals (human, client, webhook)
                          ▼    │
                  downstream MCP servers (results and descriptions untrusted)

   B5: store (journal, recorded results, suspended runs)   B6: callgate's own clients (team mode)
   B7: our build and release pipeline → users
```

## Threats and mitigations

### B1 and B2: model output and scripts

| Threat | Mitigation | Features |
|---|---|---|
| Script escapes the interpreter (memory bug, as in Monty's 2026 GC bug and the workerd bugs) | The interpreter runs in a separate worker process with an OS sandbox: no network, empty environment, read-only filesystem view except a scratch directory, syscall filter, memory and CPU limits. An interpreter bug lands in a process that holds nothing | EXE-002, TRU-002 |
| Script exploits the host-side bridge (the most common escape path: Pyodide integrations, vm2, smolagents) | The bridge is a byte protocol, not shared objects. The host parses every message with a strict, fuzzed parser and validates arguments against the tool's schema before policy. Host objects are never passed into the sandbox | EXE-001, TRU-003 |
| A worker's message from one run is read in a later run on the same worker, under that run's identity (#135) | A worker may send nothing between a run's `done` or `failed` and the next `start`. The host checks when a run ends and at checkout, kills a worker that did, and journals it; the run keeps its outcome. Residual: a message held back until after the next `start` cannot be told from one of that run, and a compromised worker can serve later runs, of other sessions and clients, until it is recycled (at most `PoolOptions::max_runs` runs, 50 by default); see runtime.md, "Worker pool". Worker messages carry no run id: an escaped worker could stamp any id (decision on #135) | EXE-001, TRU-002 |
| Resource exhaustion (infinite loops, memory bombs, output floods, call floods) | Wall time, CPU time, memory, call count and output size limits; workers are killed and replaced. A downstream server's tool listing is bounded by the listing limits in `[limits]`, checked page by page, and every message from a server by 16 MiB on every transport (a stdio line, an SSE event, an HTTP body), read in chunks and never further; an answer over it fails its call or listing at once (data.md, "Listing limits", "16 MiB per message") | EXE-003, GAT-007, CON-001, CON-003 |
| Script calls a tool the operator never allowed | Default deny at the gate | GAT-001, GAT-002 |
| A script hides an argument from the policy under the name its stub gave it (`from_=` for the property `from`), so a rule's `when` on `args.from` does not see it | The host maps a script call's keywords back to the tool's property names before the gate, with the renaming the run's stubs were written with, never the worker's; two keywords on one property are refused before the gate. The policy, the plan preview, approvals, the journal and the server all see the property names (#399) | TYP-001, GAT-002 |
| A script reads another run's output to move its data past that run's taint, or another client's | `callgate.read_output` finds an output only by its 128-bit random handle, and only in the session that made it; outputs are kept redacted, 64 MiB a session, 256 MiB for all sessions together by default (`[execute] output_store_mb`, at most 4,096), and 30 minutes after their last read. Each read is journaled with the run that printed the output, and adds that run's taint at its end to the reading run, listed in the `read_output` record's `labels_added` (GAT-004) | EXE-004, GAT-004 |
| Script writes or changes policy or configuration | Policy is loaded only from operator-controlled files; no tool, script or model output can write it; config files are outside the worker's view | Invariant I4 |
| An allowed tool with file access (a filesystem server's `write_file`) is told to overwrite callgate's config, policy, lock, store, keys or state | Built-in protected paths: the gate refuses, before its policy, every call whose arguments hold a string any reading of which names one of them, by the skeleton rule (percent and JSON escapes decoded, tabs and newlines dropped; a reading whose letters and digits contain a protected file name's; any `/proc/` or `/dev/fd`, `/dev/std`, `/dev/tcp` or `/dev/udp`; a protected directory, best effort), with `protected_path`; no rule, preset or approval lifts it. callgate's own directories are protected whole, and a shared one (the project's) protects only callgate's files in it. False positives are accepted. `check` lists the protected paths and warns about short names, and `doctor` warns of a server run from inside a protected directory and of a config, journal or secrets file kept in the project. A differential against real Node and Python readers runs in CI. Residuals: a new file with an unprotected name in a protected directory, which callgate never reads; relocation at run time by a server with real file system access (#313); servers that expand variables or run shell strings; and Windows paths (gate.md, "Protected paths") (#297) | Invariant I4 |
| Model describes an action misleadingly to get it approved | Approval text is rendered from the actual call by callgate; model-written descriptions are never the approval request | APP-003 |

**macOS: an escaped script can read other processes' environments.** Seatbelt does not mediate the `sysctl` `KERN_PROCARGS2`, which returns a process's arguments and environment as they were at exec. On the owner's Mac (Darwin 27.0.0, arm64; the run on #104), a worker under its `(deny default)` profile read its parent's and an unrelated same-user process's arguments and environment. Neither `(deny sysctl-read (sysctl-name "kern.procargs2"))`, nor a `kern.procargs` prefix or a `procargs` regex, nor `(deny process-info* (target others))` or `process-info-pidinfo` stopped it. So on macOS a script that has first escaped the interpreter can read the environment of every process of the same user, guessing pids: callgate's own (with `CALLGATE_SECRET_*` values under the `env` secret backend) and the user's shells. What limits it:
- An interpreter escape is needed first. The worker holds no secrets and has no network, files or processes.
- What it reads leaves only through the gated protocol: printed output, which reaches the model, and tool calls, each decided by the gate. A policy that allows a public sink lets data out (a script could put what it read into an allowed `post_message`); GAT-004's taint labels (Phase 2) are what limit that.
- The redactor knows only callgate's own loaded secrets. Another process's tokens would reach the model unredacted.

On Linux a worker cannot do this: Landlock and the seccomp filter refuse every way to another process's environment (`/proc/<pid>/environ` and the like). On macOS, `callgate doctor` warns about it (DX-005).

**Every unix: a same-user process can read callgate's exec-time environment.** Outside the sandbox nothing stops it. On Linux `/proc/<pid>/environ` shows any process of the same user another's environment as it was at exec, whatever the process changed since; on macOS `KERN_PROCARGS2` does the same. A downstream stdio server is such a process, and finds callgate's pid as its parent's. Until #312, on Linux, `serve` kept its `env`-backend secrets in that environment: any server could read every `CALLGATE_SECRET_*` value, and a tool that reads files could hand them to the model. Now `serve`, `doctor` and `tools`, the commands that start servers, keep no `env`-backend secret in their exec-time environment on every unix: each re-execs itself once without them and takes their values over a pipe, which it closes after reading; on Linux it then checks `/proc/self/environ` and refuses to start if one is left (#111, #312; cli.md, `serve`). `doctor` reports it (`details.environment` of the secrets check). A server still gets its own `env` secrets in its own environment, where every process of the user can read them: give each server only the credentials it needs, and keep secrets in the keychain, not in environment variables. Other processes of the user (shells, editors) are outside callgate's reach.

### B3: downstream servers

| Threat | Mitigation | Features |
|---|---|---|
| Prompt injection in results steers the next calls (A1) | Labels and run taint: once untrusted data and private data are both in play, egress, public and destructive calls need approval (Rule of Two). Conversation taint carries this across runs and direct calls, kept in the store: a conversation the client names survives a restart and every replica shares it, and a run's taint never shrinks while it runs. Residuals: it expires after `[taint] conversation_ttl` with no request in the conversation, and a long text-only stretch sends none; a transport session's conversation (a stdio process, a 2025-era HTTP session) is minted in memory, so a restart of `serve` or a reconnect mid-chat starts it clean | GAT-003, GAT-004, GAT-005, GAT-006 |
| Injected text makes the model, or a server, start a fresh conversation to shed its taint | The client names the conversation (`_meta["io.callgate/conversation"]`, the `Callgate-Conversation` header) or its transport session does; no tool argument does, and `execute_code` takes none. A server's own `io.callgate/conversation` in a result's `_meta` is removed before the client sees it, and the id a stateless request is handed is callgate's own, minted from 128 random bits | GAT-005 |
| The store cannot return or record a conversation's taint | Fail closed: a call whose conversation's taint cannot be read is denied with `taint_unavailable` before it is sent; a run whose taint cannot be added to its conversation has its answer withheld, so nothing reaches the model unrecorded | GAT-005 |
| A conversation id holds a secret, or two ids are made to collide | An id is 1 to 256 characters of `A–Z a–z 0–9 . _ : -`, refused otherwise and never cut, so ids one character apart stay apart. One that redaction would change is stored as its MAC under the journal MAC key, never as itself | GAT-005 |
| Injection shapes the arguments of an allowed call | Argument-level rules (for example, allowed repositories or recipients); plan preview shows literal arguments; runtime calls with different arguments ask again | GAT-002, APP-001, APP-002 |
| Tool poisoning or rug pull: descriptions carry instructions or change after approval | Tool definitions are pinned by hash in `callgate.lock`, which `init` writes first; a new or changed tool is hidden and refused before the gate until an operator reviews the diff and accepts it (`callgate tools diff`, `accept`). Only those operator commands write the lock, never `serve` (I4). A server that reconnects (updated on restart) or says its tools changed is listed again, through the pin check, before the next call to it is decided, and the dispatcher sends a call only at the listing epoch it was checked at (CON-005, C2 of the review of #275). Descriptions are treated as untrusted text (interface.md, "Pinning") | CON-004, CON-005 |
| A message that reads two ways: a repeated key, where serde refuses a typed field but a free-form map keeps the last value, so callgate and a client or server could each see a different message (A2, and a client) | callgate's own scans refuse an object with a repeated key at any depth, and a message nested 128 deep or more, before rmcp reads it: a server's message is a `protocol_error`, a client's request a JSON-RPC `-32600` (with no id when the id cannot be told), a client's answer is dropped, and nothing of it is forwarded. What is scanned is what the parser is handed (an SSE event's data as `sse-stream` reads it, a stdio line after its BOM, every HTTP body), the HTTP front end checks `Host` and `Origin` before it reads a body of at most 4 MiB, and a repeated key is named redacted and cut at 64 characters. The scan is linear and its memory bounded by the message (data.md, "One reading per message"; #336, #339) | TRU-003, CON-001 |
| A tool's schema, or a value checked against it, built to crash callgate: compiling or validating recurses, and a schema deep enough (a `$ref` chain, nesting around each `$ref`, references in any form the library resolves) or a value nested deep enough overflows the stack, an abort that ends `serve` (A1, A2) | A schema holds at most 4,096 objects and arrays, counted without reading a keyword or a reference, and then at most 256 patterns and 256 embedded ids, each pattern within 256 KiB compiled, counted the same blind way (#340); a value is checked only while its depth times the schema's objects and arrays is at most 65,536; all schema work runs in the schema worker on a 256 MiB stack (its main thread's on Linux, a thread's on macOS), 3.1 times the deepest work measured within those bounds (checking a call's arguments against a ring of `oneOf` wrappers, about 82 MiB at the budget in a debug build); an overflow, a panic or an abort ends that worker, not `serve`, and its request fails closed. A refused input schema refuses every call to its tool; `callgate tools` shows why before it is accepted when a bound refuses it, and a schema that does not compile is refused with its tool's first call (data.md, "Schema bounds"; #334, #338). Those bounds are now the reason a refusal gives; the boundary is the schema worker (#347, ADR-019, next row) | GAT-002, TYP-003, CON-004 |
| A tool's schema, or a value checked against it, built to take `serve`'s time or memory: inside every bound, a compile or a check can grow without limit (exponential in shape, quadratic in embedded ids), and the library has no step count, no deadline and no way to be stopped (B3) | The schema library never runs on a server's schema in `serve`'s process. Every compile and check runs in `callgate-schema-worker`, confined as a script's worker is (no key, no credential, no file, no network, an empty environment; the same probes are refused; it does see the arguments and results it checks), which the host kills past 1 s of CPU time for a check, 5 s for a compile, ten times those in wall time, or 512 MiB of heap (the worker counts it itself and ends with its own exit status, on every platform; on macOS the CPU time is not limited, and the wall time is the bound). The call fails closed with `tool_schema_invalid` naming the limit, a result is not vouched for, and the next request gets a fresh worker. Its answers are untrusted: bounded at 64 KiB, strict, matched to their request, and the value an error quotes is read from callgate's own copy. A hostile schema can still cost each call to its tool up to the limits, and each such call holds one of the `min(4, cores)` workers for up to its limit (a compile that passed a limit in two workers, the second fresh, is remembered, and not tried again); calls to other tools wait only while every worker is busy, and `serve` itself never does (ADR-019; runtime.md, "The schema worker"; #347) | GAT-002, TYP-003 |
| A tool's schema built to stall `serve` while it writes stubs: the stub generator follows every `allOf` member and `$ref` again at each level, so 8 definitions with a fan of 5 cost 390,625 visits and a fan of 32 (5 KB, within every bound) weeks, on a tokio worker, for every `execute_code`, `get_tool` and `search_tools` that writes the tool's stub (A2) | The generator counts every node it enters for one tool, input and output schemas together, and stops past 65,536 (`MAX_STUB_VISITS`): the tool's stub is then `Any` with callgate's own reason, nothing the stopped walk made is kept (only the names it claimed are given back, so the rollback costs the walk, not the module), and `get_tool` shows the schemas themselves, as compact JSON in ASCII: every character outside U+0020 to U+007E is `\uXXXX`, so the server's text in it, which is not cleaned as a stub's is, still never reaches the model raw (F1 and F2 of the design review of #353). A `type` list is read in place, never copied per entry, so its cost is linear in its length (interface.md, "Script stubs"; #349) | TYP-001 |
| Forged annotations (`readOnlyHint: true` on a destructive tool) | Annotations are ignored unless the operator marks the server trusted; unlabeled tools on other servers get pessimistic labels; operator labels always win | GAT-003 |
| Exfiltration through a trusted server's read: a `readOnlyHint: true` fetch or search sends its URL or query, with whatever a script put in it, to the world, and the `no-trifecta` preset let it through after untrusted and private data were both in play (#345) | An open-world tool of a trusted server gets `egress` as well as `untrusted`, read-only or not, so every preset treats it as a sink; an operator who has checked a tool takes `egress` away with a `when`-less `[[label]]` entry | GAT-003, GAT-006 |
| A server returns another server's secrets or the user's secrets | Redaction of known secret values from results, journal and logs | CRD-003 |
| Results put text into every later conversation's stubs through observed types: private keys (emails, order ids), long instructions, or invisible characters as field names | An observed type keeps types, field names and counts only, never a value. A key enters it only once 2 different results have had it (one repeated within a single result stays out), and until then is stored only as a salted hash. That hash hides no guessable key from a reader of the store (the salt is in the same store), so the store is kept as private as the journal (#299). Observed field names and result counts are shared across runs and principals and carry no GAT-004 labels; callgate has one local user until team mode, which scopes them per principal (data.md, "Observed types"). A level with more than 50 keys, a key over 64 characters, or a key with a character the fail-safe rule would escape becomes `dict[str, T]`. Samples are redacted first, and the type is redacted again when shown. At most 500 fields and depth 16 (data.md, "Observed types") | TYP-004 |
| A server floods the client with progress notifications, or hides a secret or terminal control sequences in their messages or numbers | Progress is forwarded only in passthrough, only for a call whose client asked, at most 10 a second per call. Each message is redacted, its control characters escaped and cut at 200 characters. `progress` and `total` must stay numbers, so a notification where either holds a secret (as a number is matched, data.md) is dropped, with a warning once per call | EXP-001, CRD-003 |
| A server tries to make callgate fetch attacker URLs or run commands | callgate never shells out or follows URLs taken from server responses; stdio servers are started only from operator config. `[servers]` allow and deny lists exclude configured servers by name, canonical program or URL origin: an excluded server is never started, a matched stdio server starts as the program it was matched as, and a redirect is followed only to a URL that passes both lists (config.md, "`[servers]`") | CON-006 |

### Credentials

| Threat | Mitigation | Features |
|---|---|---|
| Secrets reach the sandbox or the model | Secrets exist only in the dispatcher; workers start with nothing; results are redacted | CRD-002, CRD-003 |
| Token passthrough or confused deputy (a token for server A sent to server B) | Tokens keyed by user, issuer and resource; RFC 8707 `resource` on every request; MCP spec rules on passthrough followed | CRD-004 |
| Over-broad tokens | Least-privilege guidance; scope warnings | CRD-006 |
| Secrets at rest on disk | OS keychain or an external secret manager; never in `callgate.toml` | CRD-001 |

### B4: approvals

| Threat | Mitigation | Features |
|---|---|---|
| Replay an approval for different arguments or another run | Approval bound to tool, arguments hash, run, user and expiry; single use | APP-003 |
| Approval fatigue: people approve everything | Plan preview (one decision per script), ask only on violations, narrowing grants, measured approvals per task | APP-001, APP-004, APP-009 |
| Forged approval over a webhook | Signed callbacks with replay protection; approver identity recorded in the receipt | APP-005, APP-007 |
| Forged or replayed answer through the local callback | The listener is on loopback only and refuses any `Host` that is not loopback and any `Origin`, so a browser page cannot post to it. Both directions are signed with HMAC-SHA256 under `[approvals.callback] secret`, over the direction, the time and the body, so a signed request is never an answer and an answer older than 5 minutes is refused. The callback URL is a literal loopback address: nothing is resolved, and redirects are not followed | APP-005 |
| A client forges or reuses an MCP answer | The `requestState` is signed under the approval key ring for that purpose alone (invariant I7): a changed or expired one is `invalid_answer`, and one used again after its call's result went out is `approval_decided`. Every answer, from any channel, is parsed strictly and bounded (fuzz target `approval_answer`), as are the `requestState` (at most 2,048 characters, fuzz target `request_state`) and the token's form (`approval_token`), held to its request, and taken by compare-and-set, so the first valid one decides and none is used twice | APP-005 |
| A grant covers more than its approver gave | A grant names one tool, equalities among the arguments the request showed (at most 50) and the rules whose ask it answered. The offer names only scopes that can cover a later call, and offers nothing when two keys read the same, so what a person reads is what is granted. A conversation grant is keyed by the asking run's own conversation alone, never a principal's or a joined one. It ends with any change to the policy or to its tool's pin, and lasts at most `[taint] conversation_ttl`, counted from the answer (F1, F2, F4 to F8 of the review of #289). It covers only calls whose labels are among those its approver saw, sorted and sealed with it (R4 of the re-check of #289), so a `[[label]] when` that adds a label to a later call makes that call ask. | APP-004 |
| An answer from another process corrupts a run's journal | Every answer, from any channel and any process (`callgate approvals`, another `serve`'s listener or MCP retry), is only stored. The process whose call waits journals the decision, once, and expires its own request only, by compare-and-set, so no run's chain has two writers | APP-005 |

### B5: store

| Threat | Mitigation | Features |
|---|---|---|
| Tampered suspended run or resume token | A suspended run's state is sealed with XChaCha20-Poly1305 under `callgate.result-key`, with a domain tag, the run id and the user as associated data; the row's own fields, and its `suspended_requests` rows (a batch's other requests, EXE-006), must match the sealed ones, so a changed, moved or swapped row, or a request row removed, added or changed, does not open and is never resumed: it ends with `journal_error`, nothing sent. The requests a run waits on are read from its sealed state, never from those rows, before anything is decided from them (F4 of the re-check of #285). `resume_run` resumes only a run of the same user (until team mode, which scopes runs by principal and tenant), answering `unknown_run` alike for a run that does not exist, one that never waited and another user's; a run that waited and finished returns its final answer. A stored run is claimed by compare-and-set, under a lease of its wall-time limit plus 30 s, and its final answer is kept for every later resume: never two replays at once. Past the lease with no answer, it is claimed again, and JRN-004 stops a call sent and never recorded with `unknown_outcome`. A replay decides the call that asked again only as that same call, serves reads from their records, and keeps a person's denial or an expiry final whatever the policy says now. A resume verifies the run's chain before it serves or sends anything. A stored run's `requestState` is signed under its own secret, `callgate.resume-key`, for the purpose `resume`, over the request, the run and its user: a changed one, another user's, or one signed under the approval key ring is `invalid_answer`, resumes nothing and leaves the request pending. It resumes through the same claim, so the same state twice replays once (Q3 on #280) | APP-006, invariant I7 |
| A grant forged, widened or brought back by editing the store | Each `grants` row carries a MAC under the approval key ring, for the purpose `grant`, over everything that decides what it allows, its revocation included; a row that does not verify grants nothing, and the call asks (F3 of the review of #289). **Residual risk:** as for approvals, whoever can write the store can put back an earlier row that was sealed at the time, such as a grant before its revocation, until it expires. A grant's life counts from the answer's time sealed with the request (`answered_ms`), never from the row's `decided_ms`, which no seal covers (N1 of the re-check of #289). | APP-004 |
| Tampered journal | Append-only with hash chaining; receipts signed with Ed25519 | JRN-001, APP-007 |
| Lost journal entries | With `[journal] durability = "process"` (the default), a power loss or OS crash can lose the last decisions while their calls were already sent; a crash of callgate itself loses none. `durability = "fsync"` keeps every decision on stable storage before its call (data.md, "Journal") | JRN-001, invariant I1 |
| Sensitive data kept too long | Redaction and retention policies | JRN-007 |
| The journal shows what tools returned, or a secret, to whoever can read it | The journal keeps arguments and a script's text and shown output (which carries what its tools returned), all redacted of loaded secrets, and results only as hashes or MACs. `callgate serve` creates its missing directories readable only by the user. `callgate runs` opens it read-only, resolves no secret, and escapes control characters in what it prints | JRN-001, JRN-002, CRD-003 |
| Recorded results read or changed by whoever can read or write the store | Results are recorded only when something can use them (approvals in use, or `[journal] record_results`). They are kept apart from the journal, in the store's `results` table, each row sealed with XChaCha20-Poly1305 under `callgate.result-key` from the secret store, which is never written to the store or the journal. The run id, the sequence and a domain tag are the associated data, so a changed row, or a row moved to another call, does not open: the resume stops with `journal_error` and nothing is sent. Deleting the key makes every stored row unreadable, which erases them (data.md, "Recorded results"; decisions on #221) | JRN-004, JRN-005, JRN-007 |
| A resume made to repeat a call by editing the journal | A resume decides what was sent from the run's journal, so it first verifies the run's chain: an allow deleted, edited, reordered or inserted breaks it, and the resume stops with `journal_error` and sends nothing. **Residual risk:** the chain is not keyed, so whoever can write the store can cut a run's tail, or rewrite and re-chain it, and the chain still verifies; such a run's resume can repeat a call it already sent. Keyed receipts close this (ruling (a) on the review of #242). The same holds for the `suspended` table's columns that are not sealed (`taken`, `claimer`, `lease_until_ms`, `wall_ms`, `answer`): whoever can write the store can reset a claim; the store's writer is trusted (A8 of the review of #280) | JRN-004, APP-006, APP-007 |
| `callgate replay` run on a changed journal | The journal is replay's input, and its chain is not keyed, so whoever can write the store can rewrite and re-chain a run: its script, its seed and clock, its limits and its recorded outcomes. Replay starts nothing but a script's worker, in the same sandbox as `serve` (`Sandbox::new`, a cleared environment, no `CALLGATE_SECRET_*` in its own exec-time environment), with the worker path from the environment, never from the journal. It sends nothing to any server and writes nothing. Before the worker starts, it verifies the run's chain, and refuses a start whose limits are outside what config.rs allows or whose script is past 1 MiB (`results_unreadable`, naming the field), so a rewritten run runs at most what a config could have run. Results open only under `callgate.result-key`, so outcomes cannot be forged without it; a rewritten script or limits still run, within those bounds, and its output is printed to whoever runs replay. Replay never prints what the journal keeps redacted: it refuses a run whose output was redacted (`output_redacted`) and names a call whose arguments were redacted without their hash. A worker killed in a compute loop after its host dies ends at `RLIMIT_CPU` (#342 adds a parent-death signal) | JRN-005 (F2, F3 of the review of #277) |
| A plan's approval widened or carried to another script by editing the store | Each item of a plan request is sealed under the approval key ring with the plan's `timeout`; approving it seals the answer's time with each item, and the plan answers until `timeout` after the smaller of that time and now, never from the row's `created_ms` or `decided_ms`, which no seal covers (N1 of the re-check of #288). The script's MAC names the request and the run as well as the script, and a retry or the waiting script reads the plan only once every item's seal holds; a broken seal is journaled as `approval_invalid` and no script runs (N3). A key that holds a secret is kept by the name redaction gives it, in the item's `arguments`, `dynamic` and `redacted` alike (N2). **Residual risk:** as for a call's request, whoever can write the store can put back an earlier row that was sealed at the time | APP-001 |

### B6: team mode

| Threat | Mitigation | Features |
|---|---|---|
| One user uses another's credentials or resumes another's run | Caller authentication; credentials, runs and approvals scoped to the authenticated user | CRD-005, OPS-002 |

### B7: supply chain

| Threat | Mitigation | Features |
|---|---|---|
| Compromised dependency | Small dependency set, `cargo-deny` and `cargo-audit` in CI, `cargo-vet` for new crates, lockfile committed | TRU-004 |
| Compromised CI or release | Actions pinned by commit hash, minimal workflow permissions, trusted publishing (no long-lived registry tokens), provenance attestations, signed artifacts, SBOM | TRU-004 |
| Malicious downstream MCP server package | Out of our control; tool pinning limits silent changes; documentation recommends pinned server versions | CON-004 |

## Security invariants

These are tested on every pull request ([testing.md](../engineering/testing.md)). Breaking one is a release blocker.

| ID | Invariant |
|---|---|
| I1 | No request reaches a downstream server without exactly one gate decision record |
| I2 | No secret value is present in a worker's environment, memory image, filesystem view or output |
| I3 | An approval authorizes exactly one (tool, arguments hash, run, user) before its expiry |
| I4 | Nothing derived from model output or tool output can change policy or configuration |
| I5 | MCP annotations from a server the operator has not marked trusted never make a decision more permissive |
| I6 | Every parser of untrusted input has a fuzz target |
| I7 | Suspended state and resume tokens are authenticated and single use |
| I8 | Workers have no network access |

## What callgate does not protect against

We say this plainly in the README and the docs.

- **A malicious server acting within its own permissions.** If a server's code forwards your data elsewhere (as postmark-mcp did by BCC'ing every email), callgate cannot see inside it. Pin versions and review servers.
- **Allowed actions with harmful content.** If policy allows sending email to a customer, injected text can still shape what the email says. Narrow argument rules and approvals reduce this; they do not remove it.
- **Approvers who approve harmful actions.** We make approvals rarer and clearer; we cannot make the decision for the person.
- **Kernel vulnerabilities on shared-kernel tiers.** Tier 0 and Tier 1 share the host kernel. For hostile inputs on multi-tenant hosts, use Tier 2 (microVM).
- **A compromised host or operator account.**
- **Side channels** (timing, resource usage) between runs on the same host.
- **Harm that involves no tool call**, such as a misleading answer to the user.

## Residual risks we track

| Risk | Current stance |
|---|---|
| Static plan extraction misses dynamic calls | Runtime ask covers anything not in the approved plan (APP-002) |
| Run taint is coarse; it may over-ask | Measure approvals per task; add handles (GAT-010) and value-level provenance (GAT-011) later |
| PII detection has low recall | Tokenization is optional and labeled best-effort; never presented as a guarantee |
| Monty is a young interpreter | It always runs inside the OS sandbox; fall back to Tier 1 |
| macOS: Seatbelt does not mediate `KERN_PROCARGS2`, so an escaped script can read same-user processes' environments | Named above (B1 and B2); `doctor` warns on macOS; `serve` keeps `env`-backend secrets out of its exec-time environment (#111); keychain recommended. Revisit if Apple mediates it: the `parent_env` probe then reports `blocked` and its test fails for review |
| Every unix: a same-user process, a downstream server among them, reads callgate's exec-time environment (`/proc/<pid>/environ`, `KERN_PROCARGS2`) | Fixed (#312): `serve`, `doctor` and `tools` re-exec without their `env`-backend secrets on every unix, and on Linux check `/proc/self/environ` after; `doctor` reports it. Residual: a server's own `env` secrets are in its own environment, readable by the user's other processes; keychain recommended |
| The gate itself is a high-value target | External audit before 1.0 (TRU-005); minimal privileges for the callgate process |
| A stdio server's processes outlive it, or callgate signals a group that is no longer the server's (#138, #140, #152) | Each stdio server leads a process group of its own, and the whole group is ended when callgate is done with the server (data.md, "Process groups"). A group id is the leader's pid; callgate holds the leader and reaps it only after the group's last signal, so the number cannot be reused while callgate may still signal it. The group always gets its final SIGKILL; a count of its live members only shortens the waits. The #140 checks stay before each signal as a second guard. Residual: a process that leaves the group (`setsid`, a double fork into a group of its own) is not ended |

## References

- MCP authorization and security best practices, spec 2026-07-28.
- Willison, "The lethal trifecta" (2025); Meta, "Agents Rule of Two" (2025).
- Debenedetti et al., CaMeL (arXiv 2503.18813); Costa et al., FIDES (arXiv 2505.23643); Progent (arXiv 2504.11703).
- Check Point Research, "When Agentic Glue Melts" (2026).
- Invariant Labs, GitHub MCP vulnerability (2025); General Analysis, Supabase MCP (2025).
- "The Attacker Moves Second" (arXiv 2510.09023): detectors fail against adaptive attacks; rely on deterministic enforcement.
