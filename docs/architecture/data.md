# Data: dispatcher, credentials, journal, storage, telemetry

Status: draft v0.1 · 2026-11-01 · requirements CRD-*, JRN-*, OPS-001

## Dispatcher

The dispatcher is the only component that talks to downstream servers ([overview.md](overview.md#the-central-invariant)).

```rust
impl Dispatcher {
    /// The only way to reach a downstream server. Consumes the permit.
    pub async fn call(&self, permit: Permit, call: Call) -> Result<NormalizedResult, DispatchError>;
}
```

For each call it:

1. Checks that `hash(call.args)` equals the hash in the permit.
2. Finds the connection for (server, user): a pooled rmcp client.
3. Injects credentials (environment for stdio servers at spawn time; headers or OAuth tokens for HTTP servers per request).
4. Sends the request with a timeout, propagating `traceparent` in `_meta`.
5. Normalizes the result ([interface.md](interface.md#result-normalization-typ-003)).
6. Redacts known secret values from the result.
7. Returns the result with its source labels so the run manager can update taint.

### Downstream connections

- Built on **rmcp 3.8** clients. HTTP servers use `ClientLifecycleMode::Auto`, which tries the 2026-07-28 `server/discover` and falls back to a 2025-era `initialize` session.
- **Revision check (#139, #269).** The client offers 2026-07-28, then 2025-11-25 in an `initialize`. It accepts a 2025-era server's answer of 2025-11-25, 2025-06-18 or 2025-03-26. A server whose answer names any other `protocolVersion` is disconnected, as the MCP lifecycle says, and the request fails with `protocol_error`: the message names the four revisions callgate supports and quotes the server's value redacted first, then with its control and invisible characters escaped, cut at 64 characters (the start of a secret at the cut dropped). A connection's revision is kept as `callgate_mcp::Revision`, never as the server's string, so `doctor` shows only one of those four. Before 2025-06-18 a server's tools are read without `outputSchema`, and its results without `structuredContent` (interface.md, "Transports and protocol versions").
- stdio servers are child processes, started lazily, health-checked, restarted on crash (CON-003). callgate spawns each one itself and builds rmcp's `AsyncRwTransport` from its pipes, instead of rmcp's `TokioChildProcess`, so the server's stdout passes through callgate's reader first (#162, below). Closing behaves as `TokioChildProcess` does: the input closes, and the process has 3 s to exit before it is killed. On Unix it is reaped only after its process group's last signal (#152, below). In team mode, a stdio server that needs per-user credentials gets one process per user.
- **Secret references (#16).** `secret:<name>` in a server's `env`, and in an HTTP server's `auth` (sent as `Authorization: Bearer`), is resolved from the CRD-001 store when the server starts, in callgate's process only. The resolved value is never stored in the configuration or the dispatcher, and never appears in an error. A secret that cannot be resolved fails the start with the store's code (for example `secret_missing`), naming the secret and the backend. A reference whose name is not a valid secret name, an `auth` that is not a reference, and `auth` on a stdio server are refused when the dispatcher is built.
- A stdio server's process starts with an almost empty environment: only `HOME`, `LANG`, `LOGNAME`, `PATH`, `SHELL`, `TERM`, `TMPDIR` and `USER` (on Windows `APPDATA`, `HOMEDRIVE`, `HOMEPATH`, `LOCALAPPDATA`, `PATH`, `PROCESSOR_ARCHITECTURE`, `SYSTEMDRIVE`, `SYSTEMROOT`, `TEMP`, `USERNAME`, `USERPROFILE` and `PROGRAMFILES`) are inherited, as in the MCP SDKs plus `LANG` and `TMPDIR`, then the variables its `env_inherit` names, then the server's own `env` (decision on #114; cli.md, `serve`). So no server sees callgate's environment or another server's credentials.
- Both transports use `Auto`. A server that cannot be started or reached is `server_unavailable`, a JSON-RPC error from it is `protocol_error`, and a tool that answers `isError: true` is a result, not an error. The dispatcher asks the server on every `tools/list`: rmcp's response cache is off, because the catalog has its own (CON-005).
- **Listing limits (#162).** A server's `tools/list` is read page by page, at most 100 pages, and each page is checked against four limits under `[limits]` as it arrives. A value equal to a limit is within it; KiB and MiB are 1,024 and 1,048,576 bytes.

  | Key | Default | Bounds | What it counts |
  |---|---|---|---|
  | `listing_mb` | 16 | 1 to 256 | every tool of the listing, each as the compact JSON of the decoded tool (`serde_json::to_vec` of rmcp's `Tool`), in MiB |
  | `listing_tools` | 2,000 | 1 to 10,000 | the tools of the listing |
  | `tool_description_kb` | 64 | 1 to 1,024 | one tool's description and title together, as UTF-8, in KiB |
  | `tool_schema_kb` | 64 | 1 to 1,024 | one tool's `inputSchema` and `outputSchema` together, as compact JSON, in KiB |

  The limits are global; there is no per-server value in Phase 1, so a user with one large server raises the global one. `callgate check` refuses a value outside the bounds. A page that passes a limit fails that server's listing with `listing_too_large`, which names the key, and no further page is requested; the other servers are not affected. The server's tools are then not offered: they are left out of `tools/list` and `search_tools`, and a call to one is `server_unavailable` without being sent (errors.md). `doctor` and `callgate tools` report the server as failed with `listing_too_large`.
- **16 MiB per message (#170).** Every message from a downstream server, on every transport, is bounded at 16 MiB (`MAX_MESSAGE_BYTES`, fixed): a stdio line, an SSE event, an HTTP JSON body and the body of an HTTP error. callgate reads a server's messages before rmcp parses them:
  - **stdio:** a reader under rmcp counts each line and scans it, as it streams and in fixed memory, for its top-level `id` and whether it is an answer (`result` or `error`) or a request or notification (`method`). A line that reaches the bound is cut there for rmcp, which gets a short line it cannot parse and ignores, and the rest of it is dropped.
  - **HTTP:** callgate's own Streamable HTTP client over reqwest (it does what rmcp's does: headers, sessions, statuses, redirects) reads each body in chunks and no further than the bound, and refuses a `Content-Length` over it before any of the body is read. It splits an SSE response into events first, each kept only while it is within the bound, counted as rmcp counts it (its lines that are not comments, plus one per line end); an event within the bound is parsed as rmcp parses it. reqwest is built without `gzip`, `brotli`, `deflate` or `zstd`, so no body is decompressed and a compression bomb has nothing to inflate; keep it so. If a decompression feature is ever turned on, the bound must apply to the decoded bytes (which `chunk()` yields), and `con_001_the_http_client_asks_for_no_compression` fails until then.

  What a message over the bound does: an answer to a `tools/list` page fails the listing at once with `listing_too_large` naming the bound (`limit` is `message`); an answer to a call fails the call at once, not after its `timeout`, with `unsupported_response` (`details.cause` is `message_too_large`; errors.md), the journal recording it as a `failed` call with that code and no result; anything else (a notification, a server's own request, an answer to a request no longer waited for) is dropped and logged once at `warn`, naming the server and the size, and the connection stays up. On HTTP the answer is replaced by a JSON-RPC error for its request, so rmcp lets the request go at once. So a listing's memory is bounded by `listing_mb`, plus one message, plus the decoded tools of the page that passes the limit, and a call's by one message.
- Connection manager (CON-003), per server:
  - **Lazy start.** Nothing starts before the first request that needs the server. One process (or HTTP session) then serves every later request.
  - **Timeout** (default 60 s). It bounds one request (starting the server, a tool call, one page of `tools/list`, a health check) from when it is sent. Waiting for a concurrency slot does not count. A server that never finishes its handshake fails with `timeout`, and the next request tries again.
  - **On timeout.** The call fails with `timeout`, naming the server and the limit, and the request is cancelled (`notifications/cancelled`). The process is kept: one hung tool does not prove the server is dead.
  - **Concurrency limit** (default 8). Requests beyond it wait for a slot, in order; they do not fail.
  - **Restart.** A stdio process that exits is restarted by the next request. The call that was in flight fails with `server_unavailable` and is never sent again, because its outcome is unknown.
  - **Crash loop.** After 3 processes in a row end (or fail to start) within 10 s of starting, starts are held back: 1 s at first, doubling with each further quick exit up to 60 s. Requests meanwhile fail at once with `server_unavailable`. A process that runs 10 s clears the count.
  - **Health checks.** Every 30 s, each running stdio server gets `ping` on a 2025-era connection, or `server/discover` on a 2026-07-28 one, which has no `ping`. Any answer, including a JSON-RPC error, is healthy. No answer within the server's timeout stops the process, and the next request starts a new one. `Dispatcher::health` runs one check on demand (for `callgate doctor`): `NotStarted`, `Healthy` or `Unhealthy { reason }`. It never starts a server.
  - **Process groups (#138).** On Unix each stdio server starts as the leader of a process group of its own (`process_group(0)`), so its children (a wrapper's `npx` or `uvx`, a shell's background jobs) are in the group, and a terminal's Ctrl-C reaches callgate only. A server is stopped as the MCP lifecycle says a client ends a stdio server: its input is closed; if it has not exited within 2 s (`SERVER_STOP_GRACE`), the whole group gets SIGTERM, and once no live member is left, or another 2 s have passed, the final SIGKILL; then its leader is reaped. (callgate's transport also kills the leader 3 s after its input closes, as rmcp's `TokioChildProcess` did, between the group's SIGTERM at 2 s and SIGKILL at 4 s.) What is left of the group when the server exits on its own (a wrapper's children) gets SIGTERM then. This is the path for `Dispatcher::shutdown`, a failed health check and a connection that closed. A crashed server's leftover children are signalled when the crash is detected, at the next request or health check (up to about 30 s later), not at the crash. A group whose server failed to start, timed out starting or was dropped gets SIGTERM at once, and SIGKILL from a thread after the grace; `Dispatcher::shutdown` waits for these too. Before it returns, it also waits until each stdio server's stderr has been read to its end and logged (#140), at most another 2 s, for a process that left its group and still holds the pipe. Every group is registered, so `stop_all_servers` ends all of them in a process that must exit now (`callgate doctor` on Ctrl-C), again until none is registered. `stop_all_servers` and a dispatcher's own stop (`stop_owned`) return only when every group they signalled is gone or the grace has passed, whichever sent its SIGKILL: a dropped group's own thread can send it first (#159). A group's id is its leader's pid. callgate holds each server's process and reaps the leader only after the group's last signal (#152): the order is always signals, then reap. Until then the leader is a zombie at most, so its pid cannot go to another process, and every signal to the group reaches only the server's own processes; a crashed server's leader stays a zombie until the crash is detected and its group ended, and its exit status is logged when it is reaped. The unreaped leader keeps `kill(-id, 0)` answering, so the stop counts the group's live members instead, skipping zombies: from `/proc/<pid>/stat` on Linux (field 5, the group; state `Z` skipped), and from libproc on macOS (`proc_listpgrppids`, then `proc_pidinfo`'s status, `SZOMB` skipped). The count only shortens a wait: a group whose leader callgate holds always gets its final SIGKILL, so a member the count cannot see (`/proc` mounted with `hidepid`, a member that changed uid, one forked between two scans) still ends. The checks of #140 stay before each signal, as a second guard: the group is still registered as this server's; callgate holds its leader, or some live process is still in it; and if a process with the id exists, it leads group `id` in callgate's session (`getpgid`, `getsid`). A process that leaves its server's group (`setsid`, a double fork into a group of its own) is not ended. On Windows only the server's own process is ended (`kill_on_drop`); a job object, the equivalent of a group, is left to the Phase 3 platform work. A callgate that is killed (SIGKILL) cannot end its servers' groups: each server sees its input close.
- The proxy uses `call_tool_once`, which returns `Complete`, `InputRequired` or `Task`, so a downstream server's own `input_required` can be passed up to the client instead of being answered by callgate.
- 2025-era servers may send server-to-client requests (elicitation) in the middle of a call. callgate turns these into an upstream `input_required` while it holds the downstream call open (rmcp's client handler callbacks are async). Sampling requests are refused; sampling is deprecated in the 2026-07-28 spec.
- The legacy HTTP+SSE transport (protocol 2024-11-05) is not supported by rmcp 3.x; supporting it is P2 and would need a small client of our own.

## Credentials

### Secret store

```rust
#[async_trait]
pub trait SecretStore: Send + Sync {
    async fn get(&self, name: &SecretName, user: Option<&UserId>) -> Result<SecretString>;
    async fn put(&self, name: &SecretName, user: Option<&UserId>, value: SecretString) -> Result<()>;
    async fn delete(&self, name: &SecretName, user: Option<&UserId>) -> Result<()>;
}
```

| Backend | Crate | Use | Phase |
|---|---|---|---|
| OS keychain (macOS login keychain, Windows Credential Manager, Secret Service on Linux and other Unix) | `keyring-core` 1.0 with `apple-native-keyring-store`, `windows-native-keyring-store` and `zbus-secret-service-keyring-store` | Laptops | 1 |
| Environment and file | std | Development, CI, containers | 1 |
| HashiCorp Vault | `vaultrs` 0.8 | Teams | 4 |
| AWS Secrets Manager | `aws-sdk-secretsmanager` | Teams on AWS | 4 |

Secret values are held as `secrecy::SecretString` and zeroized on drop. Config files reference secrets by name (`secret:github-readonly`), never by value.

How the store is chosen and what the backends accept (CRD-001):
- **Configuration.** `[secrets] backend` is `keychain` (the default), `env` or `file`. `file = "<path>"` sets the `file` backend's file, where `~/` is the home directory; the default is `callgate/secrets.toml` in the user config directory. `callgate check` validates both keys.
- **Names** match `^[a-z0-9][a-z0-9_.-]{0,63}$`. `callgate check` applies the same rule (`SecretName::parse`) to every `secret:` reference.
- **`keychain`** stores each secret as one entry with service `callgate` and the secret's name as its account (`<name>/<user>` for a user's copy in team mode). The Secret Service store is pure Rust (zbus), so a Linux binary needs no C library; a machine without a Secret Service (a headless server) gets `backend_unavailable`, naming `env` and `file` as the alternatives. The platform stores cannot all list their entries, so the backend keeps the names it stores in `callgate/keychain-names` in the user data directory (`~/Library/Application Support` on macOS, `%APPDATA%` on Windows, `$XDG_DATA_HOME` or `~/.local/share` elsewhere), one per line, updated under a lock. Names are not secret. Keychain calls block, so they run on tokio's blocking pool. Errors from the store never carry the stored bytes: they are overwritten before they are dropped.
- **Tests** use a mock keychain kept in a file under the test's home, selected by `CALLGATE_TEST_KEYCHAIN=mock` only in builds with the `test-hooks` feature, which only dev-dependencies enable. The same feature gives `CALLGATE_TEST_PROTOCOL_LOG=<file>`: the host appends every sandbox protocol message it sends or receives as one JSON line, `{"from": "host" | "worker", "message": …}`, so a test can check that no secret crosses the worker boundary (CRD-002). It also gives `CALLGATE_TEST_CLOCK=<file>` (#206 ruling 1): `serve` reads "now" from that file, as RFC 3339, on every reading, so a test moves time by rewriting it. Everything `serve` dates reads it through one clock (#266): run ids, the journal's `at_ms`, the worker's `clock_ms`, approvals, budget windows and spans. `cargo xtask package --check` fails if a release binary contains `CALLGATE_TEST_`. The macOS CI job also runs the backend against the real login keychain.
- **`env`** reads `CALLGATE_SECRET_<NAME>`: the name in upper case, with `-` and `.` as `_`, so `callgate.journal-mac` is `CALLGATE_SECRET_CALLGATE_JOURNAL_MAC`. Variables without the prefix are ignored. It is read-only. On macOS, `serve` re-execs itself without these variables and hands their values to the new image over a pipe, so other processes cannot read them from its environment (#111); the values together may take at most 16 KiB there, and larger secrets belong in `keychain` or `file`.
- **`file`** is a TOML file of `"name" = "value"` pairs. Quote the name: unquoted, a name with a `.` (`callgate.journal-mac`) is a TOML dotted key, a table, and the file is refused. The hints callgate gives for this file (a missing secret, `init --secrets file`, `doctor`) always quote it (#180). It is refused unless only its owner can access it (no group or other bits; the fix is `chmod 600`). A malformed file is refused with the file and the line, never quoting a value. It is read-only.
- **Short values.** A value shorter than 4 characters is refused when it is loaded, with an error that names the secret and never the value.
- **`callgate secrets set <name>`** (the flags, `--json` output and error codes are in [cli.md](../reference/cli.md#callgate-secrets)) reads the value from stdin, never from the command line; when stdin is a terminal it asks for the value without echoing it. An empty value is refused, and so is a short one (above). **`list`** shows names (for `env`, the variable names), never values.

### OAuth to downstream servers (CRD-004)

rmcp's `auth` feature provides the OAuth client (protected-resource metadata discovery, PKCE, dynamic client registration, client ID metadata documents, RFC 8707 `resource`). We implement rmcp's `CredentialStore` and `StateStore` traits on top of `SecretStore`, keyed by (user, issuer, resource). Rules from the MCP authorization spec:

- Send `resource` set to the downstream server's canonical URI on every token request.
- Never forward a token callgate received from its own client to a downstream server (no passthrough).
- Rotate refresh tokens; keep access tokens short-lived.

### Caller identity in team mode (CRD-005, OPS-002)

callgate authenticates its own clients (API keys first, then OIDC via `openidconnect`). The authenticated user selects which downstream credentials are used, which runs and approvals the caller can see, and which grants apply.

### Redaction (CRD-003)

The redactor holds the set of secret values currently loaded (and their common encodings: base64, URL-encoded). It replaces occurrences in tool results, worker output, logs and journal entries with `[REDACTED:<secret name>]`. Configured argument paths (for example `args.password`) are also redacted in the journal.

In `callgate serve`, every secret the config refers to (`env`, `auth` and `headers` of every server) is resolved before `serve` answers any request, so a value is redacted even in an answer from another server that echoes it before its own server has started (CRD-003). A reference that cannot be resolved stops `serve` before it serves, with an error that names the server and the secret, never a value. The secret store the dispatcher resolves through also records each value it hands out later, so a secret that changes in the store while `serve` runs is redacted from its first use too. Every answer to the model is redacted (results, error messages, the tool list), and the journal redacts call arguments and the rejected names it records. A redacted result is stored with `result_mac` instead of `result_hash`. A result that no longer parses once redacted is replaced by an error, never passed on unredacted.

What the redactor matches (CRD-003, `callgate_secrets::Redactor`):
- **Encodings.** Each value is matched as written, and in these forms:
  - JSON-escaped, as inside a JSON string;
  - Debug-escaped, as Rust's `{:?}` shows it (a panic's message, a quoted key), where that differs from JSON: a control character other than `\n`, `\t` and `\r`, or a character Debug writes as `\u{…}`;
  - base64: standard and URL-safe, padded and unpadded;
  - inside a longer base64 string, at each of the three byte alignments, as in `Authorization: Basic base64("user:" + token)`. Every character determined by the value is replaced;
  - percent-encoded, with upper- and lower-case hex, and `%20` or `+` for a space.
- **Overlaps and length.** Where matches overlap, the longest wins. Values of any accepted length are redacted, and shorter than 4 characters is refused at load. Encoded forms shorter than 4 characters are not matched, because they would also match ordinary text.
- **JSON.** `redact_json` redacts every string value and object key, recursively. When redacted keys meet a sibling's name, every entry is kept: a key that was not redacted keeps its name, and a redacted one takes the first free `#2`, `#3`, … (`[REDACTED:x]`, `[REDACTED:x]#2`), whatever the order (`distinct_keys`).
- **MCP answers.** What reaches the model is redacted with the MCP schema in mind (decision on #97). The protocol's own keys are never redacted: a result's envelope (`resultType`, `content`, `structuredContent`, `isError`, `_meta`), the keys of content blocks, embedded resources, annotations and icons, a tool's fields, and a JSON Schema's keywords (`type`, `properties`, `items`, …). Words from the protocol's fixed vocabularies stay too (a block's `type`, a schema's `type`, an annotation's `audience`); any other value in those places is the server's. Everything a server supplied is redacted, keys included: text, `structuredContent`, `_meta`, an embedded resource's `text`, a tool's name and description, property names and every value in a schema. An answer that no longer parses once redacted is an error; a tool that no longer parses is left out of the list. The journal redacts the whole value, keys included, since nothing parses it back.
- **Streaming.** A stream (`Redactor::stream`) holds back at most the longest pattern minus one byte. What it emits joined is exactly the whole text redacted, and no emitted piece holds part of a secret.
- **Redact, then cut (#146).** Every string from outside callgate is redacted first, then cut: what a server or a tool says (a tool's error, a JSON-RPC error's message, an HTTP error's body, a revision, a progress message, a stderr line), what a schema quotes in a validation error, and what a client, a model or a script names (a client's name, a conversation id, a refused tool, an output handle, a script's failure). The redactor matches whole values, so a cut before it could keep part of a secret. Each cut also drops a trailing partial match: the start of a secret the cut left (`Redact::partial_suffix`, `Redactor::partial_suffix`). Where something must be bounded before any redactor can see it (a worker's failure message at 4,000 characters, since the worker holds no secret; a client's name at 4,096 characters as it arrives, whether or not trimming then shortens it; a stderr line at 64 KiB as it is read), the bound is far above what is shown, and the side that redacts drops the start of a secret at that earlier cut as well. A worker's stderr is kept as its last 4 KiB, a cut at the front: the host redacts it before any error quotes it, and drops the end of a secret that cut left (`Redact::partial_prefix`), as well as a character it split. A conversation id is recorded redacted, then cut at 256 characters. A name the model gave (a tool, a server, a JSON pointer of its keys) is quoted in an error only whole, when it is at most 256 bytes, and otherwise described by its length: an error's sentences are cut at 1,024 bytes before the answer is redacted. The one shared trait is `callgate_proto::text::Redact` (`callgate_mcp::LineRedactor` is its name there), with `redact_and_cut_chars` and `redact_and_cut_bytes`; a model error whose reason comes from outside is built with `ModelError::with_outside_reason`, which fits the reason so that the text rendering needs no second cut. Script stubs, `get_tool` and `search_tools` are written from tools redacted whole first (`LoadedSecrets::tools`), then their descriptions are cut (160, 200 and 500 characters): a cut of text already redacted cannot split a secret, so these cuts drop no partial match (decision on #147).

  Every cut of outside text, and what it does (the #147 audit):

  | Cut | Where | What happens |
  |---|---|---|
  | A tool's error | `catalog/normalize.rs` `error_message`; `ModelError::with_outside_reason` | Redacted, cut at 2,000 characters, partial dropped; fitted so the text rendering never cuts it again |
  | A JSON-RPC error's message, a connection or health error | `mcp/error.rs` `bounded` | Redacted, cut at 500 characters, partial dropped |
  | An HTTP error body (`TransportSend`) | `mcp/error.rs` | The transport's own error (not its type name), redacted, cut at 500 characters, partial dropped |
  | A server's stderr line | `mcp/stderr.rs` | Read up to 64 KiB, redacted, logged up to 4 KiB; partial dropped at both cuts |
  | A progress message | `mcp/progress.rs` `clean` | Redacted, cut at 200 characters, partial dropped |
  | A client's name | `mcp/front.rs` `with_client`, `calls.rs` `client_name` | Kept up to 4,096 characters as it arrives (then trimmed); redacted, cut at 128, partial dropped at that cut and, when `client_was_cut()`, at the front end's |
  | A conversation id | `calls.rs` `conversation_id` | Redacted, cut at 256 characters, partial dropped |
  | A schema's validation message, the caller's value, a schema compile error | `catalog/arguments.rs` `check_redacted` | Redacted, escaped, cut at 400 and 100 characters, partial dropped; a compile error is cached whole |
  | The model's tool or server name, or the JSON pointer of its keys, in an error | `calls.rs` `unknown_tool`, `not_listed`, `schema_error`, `shown_error`; `passthrough.rs` | Quoted whole when at most 256 bytes, otherwise described by its length; never cut |
  | An unknown meta-tool argument key | `code.rs` `Args::of` | Debug-escaped, then quoted whole when the escaped form is at most 256 bytes, otherwise described by its length |
  | The `search_tools` query, echoed | `code.rs` | Redacted, cut at 100 characters, partial dropped |
  | A script's failure | `script.rs` `failure_message` | Cut at 4,000 characters by the worker (which holds no secret); redacted, partial dropped at that cut, cut at 900 bytes, partial dropped |
  | A panic's message (#43) | `callgate-cli/src/panic.rs`, `redaction.rs` `redact_panic_message` | Redacted with every set of secrets the process holds (what `serve`, `tools` and `doctor` load, and what `init` and `secrets set` read), every encoding; the location as it is; withheld, never printed unredacted, when a set stays locked; one JSON log line under `--json` |
  | A failed task's `JoinError` (#43) | `callgate_proto::text::join_error_text`; `cargo xtask join-errors` | Shown only as "the task panicked" or "the task was cancelled", never its own text, which carries the panicked task's payload |
  | A worker's stderr | `exec/sandbox.rs` `tail_text` | Its last 4 KiB (a front cut): a split character dropped, redacted, the end of a secret at the front dropped (`partial_prefix`); the whole internal message redacted again before it is logged |
  | A name a script's worker asks for | `script.rs` `shown_name` | Redacted, escaped, cut at 128 characters, partial dropped |
  | A refused tool's name, an output handle | journal | Redacted, cut at 256 and 128 characters, partial dropped |
  | A script, as journaled | journal | Redacted, cut at 1 MiB, partial dropped |
  | Script output (the 16 MiB cap, `output_kb`) | the worker's output, `RedactingStream` | Redacted as it streams; the stream holds back a partial match |
  | Stub, `get_tool` and `search_tools` descriptions (160, 200, 500 characters) | `catalog/stubs.rs`, `describe` | Written from tools redacted whole first; no partial drop, since a cut of redacted text cannot split a secret |
  | A serde error's reason (200 characters), a duplicate key (64) | `proto/lib.rs` `malformed`, `visit_map` | Not reached by secrets: only `Broken::Protocol`, which is never logged or journaled |

  A quoted unknown key is Debug-escaped, and the final redaction matches a secret's Debug-escaped form too, so a secret holding a character that Debug escapes and JSON does not is matched inside such a quote.

Hashes must not undo redaction: an unkeyed SHA-256 of arguments that contain a low-entropy value (a password, a one-time code) can be brute-forced by anyone who reads the journal. A call counts as redacted when any part of its arguments was redacted: a configured argument path, or a loaded secret value found anywhere in the arguments in any of its encodings. For a redacted call, the journal stores the redacted arguments, `redacted: true`, and `args_mac` and `idempotency_key_mac` (HMAC-SHA256 over the same bytes as the plain values, with the journal MAC key) instead of `args_hash` and `idempotency_key`; on resume, a redacted call's recorded result is served only if the call record at its sequence holds this call's `idempotency_key_mac` (the MAC key is persistent, so the check survives restarts; ruling 2 on #221). The downstream `_meta["io.callgate/idempotency-key"]` stays the plain key, because the server sees the arguments anyway. Results follow the same rule: a result in which anything was redacted stores `result_mac` instead of `result_hash`. Calls and results without redactions store the plain values.

The journal MAC key is the secret `callgate.journal-mac` (32 random bytes, base64) in the configured secret store, never written to the store database or the journal. It is needed only when redaction can apply (a `[journal] redact` path is configured or any secret is loaded). If it is missing and the secret store can write, callgate generates it on first start; if the store cannot write (the `env` and `file` backends), startup fails with an error that names the secret and how to create it for that backend: for `env`, `export CALLGATE_SECRET_CALLGATE_JOURNAL_MAC="$(head -c 32 /dev/urandom | base64)"`; for `file`, add `"callgate.journal-mac" = "<base64>"` to `secrets.toml` (mode 600); for a writable store, `head -c 32 /dev/urandom | base64 | callgate secrets set callgate.journal-mac`. `callgate doctor` checks the key by the same rule, and `callgate init --secrets env|file` lists it among what to add (#179). Surrounding whitespace in the value is ignored; a value that is not base64 or does not decode to exactly 32 bytes is a startup error that names the secret without printing its value. There is no ephemeral key: MACs that changed on restart would break resume of redacted calls. The `Permit` keeps binding the plain `args_hash` of the unredacted arguments, in memory only (I3).

## Journal

### What is recorded

| Record | Fields |
|---|---|
| Run | id, mode (`code`, `direct` or `passthrough`), client, user, conversation, language (none for a direct or passthrough call), tier, script hash, script (redacted, optional), state, timings, output (redacted) and output size, escalations |
| Call | run id, sequence, idempotency key, tool, caller kind, arguments (redacted) and their hash, source position |
| Decision | id, call (its sequence), verdict, rule ids, labels used, policy hash, time |
| Approval | id, request, items, approver, response, latency, channel |
| Result | call, status, result hash, size, labels added, duration, error code |
| Read output | run id, sequence, handle, status, source run id, offset, bytes |

A call refused before the gate (a name that is no offered tool, or a tool that could not be looked up) is a call record with `status: rejected` and its code: the name as requested (control characters dropped, at most 256 characters), the caller, and only the hash of its arguments (their MAC when redaction applies), never the arguments. It admits no decision, and its run ends `rejected`. A call whose arguments its tool's input schema refuses, or whose tool's schema does not compile (#113), is the same record with code `invalid_arguments` or `tool_schema_invalid` and `reason: schema`; in a script, the run goes on. A script's worker that breaks the sandbox protocol (threat model A3) leaves one such record in its run, with code `protocol_violation`, `violation` (`unknown_name`, `bad_seq`, `oversized` or `malformed`) and, for a call, the name it asked for (redacted, control characters escaped, cut at 128 characters); the run ends `failed`. A message a worker sends outside a run (#135; runtime.md, "Worker pool") is the same record with `reason` `after_end`, in the run it had just ended, after that run's last request, or `before_start`, in the run whose checkout found it, with `sequence` 0. That run keeps its outcome.

A call still waiting for its answer when its run reaches the wall-time deadline (EXE-003) gets a result record with `status: abandoned` and `reason: run_wall_time`, and no result hash or size, because no result arrived; a call left waiting when its run ends for any other reason (another limit, a worker that died) gets `reason: run_ended`. These records are written before the run's `run_finished`, which names the limit that ended a run in `limit` (`wall_time`, `cpu_time`, `memory`, `tool_calls`, `output`, `recursion`, `message_size` or `suspensions`). If the server's answer comes later, it is dropped and never journaled as that call's result (decision on #107). So every call that has a decision also has an outcome.

A script's `callgate.read_output` (EXE-004) is no call, so it has no decision or result: it is one `read_output` record in the reading run, with the run's `sequence` for it, `function: "callgate.read_output"`, the handle (control characters dropped, at most 128 characters) and `status`. For `ok` it names the run that printed the output (`source_run_id`) and the range returned (`offset`, `bytes`), the link the source run's taint will follow (GAT-004); for `unknown_handle` it has neither. The kept output itself is never journaled; the source run's `run_finished` has what the client was shown of it, and the size of the answer.

What `callgate runs show` (JRN-002) reads, per record (all stored redacted, CRD-003):
- `run_started` of a script holds the `script`, at most its first 1 MiB (the cap on a script's shown output; #131), and `script_hash`, the SHA-256 of the whole script after redaction, so no hash of a secret in it is kept, and `tier`. A longer script is cut on a character boundary and marked `script_truncated: true`, with its size after redaction, in bytes, in `script_bytes`. Every `run_started` holds `wall_ms` when the run's limit is known: a script's `wall_ms`, or a call's server timeout. A reader counts a run with no end as abandoned once that limit and 60 s have passed (decision on #131); nothing is written for it.
- A call record holds its `caller` (`direct` or `code`).
- A decision holds the `sequence` of the call record it decided: of the call records with its tool and arguments still waiting for a decision, the earliest.
- A result of a call that did not succeed holds `error_code`, the model-facing code (DX-002): `tool_error`, or the dispatch error's code, such as `timeout`.
- A script's `run_finished` holds `output`: what the client was shown of what it printed (cut at `output_kb`), or for a failed script what it printed before it failed. A worker that failed leaves none.

Records are appended in order and hash-chained per run (each record includes the hash of the previous one), so tampering is detectable. Receipts (APP-007) sign decision and approval records with Ed25519.

### Phase 2 records

The names the Phase 2 features add to the journal, in one place, so tests pin one set (ruling 3 on #206). Names are as stored: a call's position is `sequence`, as in Phase 1. Times are `*_ms` fields, milliseconds since the Unix epoch from the host's clock (#206 ruling 1), as Phase 1's `at_ms` is (ruling on #238). One clock dates them all: `serve` gives the same `Clock` to run ids, the journal's `at_ms`, the worker's `clock_ms`, approvals, budget windows and spans, so under the test clock (`CALLGATE_TEST_CLOCK`) they agree (#266). The journal reads no clock of its own: `JournalConfig::clock` gives it the host's, and without one `at_ms` is 0. `callgate runs show --json` shows them as docs/reference/cli.md says. **Ruled** means an acceptance criterion or an architect ruling names the record or field. **Provisional** means only this table names it; a ruling may rename it here, never only in a test. A test that needs a name not in this table asks the architect before it is written.

| Record | Field | Shape | From | Status |
|---|---|---|---|---|
| decision | `labels` | Array of `{"label", "kind": "source" \| "sink", "from", "entry"}`, sorted by label, then `from`. `from` is `operator`, `annotations`, `default` or `when`. `entry` is the matching pattern of an operator entry, or the condition text of a `when` entry cut at 256 characters, and is absent otherwise | GAT-003 (#207 item 1) | Ruled |
| decision | `run_taint` | Sorted array of labels: the run taint the gate read. Labels only | GAT-004 (#208 item 2) | Ruled |
| decision | `conversation_taint` | Sorted array of labels: the conversation taint the gate read. Labels only | GAT-005 (#209 item 6) | Ruled |
| decision | `allowed_by` | On an allow: `"rule"`, `"plan"`, `"grant"` or `"approval"`. Since APP-005 an answered ask's allow carries `"approval"`; the others come with APP-002, APP-001 and APP-004 | APP-002 (#214 item 3), APP-005 | Ruled |
| decision | `approval_id`, `grant_id` | Beside `allowed_by` `"plan"` or `"approval"` (`approval_id`), or `"grant"` (`grant_id`) | APP-002 (#214 item 3), APP-004 (#216) | Ruled |
| decision | `budgets` | Every budget that applied, sorted by id: `[{"id", "limit", "count"}]`, with `resets_at_ms` for a rate window. `count` is the count before this call, so a refusing decision shows `count == limit`. Absent when none applied | GAT-007 (#211 item 9; #238 item 7) | Ruled |
| decision | (an answered ask) | Two decision records at the call's sequence: first one with `verdict: "ask"` and no code, then the answer's: `allow` with `allowed_by: "approval"` and `approval_id`, or a deny with `approval_denied` or `approval_expired` and the `approval_id`, or `approval_unavailable` when no request could be made. Invariant I1 still counts one `allow` per sent call | APP-002 (#214; #238 item 2), APP-005 | Ruled |
| decision | `code` | New values: `budget_exceeded` (the reason names the first refusing budget's id), `taint_unavailable`, `too_many_denials`, `approval_denied` (the approver refused), `approval_expired`, and `approval_unavailable` also when no channel is configured | #211, #209, #219, #238 item 3, #214, #217 | Ruled |
| decision | `rules` | Also preset rule ids, `<preset>/<name>`, such as `no-trifecta/exfiltration` | GAT-006 (#210) | Ruled |
| call, `status: rejected` | `code` | New values: `tool_quarantined`, `not_callable_from_code`, `not_callable_directly`, and `server_unavailable` with `cause: "not_allowed"`. A script's call to an excluded server raises `NameError` and leaves no call record | CON-004 (#224), EXP-004 (#227), CON-006 (#226) | Ruled |
| result | `labels_added` | Sorted array of the source labels the result added (empty in Phase 1) | GAT-004 (#208) | Ruled |
| `read_output` | `labels_added` | The taint the source run had at its end, which the read added | GAT-004 (#208 item 4) | Ruled |
| result | `truncated` | `{"handle", "total_bytes", "returned_bytes"}` (EXE-004's names), or absent. `handle` is `null` in passthrough. Never the cut content | DAT-002 (#231) | Ruled: sizes and handle. Provisional: names |
| result | `status: unknown`, `error_code: "unknown_outcome"` | Written when a resume finds a call that was sent but has no recorded result; no hash or size | JRN-004 (#221) | Ruled: the run stops with `unknown_outcome` and `runs show` marks the call. Provisional: the record |
| `run_started` | `seed`, `clock_ms`, `stubs_hash`, `cpu_ms`, `memory_mb`, `output_kb`, `recursion`, `calls_per_run` | The seed and clock the worker gets, the SHA-256 of the stubs (kept in the result store), and every limit in effect beside `wall_ms`: all of `[execute.limits]`, plus `calls_per_run` | JRN-005 (#222 item 1) | Ruled. Provisional: the name `stubs_hash` |
| `run_started` | `conversation_id` | The conversation as the store keys it (#209 item 3): the client's id itself, `mac:<hex>` (its MAC under the journal MAC key) when redaction changed it, or a minted `conv_…` id as it is. `runs show`'s `conversation_id` shows the same | GAT-005 (#209) | Provisional |
| `run_state` (new) | `state`, `at_ms` | One record per change of run state: `analyzing`, `awaiting_plan_approval`, `running`, `awaiting_call_approval`, `suspended` (runtime.md, "Run lifecycle"). A resume is the `run_state` that leaves `suspended`. The final state stays in `run_finished` | APP-001 (#213 item 7) | Ruled |
| `run_finished` | `code` | The code of a run that did not end `done`: `too_many_denials` (with `state: denied` and no `limit`), `journal_error` (a recorded row that does not open, naming the run and sequence), `internal_error` with `cause: "replay_diverged"` and the sequence, `unknown_outcome` | APP-008 (#219 item 2), JRN-004 (#221 item 3), APP-006 (#218 item 2) | Ruled: the codes. Provisional: the field names `code`, `cause` and `sequence` |
| `run_finished` | `limit` | New value `results`: the run's results passed `[limits] run_results_mb` | DAT-002 (#231) | Ruled |
| `replayed` (new) | `sequence`, `idempotency_key` or `idempotency_key_mac`, `result_hash` or `result_mac`, `at_ms` | One per call served from the recorded results, with no decision (invariant I1 counts sent requests). `result_hash` (or `result_mac`) covers the recorded value, `{"result": …}` or `{"error": …}`, as the script saw it, so it never equals the call's own `result.result_hash`, which covers the server's answer | JRN-004 (#221 item 4) | Ruled: the record. Provisional: fields |
| `approval` (new) | `approval_id`, `kind: "plan" \| "call"`, `text`, `items`, `expires_at_ms`, `channel`, `approver`, `response`, `latency_ms`, `at_ms` | One per approval request. `text` is the request as every channel shows it (redacted, escaped and cut as APP-003 says). `items` has one entry per call, or per site of a plan: `{"item", "tool", "arguments", "args_hash" or "args_mac", "verdict", "rules", "why"}`, where `arguments` are redacted but not cut, `args_hash` or `args_mac` is the value the request bound (R7.2 on #241; `args_mac` comes with `"redacted": true`), the hash is there when every argument is literal, and `why` names the first call that added each label of the taint, as `{"label", "tool"}`, with `run_id` when another run of the conversation made that call (#215 item 5, finding 13 on #241). A call's item adds `sequence`. A plan's item adds `"site": {"line", "column"}` and `context` (`once`, `in loop` or `conditional`), and a dynamic argument shows as `"dynamic(<expression text>)"`. A plan request also has `sites_total`, `sites_shown` (at most 100) and `unresolved`, the tool references the extractor could not follow (#213 items 1, 3). `channel` is `terminal`, `mcp` or `callback`; `response` is `approved`, `denied`, `granted` or `expired` | APP-001 (#213), APP-002 (#214), APP-003 (#215), APP-005 (#217) | Ruled: id, request, items, approver, response, latency, channel, `why`. Provisional: the other names, `text`, `expires_at_ms` and the plan fields |
| `approval_invalid` (new) | `approval_id`, `reason`, `at_ms` | An answer whose token does not verify (unknown or expired key id, wrong binding, expired, already used), or a request whose seal does not cover its stored row (`tampered`, R7.1 on #241). It authorizes nothing | APP-003 (#215 item 3) | Ruled: the record and reason. Provisional: fields |
| `approval_delivery_failed` (new) | `approval_id`, `channel`, `error`, `at_ms` | Each failed delivery of a request to the callback; delivery is retried while the request is pending, after 1 s, doubling to 60 s. `error` is callgate's own words (`status 500`, `the callback could not be reached`), never the URL | APP-005 (#217 item 5) | Ruled: each failure is journaled. Provisional: names |
| `grant` (new) | `grant_id`, `tool`, `constraints`, `scope: "run" \| "conversation"`, `expires_at_ms`, `approver`, `channel`, `rules`, `at_ms` | One per grant. `tool` is one tool, never a pattern; `constraints` are equalities on top-level arguments; `rules` holds the ids of the rules whose ask it answered | APP-004 (#216 items 1, 4) | Ruled: tool, constraints, scope, expiry, approver, channel, rules. Provisional: names |
| `grant_revoked` (new) | `grant_id`, `revoker`, `at_ms` | `callgate grants revoke` | APP-004 (#216 item 5) | Ruled: the revoker is journaled. Provisional: names |

Not journal fields, by ruling: where each label of the taint came from stays out of the decision record and appears only as the approval items' `why` (#215 item 5, #208 item 2); the run's worker is not recorded (#213 item 6).

### Canonical arguments

One definition serves every hash of arguments: the `args_hash` bound into a `Permit` (gate.md; invariant I3) and the idempotency key below.

- **Canonical JSON** is RFC 8785 (JCS) with one deviation: an integer (a JSON number with no fraction and no exponent, of any size) is written as its exact decimal digits. RFC 8785 writes every number as an IEEE-754 double would print, which rounds integers beyond ±(2^53 − 1), so two different 64-bit ids would collide. Other numbers keep JCS formatting (`1.0` → `1`, `1e2` → `100`).
- **`args_hash`** is the lowercase hex SHA-256 of the canonical JSON of the arguments after schema validation.

Worked example:

```text
arguments          {"reason": "duplicate charge", "order_id": 1234567890123456789, "notify": true, "amount": 450.5}
canonical          {"amount":450.5,"notify":true,"order_id":1234567890123456789,"reason":"duplicate charge"}
args_hash          2dd724a2555df653770700ac266b1e90c447ff0d2287b2f563bacae964438122
key input          ["run_01JBX7Q2W9",3,"shop.refunds_issue","2dd724a2555df653770700ac266b1e90c447ff0d2287b2f563bacae964438122"]
idempotency key    02879dae10fdda5eb3cbdffd7391edee9c52f60bcf1c03d4628aed4f9448abd0
order_id - 1       args_hash 866ac4ff5f17eece6c97b587197b13c031138fc8fabb95c6164446aef6f448e1   (differs; plain RFC 8785 would not)
```

### Idempotency (JRN-004)

`idempotency_key = H(run_id, sequence, tool, args_hash)`. Before dispatching a resumed run's call, the run manager finds its recorded result by run and sequence (see [Recorded results](#recorded-results-jrn-004)), never by key, and serves it only if the journal's call record at that sequence holds this call's key, or the key's MAC for a redacted call; a recorded result for another call stops the run with `internal_error`, cause `replay_diverged` (ruling 2 on #221). A result served this way is returned without contacting the server. A call answered this way gets no new decision, because nothing is sent (invariant I1 counts only sent requests); it gets one `replayed` record, so the journal shows what was served (decision on #221). This makes replay-based resume safe: a resumed run repeats no call it already made. What was sent is decided from the journal, so a resume first checks the run's chain (`verify_chain`): a journal whose chain is broken refuses the resume with `journal_error`, and nothing is sent (ruling (b) on the review of #242; threat-model B5 records what a chain alone cannot catch). Each decision is written at its own call's sequence, which the gate's call carries, so two identical calls in flight cannot have their decisions swapped (finding 1 of that review). A call that was dispatched but whose result was never recorded (a crash in between) is never sent again: the run stops with `unknown_outcome`, the error names the call, and `callgate runs show` marks it.

The key includes the run id, so only the same run reuses recorded results. `resume_run` continues a run suspended for approval (APP-006) and repeats none of its calls. Submitting a script again, including a script that failed, starts a new run with new keys, and that run repeats every call (decision on #220). A run that was `running` when callgate stopped is never resumed: it reads as `abandoned` (decision on #221).

The dispatcher sends the key downstream on every call as `_meta["io.callgate/idempotency-key"]` (hex), so a server that honours it can deduplicate a call that callgate dispatched but never saw complete. The key identifies one call: it is the lowercase hex SHA-256 (64 characters) of the canonical JSON (see [Canonical arguments](#canonical-arguments)) of the array `[run_id, sequence, tool, args_hash]`, which makes field boundaries unambiguous (`sequence` is an integer, the others strings; `tool` is the namespaced name). The same call gets the same key on replay or resume, and every other call (later calls in the same run, or any call in another run) gets a different key.

### Recorded results (JRN-004)

The values that resume and replay serve are not in the journal, which keeps results only as hashes and MACs. They live in a `results` table beside the journal, in the same store, one row per call, keyed by run id and sequence (decisions on #221, #222, #215 and #218):
- **When.** Results are recorded for a code-mode run when approvals are in use (the policy can ask and `[approvals] channels` is not empty), and for every code-mode run when `[journal] record_results = true` (default `false`, for JRN-005). Direct and passthrough calls record no results.
- **What.** Each call's outcome as the script saw it, redacted and normalized, whether a value or an error, up to the 16 MiB message bound: `{"result": <value>}` or `{"error": <the error's structured form>}`. A served result is byte for byte what the script saw the first time, and a recorded denial is served again, not decided again. Beside the results: the run's stubs, whose hash `run_started` holds, so a resume and a replay use the stubs the run started with; and a suspended run's state, bound to the run and its user.
- **Rows.** One per call: the run id, the sequence, and the sealed bytes (a fresh 24-byte nonce, then the ciphertext and its tag). A row is never changed (a trigger refuses updates), and a second row for one call is refused, which fails the run.
- **Sealing.** Each row is sealed with XChaCha20-Poly1305 under the result key, the secret `callgate.result-key` (32 random bytes, base64), which is never written to the store database or the journal. The associated data is the run id, the sequence and a domain tag for the kind of row, so a changed row, or a row moved to another call, does not open. A row that does not open stops the resume with `journal_error`, naming the run and the sequence, and nothing is sent.
- **Writes.** Each row is sealed on the call's own task (a large one on a blocking thread), then goes through the journal's queue, so the writer only stores bytes and no decision waits for a seal (finding 5 of the review of #242); recording adds under 1 ms p99 to a call, as every journal write must. A failed seal or write fails the run with `journal_error`, as any failed journal write does. A run's suspension waits until its state and results are stored, so no approval request goes out for a run whose results are missing.
- **The key.** `callgate.result-key` is needed when results are recorded or suspended runs are kept, so a config with neither starts with the secrets it needs today (#206 ruling 4). The rule is static, from the config alone: `[expose] mode` is `code` or `hybrid`, and approvals are in use, `record_results` is set or `[approvals] channels` names a channel (suspended runs are sealed under it; Q4 on #280); `serve` and `doctor` apply it alike. When it is needed, `callgate init` creates it, and a missing key is handled as the journal MAC key is (see [Redaction](#redaction-crd-003)): callgate generates it on first start if the secret store can write, and otherwise startup fails with an error that names the secret and how to create it for that backend.
- **Readers.** Resume (APP-006) and `callgate replay` (JRN-005), which resolves `callgate.result-key` and no other secret. Deleting the key makes every stored row unreadable, which is how recorded results are erased; their retention is JRN-007's.

### Partial-failure report (JRN-003)

When a script fails, the model's error lists the calls that completed (`ok` and `tool_error`), each with its `seq`, tool, status and result size, then every other call with its status and code, then the failing call or line (decisions on #220). A `timeout`, or a `server_unavailable` for a call that was sent, is listed as "outcome unknown". The text writes a call as `#<seq>`. `details.calls` holds the entries beside `details.run_id`, with `calls_total` and `calls_shown`; when they do not fit in 4,096 bytes, it keeps the first entries that fit plus the failing call, and stays valid JSON. `internal_error` carries the same `details.calls`. The report quotes no result content: the model gets only what the script printed (EXE-004). Every report that lists at least one completed call ends with "Submitting this script again starts a new run and repeats these calls." The word "resume" appears nowhere in a failure report, because a failed run cannot be resumed.

### Replay (JRN-005)

`callgate replay <run>` re-runs the recorded script in a fresh worker, serving every call from the run's recorded results (the sealed result store, not the journal), and diffs the output against the recording. It is used for debugging, and the test kit uses it for regression tests built from real runs.

### Suspended runs (APP-006)

Beside the journal, the store's `suspended` table holds one row per script run that asked a person (rulings 3, 4 and 8 on #218):
- **Columns.** The run id, its user, the request it waits for, the sequence of the call that asked, whether it was claimed (`taken`), its state sealed, and, once the run ended, its final answer sealed.
- **The state** is what a replay needs to start the same run again: the code, the stubs and names it started with, the seed, `clock_ms`, the limits, and the request and the sequence. It is sealed with XChaCha20-Poly1305 under `callgate.result-key`, with a domain tag, the run id and the user as associated data, so a row moved to another run or user does not open, and the row's own fields must match the sealed ones. A row that does not open is never resumed: the run ends with `journal_error`, and nothing is sent.
- **Stored first.** A run is stored before its request goes out, once its results so far are stored. A run that cannot be stored stops with `journal_error`, and no request exists.
- **Claimed once.** By compare-and-set, for its request: by the live run when the answer comes within the short wait, or by the one `resume_run` that replays it, on any replica. The run's next ask stores a new row in its place.
- **The answer.** A run with a row keeps its final answer in the row, sealed the same way under its own domain tag, so every later `resume_run` of the run gets it and starts nothing.

### Pending tools (CON-004)

Beside the journal, the store's `pending_tools` table holds what an operator would accept for each tool a listing did not match against `callgate.lock` (interface.md, "Pinning"; ruling 3 on #224). One row per tool:
- its server and name, and whether it is changed, new or removed;
- the pin of its listed definition;
- that definition with every loaded secret redacted, and the changed keys;
- whether redaction changed it.

Each listing of a server (`serve`, or `callgate tools`) replaces that server's rows, and writes only when they differ from what it wrote last. `callgate tools diff` reads the rows, and `callgate tools accept` removes those it pins. The rows are not journal entries: they hold no call, are not chained, and are replaced, not appended. A definition that held a secret's value is kept redacted, and cannot be accepted, since the lock would keep the secret.

## Storage

```rust
#[async_trait]
pub trait Store: Send + Sync {
    async fn append(&self, records: &[JournalRecord]) -> Result<()>;
    async fn run(&self, id: RunId) -> Result<Option<RunView>>;
    async fn recorded_result(&self, run: RunId, sequence: u64) -> Result<Option<SealedResult>>;
    async fn put_suspended(&self, row: &SuspendedRow) -> Result<()>;
    async fn suspended(&self, run: RunId) -> Result<Option<SuspendedRow>>;
    async fn take_suspended(&self, run: RunId, approval: ApprovalId) -> Result<Option<SuspendedRow>>;   // at most once
    async fn put_answer(&self, run: RunId, sealed: &[u8]) -> Result<()>;
    async fn approvals(&self, filter: ApprovalFilter) -> Result<Vec<Approval>>;
}
```

| Backend | Crate | Use |
|---|---|---|
| In-memory | std | Tests |
| SQLite (WAL) | `sqlx` 0.9 | Laptops and single-node servers (default) |
| Postgres | `sqlx` 0.9 | Team mode |
| Redis | `redis` 1.8 | Team mode: approval notifications and run wake-ups across replicas (not the system of record) |

**Approvals (APP-003).** Approval requests are rows of the `approvals` table, in the same store as the journal, one per request. Each row holds the request text, every item's binding (tool, arguments, run, user, expiry) and detail (its arguments redacted, labels, rules, `why`), each item's seal, and the request's state: `pending`, `approved`, `denied` or `expired`.
- **Binding the arguments (R7.2 on #241).** An item binds its call's arguments as the call's record does: by `args_hash` when nothing in them is redacted, else by `args_mac` under the journal MAC key. The request text, the row, the `approval` record and the token all use that one value, and a permit binds the real call's arguments again the same way. So no plain hash of a redacted value is shown, stored or journaled. Without a MAC key, a call with anything to redact gets no request.
- **Sealing (R7.1 on #241).** When the request is made, each item is sealed under `callgate.approval-key`'s signing key. The seal is an HMAC-SHA256 over the canonical JSON of the binding's seven fields, `"purpose": "seal"`, and the SHA-256 of the request text and of the item's detail. A token has no `purpose`, so a seal is never a token. Before a request is shown, answered or journaled as expired, every seal is checked against the row. A request whose binding, text or detail was changed in the store is refused, and journaled as `approval_invalid` with reason `tampered`, never with the changed text.
- **Deciding.** A request is decided once, by compare-and-set: the update applies only while it is `pending` and unexpired. An approval stores a token per item.
- **Spending.** An approved item is spent once, as the primary key of `approval_spends`: two tasks or two replicas cannot both use it (invariant I3). Before that, the item's token is checked against the stored binding, and the binding against the call.
- **Expiring.** Requests still pending past their expiry become `expired`, and decided ones are left as they are.
- **Records.** Every decision and expiry is an `approval` record, and every refused token an `approval_invalid` record, in the run that asked ("Phase 2 records").

The SQLite database is `[journal] store = "sqlite:<path>"`. A leading `~/` is the home directory, and a relative path is relative to the directory of the main config file. By default it is `callgate/journal.db` in the user data directory (`$XDG_DATA_HOME` or `~/.local/share` on Linux, `~/Library/Application Support` on macOS, `%APPDATA%` on Windows). `callgate serve` creates missing directories readable only by the user, because the journal holds call arguments. Other values of `store` are refused by `callgate check`.

Per call, records arrive in a fixed order: the call record (enqueued before `Gate::check`), the decision (written synchronously, invariant I1), then after dispatch the result record. A decision with no preceding call record in the same run is rejected with `journal_error`. Hot-path writes are `async`: when the queue is full, a write waits asynchronously for a free slot (a semaphore permit sized to `queue_capacity`), so no runtime thread is ever blocked and the writer cannot be starved.

Writes from the hot path go through a bounded queue to a batching writer, so journaling adds no more than 1 ms p99 to a call. Records are never dropped: when the queue is full (`[journal] queue_capacity`, default 10,000, range 100 to 1,000,000) the hot path waits asynchronously, and each wait emits a metric and a rate-limited warning. A write that does not complete within `[journal] write_timeout` (default `30s`, range `1s` to `10m`) counts as a store error. If the store returns an error, the run is marked `journal_error`, its pending calls fail with that code, and no further call in the run is dispatched: no audit, no action. The only synchronous write is the decision record, which must exist before a permit is returned (invariant I1); it is batched with other decisions arriving in the same millisecond.

**Durability (`[journal] durability`, decision on #122).** What "the decision record exists" survives is a setting:
- **`process` (the default):** SQLite in WAL mode with `synchronous = NORMAL`. A decision is in the WAL before its permit is returned, so it survives any crash of callgate itself, including `SIGKILL`, before the call it permits is sent. A power loss or an OS crash can lose the most recent entries, whose calls may already have been sent. The WAL is synced at each checkpoint. This is the auditd-style default, and the gate's overhead budget (overview.md, G7) is measured with it.
- **`fsync`:** `synchronous = FULL`, and `fullfsync` on macOS. Every decision is on stable storage before its call is sent, so a power loss loses none. It costs a disk sync per decision, about 9 to 13 ms on the dev box's disk. A call that a budget applies to adds one more write transaction to the store, for its counters, and under `fsync` one more disk sync: on the loaded dev box the charge took p50 188 µs and p99 1.1 ms with `process`, and p50 5.3 ms and p99 36 ms with `fsync` (#260); `gate_check`'s `budgeted` case measures it. `cargo xtask bench-check` reports that cost (`gate_overhead_fsync`) and sets no budget for it. Choose it for strict audit, where a lost decision is worse than slower calls.

`callgate check` accepts only these two values.

Retention and export (JRN-007): configurable retention by age, export to JSON Lines, and redaction rules applied at write time.

## Telemetry (JRN-006)

- `tracing` for structured logs everywhere. `callgate serve` writes them to stderr, redacted with every loaded secret, at `--log-level` or `CALLGATE_LOG`; other crates' lines are capped at `warn`, since theirs can carry message bodies (docs/reference/cli.md, `serve`).
- **OpenTelemetry spans** (rulings on #223). With `[telemetry] otlp_endpoint` set, `serve` exports spans as OTLP/HTTP with protobuf, `POST <endpoint>/v1/traces`, built from `opentelemetry-proto`'s messages by callgate's own exporter, in place of the `opentelemetry` SDK and `tracing-opentelemetry`, so that callgate controls the queue, the timeout and what a span holds (ADR-018). It sits behind the `telemetry` cargo feature, which is on in release builds; without the feature, `check` refuses a set endpoint. With no endpoint, nothing starts.
  - **`callgate.run`**, one per run. `callgate.run.id`, `callgate.run.mode` (`code`, `direct` or `passthrough`), and for a script `callgate.tier` (an integer).
  - **`callgate.call`**, one per call, a child of its run's span: also for a call refused before the gate, and for a script's call that broke the sandbox protocol, with code `protocol_violation`. `callgate.call.seq`; `gen_ai.tool.name`, the `server.tool` name (or the model's name for a call refused before the gate), redacted, then cut at 256 characters with the start of a secret at the cut dropped, as the journal keeps such a name (#146), then with control and invisible characters escaped as the CLI writes them (`\n`, `\u{1b}`; ruling 2 on #252); when the gate decided, `callgate.decision.verdict` and `callgate.decision.rules`; when there is a result, `callgate.result.bytes`, the size the journal records; and when the call did not succeed, `callgate.error.code`, the model's code.
  - **A call cut off** when its run ended (a script's wall time ran out while it waited; in the journal `status: abandoned`) still gets its span, since the server received its `traceparent`. The span ends when the run's does, with the gate's decision and the model-facing code of the run's answer as `callgate.error.code` (`limit_exceeded` for the wall time).
  - **Never exported:** an argument value, a result, a script or its output, or a secret.
  - **Never blocking a call.** Finished spans wait in a queue of 2,048. A span that does not fit is dropped and counted, and so are the spans of an export that fails, for any reason (ruling 1 of the review of #252). Batches of at most 512 go out every second, or as soon as one fills, each export with a 5 s timeout, so a hung collector can only fill the queue. Drops are checked after every export, so a collector that falls behind under steady load is warned of while it does. The `warn` comes at most once a minute of the host's clock, naming each cause with its count: `dropped N spans (F export failed, Q queue full)`. When `serve` stops, what is queued is sent within 5 s. Spans go to the endpoint directly, never through a proxy from the environment. The gate's overhead budget holds with telemetry on: `cargo xtask bench-check` measures it as `gate_overhead_telemetry`.
  - **Collector headers.** `[telemetry] headers` go with every export, except the ones the exporter sets itself (`Content-Type`, `Host`, `Content-Length`, `Connection`), which `check` refuses. A `secret:<name>` value is resolved when the exporter starts, redacted from logs like every loaded secret, and never exported. `check` takes `https` to any host but `http` only to a loopback address, so a header never crosses a network unencrypted.
- **Trace context.** Each downstream call carries its call span as `_meta.traceparent` (W3C, version `00`). A client's own `_meta.traceparent` becomes the run span's parent when it is exactly W3C version `00`, with lowercase hex and ids that are not all zero (`callgate_proto::trace`, which has a fuzz target). Anything else is ignored, and the run starts a new trace. `tracestate` is never read. With telemetry off, no `traceparent` goes downstream, not even the client's.
- Prometheus metrics endpoint in server mode (OPS-003): calls by verdict, approvals pending, approval latency, worker pool stats, store latency.

## Keys and cryptography

| Purpose | Algorithm | Crate |
|---|---|---|
| Resume tokens (a stored run's `requestState`; `callgate.resume-key`, needed by the same rule as `callgate.approval-key`, #218) | HMAC-SHA256, a ring of 1 to 8 keys, as the approval key's | `hmac`, `sha2` |
| Sealing interpreter snapshots (a later phase: Phase 2 resumes by replay only, #218) | ChaCha20-Poly1305 | `chacha20poly1305` 0.11 |
| Sealing recorded results and a suspended run's state (`callgate.result-key`, needed only when results are recorded; see [Recorded results](#recorded-results-jrn-004)) | XChaCha20-Poly1305 | `chacha20poly1305` 0.11 |
| Approval binding tokens (`callgate.approval-key`, needed only when approvals are in use) | HMAC-SHA256, a ring of 1 to 8 keys | `hmac`, `sha2` |
| Receipts | Ed25519 | `ed25519-dalek` 3.0 |
| Hash chain, arguments hash | SHA-256 over canonical JSON (RFC 8785) | `sha2` |

Keys live in the secret store, not in the config file. A deployment key ring supports rotation: new keys sign, old keys still verify until they expire.

`callgate.approval-key` (decisions on #215) is needed when approvals are in use: the policy can produce `ask` and `[approvals] channels` is not empty. In code mode a channel alone needs it too, since `serve` then keeps suspended runs, and reads their requests, whether or not the policy can ask now (Q4 on #280). `init --secrets env|file` and `doctor` follow the same rule, and the keychain generates the key. Its value is 1 to 8 lines of `<base64 32 bytes> [<expires RFC 3339>]`: the first line signs, and the others only verify, until their expiry. An expiry is exactly `YYYY-MM-DDTHH:MM:SS[.fraction](Z|±HH:MM)`, with upper-case `T` and `Z`, at most nine fraction digits, no leap second and no `-00:00` (finding 10 on #241). A key's id is the first 16 hex characters of its SHA-256, so the operator never writes one, and a single line, as the keychain generates it, is a ring of one. The value is parsed strictly, by the host, and errors name the secret and the line, never the value. The gate gets each key with its expiry in milliseconds, so the deciding crates need no time library (ruling on #260). A token that does not verify (an unknown or expired key id, a wrong binding, an expired or used token) authorizes nothing: no call is made, the journal records `approval_invalid` with the reason, and the call waits for a valid answer or its own expiry.

`callgate.resume-key` (OQ3 on #218, Q3 on #280) signs the `requestState` of a run stored while it asks, so a 2026-07-28 client's retry resumes it (interface.md, "The MCP channel"). It is needed by the approval key's rule, has the same form (1 to 8 lines, the first signing, parsed strictly, errors naming the line), and is generated by the keychain and checked by `doctor` the same way. The state's claims are the request's id and expiry, the run's id and its user, as canonical JSON, and its token is an HMAC under the ring's signing key for the purpose `resume`, so it is never an approval state, a token or a seal. A state that does not verify, or names another user, resumes nothing.
