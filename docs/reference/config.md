# Config reference

Every key of `callgate.toml`, by table. `callgate check` refuses any key not listed here, a value of the wrong type, and a value outside the bounds given; every command that reads the config refuses what `check` refuses. Where the design of a key is explained elsewhere, the last column links it.

Some keys are accepted so that configs written for later phases load today, but have no effect yet. Their rows are marked **Not in effect yet**, with the requirement that gives them their effect and its phase. `check` warns once for each one a config sets, at its line: "`<key>` in [<table>] has no effect until <REQ-ID> (Phase N); it is accepted so configs written for later phases still load". One table in the checker gives both the warnings and these rows, and a test holds them together. A key whose missing effect would make every start fail is refused instead: `auth = "oauth"` and `mode = "hybrid"`.

## Values

- **Durations** are strings: a positive whole number with no leading zero and a unit, `ms`, `s`, `m`, `h` or `d`, such as `"500ms"`, `"30s"`, `"10m"`, `"1h"` or `"2d"`. Each duration key gives its bounds. `[approvals] short_wait` also takes zero (`"0s"`). `[taint] conversation_ttl`, `[approvals] timeout`, `[approvals] short_wait` and `[limits] listing_ttl_max` take no `ms`.
- **Tool patterns** are `*` (every tool) or `<server>.<tool>`, each part letters, digits, `_`, `-` and `*` (the tool part may also hold `.`), where `*` matches any run of characters within its part: `github.*` is every tool of `github`, and `*.read_*` every tool whose name starts with `read_`.
- **Secret references** are `secret:<name>`, where a name is 1 to 64 characters of `a-z`, `0-9`, `_`, `.` and `-`, starting with a letter or a digit. The value comes from the `[secrets]` store when the server starts (data.md, "Secrets").
- **Labels** are `untrusted`, `private`, `write`, `egress`, `public` and `destructive`, and any name declared in `[label_kinds]`. A label name is a lower-case letter, then up to 31 lower-case letters, digits, `_` and `-`.

**What reloads while `serve` runs** (GAT-009; gate.md, "Reload"): `[policy]`, `[[rule]]`, `[[label]]`, `[label_kinds]` and `include`, in the main file and in every included file, seen within about half a second of a write. A change to any other key is not applied: `serve` logs at `warn` that it needs a restart, naming the sections, and goes on with what it started with.

## Top level

| Key | Type | Default | Values | Notes |
|---|---|---|---|---|
| `version` | integer | required | `1` | The format version. |
| `include` | array of strings | none | at most 32 files | Paths relative to the main file's directory, each at most 1 MiB. An included file may hold only `[[label]]`, `[label_kinds]` and `[[rule]]`. No file twice, and not the main file. Only the main file may include. ([interface.md](../architecture/interface.md#included-files)) |
| `server` | table of tables | none | | `[server.<name>]`, below. |
| `servers` | table | none | | `[servers]`: which servers may start (CON-006), below. |
| `expose` | table | | | `[expose]`, below. |
| `execute` | table | | | `[execute]`, below. |
| `label` | array of tables | none | | `[[label]]`, below. Each call is decided with its tool's labels (GAT-003). |
| `label_kinds` | table | | | `[label_kinds]`, below. |
| `policy` | table | | | `[policy]`, below. |
| `rule` | array of tables | none | | `[[rule]]`, below. With no rule, every tool call is denied. |
| `budget` | array of tables | none | | `[[budget]]`, below. Main file only. |
| `taint` | table | | | `[taint]`, below. |
| `limits` | table | | | `[limits]`, below. |
| `approvals` | table | | | `[approvals]`, below. |
| `journal` | table | | | `[journal]`, below. |
| `telemetry` | table | | | `[telemetry]`, below. |
| `secrets` | table | | | `[secrets]`, below. |

A config is at most 1 MiB of UTF-8.

`callgate.lock`, beside the main config, pins each tool (CON-004; interface.md, "Pinning"). It is read as the config is: a regular file only, never a pipe or a device, and at most the number of servers (at least one) × `[limits] listing_mb` × 4, plus 1 MiB. With two servers at the default 16 MiB, that is 129 MiB. A lock pins whole tool definitions, pretty-printed, so it can grow to about four times a listing. A lock that pins more than every listing can return would pin tools that can never be listed, so the bound loses nothing. A larger lock is refused, naming the file and the bound.

## `[server.<name>]`

One downstream MCP server. `<name>` is at most 64 letters, digits, `_` and `-`, with no `__` (passthrough mode puts `__` between a server and its tool). Scripts name each server by its Python identifier (`my-server` is `my_server`), so two servers with the same identifier are refused, as are `callgate` and `tools`, which scripts use for callgate's own modules. Each server has exactly one of `command` (stdio) and `url` (Streamable HTTP).

| Key | Type | Default | Values | Notes |
|---|---|---|---|---|
| `command` | string | | non-empty | A stdio server's program. |
| `args` | array of strings | `[]` | | Its arguments. Not used for an HTTP server. |
| `env` | table of strings | `{}` | names `[A-Za-z_][A-Za-z0-9_]*`; a literal or `secret:<name>` | Variables set for the server's process; they win over the inherited ones. Not used for an HTTP server. ([cli.md](cli.md), `serve`, "What a stdio server's process gets") |
| `env_inherit` | array of strings | `[]` | names `[A-Z_][A-Z0-9_]*`, not `CALLGATE_*` | Variables of `serve`'s environment the server also gets, besides `HOME`, `LANG`, `LOGNAME`, `PATH`, `SHELL`, `TERM`, `TMPDIR` and `USER`. Stdio servers only. |
| `url` | string | | `http://` or `https://`, with a host, without user info | An HTTP server's endpoint. |
| `auth` | string | none | `secret:<name>` | Sent as `Authorization: Bearer <value>`. HTTP servers only, and over `http://` only to a loopback host. `oauth` (per-user OAuth) arrives with CRD-004 (Phase 4); until then `check` refuses it (#181). ([interface.md](../architecture/interface.md#server-credentials)) |
| `headers` | table of strings | `{}` | each value `secret:<name>` | Extra request headers, for an HTTP server. A name is an HTTP token, case-insensitive, once. `Host`, `Content-Length`, `Connection`, `Mcp-Session-Id`, `Mcp-Protocol-Version` and `Origin` are refused, and so is `Authorization` together with `auth`. |
| `trust_annotations` | boolean | `false` | | Whether the server's MCP annotations give its tools' labels when no `[[label]]` entry does (gate.md, "Where labels come from"). An open-world tool (`openWorldHint` true or missing) gets `untrusted` and `egress`, read-only or not, so the presets treat a trusted server's fetch or search as a sink. |
| `timeout` | duration | `"60s"` | `1s` to `30m` | Each request to the server: its start, a call, one page of its tool listing, a health check. A stdio server's start first waits up to half of it for the server to answer its first `server/discover`, less where rmcp's 10 s probe and 2 s for `initialize` would not fit after it, and not at all for 12 s or less. A server that ignores `server/discover` therefore starts after that wait plus 10 s: up to 40 s at the default (data.md, "Downstream connections", #295). |
| `concurrency` | integer | `8` | 1 to 256 | Requests in flight at once; more wait for a slot. |
| `listing_ttl_min` | duration | none | `1s` to `7d`, no `ms`; at most `[limits] listing_ttl_max` | The shortest this server's listing is kept, whatever its `ttlMs` says (CON-005). Unset, a server that sends `ttlMs: 0` is listed again on every request; the Python MCP SDK sends 0 unless the server sets a hint, and `callgate doctor` names such servers. A change the server does not announce is then seen later by up to this time. `notifications/tools/list_changed`, a new connection and a request for a tool the listing lacks still list it again, through the pin check. |

## `[servers]`

Which configured servers may start (CON-006; rulings on #226). Use it to exclude servers that `init` imported or that a shared config names, without deleting them. Only the main file may hold it.

| Key | Type | Default | Values | Notes |
|---|---|---|---|---|
| `allow` | array of entries | none | each `{ name = "<glob>" }`, `{ command = "<absolute path>" }` or `{ url = "<url>" }` | With an allow list, a server no entry matches is excluded. Without one, every server not denied is allowed. |
| `deny` | array of entries | `[]` | the same | A server any entry matches is excluded, even when an allow entry matches too. |
| `load` | string | `"start"` | `"start"`, `"first_use"` | When `serve` starts and lists its servers (CON-001). `start`: every server the lists allow, all at once, in the background, from the moment `serve`'s start is done (its last step, the sweep, and its stop paths in place), so a start that ends early has started no server. `initialize` does not wait for it, nor code mode's `tools/list`; passthrough's `tools/list` needs every server's tools, and waits for what is still loading, as the first call that needs a server does, and nothing more. A server that fails at the load is logged at `debug` and reported at the first call that needs it. The first request that needs a server uses the load's listing of it once, whatever its `ttlMs` (0 included), unless it is out of date (a `list_changed`, a new connection, a tool it lacks, or older than `[limits] listing_ttl_max`), so a server that sends `ttlMs: 0` has that request served from a listing at most `listing_ttl_max` old. It costs every allowed server's start at `serve`'s start, and its secrets resolved then. A call that arrives while the load's start of a server is still under way waits for that attempt, and, if it fails, makes its own: with a server that never answers, that call can wait up to twice the server's `timeout`, once. A start that fails at the load counts as one of the quick ends in a row (three) after which callgate holds a stdio server's starts back. `first_use`: a server starts at the first call that needs it, as before, and `ttlMs: 0` lists on every request with no exception (ruling 5 on #225). |

```toml
[servers]
allow = [{ name = "github*" }, { command = "/usr/bin/npx" }, { url = "https://mcp.linear.app/mcp" }]
deny  = [{ name = "scratch-*" }]
```

- **One kind per entry.** An entry has exactly one of `name`, `command` and `url`; `check` refuses one with two, or none, at its line.
- **`name`** is a glob over server names: `*` matches any run of characters, `?` one.
- **`command`** must be an absolute path. It matches a stdio server whose command, found on the `PATH` that server gets (its own `env`'s `PATH`, else `serve`'s), is the same program: both are canonicalized, so a relative name, `./`, `..` or a symlink cannot dodge a `deny` entry. Arguments are not matched: an entry for `npx` covers every package it runs. When the lists have a `command` entry, a stdio server that is allowed starts as the canonical program it was matched as, so a later change to `PATH` or a symlink cannot swap it. Its `argv[0]` is still the path its command resolved to (the configured path, or where a bare name was found on `PATH`), which is what it would have been without the lists. So a venv's `bin/python` still finds its venv, and a busybox-style program behind a symlink still runs as the name it was given, while the file that runs is the one matched. A command that cannot be found matches no entry, so it is excluded.
- **`url`** must be `http://` or `https://` with a host. It matches an HTTP server by origin (scheme, host and port, with the default port filled in) and by the entry's path as a prefix on segment boundaries: `/mcp` matches `/mcp` and `/mcp/x`, not `/mcpx`. The query and fragment are ignored. Both the entry and the server's URL are normalized first: one trailing dot is stripped from the host (`localhost.` is `localhost`), an IPv4-mapped IPv6 address is its IPv4 address (`[::ffff:127.0.0.1]` is `127.0.0.1`), and percent-encoded unreserved characters are decoded (`/%61dmin` is `/admin`). A path segment is ambiguous when, after that, it holds a `;` (literal or `%3B`), an encoded `%` (`%25`), an encoded `/` or `\` (`%2F`, `%5C`, in any case) or a literal `\`, or decodes to `.` or `..`. So `/api/..;/admin`, `/api/.;/x`, `/api/..%252Fadmin` and `/admin;x` are all ambiguous. An ambiguous URL matches every deny entry and no allow entry, and an entry with an ambiguous path is refused. MCP endpoint paths do not need these characters, so this rarely refuses a real server. A deny entry's path matches in any ASCII case (`/ADMIN` is denied by `/admin`), while an allow entry's path matches only as written. Both choices fail safe. Another DNS name or address for the same host is out of reach, and so is a server's own reading of its paths: a deny entry cannot anticipate every spelling a server treats as the same. So an allow list is what confines a server. A redirect is followed only when it is a 307 or a 308, to the same origin, and to a URL that passes both lists for the same server. A redirect that is not followed sends nothing to its target, and its status decides how the request fails (#792). A 301, 302 or 303 is never followed, and the lists are not asked about it: such an answer says nothing of whether the server handled the request, so the request fails with `server_unavailable` and no cause. A 307 or a 308 says the server did not handle the request: one to a URL the lists refuse, on any origin, fails the request with `not_allowed`, and by the meaning of those statuses the call was not made. A 307 or a 308 to an admitted URL on another origin is not followed either: the request fails with `server_unavailable` and no cause, and callgate reports its outcome as unknown. At the start, a request that fails so does not start the server. After the start, only the call whose request was redirected fails, and the server's other calls go on. With `not_allowed`, the call is journaled as failed with `server_unavailable` and `details.cause: "not_allowed"`, and was not made. With no cause, its outcome is unknown: the model is told that the server answered with a redirect that callgate does not follow, and that the call may or may not have taken effect. A 307 or a 308 is judged against the lists as the same server, name included: for a server that a `name` entry allows, it passes the lists for any URL that no deny entry matches, and it is still followed only on the same origin. To confine where a server's requests go, allow it by a `url` entry and by no `name` entry.
- **An excluded server is never started:** no process, no request. Its tools are not offered, and a call to one is refused before anything is sent, with `server_unavailable` and `details.cause: "not_allowed"`, journaled as a rejected call. A script has no module for it: its name raises `NameError`. `check` warns for each excluded server, naming it and why. `doctor` and `callgate tools` report it with why ([cli.md](cli.md)).
- Nothing a model, a script or a tool sends can change the lists (invariant I4).


## `[expose]`

| Key | Type | Default | Values | Notes |
|---|---|---|---|---|
| `mode` | string | `"code"` | `code`, `passthrough`, `hybrid` | What the model sees: the four meta-tools, every downstream tool as `server__tool`, or the meta-tools plus the tools `direct` names ([interface.md](../architecture/interface.md#modes)). |
| `direct` | array of tool patterns | none | | The tools `hybrid` lists directly, as `server__tool`, besides the meta-tools. A tool it does not name is still callable through `call_tool` and from scripts; its `server__tool` name is `unknown_tool`. |
| `code_only` | array of tool patterns | none | | Tools callable only from scripts (EXP-004). They are in no direct listing, and a direct call (`call_tool`, passthrough, `hybrid`'s direct tools) is refused before the gate with `not_callable_directly`. |
| `direct_only` | array of tool patterns | none | | Tools callable only directly (EXP-004). Their stubs stay, marked "direct only", and a script's call is refused before the gate with `not_callable_from_code`, which the script sees as `PermissionError`. |
| `prompt` | string | `"default"` | `default`, `compact` | Which texts describe callgate's own tools to the model (DX-004; [prompts.md](prompts.md)). It changes no tool, decision or record. `compact` is not measured yet, so a released callgate refuses it. In `passthrough` mode the key does nothing, and `check` warns. |

Every tool neither list matches is `both`. `check` refuses a `code_only` pattern and a `direct_only` pattern that some tool name matches both, and a `direct` pattern that overlaps a `code_only` one, naming both patterns (rulings on #227). A calling mode only removes calls: every call it lets through is still decided by the gate. Modes come only from this config, never from a server's tool definition, annotations or `_meta` (a server's `allowed_callers` is never read).


## `[execute]`

| Key | Type | Default | Values | Notes |
|---|---|---|---|---|
| `language` | string | `"python"` | `"python"` | Python is the only language; any other value is refused (#182). |
| `tier` | string | `"auto"` | `"auto"`, `"0"`, `"1"`, `"2"` | Tier 0 is the only tier in Phase 1, and `auto` and `"0"` choose it. `"1"` and `"2"` are **Not in effect yet**: EXE-008 and EXE-011 (Phase 5). Any other value is refused (#182). |
| `limits` | table | | | `[execute.limits]`, below. |
| `output_store_mb` | integer | `256` | 1 to 4096 | MiB of script outputs kept for `callgate.read_output`, for all sessions together ([interface.md](../architecture/interface.md#meta-tools)). |
| `pool_size` | integer | none | 1 to 256 | The warm workers in the pool (runtime.md, "Worker pool"); unset, one per CPU. A run suspended for approval gives its worker back, so a small pool still serves other runs while people decide (APP-006). |


## `[execute.limits]`

A script's limits (EXE-003; [runtime.md](../architecture/runtime.md#limits-exe-003)). The limit on its tool calls is `[limits] calls_per_run`; `calls` here is refused with that hint. A script's size is not a setting: `execute_code` takes at most 64 KiB, fixed (#486, #580). A run stored while it waits keeps the limits it started with: `wall_ms`, `cpu_ms`, `memory_mb` and `recursion` here, and `calls_per_run`, `denials_per_run` and `run_results_mb` under `[limits]`. A change to them applies to new runs. A resumed run is held to its own, and a `limit_exceeded` answer names the value the run was held to, not the configuration's (errors.md, #584). `output_kb` is the configuration's when a run ends.

| Key | Type | Default | Values | Notes |
|---|---|---|---|---|
| `wall_ms` | integer | `30000` | 1 to 600,000 | Wall time of a run, its tool calls included, in milliseconds. It also bounds a run grant (APP-004): one lasts at most `wall_ms` plus `[approvals] timeout` after it was given. |
| `cpu_ms` | integer | `30000` | 1 to 600,000 | CPU time of a run, in milliseconds. Linux only: on macOS nothing limits a run's CPU time, `wall_ms` is what stops it, and `check` and `doctor` warn when a config sets `cpu_ms` there (#601). |
| `memory_mb` | integer | `256` | 1 to 4096 | Interpreter memory, in MiB. Each worker's address space follows it (runtime.md, #584). Lowering it does not apply to a run that already waits: a stored run finishes under the limit it started with, on a worker started for that limit in a place of the pool, and the place gets an ordinary worker after it. |
| `output_kb` | integer | `64` | 1 to 1024 | Output returned to the model, in KB; the rest is kept, with a handle. |
| `recursion` | integer | `1000` | 1 to 10,000 | Deepest call stack. |

## `[[label]]`

Labels for tools, by pattern (gate.md, "Where labels come from"). For a tool, the most specific entry without `when` wins; two equally specific ones are refused. An entry without `when` is authoritative over a trusted server's hints: for a read-only search or fetch you have checked sends nothing that matters, `add = ["untrusted"]` takes away the `egress` its `openWorldHint` gives it.

| Key | Type | Default | Values | Notes |
|---|---|---|---|---|
| `tools` | array of tool patterns | required | non-empty | |
| `add` | array of labels | required | | Built-in or declared labels. Empty only without `when`, to say a tool has none. |
| `when` | string | none | a CEL condition | Labels that depend on the call's arguments (`conditional_labels`). |

An entry without `when` replaces the labels of every tool it wins for, so an entry with only source labels makes those tools reads for the presets: `tools = ["crm.*"]` with `add = ["private"]` lets `read-only` allow `crm.delete_customer`. To add a label and keep the rest, write the entry with `when`, which adds to the tool's labels:

```toml
[[label]]
tools = ["crm.*"]
add   = ["private"]
when  = "true"
```

`callgate doctor` warns of a wildcard entry with no sink label that matches a tool its server does not mark read-only (#346).

## `[label_kinds]`

| Key | Type | Default | Values | Notes |
|---|---|---|---|---|
| `sources` | array of label names | `[]` | not built in | Labels you declare as sources of data. |
| `sinks` | array of label names | `[]` | not built in | Labels you declare as sinks. A name is in at most one of the two, declared once across all files. |

## `[policy]`

| Key | Type | Default | Values | Notes |
|---|---|---|---|---|
| `presets` | array of strings | `[]` | `read-only`, `ask-on-write`, `no-trifecta`, `strict`, each at most once | Built-in rule sets (GAT-006), loaded beside the config's own rules under most-restrictive-wins. Their rules are [gate.md's](../architecture/gate.md#preset-rules-normative), with ids `<preset>/<rule>`, which decisions, denials and `policy explain` name. |

## `[[rule]]`

One policy rule (gate.md, "How a decision is made"). Order does not matter: every rule whose `tools` match and whose `when` holds counts, the verdict is the most restrictive of them (`deny` over `ask` over `allow`), and a call no rule matches is denied.

| Key | Type | Default | Values | Notes |
|---|---|---|---|---|
| `id` | string | required | non-empty, at most 64 bytes of UTF-8, no control character, unique across files, no `/` | Names the rule in decisions, the journal and errors. `/` is reserved for preset rule ids (`<preset>/<rule>`), whether or not a preset is loaded. |
| `tools` | array of tool patterns | every tool | non-empty | |
| `when` | string | none | a CEL condition | Over `tool`, `args`, `caller` and `run` (gate.md, "Expression context"). `run.seen` is the run's taint (GAT-004) and `conv.seen` the conversation's (GAT-005). A condition that calls `seen()` on anything else is evaluated fail-closed, and `check` warns for it. |
| `verdict` | string | required | `allow`, `ask`, `deny` | `ask` waits for a person's answer on a channel `[approvals] channels` names (APP-005); with no channel, the call is refused at once with `approval_unavailable`. |
| `reason` | string | none | non-empty, at most 256 bytes of UTF-8, no control character (so no line break) | Shown to the model with a denial, and to the person who is asked. |

## `[[budget]]`

A budget or rate limit (GAT-007; gate.md, "How a decision is made", step 5). It applies after the rules: a call the rules allow, or would ask about, is refused with `budget_exceeded` when a budget that counts it is spent, before anyone is asked, and no approval or grant lifts it. Only main-file entries count; an included file holds no budgets.

| Key | Type | Default | Values | Notes |
|---|---|---|---|---|
| `id` | string | required | non-empty, unique among budgets | Names the budget in decisions and in the `budget_exceeded` error. |
| `scope` | string | required | `run`, `user`, `tool` | What one counter counts. `run`: one run's matching calls; a direct or passthrough call is a run of its own, so a `run` budget never limits direct calls. `user`: the user's matching calls across runs and direct calls (in Phase 2, the one local user). `tool`: one counter for each matching tool, across runs and users. For `run` and `user`, every matching tool shares one counter. |
| `tools` | array of tool patterns | none | non-empty | The calls the budget counts; without it, every tool's. |
| `max_calls` | integer | none | 1 to 1,000,000 | `run` budgets only: the calls one run may make. |
| `per` | string | none | `"<N>/<unit>"`: N from 1 to 1,000,000 with no leading zero, the unit `s`, `min`, `h` or `d` | `user` and `tool` budgets only: a rate, such as `"100/h"`. The window is fixed: it starts at the first counted call, and resets `<unit>` later. |

A `run` budget takes `max_calls` and a `user` or `tool` budget takes `per`; `check` refuses any other pairing, both keys, or neither. A call counts when the gate permits it, whether allowed or an approved ask, even if it then fails downstream; a denied call, a call refused before the gate, and the `budget_exceeded` refusal itself take nothing. Counters live in the journal's store, so a restart keeps them, and the check and the take are one transaction, so concurrent calls, in one `serve` or several on one store, take exactly the limit. That is one more store write for each budgeted call, and one more disk sync under `durability = "fsync"` (data.md). A clock that ran ahead and was set back locks a counter for one window at most. `check` warns when a budget's tool pattern names no `[server.*]`: a typo in a rule fails closed, but one in a budget lets every call through. Each decision records every budget that applied as `budgets`: `[{"id", "limit", "count", "resets_at"}]`, with the count before the call and, for a rate, when its window resets.

`calls_per_run` in `[limits]` is a different limit: the executor's hard cap on one script, which ends the run with `limit_exceeded`. A budget is a gate denial a script can catch (`PermissionError`).

```toml
[[budget]]
id = "writes-per-run"
scope = "run"
tools = ["github.create_*"]
max_calls = 10

[[budget]]
id = "mail-rate"
scope = "user"
tools = ["gmail.send"]
per = "20/h"
```

## `[taint]`

| Key | Type | Default | Values | Notes |
|---|---|---|---|---|
| `conversation_ttl` | duration | `"24h"` | `1m` to `30d`, no `ms` | How long a conversation's taint lasts with no activity (GAT-005). Any MCP request or notification in the conversation is activity. Activity is stored at most once per touch margin, `min(60 s, conversation_ttl / 10)`, so the taint lasts at least this long after the last activity and at most the margin more (#373). Every `serve` on one store must use the same value: a direct call's delivery counts on it (gate.md, "Taint tracking"). |

## `[limits]`

| Key | Type | Default | Values | Notes |
|---|---|---|---|---|
| `calls_per_run` | integer | `100` | 0 or more | Most tool calls one script may make; `0` lets a script call none. |
| `denials_per_run` | integer | none | 1 to 1000 | The denial that ends a script's run (APP-008): its Nth denied call returns `too_many_denials`, the worker is stopped and the run ends `denied`. Without it, runs have no denial limit. |
| `denials_per_conversation` | integer | `5` | 1 to 1000 | The denials, from direct calls and scripts alike, after which a conversation refuses every direct call and new script with `too_many_denials` (APP-008). The denial that reaches it keeps its own code. The count lives as the conversation's taint does (`[taint] conversation_ttl`), and a person approving any request in the conversation sets it back to 0. A denial counts in the conversation the request named, or the one minted for a stateless request that named none, so a stateless client that never sends a conversation id has no conversation limit for its direct calls; `denials_per_run` still ends its scripts. |
| `listing_mb` | integer | `16` | 1 to 256 | MiB of one server's tool listing, each tool counted as its compact JSON once decoded (#162; data.md, "Listing limits"). |
| `listing_tools` | integer | `2000` | 1 to 10,000 | Tools in one server's listing. |
| `tool_description_kb` | integer | `64` | 1 to 1024 | KiB of one tool's description and title together. |
| `tool_schema_kb` | integer | `64` | 1 to 1024 | KiB of one tool's `inputSchema` and `outputSchema` together, as compact JSON. |
| `listing_ttl_max` | duration | `"24h"` | `1m` to `7d`, no `ms` | The longest a server's listing is kept (CON-005). A server's `ttlMs` is cut to it, and a listing without `ttlMs` is listed again when it passes, or sooner on the server's `notifications/tools/list_changed` or a request for a tool the listing lacks. `[server.<name>] listing_ttl_min` keeps one server's listing longer than its `ttlMs`. |
| `result_kb` | integer | `64` | 1 to 16,384 | KiB of one direct or passthrough result the client gets (DAT-002). A `call_tool` answer past it is cut at a character boundary, with EXE-004's notice line and `_meta["io.callgate/truncated"]`, and the whole kept behind a handle for `callgate.read_output`. A passthrough result is cut block by block and nothing is kept; in `hybrid`, the whole result is kept, as JSON (interface.md, "Result size"). A script's results are not cut. |
| `run_results_mb` | integer | `64` | 1 to 1,024 | MiB all of one script's tool results may add up to, each counted as its JSON as the server sent it, in canonical form, the `size` its result record holds (DAT-002). A resumed run's replayed results count again (#311). The result that passes it never reaches the script, no later call is made, and the run ends with `limit_exceeded`, journaled as `limit: "results"`. |

A server over a listing limit is left out: its tools are not offered, and a call to one is `server_unavailable` without being sent.

## `[approvals]`

| Key | Type | Default | Values | Notes |
|---|---|---|---|---|
| `channels` | array of strings | `[]` | `terminal`, `mcp`, `callback` | Where approval requests go (gate.md, "Channels"): `terminal` is `callgate approvals` in another shell, `mcp` asks the client itself (`input_required`, or elicitation for a 2025-era client), and `callback` is the local signed HTTP callback below. Each name once. `webhook` (Phase 4) and `web` (Phase 5) are refused until their phases. With none, every ask is `approval_unavailable` at once, and `check` warns at the first rule that can ask, or, when no rule of yours asks, at the first preset that can (`ask-on-write`, `no-trifecta` or `strict`; ruling on #213). A channel alone keeps the store of suspended runs, in every mode, even when no rule can ask: a run stored before a policy change that stops it asking is resumed, and gets the new verdict (Q4 on #280; passthrough too since #390). Code mode and `hybrid` also offer `resume_run`; in passthrough, the same call resumes its stored call. `callgate init` writes `["mcp", "terminal"]`. |
| `timeout` | duration | `"10m"` | `1s` to `30d`, no `ms` | How long a request waits for an answer; then the call is denied with `approval_expired`. Its wall time does not count the wait. With `[execute.limits] wall_ms` it also bounds a run grant (APP-004): one lasts at most the two together after it was given. |
| `short_wait` | duration | `"30s"` | `0s` to `5m`, no `ms` | How long a run waiting for an answer keeps its worker (APP-006), and how long a script waiting for its plan keeps its call (#397). The run is stored before its request goes out, so it survives a restart either way. If `serve` stops in order while a run waits live within the short wait (SIGTERM, Ctrl-C or the end of stdin), the run stops waiting as at the end of the short wait, and the next `serve` resumes it at once on a `resume_run` or `requestState` retry. If `serve` is killed or crashes instead, a `resume_run` or `requestState` retry of the run gets `run_resuming` until the run's deadline: its wall-time limit, plus the short wait, plus 30 s after it was stored (90 s with the defaults). It is resumed after that. An answer within the short wait continues the run live; past it, the worker goes back to the pool and the client gets `approval_pending` (errors.md), and `resume_run`, a `requestState` retry or the identical script continues the run once the request is answered (gate.md, "Suspension"). A direct or passthrough call waits the same way, in every mode: past the short wait it is stored as a one-call run, and `resume_run` or the same call sends it once it is approved (#390). |
| `callback` | table | none | | The local signed HTTP callback: see [`[approvals.callback]`](#approvalscallback). |

## `[approvals.callback]`

The local signed HTTP callback (APP-005; interface.md, "Approval callback"): callgate POSTs each request to `url`, and the approver POSTs its answer to `listen`. Every key is required when the table is set, and the table is required when `channels` lists `callback`.

| Key | Type | Default | Values | Notes |
|---|---|---|---|---|
| `url` | string | none | `http://` or `https://` to `127.0.0.0/8` or `[::1]` | Where requests go. A literal loopback address only: a host name is refused, `localhost` included (write `127.0.0.1`), and so are a user name or password and a fragment. Redirects are not followed. A URL on another host is Phase 4's webhook. |
| `listen` | string | none | `<loopback address>:<port>` | Where answers come: `127.0.0.1:8091` or `[::1]:8091`. A listener of its own, apart from `/mcp`, in every transport. |
| `secret` | string | none | `secret:<name>` | The secret both directions are signed with: `Callgate-Signature`, an HMAC-SHA256 whose key is the secret's value. A reference only; a value written here is refused and never repeated. |

## `[journal]`

The record of every run and call (data.md, "Journal").

| Key | Type | Default | Values | Notes |
|---|---|---|---|---|
| `store` | string | `callgate/callgate-journal.db` in the user data directory | `sqlite:<path>` | A relative path is relative to the main config file's directory, and a leading `~/` is the home directory. The user data directory is `$XDG_DATA_HOME` or `~/.local/share` on Linux, `~/Library/Application Support` on macOS, and `%APPDATA%` on Windows. A default journal from before the rename, `callgate/journal.db`, is moved to the new name by the first command that writes it, such as `serve`; commands that only read it read it where it is (data.md, "Storage"). On Unix the store's files are made at mode 600, and every command that opens the store refuses a store file wider than 600, and callgate's own journal directory when group or world can reach it (data.md, "Storage"; #299). |
| `redact` | array of strings | `[]` | argument paths | Arguments kept out of the journal: the journal keeps their MAC, not their value (data.md, "Redaction"). |
| `queue_capacity` | integer | `10000` | 100 to 1,000,000 | Records waiting to be written; when it is full, calls wait for room, and no record is dropped. |
| `write_timeout` | duration | `"30s"` | `1s` to `10m` | A write that takes longer counts as a store error: the run is marked `journal_error`, and no further call in it is sent. |
| `durability` | string | `"process"` | `process`, `fsync` | `fsync` makes every commit survive a power loss, at a cost per write. |
| `record_results` | boolean | `false` | | Record every code-mode run's results, sealed, in the store's `results` table, not only when `[approvals] channels` names a channel; `callgate replay` reads them (JRN-005). Direct and passthrough calls record none, so in `passthrough` mode nothing is recorded (data.md, "Recorded results"). |

When redaction can apply (a `redact` path, or any secret loaded), the journal needs its MAC key, the secret `callgate.journal-mac`. A writable store (the keychain) gets it on first start. For the `env` and `file` backends you create it: see data.md, "Journal", and [cli.md](cli.md)'s `secrets`. When approvals are in use (the policy can ask and `[approvals] channels` names a channel), or in code mode `channels` names one (suspended runs stay resumable, Q4 on #280), `serve` also needs the approval key, `callgate.approval-key`, by the same rules: 1 to 8 lines of a base64 key and an optional expiry (data.md, "Keys and cryptography"). It then needs the resume key, `callgate.resume-key`, too, in the same form: it signs the `requestState` that resumes a suspended run (APP-006).

When results are recorded (`[expose] mode` is `code` or `hybrid`, and `record_results` is set or `[approvals] channels` names a channel), or suspended runs are kept (`code` or `hybrid` with a channel), `serve` needs the result key, the secret `callgate.result-key` (32 random bytes, base64), the same way. It is one key, not a ring: replacing or deleting it makes every recorded result unreadable, which is how they are erased (data.md, "Recorded results"). One key is derived from it and nothing else: the key of a stored run's script MAC, HMAC-SHA256 of the constant label `callgate.script-key.v1` (#341; data.md, "Suspended runs"), which is never stored, logged or journaled and is not a secret of its own. Replacing the result key also makes every stored run unreadable: a run waiting for approval is then neither joined by its script sent again (its MAC no longer matches, so the script starts a new run) nor resumed by its id (`resume_run` ends it with `journal_error`, nothing sent), as stored runs already were before #341.


## `[telemetry]`

| Key | Type | Default | Values | Notes |
|---|---|---|---|---|
| `otlp_endpoint` | string | none | `https://<host>[:<port>][/<path>]`, or `http://` to a loopback address; may be empty | An OpenTelemetry collector: spans go to `<endpoint>/v1/traces` as OTLP/HTTP protobuf (JRN-006; data.md, "Telemetry"). Empty is off. `http://` is only for a loopback address such as `127.0.0.1` or `[::1]`, since spans carry tool names and run ids; `localhost` is a name and is refused, and so is an address written another way (`http://2130706433`, `http://127.1`). The endpoint has no user info, query or fragment, and `check` parses it as the exporter does, so what passes is what loads. Spans go to the endpoint directly: no proxy from the environment (`HTTP_PROXY`, `ALL_PROXY` and the like) is used, so the headers never pass through one. A build without the `telemetry` feature refuses a set endpoint. |
| `headers` | table of strings | `{}` | names are HTTP tokens, case-insensitive, once; each value literal, with no control character, or `secret:<name>` | Sent with every export, such as a collector's API key. `Content-Type`, `Host`, `Content-Length` and `Connection` are refused: the exporter sets them. A secret is resolved when `serve` starts, redacted from logs and never exported. |


## `[secrets]`

Where `secret:<name>` references are resolved (CRD-001; data.md, "Secrets").

| Key | Type | Default | Values | Notes |
|---|---|---|---|---|
| `backend` | string | `"keychain"` | `keychain`, `env`, `file` | `keychain` is the OS keychain (Secret Service on Linux). `env` reads `CALLGATE_SECRET_<NAME>` (the name in upper case, `-` and `.` as `_`). `file` reads a TOML file of `"<name>" = "<value>"` lines that only you can read (mode 600). `env` and `file` are read-only to callgate. On macOS, `env` values together may take at most 16 KiB (`serve` hands them to itself over a pipe; [cli.md](cli.md)); keep larger secrets in `keychain` or `file`. |
| `file` | string | `callgate/secrets.toml` in the user config directory | non-empty | The `file` backend's file; a leading `~/` is the home directory. The user config directory is `$XDG_CONFIG_HOME` or `~/.config` on Linux, `~/Library/Application Support` on macOS, and `%APPDATA%` on Windows. |
