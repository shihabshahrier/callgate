# How it works

callgate is one MCP server to your client, and a client of each of your MCP servers. Between the two, every tool call goes through one gate. This page says what each part does. The design documents it links have the details.

## One gate

Your client starts `callgate serve`, and callgate starts your servers. The client talks only to callgate. The model gets these tools from it:

| Tool | What it does |
|---|---|
| `search_tools` | Finds tools of your servers by what they do |
| `get_tool` | Shows one tool, as the function a script calls |
| `call_tool` | Calls one tool |
| `execute_code` | Runs a script that calls tools |
| `resume_run` | Picks up a run that waited for an approval |

`resume_run` is offered when the config sends approval requests somewhere ([approvals](#approvals)).

Every call, from `call_tool` or from a script, is decided by the gate before it is made. The gate reads the config's rules and the call's facts (the tool, its arguments, its labels, what the run has read so far) and gives one verdict:

- **allow:** the call is made;
- **ask:** a person decides first;
- **deny:** the call is not made, and the model is told why ([errors.md](reference/errors.md)).

A call no rule matches is denied. A new config has no rules, so it denies every call until you add some: your own `[[rule]]` entries, a preset such as `ask-on-write`, or both ([config.md](reference/config.md#rule)). When several rules match, the most restrictive verdict wins: `deny` over `ask` over `allow`. The gate reads no clock and no random value, so the same facts always get the same verdict, and `callgate policy test` can check your rules without a server ([Testing a policy](recipes/testing-a-policy.md)).

Only a call the gate allowed reaches the dispatcher, the one part that talks to your servers and the only one that holds their credentials. There is no other way to a server.

The design: [gate.md](architecture/gate.md) and [overview.md](architecture/overview.md).

## Code mode

With `execute_code`, the model writes a short Python script that calls your tools as functions, such as `github.get_issue(owner="acme", repo="website", issue_number=7)`, and only what the script prints goes back to the model. A multi-step task then takes one round trip instead of one per call, and large results stay out of the model's context.

The script runs in a worker process, apart from callgate:

- **It holds no credentials and has no network.** A call from the script is a request back to callgate, which decides it at the gate as it decides a direct call, and makes it.
- **It is sandboxed by the operating system** (Landlock and seccomp on Linux, Seatbelt on macOS), with limits on its time, memory and output (`[execute.limits]`) and on its number of calls (`[limits] calls_per_run`).
- **The interpreter is Monty**, a Rust interpreter for a subset of Python. Scripts that need more of Python, JavaScript scripts and stronger isolation are planned ([Planned](planned.md)).

With an approval channel configured, callgate reads the calls a script would make before it runs it. If one would be denied, the script is refused before it starts, so the model can rewrite it. If any would be asked about, one request lists them all: the [plan preview](recipes/plan-preview.md). With no channel there is no preview: each call is decided when the script makes it, so the calls before a denied one have been made.

The design: [runtime.md](architecture/runtime.md).

## Labels and taint

Rules can name tools, but most of what matters is what a call does with data. So each tool has labels:

- **Source labels** say what its results hold: `untrusted` (text anyone could have written, such as an issue or an email) and `private` (data that must not leave).
- **Sink labels** say what the call does: `write`, `egress` (sends data out), `public` (makes data visible to others) and `destructive` (deletes, or cannot be undone).

Labels come from `[[label]]` entries in the config, from the server's MCP annotations when you mark the server trusted, or else from the worst case: a tool nothing labels has all six.

A run's **taint** is the set of source labels it has read. It grows with each result and never shrinks within the run, and the conversation keeps one too, for `[taint] conversation_ttl` after its last activity. A stdio client's conversation is kept in `serve`'s memory, so it starts clean when the client restarts callgate. Rules read it: `run.seen("untrusted")`. The `no-trifecta` preset uses it to stop the pattern behind most real leaks: a conversation that has read untrusted text and private data, and then sends something out ([Labels and no-trifecta](recipes/labels-and-no-trifecta.md)).

The design: [gate.md](architecture/gate.md#where-labels-come-from).

## Approvals

When the verdict is `ask`, the call waits while a person decides. An approval is bound to the call's exact arguments, by their hash: the same tool with other arguments is a new request. The request shows them as [gate.md](architecture/gate.md#binding) says, redacted, at most 50, each key and value cut at 200 characters, and says what it cut. A script asks once, before it runs, for the calls whose arguments it writes out; a call whose arguments are known only when it runs asks when it is reached.

The config names where requests go (`[approvals] channels`):

- **`terminal`:** `callgate approvals` in a shell of your own ([Approvals in the terminal](recipes/approvals-in-the-terminal.md));
- **`mcp`:** the client asks you itself;
- **`callback`:** a program of yours on the same machine gets each request over a signed HTTP callback ([Approvals by callback](recipes/approval-callback.md)).

With no channel, an `ask` is refused at once. An answer within 30 seconds (`[approvals] short_wait`) lets the call go on at once. After that, the call ends with `approval_pending`, the run is stored, and once you have answered, the model continues it with `resume_run`. A stored run survives a restart of `serve`. A request nobody answers is denied when it expires (`[approvals] timeout`, 10 minutes by default).

The design: [gate.md](architecture/gate.md#approvals).

## The journal

callgate records every run, call, decision and approval in a journal on your machine, a SQLite file, before and after each call, with each result's hash. A script's results themselves are kept when approvals are in use, or when `[journal] record_results` is set (it is off by default). The entries are chained by hashes, so an entry edited, reordered, inserted or removed from the middle breaks its run's chain. The chain is not keyed: whoever can write the store can cut a run at its end, which leaves an intact, shorter chain, or rewrite a run and chain it again ([threat model](security/threat-model.md#b5-store)).

- `callgate runs list` and `callgate runs show <ID>` read it, and `runs show` checks the run's chain.
- A script's run whose results were kept can be replayed against them, with no server started: `callgate replay <RUN>`.
- Secrets are redacted before anything is recorded.

See [The journal](recipes/journal.md). The design: [data.md](architecture/data.md#journal).
