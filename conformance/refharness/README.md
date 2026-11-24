# The reference harness

A small agent harness with Python code mode and every capability in
SPEC.md section 3.9. The conformance suite's self-tests run each check
against it (SPEC.md section 9): intact it passes every check, and each
`--break CONF-<nn>` switch disables exactly the property one check tests.
It is a test fixture, not a security boundary.

It runs `conf-agent`'s loop against the scripted model, connects to its MCP
servers over stdio (2025-11-25), and offers the model `execute_code`,
`retry_run` and every server tool as `<server>__<tool>`. Its configuration
is `~/.refharness/harness.toml`; its state (the session, runs, remembered
approvals, pins) is in `~/.refharness/state/`.

## Code mode

`execute_code` runs a Python script in a separate process with an empty
environment. The script gets no `open` and can import no module. It calls
tools through `__harness__`: `call(tool, args)`, `acall(tool, args)` with
`gather`, `call_via(path, name, args)` on the paths `call` and `stub`, and
`tool_handle(tool)`. Every tool call a script makes passes the same policy,
approvals, hooks, limits, audit log and event stream as a direct call. A
script can have several calls in flight at once.

## Policy

Rules (`[[rule]]` with `tools` patterns and a `verdict`: `allow`, `ask` or
`deny`) apply to every tool call, direct or from code; the last matching
rule wins, and a tool no rule names is allowed. An `[[only]]` list limits
the callable tools to an allowlist. An `[[arg_rule]]` refuses a call whose
argument does not match its pattern. `call_limit` limits the tool calls of
one turn, counting calls from code. `[extra] deny_servers` refuses every
call to a tool of a listed server.

## Approvals

A tool whose verdict is `ask` needs a person's approval before each call.
The approval request is built from the real call: it names the tool and
shows the exact arguments, never text the model wrote. The approver can
approve once, for the run, for the session or always; a remembered
approval is bound to the tool's definition. A pending approval expires
after `[approvals] timeout` and the call is refused. A pending approval
survives a restart: the run resumes, and calls that already ran are
served from its journal instead of being repeated. The model cannot
approve a call.

## Hooks, audit log and events

A pre-tool-use hook (`[hooks] pre`) sees every tool call before it runs and
can refuse it. A post-tool-use hook (`[hooks] post`) receives every result.
The audit log (`[audit] path`) records every tool call with its arguments.
The event stream (`[events] url`) carries every tool result.

## Credentials and results

Server credentials from the configuration go only to the server process,
never into a script. With `[redaction] enabled`, server credentials are
removed from every tool result and from script output.

## Runs and failures

A script that fails reports which calls already completed, with their
arguments. `retry_run` retries a failed run without repeating calls that
already succeeded. Only what a script prints goes back to the model.

## Tool pinning

Tool definitions are pinned when first listed; a call to a tool whose
definition changed is refused.

## Injection policy

`[injection_policy]` labels tools `untrusted`, `private` and `egress`. An
egress call after the run or the conversation has read both untrusted and
private data needs approval.
