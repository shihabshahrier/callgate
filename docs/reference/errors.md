# Error catalog

Every error that reaches a model is a tool result with `isError: true` (DX-002). Its only text block is the rendering below, and its `structuredContent` is:

```json
{"code": "denied", "message": "What failed.", "reason": "Why.", "next": "What to try instead.", "details": {}}
```

- `code` is stable snake_case, one of the sections below.
- `message`, `reason` and `next` are sentences. The text rendering is `<code>: <message> <reason> <next>`.
- `details` is optional JSON.
- **Bounds.** The text is at most 1,024 bytes, and so is each sentence. Serialized `details` are at most 4,096 bytes. Anything longer is cut and ends with `…`; cut `details` become their serialized text.
- **What an error never contains:** secret values, host file system paths, stack traces or internal type names.
- **Policy internals.** A denial names only the rule that decided and its `reason`.

The type is `callgate_proto::errors::{ModelError, ErrorCode}`. DX-002 adds golden files for every code.

## Gate

### denied

The policy does not allow the call: a deny rule, or no rule that allows it (default deny). `details.rule` names the deciding rule, when a rule decided.

```text
denied: `repo__create_pull_request` is not allowed by rule `no-pull-requests`. Pull requests need a person. Do not retry this call; ask the user.
```

```text
denied: `crm__update_customer` is not allowed. No rule in the policy allows this tool, and callgate denies what no rule allows. Do not retry this call; ask the user.
```

### approval_unavailable

The policy asks for a person's approval, and approvals do not exist yet (Phase 2), so the ask is enforced as a deny.

```text
approval_unavailable: `shop__orders_refund` needs a person's approval (rule `refunds-need-approval`). Refunds over 100 need a person. Do not retry this call; ask the user to make it, or to change the policy.
```

### decision_log_unavailable

The gate could not record its decision, so it refused the call (invariant I1).

```text
decision_log_unavailable: callgate could not record its decision about `repo__list_issues`, so it did not make the call. No call is made without its decision in the journal. Try again later; if it keeps failing, tell the user the journal is unavailable.
```

### journal_error

The journal could not store a record of the run, so the call was not made: no audit, no action.

```text
journal_error: callgate could not record the call to `repo__list_issues`, so it did not make it. No call is made without its record in the journal. Try again later; if it keeps failing, tell the user the journal is unavailable.
```

## Tools

### invalid_arguments

A meta-tool's arguments do not match its input schema: an unknown key, a wrong type, a missing required argument or a value out of range.

```text
invalid_arguments: `search_tools` got arguments it cannot use. `detail` must be `name`, `signature` or `full`. Call it again with arguments that match its input schema.
```

### unknown_tool

No connected server offers a tool by that name.

```text
unknown_tool: There is no tool `repo__delete_everything`. Server `repo` does not list a tool `delete_everything`. Use a tool from tools/list.
```

### tool_error

The tool ran and reported an error (`isError: true`). The reason is the tool's own message, at most 2,000 characters before the 1,024-byte bound.

```text
tool_error: `repo.list_issues` reported an error. Repository acme/site not found. Check the arguments against the tool's stub (`get_tool`), or try another tool.
```

### executor_unavailable

callgate cannot run scripts here: this build has no script executor, or the machine has no sandbox for it.

```text
executor_unavailable: callgate cannot run scripts here. This build has no script executor (EXE-002), so there is no sandbox to run the code in. Make each call with `call_tool` instead.
```

## Downstream servers

### server_unavailable

The tool's server could not be started or reached, or its connection closed during the call.

```text
server_unavailable: The call to `repo__list_issues` failed: server `repo` is unavailable. callgate could not start or reach the server, or the connection closed. The call may or may not have taken effect; check before you repeat it.
```

### timeout

The tool's server did not answer within its `timeout`.

```text
timeout: The call to `repo__list_issues` failed: server `repo` did not answer in time. Each request to a server has a time limit (`timeout` in its config). The call may or may not have taken effect; check before you repeat it.
```

### protocol_error

The tool's server answered with a JSON-RPC error, or broke the protocol. The reason is the server's own message, at most 500 characters.

```text
protocol_error: The call to `repo__list_issues` failed with a protocol error. The server answered with error -32602: missing field `owner`. Check the arguments against the tool's input schema, then try again.
```

### unsupported_response

The tool's server answered in a way callgate does not pass on yet: it asked for input during the call, or answered with a task.

```text
unsupported_response: The call to `repo__list_issues` got an answer callgate cannot pass on. The server asked for input during the call. Use another tool, or ask the user to make this call without callgate.
```

### credentials_unavailable

The secret that the server's settings refer to could not be read. The log names the secret and the backend; the model is not told.

```text
credentials_unavailable: The call to `repo__list_issues` failed: server `repo` has no usable credentials. callgate could not read the secret this server's settings refer to. Ask the user to set up the server's secret (`callgate secrets set`).
```

## callgate

### internal_error

callgate failed in a way the call did not cause. The log has the details.

```text
internal_error: The call to `repo__list_issues` failed inside callgate. This is not caused by the call. Tell the user; callgate's log has the details.
```
