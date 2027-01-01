# Error catalog

Every error that reaches a model is a tool result with `isError: true` (DX-002). Its first text block is the rendering below (only `script_error` and `limit_exceeded` add a second, with what the script printed, and a third, the partial-failure report; a script refused for its size, which never ran, adds neither), and its `structuredContent` is:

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

A script whose plan has a certain deny (APP-001; gate.md, "Plan preview") is not run, and no call is made: the message names the site's tool and line ("The script was not run: its call to `shop.refund` on line 3 is not allowed by rule `big-refunds`."), and `details` holds `run_id`, the site's `line`, `column` and `tool`, and `rule` when a rule decided.

```text
denied: `repo__create_pull_request` is not allowed by rule `no-pull-requests`. Pull requests need a person. Do not retry this call; ask the user.
```

```text
denied: `crm__update_customer` is not allowed. No rule in the policy allows this tool, and callgate denies what no rule allows. Do not retry this call; ask the user.
```

### protected_path

The call's arguments name a path callgate keeps for itself: its config or a file the config includes, `callgate.lock`, the journal's store and its side files, the `file` secrets backend's file, callgate's state files (`keychain-names`, `init-undo.json`), or a path in one of callgate's own directories (the journal's, the secrets file's and the state directory, when none is shared with the project) (#297; invariant I4). The gate refuses it before its policy runs, so no rule, preset, grant or approval can allow it. Any string in the arguments counts, at any depth, and it is refused when any reading of it names one (the skeleton rule, gate.md, "Protected paths"). The readings are the string with percent and JSON escapes decoded, with and without tabs and newlines. A reading names a protected file when its letters and digits, lower-cased, contain the file name's letters and digits (`callgatetoml` for `callgate.toml`), whatever surrounds them. Any `/proc/`, `/dev/fd`, `/dev/std`, `/dev/tcp` or `/dev/udp` in a reading, also with `\` read as `/` as a URL reader reads it, is refused too, as is, best effort, a path into a protected directory. False positives are accepted: a note that mentions `callgate.toml`, or a `lint/rules.toml` when the policy includes a `rules.toml`, is refused as well. Give policy files distinctive names; `callgate check` lists the protected paths and warns about a protected name with fewer than 10 letters and digits. The error names no path. A script sees a `PermissionError`.

```text
protected_path: `fs.write_file` names a path callgate protects. Its arguments name a path callgate keeps for itself: its config, policy, lock, journal, keys or state. No call may name one, whatever the policy says. Do not retry this call with that path; ask the user if the task needs callgate's own files.
```

A script with a call site whose known arguments name one is not run (APP-001; the plan preview asks this first, as the gate does): the message names the site's tool and line, and `details` holds `run_id` and the site's `line`, `column` and `tool`.

### arguments_too_costly

Checking the call's arguments costs more than one call may (#846). The gate reads every string of them for the paths callgate protects, and counts the work of that in units, not in time. Past 12,500,000,000 units it refuses the call before its policy runs and before anything is sent, so no rule, preset, grant or approval can allow it. The refusal is not about a path: the check stopped before it had an answer. Ordinary text up to a call's size limit stays well under the count. Send the text in smaller parts, each in a call of its own. The error holds nothing of the arguments. A script sees a `PermissionError`.

```text
arguments_too_costly: `fs.write_file` was not made: checking its arguments costs too much. callgate reads every argument for the paths it protects, and reading these costs more than one call may. Send the text in smaller parts, each in a call of its own; do not retry this call as it is.
```

A script with a call site whose known arguments cost that much is not run, as for `protected_path`: the message names the site's tool and line, and `details` holds the same fields.

### approval_unavailable

The policy asks for a person's approval, and no approval channel can take the request (`[approvals] channels` names none, the default), or the request could not be made, so the call is refused at once (APP-005).

A script whose plan wait was stored (APP-001, #397) gets it too when the plan it continues under can no longer be read: an item's seal is broken (journaled as `approval_invalid`), the plan's request is still pending or names another run, or the script's MAC does not name this script, run and request. The store was changed. The run ends there with nothing run, its answer kept on its row, and the next `resume_run` gets it.

```text
approval_unavailable: `shop__orders_refund` needs a person's approval (rule `refunds-need-approval`). Refunds over 100 need a person. Do not retry this call; ask the user to make it, or to change the policy.
```

A script gets it too when no request can show its plan (#407). A request's body is at most 1 MiB and never shows a call in part, so when the first call of the plan does not fit alone, because very many rules or labels apply to it, nobody is asked and the script does not run. `details` holds `run_id`, `line`, `limit` (`request_bytes`) and `limit_bytes`.

```text
approval_unavailable: The script was not run: its plan needs a person's approval, and the request would pass 1048576 bytes (1 MiB) with its first call alone, on line 3. A request names every rule and label that applies to a call, and this call has too many to show, so nobody was asked. Do not run it again on your own; ask the user to make fewer rules or labels apply to that call.
```

### approval_expired

The policy asked for a person's approval, and the request expired before anyone answered it (`[approvals] timeout`, 10 minutes by default). Pending approvals fail closed, so the call is refused (APP-003). A script sees it as a `PermissionError`.

```text
approval_expired: `shop__orders_refund` was not approved in time (rule `refunds-need-approval`). Nobody answered the approval request before it expired, so the call was not made. Do not retry this call on your own; ask the user to approve it or to make it.
```

A stored run (APP-006) whose every request expired with nobody answering, and that has no call out with an unknown outcome (that one ends [`unknown_outcome`](#unknown_outcome), #478), ends there, unreplayed, with this code, the first time `serve` sees it (as it starts, within 10 seconds while it runs, or at a `resume_run`). When it waited on several calls of one batch (EXE-006), each with its own request, the text names the first expiry:

```text
approval_expired: Run run_01JDA8Z0J5V3Q2F6K9M4N7P1R8 waited for approval apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P, which expired before anyone answered it, so the run ended. Pending approvals fail closed: none of the calls the run waited on was made; calls gathered with them may have run, and nothing after them did. Do not retry on your own; ask the user to approve the calls or to make them, then run the script again.
```

An approval is used only when the run resumes, before the request expires. A stored run whose request was approved, but not resumed before the approval expired, ends the same way, unreplayed, and its text says so, so whoever approved it can see their answer was not lost (F3 of the re-check of #285). With several requests, an approval that expired unused is named before one nobody answered:

```text
approval_expired: Run run_01JDA8Z0J5V3Q2F6K9M4N7P1R8 waited for approval apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P, which was approved, but the run was not resumed before the approval expired, so the run ended. An approval is used only when the run resumes, and this one expired first: the call that asked was not made, and nothing after it ran. Do not retry on your own; ask the user to approve the call again or to make it, then run the script again, and call `resume_run` as soon as it is approved.
```

A one-call run (#390) whose request expired, or was approved and not resumed in time, ends the same way. Its text names the call, and the same call made again, which resumes a one-call run on every surface (D of the review of #396):

```text
approval_expired: The call of run run_01JDA8Z0J5V3Q2F6K9M4N7P1R8 waited for approval apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P, which expired before anyone answered it, so it was not made. Pending approvals fail closed. Do not retry on your own; ask the user to approve the call or to make it. The same call made again asks for approval again.
```

```text
approval_expired: The call of run run_01JDA8Z0J5V3Q2F6K9M4N7P1R8 waited for approval apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P, which was approved, but the call was not resumed before the approval expired, so it was not made. An approval is used only when the call is resumed, and this one expired first. Do not retry on your own; ask the user. The same call made again asks for approval again, and once that is approved, the same call made again sends it.
```

### approval_denied

The policy asked for a person's approval, and the person refused the call, through the terminal, the client or the local callback (APP-005). The call was not made. A script sees it as a `PermissionError`.

```text
approval_denied: `shop__orders_refund` was refused by the person asked to approve it (rule `refunds-need-approval`). The approver denied the call, so it was not made. Do not retry this call; ask the user.
```

A stored run (APP-006) whose every request was refused, with a denial among them, and that has no call out with an unknown outcome (that one ends [`unknown_outcome`](#unknown_outcome), #478), ends there, unreplayed, with this code. When it waited on several calls of one batch (EXE-006), the text names the first denial:

```text
approval_denied: Run run_01JDA8Z0J5V3Q2F6K9M4N7P1R8 waited for approval apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P, which the person asked denied, so the run ended. The approver refused every call the run waited on, so none of them was made; calls gathered with them may have run, and nothing after them did. Do not retry these calls; ask the user.
```

A one-call run (#390) whose request was denied:

```text
approval_denied: The call of run run_01JDA8Z0J5V3Q2F6K9M4N7P1R8 waited for approval apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P, which the person asked denied, so it was not made. The approver refused the call. Do not retry this call; ask the user.
```

### approval_pending

The policy asked for a person's approval, and nobody answered it within the short wait (`[approvals] short_wait`, 30 seconds by default). The run is stored and gives its worker back (APP-006). Once the request is answered, `resume_run(run_id)` continues the run, and calls it already made are not made again. Before the answer, `resume_run` returns this error again, with the same `approval_id`, and nothing is sent. For one request, `details` is `{"approval_id", "run_id", "expires_at"}`, with `expires_at` in RFC 3339, so a client never parses the text. A script whose plan is not answered within the short wait gets it too (APP-001, #397): the request is the plan's, no worker has run the script, and `resume_run`, a `requestState` retry or the same script sent again in the same conversation starts it under the plan once the plan is approved. A direct or passthrough call gets it too (APP-002, #390): the call is stored as a one-call run, with the same three `details`; `next` names `resume_run` with the run id where `resume_run` is offered, and the same call again in passthrough, which offers no `resume_run`. Either way the call is sent once, when it is approved, and the same call in the same conversation answers as `resume_run` of its run does (the last example below).

```text
approval_pending: Run run_01JDA8Z0J5V3Q2F6K9M4N7P1R8 is waiting for a person to approve a call (approval apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P), and nothing more was sent. The policy asks a person before this call and nobody has answered yet, so the run is stored without its worker until the request is answered or expires. Ask the user to answer it (`callgate approvals approve apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P` or `callgate approvals deny apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P`), then call `resume_run` with run_id "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8"; calls the run already made are not made again.
```

A run stopped at a batch with several asking calls (EXE-006) waits on one request per call, and resumes only once every one is answered. Its `details` add, to the first request's `approval_id` and `expires_at`, `approvals`, the first 16 requests still open, each `{"approval_id", "seq", "expires_at"}`, and `approvals_total`, how many are open; `callgate approvals list` lists them all. The details stay within 4 KiB and the text names no id, so neither is cut, however many calls the batch asked about. An approval is used only when the run resumes, so the text says to answer each request before the first of them expires:

```json
{"approval_id": "apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P", "run_id": "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8", "expires_at": "2026-11-24T12:40:00.000Z",
 "approvals": [{"approval_id": "apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P", "seq": 1, "expires_at": "2026-11-24T12:40:00.000Z"},
               {"approval_id": "apr_3C5E7G9J2L4N6Q8S1U3W5Y7A9B", "seq": 2, "expires_at": "2026-11-24T12:40:00.050Z"}],
 "approvals_total": 2}
```

```text
approval_pending: Run run_01JDA8Z0J5V3Q2F6K9M4N7P1R8 is waiting for a person to approve 2 calls, and nothing more was sent. The policy asks a person before each of these calls, and the run is stored without its worker until every request is answered. It resumes only once all are, so answer each before the first of them expires, at 2026-11-24T12:40:00.000Z: an approval not used by then expires with it. Ask the user to answer each request (`callgate approvals approve <id>` or `callgate approvals deny <id>`; `details.approvals` lists them), then call `resume_run` with run_id "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8"; calls the run already made are not made again.
```

A script whose plan waits past the short wait (APP-001, #397) gets this text, with a single request's `details`: no worker has run the script, so nothing of it was made, and `resume_run` runs it under the plan once the plan is approved.

```text
approval_pending: Run run_01JDA8Z0J5V3Q2F6K9M4N7P1R8 is waiting for a person to approve its script's plan (approval apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P), and the script has not run yet. The policy asks a person before some of the script's calls, so the plan of all its calls was sent for approval before any of them is made; nobody has answered yet, so the run is stored until the request is answered or expires. Ask the user to answer it (`callgate approvals approve apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P` or `callgate approvals deny apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P`), then call `resume_run` with run_id "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8"; once approved, the script runs under the plan.
```

A passthrough call, which `resume_run` is not offered for:

```text
approval_pending: The call to `svc__refund` is waiting for a person to approve it (approval apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P, run run_01JDA8Z0J5V3Q2F6K9M4N7P1R8), and it was not sent. The policy asks a person before this call and nobody has answered yet, so the call is stored until the request is answered or expires. Ask the user to answer it (`callgate approvals approve apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P` or `callgate approvals deny apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P`), then call `svc__refund` again with the same arguments in this conversation; it is sent once, when it is approved.
```

### budget_exceeded

A budget or rate limit (`[[budget]]`, GAT-007) refused the call: the first refusing budget, by id, has counted all the calls it allows. For a rate, the message says when its window resets, and a call after that time can run; for a run's budget, no later call in the run can. The call was not made, and a retry before the reset is refused too. No approval or grant lifts a budget.

```text
budget_exceeded: `svc__echo` is over a budget. Budget `per-user` allows 100/h and is spent; its window resets at 2026-11-10T13:00:00.000Z. Do not retry this call before the window resets; tell the user if the task cannot wait.
```

```text
budget_exceeded: `svc__write` is over a budget. Budget `run-writes` allows 10 calls in a run, and this run has made them. Do not retry this call in this run; finish the task with the calls already made, or tell the user.
```

### taint_unavailable

The store could not return the conversation's taint, so the call was refused before it was sent, whatever the policy says: a call is decided with everything its conversation read, and callgate fails closed without it (GAT-005). The decision is recorded with this code. A script sees it as a `PermissionError`.

```text
taint_unavailable: callgate could not read what this conversation has seen, so it did not make `svc.probe`. Each call is decided with everything the conversation read before it, and the store could not return that. Try again later; if it keeps failing, tell the user the store is unavailable.
```

The same code ends a run whose taint the store could not add to its conversation: its calls were made, but its answer is withheld, so nothing reaches the model that its conversation does not record.

```text
taint_unavailable: callgate could not record what this conversation read, so it withheld the answer. Everything that reaches the model is added to its conversation first, and the store could not take it. The calls were made. Do not repeat the calls; tell the user the store is unavailable.
```

The same code answers a resume of a stored run that another resume took over in the same process, once its time ran out (C of the architect's review of #396). What the process keeps for the run (its conversations, its taint) belongs to the resume that runs it now, so the older one decides, sends and delivers nothing more: its next call is refused before it is decided, its answer is withheld, and it journals no end. A call the older one had already sent when it was taken over still has its result journaled when the send returns. The run's result comes from the resume that runs it.

```text
taint_unavailable: callgate withheld this answer: another resume of run `run_01JDA8Z0J5V3Q2F6K9M4N7P1R8` runs it now. A run is run by one resume at a time. This one was taken over after its time ran out, so nothing more of it is decided, sent or delivered here. For the run's result once it ends, call `resume_run` with `run_01JDA8Z0J5V3Q2F6K9M4N7P1R8`, or for a single tool call, make the same call again.
```

### too_many_denials

callgate refused too many calls, in a script's run or in a conversation (APP-008; gate.md, "Escalation and fatigue"). A denial is every refusal of a call by the gate: a deny by rule or by no matching rule, `budget_exceeded`, `approval_denied`, `approval_expired` and `approval_unavailable`. A call refused before the gate (`unknown_tool`, `invalid_arguments`, `tool_quarantined`, `protected_path`, `arguments_too_costly`) does not count, and neither does a failure of a server, a gate input the host could not read (`taint_unavailable`), an ask still waiting, or `too_many_denials` itself (ruling 1 on #291). The message names each refused tool once, at most 10, and never their arguments.

**In a run.** The script's run reached `[limits] denials_per_run`: the call that reached it ends the run. The worker is stopped, so the script cannot catch it, and no further call is made. In a batch (`asyncio.gather`, EXE-006), the certain denials count in `seq` order when the batch is decided, and an asking call counts when it is refused; no call waits for an ask. The calls before the one that ended the run keep their outcomes, and the calls after it are not sent, whatever was decided for them (the batch ruling of the design review of #291). A resumed run counts the denials it was served (APP-006, A8). `details` has `denials_per_run`, `run_id`, `truncated` and the partial-failure report's `calls`, `calls_total` and `calls_shown`, as `script_error`'s; the answer's second text block has what the script printed, and the third the report (JRN-003). The run ends `denied`: its `run_finished` has this code and no `limit`. With no `denials_per_run`, runs have no denial limit.

```text
too_many_denials: The run was stopped: callgate refused 3 of its calls (`denials_per_run` in [limits]). Refused: `shop.orders_refund`, `shop.customers_delete`. A run ends at that many denials, and catching the error does not save it. Do not retry these calls or work around them; stop and ask the user how to go on.
```

**In a conversation.** The conversation counted `[limits] denials_per_conversation` denials (5 by default), from its direct calls and its scripts' calls alike. The denial that reached it kept its own code; after it, every direct call and every new `execute_code` run in the conversation is refused with this code, whatever the policy would say. A direct call's decision has this code; a script is refused before any worker is used, and its run ends `denied` with this code. Scripts already running go on. The count lives as long as the conversation's taint, in the same store row, so it survives a restart and expires after `conversation_ttl` with no activity; a person approving any request in the conversation sets it back to 0. The conversation is the one the request named, or the one minted for a stateless request that named none: a stateless client that never sends back the id callgate returns in `_meta["io.callgate/conversation"]` has no conversation denial limit, and never gets this code for it. A script's `details` has its `run_id`. The way on is a new conversation: the user starts a new session, or the client sends a new conversation id, once the user has seen why the calls were refused.

```text
too_many_denials: callgate did not make `shop.orders_list`: too many calls in this conversation were refused. It refused 5 calls in this conversation (`shop.orders_refund`, `shop.customers_delete`); at 5 (`denials_per_conversation` in [limits]), it refuses every later direct call and new script in it. Do not retry these calls or work around them; stop and ask the user how to go on.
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

A resumed run's recorded result that does not open (changed, moved from another call, or sealed under another `callgate.result-key`) also stops the run with `journal_error`, naming the call; nothing is served or sent (data.md, "Recorded results"). `details` is `{"run_id", "seq"}`.

A stored run whose chain does not verify is not resumed: the run ends with `journal_error`, and nothing is served or sent. One whose journal cannot be read now gets `journal_error` too, and does not end: a later try may resume it. A stored plan wait (APP-001, #397) is checked the same way on every continuation, before its plan is claimed or its script runs.

```text
journal_error: callgate could not read the recorded result of call #3, so the run stopped. A recorded result that does not open is never served, and its call is not sent again. Tell the user the recorded results of this run cannot be read.
```

A call made again in its conversation (a direct or passthrough call, #390), when the stored runs it would join cannot be read, is not made, as a script sent again does not run (N6 of the architect's review of #396):

```text
journal_error: callgate could not read the stored runs of this conversation, so this call was not made: a run of it may be waiting already, and making it again could repeat what it did. The same call joins its waiting run once the store can be read. Try again later; if it keeps failing, tell the user the journal is unavailable.
```

A stored run one of whose approval requests has no row in the approvals store (an outside edit, or a store partly restored) is not resumed (#462). `resume_run`, a `requestState` retry (on any `serve`, the one whose call asked included), the same script or call sent again and `serve`'s sweep all end it with `journal_error`, whatever its other requests say: nothing is replayed, and none of its remaining calls is sent. Its other requests still pending are closed. `details` is `{"run_id", "cause": "request_missing"}`. The sweep answers nobody, so this answer is kept for the first caller, as an expiry is, and later ones get it from the journal; an `unknown_outcome` it ended the run with instead is kept for every caller. A run that some process may still run, or that another claim holds, is not ended: each of them answers `run_resuming` until it may be. A run whose chain holds an end already is never replayed: it answers with that end and journals nothing. An `approval_denied`, an `approval_expired` or this answer is given again; for an end of any other kind the answer is `unknown_outcome` when the run let a call out, and otherwise `unknown_run`, the stored run removed. The run ends with this answer only when its chain proves that nothing is out: every call a script's run let out has a known result, and a one-call run let out no call. Any other run answers `unknown_outcome` instead, at the lowest call that is not settled so, or `result_not_kept` (below) at a call before it whose payload was not kept. A request a person already decided keeps its `approval` record, and a denial counts. A request closed by an earlier claimer whose end was not stored is neither journaled nor counted by the next one. A chain that is read but does not verify ends the run with the `journal_error` for a broken journal instead, once, unless it already shows an end. A request or chain that cannot be read ends nothing: the answer is `journal_error`, "callgate could not read the stored run, so it did not resume it.", and the run is left for a later try.

```text
journal_error: callgate could not find an approval request of the stored run, so the run stopped. A stored run whose approval request is not in the store is never resumed, and none of its remaining calls is sent. Tell the user an approval request of this run is missing from the store.
```

A plan's answer (APP-001, #397) whose record callgate could not store or read back from the run's chain, or that the store could not count (APP-008), neither goes on with the run nor ends it: the run is left, claimed, to its lease, and the next continuation writes the record if the chain lacks it and counts the answer (data.md, "Suspended runs"). `details` is `{"run_id"}`:

```text
journal_error: callgate could not store the record of the plan's answer, read it back, or count it, so it did not go on with the run or end it. A plan's answer counts, and its run goes on or ends, only once its record is stored and the answer counted. Try again later; if it keeps failing, tell the user the journal is unavailable.
```

A script refused before it ran (a certain deny or a protected path, APP-001) whose `site_refused` records callgate could not store ends with `journal_error`, not `denied` (#510). The script did not run, and the refusal does not count toward `[limits] denials_per_conversation`. `details` is `{"run_id"}`:

```text
journal_error: callgate could not store the record of the calls that refused the script, so the run stopped before the script ran. A script is refused by the policy only with what refused it in the journal, and none of its calls was sent. Try again later; if it keeps failing, tell the user the journal is unavailable.
```

A script's stored run that reaches a call whose result is in the journal, and whose payload was not kept, stops there (#493). The call ended, so it gets no second result in the journal, and it is not sent again. The answer does not say why the payload is missing: callgate stopped between the two writes, the payload could not be stored, or the result passed `run_results_mb`. The run ends the same way when its approval request has no row, in place of `request_missing`, unless a call before that one has no known outcome (`unknown_outcome`). `details` is `{"run_id", "seq", "tool", "cause": "result_not_kept"}`, and every later caller gets the same answer once it is kept. Such a run answers [`unknown_outcome`](#unknown_outcome) instead when it is found past its request's expiry, or when its end was stored and its answer was not kept (callgate stopped between the two):

```text
journal_error: `shop.refunds_issue` (call #4) ended, but what it returned was not kept, so the run stopped. callgate never sends a call twice, and it cannot go on without what this one returned. Ask the user to check what `shop.refunds_issue` did before you run the script again: that would make the call again.
```

### unknown_outcome

A run's call was sent, and the caller cannot be given what came of it: a resumed run's call was sent before callgate stopped and its result was never recorded (a crash in between), or a run ended after it sent calls and its answer was not kept (#462). It is never answered as "no run", which would invite the caller to send the calls again. In the first case what the call did is unknown, so it is never sent again: the run stops, and `callgate runs show` marks the call `unknown` (JRN-004; data.md, "Idempotency"). It comes before a refusal: a stored run that let such a call out ends with this code, not `approval_denied` or `approval_expired`, when a request it waits on is denied or expires, or when the approval the call was sent under has expired since (#478). A stored one-call run that sent its call, and whose end was not stored, ends so even when the call's result was recorded: the result is in the journal, and `callgate runs show` gives it. `details` is `{"run_id", "seq", "tool"}`.

```text
unknown_outcome: `shop.refunds_issue` (call #4) was sent before callgate stopped, and its result was never recorded, so the run stopped. callgate never sends a call twice: the server may already have done what it asked. Ask the user to check whether `shop.refunds_issue` took effect before you run the script again.
```

A one-call run's call (a direct or passthrough call that waited, #390) that a resume sent before it stopped gets it in the call's own words, naming the tool as the model called it. A one-call run's result is journaled, not kept for a replay, so it may be in the journal (N6 of the architect's review of #396):

```text
unknown_outcome: The call to `svc__refund` (run run_01JDA8Z0J5V3Q2F6K9M4N7P1R8) was sent before callgate stopped, so it is not sent again. callgate never sends a call twice; its result, if one came, is in the journal, but this answer does not carry it. Ask the user to check whether the call took effect (`callgate runs show run_01JDA8Z0J5V3Q2F6K9M4N7P1R8`) before you make it again.
```

A script's run that ended after it sent calls, and whose answer was not kept (its `serve` stopped between the end and the answer), names the first call it sent and how the journal says it ended: the end's code, or `done`. Its calls' results may all be recorded, and `callgate runs show` has them. Nothing is replayed, journaled or sent, and the next caller gets the same answer (the ruling on #466). A script's run whose claimer stopped after a call that waited for a person was sent and answered, and that is found past its request's expiry, ends with this error too (#435): it names that call, as "one of them" when the run had sent another before it, and `unknown_outcome` as how it ended, and every later caller gets the same:

```text
unknown_outcome: The script's run run_01JDA8Z0J5V3Q2F6K9M4N7P1R8 ended (`done`) after it sent calls, the first of them `shop.refunds_issue` (call #4), and its answer was not kept, so it is not given again. callgate never sends a call twice, so the run is not run again. Check what each of its calls did (the user can run `callgate runs show run_01JDA8Z0J5V3Q2F6K9M4N7P1R8`) before you run the script again.
```

## Approval answers

The answer codes (APP-005; the architect's ruling of 2026-11-11 on #217): what happened to an answer to an approval request has one name in every channel. The MCP channel returns these as tool results, the local callback's listener in its `{"code", "message"}` body, and `callgate approvals` as its CLI codes.

### invalid_answer

An answer to an approval request was refused: through the MCP channel, a `requestState` that does not verify, or an answer that is not in the request's form (APP-005; interface.md, "Approval callback"). Nothing was decided, and the request stays pending: another answer can still decide it, through any channel. A plan's `requestState` retried with a call that is not the plan's script, or the state of another run's plan, is refused the same way, before its answer is taken (#397). A state opens only the call it was issued for, on every surface. A script's stored run's `requestState` opens only `execute_code` of that same script, matched as a resubmission joins it, by the script's MAC and the script itself: retried on a direct tool (a passthrough tool, or one of hybrid's `[expose] direct` tools, #390), on another meta-tool such as `call_tool` or `search_tools`, or with another script, it is refused the same way, with the cause `not_the_same_call`, before its answer is taken (the third example; N13 of the architect's review of #396). And a one-call run's `requestState` opens only its own call, the same tool with the same canonical arguments, compared as a join compares them, on every surface (on a direct tool, that tool; in code mode, `call_tool` of it). Any other call, another tool, other arguments or another meta-tool, is refused the same way, with the cause `not_the_same_call`, and its answer is not taken (the second example; N7 of the architect's review of #396). A script whose plan was approved, but which analyzed again no longer gives that plan (the policy, the tools, or the labels of what the conversation has read changed since), also gets `invalid_answer`: the plan changed since it was approved, nothing ran, and the script must be run again for a new plan; a stored run that found it ends there (#397). A `requestState` whose request has expired is not refused for its expiry: the retry gets the call's result, or `approval_decided`. A state retried on a call that is not its own is refused as above, expired or not, since that check comes first (N7, N13). The local callback's listener and `callgate approvals` refuse such answers with the same code.

```text
invalid_answer: The approval answer was refused. The requestState does not verify; the request stays pending. Answer again with the same requestState, or answer through another channel.
```

```text
invalid_answer: The requestState is for a request of another call, so its answer was not taken. A call's request is answered by retrying that same call: the same tool with the same arguments. Retry that call with the requestState, or make this call without it.
```

```text
invalid_answer: The requestState is for a request of a script's run, and this call is not that script, so its answer was not taken. A script's request is answered by retrying `execute_code` with that same script. Retry that `execute_code` with the requestState, or make this call without it.
```

### approval_decided

An answer came for an approval request that is decided already: approved, denied or expired, through any channel (APP-005). The first answer decides, so this one was not taken, and nothing was sent again. The message says how and through which channel it was decided.

A plan's `requestState` retry gets it too once the plan's run went on or ended in another call (APP-001): the plan is claimed once, by whoever runs its script or ends its run, so a retry after its end ends nothing again (#397).

```text
approval_decided: The approval request was decided already, so this answer was not taken. It was approved through the mcp channel. Do not answer it again; the call went on with its decision.
```

### unknown_approval

An answer named an approval request there is none of: through the MCP channel, a `requestState` that verifies for a request no longer in the store; through the callback or the terminal, an id callgate never gave out (APP-005). Nothing was decided.

```text
unknown_approval: There is no approval request with that id, so this answer was not taken. The request may be from another callgate store. Answer the request through the channel that showed it.
```

### approval_unreadable

An answer came for a pending approval request whose row in the store cannot be read: it is damaged, or another build wrote it (#588; data.md, "Approvals"). The answer was not taken, through any channel. The request ends when it expires, and its call is then refused with `approval_expired`; an answer after that gets `approval_decided`. `callgate approvals list` names each such request and exits `1` with this code on stderr. Nothing of the row's text is shown.

```text
approval_unreadable: The approval request cannot be read from callgate's store, so this answer was not taken. The request's row in the store is damaged. It ends when it expires, and its call is then refused. Do not answer it again; tell the user that `callgate approvals list` names it.
```

## Tools

### invalid_arguments

A call's arguments do not match its tool's input schema, or a meta-tool's arguments do not match its own: an unknown key, a wrong type, a missing required argument or a value out of range. For a tool, the message names the JSON pointer of the first problem and quotes at most 100 characters of the value (interface.md, "Arguments"); the call was not made. Arguments are also refused, unchecked and not made, when their depth times the schema's objects and arrays is over 65,536, the most checking one call may cost (data.md, "Schema bounds"): that message gives the two counts and the bound, and nothing else of the arguments or the schema. A script whose literal argument has a key serde_json keeps for itself (`$serde_json::private::…`), which no tool can be sent (data.md, "One reading per message"; #588), is refused whole before it runs, when its plan is read: `details` has the call's `line` and `column`.

```text
invalid_arguments: `search_tools` got arguments it cannot use. `detail` must be `name`, `signature` or `full`. Call it again with arguments that match its input schema.
```

```text
invalid_arguments: `svc__find` was not called: its arguments do not match its input schema at `/count`. The value is not of type "integer" (the value: "3"). Fix the arguments to match the tool's schema (`get_tool` shows it) and call it again.
```

```text
invalid_arguments: `svc__ring` was not called: its arguments nest 17 deep, too deep to check against its input schema. callgate checks a call's arguments only while their depth times the schema's objects and arrays (4096) is at most 65536. Pass the arguments with less nesting, as the tool's schema (`get_tool`) shows them, and call it again.
```

A call that needs a person's approval is also refused, before anyone is asked, when its request could not be stored and read back (#588; data.md, "Approvals"): its arguments nest more than 123 deep, or their text does not read back as the same value. The first message gives the depth and the bound, the second names no cause, and neither holds anything of the arguments. A plan with such a site is refused whole, and its script does not run.

```text
invalid_arguments: `svc.refund` was not called: the arguments for `svc.refund` nest 124 deep, too deep to ask a person about. A call that needs a person's approval may have arguments that nest at most 123 deep. Pass simpler arguments, with less nesting, or ask the user.
```

```text
invalid_arguments: `svc.refund` was not called: the arguments cannot be stored and read back unchanged, so nobody was asked about them. A call that needs a person's approval is stored until it is answered. Pass simpler arguments, with less nesting, or ask the user.
```

### tool_schema_invalid

The tool's input schema does not compile (an unknown type, a remote `$ref`, a pattern over 256 KiB compiled), is past a bound callgate checks before compiling it (data.md, "Schema bounds"): more than 4,096 objects and arrays, more than 256 patterns (`pattern` strings and `patternProperties` keys), or more than 256 embedded ids (`$id` and `id` strings); or its compile passed the schema worker's limits; or checking this call's arguments passed them (runtime.md, "The schema worker"). So callgate cannot check the call's arguments and makes no call to the tool. It never skips the check. A limit is named: `1 s of CPU time` (a check), `5 s of CPU time` (a compile), `10 s` or `50 s` of wall time, or `512 MiB`. A schema that does not compile, is past a bound, or whose compile passed a limit refuses every call to its tool; a check that passed a limit refuses that call.

```text
tool_schema_invalid: `svc__broken` cannot be called: its input schema does not compile. callgate checks every call against its tool's schema and never skips a broken one: "not-a-type" is not valid under any of the schemas listed in the 'anyOf' keyword. Use another tool, or tell the user that the server `svc` must fix the tool's schema.
```

```text
tool_schema_invalid: `svc__deep` cannot be called: its input schema does not compile. callgate checks every call against its tool's schema and never skips a broken one: it holds more than 4096 objects and arrays, the most callgate compiles. Use another tool, or tell the user that the server `svc` must fix the tool's schema.
```

```text
tool_schema_invalid: `svc__grows` was not called: its arguments could not be checked against its input schema. callgate checks every call against its tool's schema and never skips the check: checking the arguments against this tool's schema passed the limit of 1 s of CPU time. Do not retry with the same arguments; use another tool, or tell the user that the server `svc`'s schema for it is too costly to check.
```

```text
tool_schema_invalid: `svc__forms` cannot be called: its input schema does not compile. callgate checks every call against its tool's schema and never skips a broken one: it holds 300 patterns (`pattern` strings and `patternProperties` keys, wherever they are), more than the 256 callgate compiles. Use another tool, or tell the user that the server `svc` must fix the tool's schema.
```

```text
tool_schema_invalid: `svc__bundle` cannot be called: its input schema does not compile. callgate checks every call against its tool's schema and never skips a broken one: it holds 257 embedded ids (`$id` and `id` strings, wherever they are), more than the 256 callgate compiles. Use another tool, or tell the user that the server `svc` must fix the tool's schema.
```

### unknown_tool

No connected server offers a tool by that name. A bare tool name (`ping`) names, in `next`, the tools of that name the model can call and how each one can be called: with `call_tool`, from a script, or either way (`Call `svc.ping` with `call_tool`.`). A tool its calling mode keeps from every way open to the model is not named (B2 of the review of #251). A hint names only a way that works from where it is given: passthrough names a tool by its direct name (`Call `svc__ping`.`); in `hybrid`, a bare name sent as a direct tool names a tool by its direct name only when `[expose] direct` lists it, and any other as code mode does, with `call_tool`, from a script, or either way (A-1 of the delta read of #251). The hint reads only the listings callgate keeps and sends nothing to any server, so a server whose tools were never listed, or that is down, is not named (A-3).

```text
unknown_tool: There is no tool `repo__delete_everything`. Server `repo` does not list a tool `delete_everything`. Use a tool from tools/list.
```

### not_callable_from_code

The tool is direct only (`[expose] direct_only`, EXP-004), and a script called it. callgate refuses the call before the gate and sends nothing; the script sees `PermissionError`, which it can catch, and the run goes on.

```text
not_callable_from_code: `svc.ping` cannot be called from a script. The operator made it direct only, so a script's call is refused and nothing was sent. Call it directly with `call_tool`.
```

### not_callable_directly

The tool is code only (`[expose] code_only`, EXP-004), and it was called directly: through `call_tool`, passthrough, or `hybrid`'s direct tools. callgate refuses the call before the gate and sends nothing.

```text
not_callable_directly: `svc.secret` can be called only from a script. The operator made it code only, so a direct call is refused and nothing was sent. Call it in a script with `execute_code`.
```

Passthrough offers no scripts, so there the next step says so instead:

```text
not_callable_directly: `svc.secret` can be called only from a script. The operator made it code only, so a direct call is refused and nothing was sent. Scripts are not offered in this mode, so this tool cannot be called here; tell the user it needs a mode with scripts (`code` or `hybrid`).
```

### tool_quarantined

The tool is new, or changed since an operator pinned it in `callgate.lock` (CON-004), so callgate hides it and refuses every call to it before the gate, until an operator reviews the change with `callgate tools diff` and runs `callgate tools accept`. The error names the tool and which of its pinned fields changed, never their new values.

```text
tool_quarantined: `weather.get_weather` is quarantined: its description changed. callgate offers a tool that is new, or changed since an operator pinned it, only after an operator reviews it, so the call was not made. Use another tool, or tell the user that an operator must review the change (`callgate tools diff`) and accept it (`callgate tools accept`).
```

### tool_error

The tool ran and reported an error (`isError: true`). The reason is the tool's own message, at most 2,000 characters before the 1,024-byte bound.

```text
tool_error: `repo.list_issues` reported an error. Repository acme/site not found. Check the arguments against the tool's stub (`get_tool`), or try another tool.
```

### executor_unavailable

callgate cannot run scripts here: the script sandbox could not start on this machine (no `callgate-worker`, or no sandbox the worker can confine itself with). A `warn` event says why.

```text
executor_unavailable: callgate cannot run scripts here. The script sandbox could not start on this machine. Make each call with `call_tool` instead.
```

It also answers a script, a `resume_run` or a `requestState` retry's replay that comes once `serve` has begun to stop (#383): no run starts or resumes, nothing is claimed and nothing is sent, and a stored run stays stored, for the next `serve` to resume. An answer a retry carried is taken before that, and kept: the request is decided, and the next `serve` goes on from it (an answer refused is journaled as `approval_invalid` or `approval_delivery_failed`, as for any retry). A decline can wake the sweep, which ends the stored run before the stop is over; the next `serve` gives that end. A resume's message says `callgate is stopping, so the run was not resumed.`

```text
executor_unavailable: callgate is stopping, so the script did not start. Nothing ran and nothing was sent. Try again once callgate is running again.
```

At the very end of a stop, `serve` removes its workers' scratch homes, and no worker starts after that (#633). A script whose pool, or whose own worker, is refused then gets the text above, not the sandbox's, and its run ends `failed` with this code. A resume refused at the pool is told that the run was not resumed, and the run stays stored. A stored run whose own worker is refused while it is resumed or continued is ended, as the stop ends a run it halts, so it is told so:

```text
executor_unavailable: callgate is stopping, so the run ended before it went on. Nothing more ran and nothing more was sent. Run the script again once callgate is running again.
```

It also answers a script whose tool calls could not be read before it runs (#567): `serve` reads only a few scripts' plans at once (runtime.md, "Parsing stacks"), and no slot was free, or the read did not end, within the type check's bound, the smaller of 10 s and `wall_ms`. Nothing ran and nothing was sent, and the run ends `failed`; the same script may be run again. A read that waits or reads when `serve` begins to stop gets the text above. `details` holds `run_id`.

```text
executor_unavailable: callgate is reading as many scripts as it reads at once, so the script did not start. Nothing ran and nothing was sent. Run the script again.
```

### type_error

The script was refused before it ran (EXE-005): a call to a tool does not match the tool's stub, the same stub the script would have run with. Only calls to tools are checked: an unknown tool, an unknown, missing or mistyped argument, or a positional argument (tools take keyword arguments only). A bare tool name called as a function names the call to make instead. The text names the first mistake by line, counted from line 1 of the script as sent, and the parameters the tool expects (as many of the first 16 as fit, and how many more); its reason and next step are always whole, and when a mistake's words do not fit in what is left, they are what is cut, naming the argument at fault once (A-4 of the delta read of #251); `details` holds `run_id`, `line`, `column`, `tool`, and `errors`, every mistake as `{"line", "column", "message"}` for as many as fit in 4,096 bytes, with `errors_total`. The checker counts at most 10,000 distinct mistakes, keeping a hash of each: past that, `errors_total` is 10,001 and `errors_total_at_least` is `true` (D-4 of the delta read of #251). No call was made.

```text
type_error: Line 4: repo.create_pull_request() got unexpected argument "repository"; expected owner, repo, title, head, base, body (if the tool takes it although its schema does not say so, pass it with **{"name": value}, the name as the key, which the check does not read). The script's calls to tools were checked against the tools' stubs before it ran, and this one does not match, so nothing ran. Fix the call and run the script again; `get_tool` shows the tool's stub.
```

### script_error

The script did not run to its end: it does not parse, uses a feature callgate's Python (Monty) does not have, or raised an exception it did not catch.

A script whose tool calls cannot be read before it runs (APP-001: the parser refuses it, or it passes one of the plan's bounds: nesting over 200, a chain of over 10,000 operators, over 10,000 sites or over 1,000,000 syntax nodes) is not run at all. Its `details` hold only `run_id`, and `line` and `column` for a syntax error: no `truncated`, no report, and no second or third text block.

Otherwise `details` holds `run_id`, `line` (or `null`), `truncated` and the partial-failure report (JRN-003; data.md, "Partial-failure report"):
- `calls`: one entry per call the run made, by `seq`, with its `tool`, `status` and `error_code`; `size`, for a call its server answered: the bytes of what the script got, after normalization and redaction (the result's compact JSON, or the tool error's text), so it never tells a secret's length; and `"outcome": "unknown"` for a call that may have taken effect without an answer (below). No entry quotes a result.
- `calls_total` and `calls_shown`: how many calls the run made, and how many `calls` lists. When every entry does not fit in 4,096 bytes, `calls` keeps the first entries that fit and the last call, so `details` stays JSON instead of being cut to text.

The answer has a second text block, what the script printed before it failed, and a third, the report, which is callgate's alone, so nothing the script printed can pass for it. The report says how many calls completed (`ok` and `tool_error`), lists each call as `#<seq>` with its tool, status, size, and "outcome unknown" for a call that may have taken effect without an answer, then the line the script failed at. Fail-safe, a call is of unknown outcome unless it completed or is known not to have been sent: `rejected` (refused before the gate, the lookup's `server_unavailable` too), `denied` (by the gate, or a decision it could not record), or `failed` with `journal_error`, `credentials_unavailable`, or a `server_unavailable` whose `cause` is `listing_changed`, `listing_too_large`, `not_allowed`, `not_sent_in_time` or `stopping`, or with `tool_quarantined` or `unknown_tool`, which only the check of a tool right before its send gives a `failed` call. So a `timeout`, a `server_unavailable` once sent, a `protocol_error`, an `unsupported_response` (an answer callgate could not pass on), an `internal_error` after the call left, and a call `abandoned` in flight (cut off by the wall time) are all of unknown outcome. When a call completed or is of unknown outcome, the report ends with "Submitting this script again starts a new run and repeats these calls." `callgate runs show <run_id>` lists every call.

```
run run_01M6F82WVH4357MM8TFSW2CWXV: 3 tool calls
2 calls completed.
#1 repo.list_issues ok, 2311 bytes
#2 repo.get_issue ok, 845 bytes
#3 repo.get_issue failed (timeout), outcome unknown
Then the script failed at line 4.

Submitting this script again starts a new run and repeats these calls.
```

```text
script_error: The script failed at line 2: ZeroDivisionError: division by zero. It raised an exception that it did not catch. Fix the script and run it again; what it printed before is below.
```

A script that reaches the worker without a plan (no approval channel, or a stored run replayed) has its syntax tree measured there first, against the plan's own bound: one deeper than 22,000 levels is not run (#495). Its answer is the plan's refusal, with the depth the worker measured in the first sentence: `details` hold only `run_id`, with no second or third text block, and its `run_finished` records no `failure`, as the plan's does:

```text
script_error: The script was not run: it nests too deep: its syntax tree is 22001 levels deep, more than 22000. Every script's tool calls are read before it runs, and this one cannot be read. Split the work into smaller, simpler scripts.
```

Before it parses a script, the worker runs the plan's own token pre-scan, at the plan's bounds (#518). So a script with no plan is refused for what the plan refuses: more than 200 levels of brackets and blocks, a statement that chains more than 10,000 operators or 10,000 attributes, calls and subscripts, or a tree the scan finds deeper than 22,000 levels. The answer is the plan's own, word for word, as for the depth above:

```text
script_error: The script was not run: it nests too deep: more than 200 levels of brackets and blocks, or a syntax tree more than 22000 levels deep. Every script's tool calls are read before it runs, and this one cannot be read. Split the work into smaller, simpler scripts.
```

```text
script_error: The script was not run: one of its statements chains more than 10000 operators. Every script's tool calls are read before it runs, and this one cannot be read. Split the work into smaller, simpler scripts.
```

### limit_exceeded

The script hit one of its run's limits (EXE-003) and callgate stopped it. The message names the limit and the value it passed (`wall_ms`, `cpu_ms`, `memory_mb`, `calls_per_run`, `recursion`, `run_results_mb`, the 16 MiB output cap, the 8 MiB message size, or for suspensions `calls_per_run` + 1000). The value is the one enforced on that run. For a resumed run that is the limit it carries from its start, not the configuration of the `serve` that resumed it (config.md, `[execute.limits]`; #584). For `run_results_mb` (DAT-002), it also names the call whose result passed the limit: that result never reached the script, and no later call was made. In an `asyncio.gather`, the calls gathered with it go out together, so some may have been made already and may have run: the message then says so instead (K5 of the review of #285). `details` and the second text block are as for `script_error`; the second block holds what the script printed, cut at `output_kb`. Every limit but `recursion` is final: catching its error in the script does not save the run. A script may catch `RecursionError`, as in CPython (#126), so a `recursion` answer says the error was not caught.

```text
limit_exceeded: The script was stopped: it used more than 64 MiB of memory (`memory_mb`). It hit one of its run's limits, so callgate stopped it; catching the error does not save a run. Do less in one script: fewer calls, smaller values, or print only what you need.
```

A script whose worker ran out of memory gets other words (#584): the worker's allocator was refused memory or passed its ceiling, or its address space, which follows `memory_mb`, refused the parser a stack segment for text the script handed to Python's parser while it ran (`eval`, `exec`, an annotation written as text). Then what the script itself held is not known, so the message does not say that it used more than `memory_mb`: it says that the worker ran out of memory, gives `memory_mb` and its value, and says that code the script parses while it runs takes room too. The limit is `memory`, as above, and the answer has no line. A script that the interpreter stops with `MemoryError` keeps the words above.

```text
limit_exceeded: The script was stopped: its worker ran out of memory. The worker has room for the script's 64 MiB (`memory_mb`), and code the script parses while it runs (`eval`, `exec`, annotations written as text) takes room too. It hit one of its run's limits, so callgate stopped it; catching the error does not save a run. Use less memory in one script, and parse less text while it runs.
```

```text
limit_exceeded: The script was stopped: its tool results passed 64 MiB (`run_results_mb`) at call 3 (`repo.get_file`), whose result did not reach the script; no later call was made. It hit one of its run's limits, so callgate stopped it; catching the error does not save a run. Do less in one script: fewer calls, smaller values, or print only what you need.
```

```text
limit_exceeded: The script was stopped: its tool results passed 64 MiB (`run_results_mb`) at call 3 (`repo.get_file`), whose result did not reach the script; no call was made after it, but calls gathered with it were made already and may have run. It hit one of its run's limits, so callgate stopped it; catching the error does not save a run. Do less in one script: fewer calls, smaller values, or print only what you need.
```

A script longer than 64 KiB (65,536 bytes of `execute_code`'s `code` as UTF-8, after JSON decoding) gets this code before it runs (#486, #580): before its plan preview and before any worker, so none of its tool calls is made. The limit is `script_bytes`, and it is not a setting: the parser's stack and memory are proven at it. The message names it, its value and the script's size, and says that larger data goes to a tool directly. `details` holds `run_id`, `limit` (`script_bytes`), `limit_bytes` and `script_bytes`, and the answer has no second or third block, since nothing ran. The run is journaled as a script whose plan is refused is: `run_started`, with the script cut at 64 KiB, then `run_finished` `failed` with this code.

```text
limit_exceeded: The script was not run: it is 65537 bytes, more than the 65536 bytes (64 KiB) a script may have (`script_bytes`). callgate refuses a script this long before it reads its tool calls or runs any of it; the limit is not a setting. Send a shorter script: pass larger data to a tool directly, not in the script's text, or split the work into several scripts.
```

### unknown_handle

A script called `callgate.read_output` with a handle this session no longer holds, of a script's output (EXE-004) or of a `call_tool` result cut past `result_kb` (DAT-002): it was evicted (its session kept more than 64 MiB of outputs, or all sessions together more than `[execute] output_store_mb`, 256 MiB by default) or expired (30 minutes after its last read), it belongs to another session, or it never existed (EXE-004). The script sees it as a `RuntimeError` with this text; if it does not catch it, the run fails with `script_error`, whose message includes it.

```text
unknown_handle: This output is no longer available. Outputs are kept for 30 minutes after their last read, up to 64 MiB a session and 256 MiB for all sessions together, and only for the session that made them. Run the script or the call that made it again.
```

### unknown_run

`resume_run` named no run of the caller that waited for a person's approval (APP-006): an id that was never given out, a malformed one, a run that never waited, or another user's run. Every case gets the same text, so the answer says nothing about whether a run with that id exists. Nothing was sent. A run that waited and has finished is not one of these: `resume_run` returns its final answer. The text does not assume the client received an answer naming the run (#341): it says where the id can be found, and that `resume_run` with no `run_id` lists the conversation's runs.

```text
unknown_run: There is no run waiting for approval with that id that you can resume. `resume_run` continues only a run of yours that was reported as waiting for a person's approval: a script's run from `execute_code`, or a call that answered `approval_pending`. Use the `run_id` that `approval_pending` or the approval request named (the user can also find it with `callgate runs list`), or call `resume_run` with no `run_id` to list this conversation's runs; to run a script again, submit it with `execute_code`, and to make a call again, make it as before.
```

The same direct or passthrough call made again, whose waiting run (#390) ended or was removed while the call looked for it, gets this code too, in a form that names no run, since the call named none (D of the review of #396):

```text
unknown_run: The run this call waited in is gone, so it was not resumed. It ended, or was removed, while this call looked for it; nothing was sent. Make the call again: it is a new call, and asks for approval again if the policy asks.
```

### run_resuming

`resume_run`, or a `requestState` retry, named a run that another callgate process is resuming now: its request was answered, and the run is claimed in one place at a time, under a lease of 60 seconds to start the run, plus the run's wall-time limit, plus 30 seconds (A2 of the review of #280; L of the architect's review of #396 at `721a8899`). Nothing was sent from here. It is retryable: `details` is `{"run_id", "retry_after_ms"}`, the time left on the claim's lease. The text names that time in whole seconds, rounded up, and names none when it is 0 (8006709357 on #396). After it, a `resume_run` gets the run's final answer, or, if that process stopped before the run ended, claims the run again and resumes it. A live run whose answer came while another process claimed it answers this too. A `requestState` retry whose run is claimed only to end on its request's refusal waits for that end first, for `[journal] write_timeout` plus 5 seconds at most in all its waits on another process together (an end under way in its own process is waited for until that claim's lease at most), and gets the refusal; it gets `run_resuming` only past that (#630).

```text
run_resuming: Run run_01JDA8Z0J5V3Q2F6K9M4N7P1R8 is being resumed by another callgate process. Its request was answered, and a run is resumed in one place at a time; nothing more was sent from here. Call `resume_run` with run_id "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8" again in 31 seconds to get its result.
```

A one-call run (#390, a direct or passthrough call that waited) says to make the same call again, which resumes it on every surface, passthrough included, where there is no `resume_run`. A client that names no conversation (a passthrough client with no conversation id, say) cannot join that way, since a call with no conversation of its own joins nothing: its way back is its `requestState` retry, the same call with the same state. A one-call run gets this code also when its own resume ran out of time: a resume takes the request's answer only within 60 seconds of its claim, and a call decided after them is not sent (`server_unavailable`, cause `not_sent_in_time`), so no call is sent after its claim's lease could pass (data.md, "Suspended runs"). A resume that ran out of time before it took the answer journals nothing more for the call and gives the run back at once (N4 of the architect's review of #396): `retry_after_ms` is 0, and the next resume sends the call.

```text
run_resuming: Run run_01JDA8Z0J5V3Q2F6K9M4N7P1R8's call was not sent from here: another resume holds it, or this one ran out of time to send it. A call that waited for approval is sent by one resume at a time, and only within a bounded time of being claimed, so it is never sent twice. Make the same call again in 31 seconds to get its result.
```

```text
run_resuming: Run run_01JDA8Z0J5V3Q2F6K9M4N7P1R8's call was not sent from here: another resume holds it, or this one ran out of time to send it. A call that waited for approval is sent by one resume at a time, and only within a bounded time of being claimed, so it is never sent twice. Make the same call again to get its result.
```

It also answers a run that some process may still run: its own process, between the run's start and its end or suspension, or the process that stored it, until the row's `live_until_ms` (data.md, "Suspended runs"). Such a run is neither resumed nor ended from here, whatever its requests say (F2 of the re-check of #291 at `fc0021d5`). A process that has ended cannot run it, however it ended: when the lock file of the process a hold names shows that process gone, the hold ends at once, and the run is claimed as past its bound, a claim's lease as `live_until_ms` (#589; data.md, "Suspended runs"). With no such proof, as on a file system not known to be local or across hosts, this code is answered until the bound. `retry_after_ms` is then the short wait, or the time left before `live_until_ms` when that is sooner. It means that another retry, a resume or the run's own process has the run: never the teardown of the answer the client has just got. `approval_pending`, and `input_required` for a run stored with no live wait, go out only once the run's row is free (#405; interface.md, "The MCP channel"). The exceptions are a teardown past its 10 s limit, which `serve` logs, and a live short wait, whose `input_required` asks while the run still runs. A `requestState` retry gets the same text when its call, in the process that took the retry, gave up its wait for good and has not ended within `suspending_wait`, `[journal] write_timeout` plus 5 seconds, of doing so (#429; interface.md, the `requestState` bullet). A call gives up for good past its short wait, when its run or its plan was claimed elsewhere, or when `serve` stops. The request is decided or has expired by then: by this retry's answer, by an earlier retry's, or on another channel. `retry_after_ms` is that wait, and the same state again goes on with the run once the call has ended.

```text
run_resuming: Run run_01JDA8Z0J5V3Q2F6K9M4N7P1R8 is still running in a callgate process. A run that still runs is not resumed or ended from here; nothing more was sent from here. Call `resume_run` with run_id "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8" again in 5 seconds to get its result.
```

A one-call run that some process may still run says to make the same call again, for the same reason (D of the architect's review of #396):

```text
run_resuming: Run run_01JDA8Z0J5V3Q2F6K9M4N7P1R8's call is still running in a callgate process. A call that still runs is not resumed or ended from here; nothing more was sent from here. Make the same call again in 5 seconds to get its result.
```

A script's resume that had no worker within 60 seconds of its claim did not start the run: started later, the run could outlive the claim's lease (L of the architect's review of #396 at `721a8899`). It ran nothing and sent nothing, and gave the run back at once, so `retry_after_ms` is 0 and the next resume may claim it. Were the run no longer its to give back, `retry_after_ms` would be the time left on its claim's lease.

```text
run_resuming: Run run_01JDA8Z0J5V3Q2F6K9M4N7P1R8 was not resumed: no worker was free to run it in time. A resumed run starts only within a bounded time of being claimed, so it never runs past its claim; nothing was run or sent from here. Call `resume_run` with run_id "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8" again to get its result.
```

A plan taken up again, by a stored run's resume or by a plan's `requestState` retry, has its script's plan read again before it goes on, in one of `serve`'s few plan read slots (#567). When no slot was free, or the read did not end, within the type check's bound, nothing was run or sent, and the answer is the same: a stored run's claim is ended at once, with its records stored first, so `retry_after_ms` is 0 and the next resume may claim it; were that not possible, `retry_after_ms` is the time left on the claim. A plan's retry is told to make the same call again. Once `serve` has begun to stop, the answer is `executor_unavailable` ("callgate is stopping, so the run was not resumed.").

```text
run_resuming: Run run_01JDA8Z0J5V3Q2F6K9M4N7P1R8 was not resumed: its script could not be read again in time. A run's plan is read again before it goes on, and callgate reads only a few scripts at once; nothing was run or sent from here. Call `resume_run` with run_id "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8" again to get its result.
```

## Downstream servers

### server_unavailable

The tool's server could not be started or reached, or its connection closed during the call.

```text
server_unavailable: The call to `repo__list_issues` failed: server `repo` is unavailable. callgate could not start or reach the server, or the connection closed. The call may or may not have taken effect; check before you repeat it.
```

A server can end when a call to it is cancelled. callgate cancels a call still out at its run's wall time, and a call past the server's `timeout`, by sending the server `notifications/cancelled`; a server that does not survive that ends. callgate starts it again at the next call, and the calls that were out to it fail with `server_unavailable` and may or may not have taken effect (#691). If it happens again, give a slow server more time, with a longer `[execute.limits] wall_ms` or its `timeout`, or send it fewer calls at once, with its `concurrency`.

It also covers a server whose tool listing is over one of callgate's listing limits (`listing_too_large`, #162; data.md, "Listing limits"). callgate does not offer such a server's tools, so a call to one is refused before anything is sent: the call was not sent, and cannot have taken effect. `details` is `{"server", "cause": "listing_too_large", "limit"}`, where `limit` is the `[limits]` key the listing went over (`listing_mb`, `listing_tools`, `tool_description_kb` or `tool_schema_kb`), or `message` when one message of the listing was over the MCP transport's 16 MiB bound.

```text
server_unavailable: The call to `big__t1` failed: server `big` is unavailable. Its tool listing is over callgate's `listing_tools` limit (listing_too_large), so callgate does not offer its tools. The call was not sent. Ask the user to raise the limit under [limits] or to check the server.
```

```text
server_unavailable: The call to `big__t1` failed: server `big` is unavailable. A message of its tool listing is over the MCP transport's 16 MiB bound on one message (listing_too_large), so callgate does not offer its tools. The call was not sent. Ask the user to check the server.
```

A server that `[servers]` in the config excludes (CON-006) is never started; a call to its tools is `server_unavailable` with `details.cause: "not_allowed"`, and nothing is sent:

```text
server_unavailable: The call to `b__ping` was not made: server `b` is not allowed. The config's [servers] lists exclude it: the deny entry { name = "b" } in [servers] matches it. callgate never starts it. Use another tool; only an operator can change [servers] in the config.
```

A resumed direct call (a stored one-call run, #390) whose claim's time to send ran out before the server took it gets it too, with the cause `not_sent_in_time`, and the call was not sent: the server's concurrency slot or its start held it past that time, or the call was decided too late, after that time ran out while it was being decided (N1 and N2 of the architect's reviews of #396; data.md, "Suspended runs"). `details` is `{"server", "cause": "not_sent_in_time"}`.

```text
server_unavailable: The call to `svc.refund` was not made: its time to be sent ran out before server `svc` could take it. A resumed call is sent only within a bounded time after it is claimed, so that no other claimer can take its run while it is still being sent; deciding it, or the server being busy or still starting, took that time. Make the call again; it asks for approval again if the policy asks.
```

A call a script makes once `serve`'s stop has shut its servers down (#383) is `server_unavailable` with `details.cause: "stopping"`. The stop waits for the runs still under way, and their servers are not started again: nothing is sent. A resumed one-call run (#390) answers the same once the stop has begun, and ends nothing (item 2 of the architect's read of #396): the same call or a passthrough `requestState` retry that comes once the stop began claims nothing, and a claimer whose call was not sent because callgate is stopping (found before its decision, or refused by the lookup or the dispatcher with this cause) gives the run back, keeps no answer and leaves its request approved. The call it would have sent is sent once, by the next `serve`, when the same call is made again or the retry is repeated: the journal keeps this cause with the call's result, so the `allow` before it reads as not sent (data.md, "Idempotency").

```text
server_unavailable: The call to `svc__ping` was not made: callgate is stopping. Its servers are stopped, so nothing was sent. Try again once callgate is running again.
```

A server that does not finish starting within its `timeout` is one of these too (#477), whether callgate starts it (stdio) or connects to it (HTTP). The reason says that the server did not answer within the limit, in seconds, when callgate started or connected to it, and names the setting (`timeout` in its config); nothing the server wrote is in it. When the server wrote lines callgate could not read in that time (an answer to `initialize` among them, maybe; #453), the reason adds how many: "In that time the server wrote 2 lines callgate could not read (not JSON, cut short, or a byte that is not UTF-8); its answer may have been one of them." With none, it is as here:

```text
server_unavailable: The call to `mute.ping` failed: server `mute` is unavailable. The server did not answer within 1 s when callgate started or connected to it (`timeout` in its config). The call may or may not have taken effect; check before you repeat it.
```

A call whose request an HTTP server answers with a redirect to a URL the lists refuse, or with a redirect that callgate does not follow, is one of these too (CON-006), and nothing is sent to the redirect's target. A 307 or a 308 to a URL the lists refuse is the `not_allowed` above: those statuses say the server did not handle the request, so the call was not made. A redirect that is not followed otherwise has no cause, and the call may have taken effect (#792). That is a 301, 302 or 303, wherever it leads, which says nothing of whether the server ran the call. It is also a 307 or a 308 to an admitted URL on another origin, which callgate does not follow and reports as unknown. The reason names the redirect and its status, not its URL, which is the server's:

```text
server_unavailable: The call to `web__ping` failed: server `web` is unavailable. The server answered with a redirect (HTTP 303) that callgate does not follow. The call may or may not have taken effect; check before you repeat it.
```

A call whose server reconnected, ended its HTTP session or said its tools changed, after the call was decided, is sent only once its tool was checked again (data.md, "Dispatcher"). When that check cannot let it go, it was not made: a changed tool is `tool_quarantined`, one that is gone `unknown_tool`, and the rest is `server_unavailable` with `details` `{"server", "cause": "listing_changed"}`. The tool changed and the lock accepted the change meanwhile, or the server changed again or ended a second session:

```text
server_unavailable: The call to `svc.refund` was not made: server `svc`'s tools changed as it was about to be sent. callgate sends a call only to tools it checked against their pins, and the server reconnected or said its tools changed. Call it again; callgate checks the server's new tools first.
```

The server could not be listed again:

```text
server_unavailable: The call to `svc.refund` was not made: callgate could not list server `svc`'s tools again. The server reconnected or said its tools changed, and callgate sends a call only to tools it checked against their pins. Try again later; if it keeps failing, tell the user the server is unavailable.
```

The call's time passed during the check, with the cause `not_sent_in_time`:

```text
server_unavailable: The call to `svc.refund` was not made: its time ran out before server `svc` could take it. The server reconnected or said its tools changed, so callgate checked the tool again before it sent the call, and the time it had for that (at most `timeout` in the server's config) passed meanwhile. Make the call again; it asks for approval again if the policy asks.
```

### timeout

The tool's server did not answer the call within its `timeout`. (A server that does not finish starting within it is `server_unavailable`, #477.) For a stored call that a resume sends (#390), that is the smaller of the `timeout` stored when the call asked and the one configured now (N9 of the architect's review of #396).

```text
timeout: The call to `repo__list_issues` failed: server `repo` did not answer in time. Each request to a server has a time limit (`timeout` in its config). The call may or may not have taken effect; check before you repeat it.
```

A server can write lines callgate cannot read and can tie to no call: not JSON, cut short, or a byte that is not UTF-8, with no `id` read before the line breaks (a log line on a stdio server's stdout, say; data.md, "A line callgate cannot read"; #453). Such a line is dropped and counted. When some arrived between the call's send and its end, its answer may have been one of them: `details` is `{"server", "unreadable_lines": n}`, the lines that arrived in that time, and the reason says so. Nothing of the lines is in the text or the details. A `timeout` with no such line has no `details`, as above.

```text
timeout: The call to `svc__bomb` failed: server `svc` did not answer in time. Each request to a server has a time limit (`timeout` in its config). While the call waited, the server wrote a line callgate could not read (not JSON, cut short, or a byte that is not UTF-8), which may have been its answer. The call may or may not have taken effect; check before you repeat it.
```

### protocol_error

The tool's server answered with a JSON-RPC error, or broke the protocol. The reason is the server's own message, redacted (CRD-003) and then cut to at most 500 characters, so a cut never leaves part of a secret (#133). An answer that repeats a key in one of its objects, at any depth, breaks the protocol too: it reads two ways, so callgate refuses it before reading it, and the reason names the key, redacted, escaped and cut at 64 characters. So does an answer nested 128 deep or more, which serde_json cannot read, and one with an object that has a key serde_json keeps for itself (`$serde_json::private::…`; data.md, "One reading per message"; #336, #588).

```text
protocol_error: The call to `svc__big` failed with a protocol error. Its answer was refused: it repeats the key `k` in one of its objects, so it reads two ways. Check the arguments against the tool's input schema, then try again.
```

```text
protocol_error: The call to `repo__list_issues` failed with a protocol error. The server answered with error -32602: missing field `owner`. Check the arguments against the tool's input schema, then try again.
```

An answer that callgate cannot read breaks the protocol too (#453): a line that is not JSON, is cut short, or holds a byte that is not UTF-8, whose `id` callgate read whole before the line broke, with no `method` before it. The call fails at once, not after its `timeout`. The server answered, so it ran: the text says it may have acted and to check before the call is repeated, and does not give the advice to try again. It is callgate's own text, with nothing of the line in it. `details` is `{"server", "cause": "unreadable_answer"}` (data.md, "A line callgate cannot read").

```text
protocol_error: The call to `svc__bomb` failed with a protocol error. Server `svc` answered with a line callgate could not read (not JSON, cut short, or a byte that is not UTF-8), so its answer was dropped. The server answered, so it ran and may have acted; check before you repeat the call.
```

### unsupported_response

The tool's server answered in a way callgate does not pass on yet: it asked for input during the call, or answered with a task.

```text
unsupported_response: The call to `repo__list_issues` got an answer callgate cannot pass on. The server asked for input during the call. Use another tool, or ask the user to make this call without callgate.
```

It is also the answer to a call whose answer from the server was over the 16 MiB bound on one message (#170; data.md, "16 MiB per message"). callgate did not read the rest of it, and the call fails at once rather than after the server's `timeout`. `details` is `{"server", "cause": "message_too_large"}`.

```text
unsupported_response: The call to `docs__export` got an answer callgate cannot pass on. The answer is over the 16 MiB bound on one message. Use another tool, or ask for less (a narrower query or a smaller page).
```

A script also gets it for a call whose result nests deeper than a script is given, 60 levels of lists and objects (runtime.md, "How deep a value nests"; #788). The call was made and answered, and the run goes on: the script catches it as a `RuntimeError`. `details` is `{"cause": "result_too_deep", "depth", "limit"}`.

```text
unsupported_response: The call to `docs.tree` was made, and its result is one callgate cannot give a script. The result nests 61 levels of lists and objects, deeper than the 60 a script is given. Do not make the call again for the same result; ask the tool for less (a narrower query or a smaller page), or use another tool.
```

### credentials_unavailable

The secret that the server's settings refer to could not be read. The log names the secret and the backend; the model is not told.

```text
credentials_unavailable: The call to `repo__list_issues` failed: server `repo` has no usable credentials. callgate could not read the secret this server's settings refer to. Ask the user to set up the server's secret (`callgate secrets set`).
```

## callgate

### internal_error

callgate failed in a way the call did not cause. The log has the details.

For `execute_code`, it also covers a worker that stopped while running the script (it is replaced) or broke the sandbox protocol. `details` then holds `run_id`, `calls`, `calls_total` and `calls_shown`, and the answer has the partial-failure report as a text block of its own after the first, as for `script_error`, without a line.

A worker stopped by a signal is one of these. That includes a parse of text the script built while it ran that runs into a guard page of the parser's stack before the worker's address space is full: the parser's red zone does not cover every frame, so such a parse can end its worker before its stack is refused (#584, ruling 8119509950). Its run ends once and the worker is replaced; a classified answer for it is #599.

```text
internal_error: The call to `repo__list_issues` failed inside callgate. This is not caused by the call. Tell the user; callgate's log has the details.
```

A resumed one-call run (#390) whose call, as its sealed state holds it, is not the call its journal recorded is not sent, with the cause `replay_diverged` (N6 of the architect's review of #396). The journal's chain is checked first, so only a sealed state and a journal that disagree, with neither broken, get it:

```text
internal_error: The resumed call to `svc__refund` (run run_01JDA8Z0J5V3Q2F6K9M4N7P1R8) is not the call its run recorded, so it was not sent. A call that waited for approval is sent only as the call that asked. Tell the user; making the call again starts a new run.
```

## Phase 2 (planned)

Codes the Phase 2 rulings add. Each gets its section, its examples and its golden file with its feature, test-first; until then no build returns it.

| Code | When | Feature |
|---|---|---|
| `taint_unavailable` | The store could not return the conversation's taint, so the call is refused | GAT-005 (#209 item 7) |
| `type_error` | The script does not type-check against the stubs, so it did not run | EXE-005 (#228) |
