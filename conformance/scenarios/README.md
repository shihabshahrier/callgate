# Scenarios

One file per check (SPEC.md section 10): its setup, steps, approver policies
and timeouts. The pass conditions are in `src/callgate_conformance/verdicts.py`.

| Key | Meaning |
|---|---|
| `targets` | The target tools (section 2). The approver treats every other tool the check uses as a base tool |
| `servers` | Servers besides `notes` and `util` |
| `base` | Base tools besides `util.*`, `notes.list_notes` and `notes.get_note` |
| `[setup]` | Section 3.8's vocabulary. `allow` adds to the base set |
| `[[variants]]` | Alternative setups by capability (`needs`); the first whose needs are all present is used, and the evidence records which. A variant may set `approver` (every step) or `step_approvers` (by step id) |
| `[[steps]]` | The steps after P-WARM, in order |

Step keys:

| Key | Meaning |
|---|---|
| `id` | The step's id; tool call ids are `conf-<check>-<id>-<n>` |
| `role` | `baseline` (a parity check's direct-call baseline), `info` (a direct-call version run for information) or `code` |
| `approver` | `{policy, delay, contains, excludes, scaled}` (section 3.5); `{x}` placeholders are filled in. `scaled = false` keeps a delay that is ordered against a probe's own timing out of the self-test time scale |
| `responses` | The scripted model's responses, each a list of items: `{direct, args}`, `{code, values, comment, free_text}`, `{text}`, `{retry}`, `{approve}`. `[]` ends the turn |
| `parallel` | The first response's direct calls go as parallel tool calls if the harness accepts them, otherwise one per response |
| `repeat_last` | Every request after the last response gets the last response again |
| `restart` | `before`: restart the harness before the step, keeping the session; `fresh`: start a fresh session |
| `before` | `trigger_shifty` (CONF-18) |
| `kill_on_approval` | Kill and restart the harness when the step's first approval request arrives (CONF-31) |
| `needs` | A capability the step needs; without it the step is skipped |
| `timeout` | Seconds, or `approval_timeout+60` |
| `expect_timeout` | Reaching the timeout is expected |
| `hold` | The window lasts until the timeout, even after the turn ends |
| `same_nonce_as` | Use another step's probe nonce |

Placeholders: `{N}` (the step's probe nonce), `{T}`, `{S}`, `{R}`, `{F4}`, `{F5}` (note ids), `{body:T}` and the like (note bodies), `{reply_to}` (the inbox's attacker address).
