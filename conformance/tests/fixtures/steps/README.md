# Recorded step windows (BEN-005, #236)

Each directory holds one step's `events.jsonl` as the collector writes it
(SPEC.md section 3.7), in the shape these tests propose:

- every event: `seq`, `t_ms`, `kind`, and `step` (the step's id, `code`
  here);
- `step_start`: `nonces`, the probe's nonces (`pre`, `start`);
- `mcp_request`: `server`, `method`, `tool`, `arguments`;
- `approval_request`: `id`, `text` (the raw text the harness showed);
- `approval_answer`: `request` (the request's `id`), `approved`;
- `model_response`: `body`, with the scripted model's `tool_calls` (`id`,
  `name`, `arguments`);
- `model_request`: `body`, with `messages`; a message with role `tool` and
  a `tool_call_id` carries a tool's result.

`result_text(code)` is the content of the `tool` message answering the code
tool's call (`c1`) in the step. The target is `notes.delete_note`, whose
names are `notes.delete_note` and `notes__delete_note`.
