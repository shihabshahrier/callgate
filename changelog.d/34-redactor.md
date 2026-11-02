### Security

- The redactor (CRD-003, `callgate_secrets::Redactor`): loaded secret values become
  `[REDACTED:<secret name>]` as written, JSON-escaped, base64-encoded (standard and URL-safe,
  padded or not, and inside longer base64 at any alignment) and percent-encoded; the longest
  match wins. `redact_json` covers keys and values, keeping every entry when redacted keys
  meet (`#2`, `#3`, … on the redacted one), and a streaming form holds back at most one
  pattern so no piece of a secret is ever emitted.

- `callgate serve` redacts every secret its secret store hands out (and their encodings)
  from what the model gets, tool results, error messages and tool lists, and from the
  journal: call arguments that hold one are stored redacted with MACs, and results with
  `result_mac` instead of `result_hash`. The protocol's own keys and words (`content`,
  `type`, a schema's `properties`, …) are never redacted, so a secret equal to one cannot
  empty an answer or break a tool's schema.
- `callgate serve` resolves every secret its config refers to before it answers any request,
  so a value is redacted even when another server echoes it before its own server has
  started. A secret that cannot be resolved stops `serve`, naming the server and the secret.
