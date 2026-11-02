### Security

- The redactor (CRD-003, `callgate_secrets::Redactor`): loaded secret values become
  `[REDACTED:<secret name>]` as written, JSON-escaped, base64-encoded (standard and URL-safe,
  padded or not, and inside longer base64 at any alignment) and percent-encoded; the longest
  match wins. `redact_json` covers keys and values, and a streaming form holds back at most
  one pattern so no piece of a secret is ever emitted.
