### Fixed

- An object with a key serde_json keeps for itself, any that starts with
  `$serde_json::private::`, is refused wherever callgate reads JSON it did not write. serde_json
  uses `$serde_json::private::Number` for its numbers, so callgate read such an object as a
  number, and passed that number on, or could not read back what it had stored. A client's
  message with such a key is answered `-32600`, a server's answer is a `protocol_error`, a
  script's call with it is a `TypeError`, and a script with it in a literal argument is refused
  before it runs, with `invalid_arguments` and the call's line. A lock, a policy fixture, a call
  file, an approver's answer and a client's config file in `callgate init` are refused too, and
  JSON in a tool's text that has such a key stays text (#588).
- A client on 2026-07-28 whose message is refused on stdio (it repeats a key, nests too deep, or has
  such a key) is told why, with `-32600`. It was told that its `_meta` was missing (`-32602`). What
  a client is told no longer names the repeated key, on stdio or over HTTP, and an
  HTTP refusal of a message whose `id` cannot be told leaves `id` out, as MCP's schema allows, where
  it was `null` (#588).
- A call that needs an approval and whose request cannot be stored and read back has a result in the
  journal: `failed`, with the code its caller got (`invalid_arguments`). It had none, so `callgate
  runs show` could not say how it ended (#588).
