### Security

- A protocol message whose JSON repeats a key in one of its objects, at any depth, or nests 128
  deep or more, is refused before rmcp reads it, so every message reads one way: a server's
  answer fails its call with `protocol_error` saying why, a client's request gets JSON-RPC
  `-32600` (with no id for a batch, or when the id itself repeats), a client's refused answer
  is dropped, and nothing of it is forwarded. What is scanned is what the parser reads: an SSE
  event's data as `sse-stream` yields it, a stdio line after its BOM, and every HTTP body,
  errors included. The HTTP front end checks `Host` and `Origin` before it reads a body, of
  at most 4 MiB. A repeated key is named redacted, escaped and cut at 64 characters. The scan
  is linear and bounded by the message (#336).
