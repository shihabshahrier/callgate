### Security

- A protocol message whose JSON repeats a key in one of its objects, at any depth, is refused
  before rmcp reads it, so every message reads one way: a server's answer fails its call with
  `protocol_error` naming the key, a client's request gets JSON-RPC `-32600` (with no id for a
  batch, or when the id itself repeats), and nothing of it is forwarded. The scan is linear and bounded by the message (#336).
