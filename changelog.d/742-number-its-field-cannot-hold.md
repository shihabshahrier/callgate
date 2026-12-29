### Fixed

- A protocol message with a number its 32-bit float field cannot hold, such as an
  `annotations.priority` of `1e39`, is refused, not read as infinity and written on with
  `null` in its place (TRU-003, #742). From a server, an answer fails its call with
  `protocol_error`; from a client, a request is answered `-32600` and an answer to
  callgate's own request fails it. Each is logged as a message that repeats a key is.
