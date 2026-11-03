### Security

- A tool's error is redacted before any cut on its way to the model, so a credential that a
  cut would split never reaches it in part, through `call_tool`, a script or a direct call.
  An HTTP server's error body is redacted and cut to 500 characters in `doctor` and the logs
  (CRD-003, #146).
- Every other cut of text from outside callgate redacts first too, and drops the start of a
  secret at the cut: a JSON-RPC error's message, a progress message, a stderr line, a schema's
  validation error, a script's failure, and the names the journal keeps (a client's name, a
  conversation id, a refused tool, an output handle). The journal now redacts a run's client
  name and conversation id, which it stored as given.
- A worker's stderr is redacted before an error quotes it and it is logged, and the end of a
  secret cut off at the front of its last 4 KiB is dropped. A conversation id is recorded
  cut to 256 characters. An unknown-tool error quotes the model's tool or server name only
  whole, at most 256 bytes (#147).
