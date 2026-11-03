### Security

- A tool's error is redacted before any cut on its way to the model, so a credential that a
  cut would split never reaches it in part, through `call_tool`, a script or a direct call.
  An HTTP server's error body is redacted and cut to 500 characters in `doctor` and the logs
  (CRD-003, #146).
