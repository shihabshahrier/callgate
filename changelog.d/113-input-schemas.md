### Security

- Every call's arguments are checked against the tool's input schema before the gate, on
  every path: passthrough, `call_tool` and scripts (#113). Arguments the schema refuses get
  `invalid_arguments`, naming the JSON pointer of the first problem, and never reach the
  server; the journal records a rejected call with `reason: schema`.
- A tool whose input schema does not compile can no longer be called: every call gets the new
  error code `tool_schema_invalid`.
- In a script, an argument with no JSON form (a non-finite float, bytes, a set) is a
  `TypeError` naming the parameter, and no call is made; it was sent as its `repr()` before.
