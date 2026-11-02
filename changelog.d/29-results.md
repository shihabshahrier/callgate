### Changed

- Server names `callgate` and `tools` are reserved (EXE-004): in scripts, `callgate` holds
  callgate's own functions, such as `callgate.read_output`, and `tools` holds every server.
  `callgate check` refuses a server with either name.

### Added

- `execute_code` cuts an output past `output_kb` (64 KB by default) on a character boundary
  and keeps the whole of it, redacted, under a handle (EXE-004). `truncated` gives the
  handle, the whole size and the size shown, and the answer's last line says how to read on.
- `callgate.read_output(handle, offset=0, limit=65536)` reads a kept output from a later
  script in the same session. It is not a tool call: it is not gated, and the journal records
  it as a `read_output` entry that names the run that printed the output.
- A session keeps at most 64 MiB of outputs, least recently read evicted first, each for
  30 minutes after its last read. Any other handle gets the new error code `unknown_handle`.
- Across all its sessions, `callgate serve` keeps at most `[execute] output_store_mb` of
  outputs (256 MiB by default, at most 4,096), least recently used evicted first. An evicted
  handle gets `unknown_handle`, as an expired one does.
