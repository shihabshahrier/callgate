### Added

- `callgate doctor` checks the config, the sandbox (starting a real worker), each server,
  the secrets, the policy and whether Claude Code and Cursor point at callgate (DX-005). It
  prints one line per check with a fix for anything not ok, `--json` gives the same as data,
  and `--timeout` (1 to 60 s) bounds each server. On macOS it warns that the sandbox cannot
  hide other processes' environments and recommends the keychain backend. Without a valid config, the checks that need one say `skip`.
- `callgate doctor --json` adds the `checks_failed` error document when a check fails, and
  doctor redacts and escapes what servers, configs and clients' files say before printing it.
- doctor reads each `secret:` reference once, within `--timeout`, and starts the servers
  with the values read; a message and a fix escape newlines, so a server cannot forge a
  check line.

### Fixed

- A server's error message is redacted before callgate cuts it to 500 characters, in
  `doctor` and in what `serve` shows the model, so a secret the cut splits is not printed
  in part (#133).
