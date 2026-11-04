### Fixed

- A panic's message is redacted of every secret value the command holds, in every encoding
  (plain, base64, URL-encoded), before it reaches stderr: `serve`, `tools` and `doctor` register
  what they load, and `init` and `secrets set` the values they read, with the command's panic
  hook. A message that cannot be redacted is withheld (#43, TRU-002).
- Under `--json` logs, a panic is one JSON log line like the others (`level` `error`, the
  redacted message, `location`, `thread`, and `backtrace` with `RUST_BACKTRACE`), not the
  default hook's text (#43).
- A failed task's `JoinError` is shown only as "the task panicked" or "the task was cancelled",
  never its own text, which carries the panicked task's payload; `cargo xtask join-errors`, in
  CI, fails on any other (#43).
