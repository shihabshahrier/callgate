### Changed

- `callgate check` and `callgate doctor` warn when a config sets `[execute.limits] cpu_ms` on a
  platform where it does nothing: CPU time is limited on Linux only, and `wall_ms` is what
  stops a run on macOS (#601).
- On macOS, `callgate doctor` says that a server's schema that takes over the schema worker,
  not only a script that escapes the interpreter, could read the environment of your other
  processes (#601).
