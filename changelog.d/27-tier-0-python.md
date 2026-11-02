### Added

- Tier 0 Python (EXE-002, `callgate-exec` and `callgate-worker`): scripts run in Monty in a
  pool of pre-warmed `callgate-worker` processes behind the `Executor` trait. Each server
  in a run's stubs is a module the script calls with keyword arguments (also as
  `tools.<server>`); every call goes to the host, and a worker is replaced after 50 runs,
  a limit, a crash or a protocol error. The script's clock is frozen at the run's start,
  `sleep` returns at once and `random` is seeded by the host, so a run replays exactly.
- `callgate-worker probe <name> [port]` confines itself as a worker does, attempts one
  forbidden operation (`connect`, `read_ssh`, `parent_env`, `write_outside`, `fork`,
  `ptrace`, `exec`, `inherited_fd`) and prints only `blocked` or `allowed` and the errno.

### Security

- Workers start with an empty environment and a fresh scratch directory, close every
  inherited descriptor, set rlimits (no new processes, no core files, three descriptors),
  and on Linux confine themselves with `no_new_privs`, Landlock (no file system or
  network access, signals and abstract sockets scoped) and a seccomp allowlist (reading
  stdin, writing stdout and stderr, memory, futexes, clocks, randomness and exit) before
  they read any input. On macOS the host starts them under a `(deny default)` Seatbelt
  profile.
- Inside the interpreter, file, environment, network and process operations fail with
  `PermissionError`, and imports other than the run's servers and Monty's own modules fail
  with `ModuleNotFoundError`.
