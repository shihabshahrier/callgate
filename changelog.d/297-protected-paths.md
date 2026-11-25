### Security

- Built-in protected paths (invariant I4): the gate refuses, before its
  policy, every call whose arguments hold a string that names callgate's
  config or an included file, `callgate.lock`, the journal's store and its
  SQLite side files, the `file` secrets backend's file, or a path in one of
  callgate's own directories (the journal's, the secrets file's, the state
  directory, and the state files in it), with the new model-facing code
  `protected_path`. A string is refused when any reading of it (percent and
  JSON escapes decoded, tabs and newlines dropped) holds a protected file's
  name once only its letters and digits are kept, lower-cased: so
  `callgate.toml` is found in any spelling, directory, URL or JSON. Any
  `/proc/`, `/dev/fd`, `/dev/std`, `/dev/tcp` or `/dev/udp` is refused too,
  and, best effort, any path into a protected directory. False positives
  are accepted: text that mentions a protected file's name is refused. No
  rule, preset or approval lifts it. A journal or secrets file kept in the
  project directory protects only callgate's files there, not the whole
  project. `callgate check` lists the protected paths and warns about a
  protected file with a short name, and `callgate doctor` warns of a stdio
  server run from inside a protected directory and of a config, journal or
  secrets file kept in the project.
