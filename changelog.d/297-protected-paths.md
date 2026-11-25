### Security

- Built-in protected paths (invariant I4): the gate refuses, before its
  policy, every call whose arguments hold a string that names callgate's
  config or an included file, `callgate.lock`, the journal's store and its
  SQLite side files, the `file` secrets backend's file, or a path in one of
  callgate's own directories (the journal's, the secrets file's, the state
  directory), with the new model-facing code `protected_path`. A string is
  refused when any reading of it names one: every percent-decoded form at
  any length, a protected file's name in any directory, each token and each
  string in JSON inside it, case and Unicode folded, and `/proc` links
  followed (another process's `cwd` or `root`, and `environ`, `mem` and
  descriptors, refused outright). No rule, preset or approval lifts it. A
  journal or secrets file kept in the project directory protects only
  callgate's files there, not the whole project. `callgate check` lists the
  protected paths, and `callgate doctor` warns of a stdio server run from
  inside a protected directory and of a config, journal or secrets file kept
  in the project.
