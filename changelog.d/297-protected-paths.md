### Security

- Built-in protected paths (invariant I4): the gate refuses, before its
  policy, every call whose arguments name callgate's config or an included
  file, `callgate.lock`, the journal's store and its SQLite side files, the
  `file` secrets backend's file, or a path in one of callgate's own
  directories (the journal's, the secrets file's, the state directory), in
  any spelling (`/proc/<x>/cwd` and `/proc/<x>/root` read as what they
  link to, and descriptor links such as `/proc/self/fd` and `/dev/stdin`
  refused outright), with the new model-facing code `protected_path`. No rule,
  preset or approval lifts it. A journal or secrets file kept in the
  project directory protects only callgate's files there, not the whole
  project. `callgate check` lists the protected paths, and `callgate
  doctor` warns of a stdio server run from inside a protected directory and
  of a journal or secrets file kept in the project.
