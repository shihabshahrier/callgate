### Changed

- The protected-path check (GAT-002) leaves out work whose answer is already known, with no
  change of answer (#814). The `/proc` and `/dev` rule resolves only a form that holds `proc/`,
  `dev/` or `%`, unless a working directory starts at `proc` or `dev` or holds a `%`. A word that
  is ASCII with no `%`, `\` or control character is read as a string of its own only if it holds
  `proc/`, `dev/` or a protected directory's last component. A call with a large argument of
  prose, source code or JSON in a string is checked in a fraction of the time it took.
