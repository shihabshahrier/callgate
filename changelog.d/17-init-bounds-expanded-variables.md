### Fixed

- `callgate init` expands the variables of a client's config within bounds it checks as the text
  is built: a field at most 64 KiB, and the text one file's variables expand to at most 64 MiB, a
  client file's bound, for Claude Code's, Cursor's and Claude Desktop's `${VAR}`, VS Code's
  `${env:VAR}` and the Copilot file's references. Past either, it refuses the file, naming it and
  the field, and never builds more.
