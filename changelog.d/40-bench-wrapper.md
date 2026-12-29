### Added

- `callgate bench run` and `callgate bench report` start the benchmark harness of callgate's
  repository against the callgate that was run (#40). They find the harness, start it with uv in
  its locked environment and pass it every argument; its output and exit status are its own.
