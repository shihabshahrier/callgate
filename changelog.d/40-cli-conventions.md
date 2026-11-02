### Added

- Every command takes `--json` (one JSON document on stdout, also on failure), `--quiet`
  (nothing on stdout on success) and `--color auto|always|never` (honouring `NO_COLOR`), as
  DX-001 sets out. `callgate check --json` reports every problem with its file, line,
  column, message and hint. `docs/reference/cli.md` documents the commands, their exit
  codes and their JSON.

### Fixed

- The command-line tests build without warnings on macOS: helpers used only by Linux-only
  tests are compiled only on Linux.
