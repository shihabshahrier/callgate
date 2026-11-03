### Added

- Every command takes `--json` (one JSON document on stdout, also on failure), `--quiet`
  (nothing on stdout on success) and `--color auto|always|never` (honouring `NO_COLOR`), as
  DX-001 sets out. `callgate check --json` reports every problem with its file, line,
  column, message and hint. `docs/reference/cli.md` documents the commands, their exit
  codes and their JSON.
- With `--json`, every command fails with one error document, `{"error": {"code", "message"}}`,
  next to its own fields. The codes are the CLI's own, apart from the model-facing catalog,
  and `docs/reference/cli.md` lists them per command (#108).
- `callgate tools list` lists every configured server's tools as `server.tool` with their
  resolved labels (which the gate does not use yet, Phase 2) and calling mode; `callgate tools search <query>` ranks them as the
  `search_tools` meta-tool does; `callgate tools show <tool>` prints a tool's stub, its
  schemas and its labels. Untrusted descriptions are shown escaped.

### Changed

- `callgate secrets --json` reports an invalid config as `config_invalid`, the code every
  command shares, instead of `invalid_config` (#108).

### Fixed

- The command-line tests build without warnings on macOS: helpers used only by Linux-only
  tests are compiled only on Linux.

### Security

- What the CLI prints from untrusted text (a config's keys, a server's messages in the
  logs) reaches the terminal with every control character but newline, and every invisible
  or reordering character (bidi controls, zero-width characters, line separators),
  escaped. `--json` output escapes DEL, C1 and those characters as `\uXXXX` (#131, #133).
