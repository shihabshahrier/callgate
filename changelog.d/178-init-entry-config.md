### Fixed

- `callgate init` points each client at `callgate serve --stdio --config <file>`, with the
  new config's canonical path (#178, CON-002). Before, the entry had no `--config`, so a
  client that started callgate in another directory (a user-scope server in any project)
  found no config, and `init --config <file>` worked only for the user config directory.
  An entry an earlier `init` wrote still counts as callgate's for `init`, `--undo` and
  `doctor`.
- `init` checks that the config's directory exists before it stores any secret, so a
  failed write no longer stores secrets and then removes them.
