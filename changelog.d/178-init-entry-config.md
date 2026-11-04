### Fixed

- `callgate init` points each client at `callgate serve --stdio --config <file>`, with the
  new config's canonical path (#178, CON-002). Before, the entry had no `--config`, so a
  client that started callgate in another directory (a user-scope server in any project)
  found no config, and `init --config <file>` worked only for the user config directory.
  An entry an earlier `init` wrote still counts as callgate's for `init`, `--undo` and
  `doctor`.
- `init --config <file>` creates the directories above the file that do not exist yet, with
  mode 700 on Unix, so it can write into the user config directory on a new machine
  (#183). An `init` that stops before the config is written removes them again. A path whose
  directory cannot be used now stops `init` before it stores any secret.
