### Fixed

- `callgate init --help` names goose's `config.yaml` among the files `init` reads, and says
  that a goose `env_keys` entry, like a VS Code input, becomes a secret the store must already
  hold (#762). `init` has read goose since #17; only its help had not followed.
