### Added

- The container image's build (OPS-004, #692): callgate's four static binaries, the license
  files and the CA roots on an empty base, run as an unprivileged user. It is built and tested
  for linux/amd64 and linux/arm64; no registry has it yet.

### Fixed

- A `callgate.toml` that is there but cannot be reached, for example in another user's
  directory, is reported with the system's error. Every command said "no config found".
