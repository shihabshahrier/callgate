### Added

- `callgate --version`, and `callgate check [FILE]` (default `./callgate.toml`), which validates a `callgate.toml` strictly (unknown keys are errors, 1 MiB limit) and reports each problem as `<file>:<line>:<column>` with a hint. It follows `include = [...]` to files holding `[[label]]`, `[label_kinds]` and `[[rule]]` (at most 32, each at most 1 MiB), and reports errors in them with their own path and position. It starts no servers and resolves no secrets. Exit status: 0 valid, 1 invalid, 2 usage error.
