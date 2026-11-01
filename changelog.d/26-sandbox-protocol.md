### Added

- Sandbox protocol v1 (EXE-001, `callgate-proto`): length-prefixed JSON messages between the host and a worker, with a strict, bounded host-side decoder (8 MiB frames, nesting of at most 64, no duplicate or unknown fields), a JSON Schema generated from the types, property tests, and two fuzz targets that run nightly. `callgate-exec::WorkerChannel` is the host's end over a worker's pipes.
