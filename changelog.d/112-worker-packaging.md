### Changed

- `callgate-cli` ships two binaries, `callgate` and `callgate-worker`, and every package holds
  both side by side: `cargo install callgate-cli callgate-schema`, the PyPI wheel and the npm platform packages
  (#112). `callgate serve` finds the worker next to itself. The `callgate-worker` crate is now
  the worker's library, published with `callgate-cli`.
