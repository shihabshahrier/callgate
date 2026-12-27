### Added

- 0.0.1 packaging, not yet published: `callgate` and `callgate-cli` on crates.io, a maturin `bin` wheel on PyPI as `callgate-mcp` (`uvx --from callgate-mcp callgate`), and an npm launcher with per-platform binary packages (`npx callgate`). `cargo xtask package --check` validates them, and the manual `prerelease-build` workflow builds and smoke-tests every artifact on its own runner.
