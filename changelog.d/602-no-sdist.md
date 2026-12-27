### Changed

- 0.0.1 packaging: PyPI gets the wheels only, with no sdist. A source distribution of the maturin `bin` package cannot build `callgate-schema-worker`, another crate's binary, so an install from it would have no schema worker; other platforms install with `cargo install callgate-cli callgate-schema`, at the same version (#602). The Linux musl binaries are built with the distribution's musl C compiler, and the release build checks that each is static.
