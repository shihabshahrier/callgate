### Added

- The release workflow: a merge that raises the version builds every artifact, waits for the commit's CI, and publishes on crates.io, PyPI, npm and GitHub, each after the owner's approval. The GitHub release has an archive of the four binaries for each platform, an SBOM for each binary, `SHA256SUMS`, and an installer for macOS and Linux that checks what it downloads (TRU-004, #538).
