### Changed

- The PyPI wheel holds no SBOM (#575). The one maturin wrote listed the crates of three of the
  four binaries; a true one comes with TRU-004. `cargo xtask package verify` refuses a wheel
  that holds a symbolic link, or any file but the four binaries, the metadata and the license
  files.
