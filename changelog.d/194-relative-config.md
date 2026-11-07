### Fixed

- `callgate doctor`'s `client_wiring` check warns for a client entry whose `--config` is a
  relative path, and does not judge that file (#194, DX-005). The client resolves it from the
  directory it starts `serve` in, so a check from `doctor`'s own directory could pass or fail
  wrongly. `init` always writes an absolute path; only hand edits are affected.
