### Fixed

- `callgate doctor`'s `client_wiring` check fails for a client whose callgate entry names a
  config (`--config`, written by `init` since #178) that does not exist, cannot be read or does
  not load, naming the file and its first problem (#189, DX-005). It reported such a client as
  wired, while that client's `serve` failed at once.
