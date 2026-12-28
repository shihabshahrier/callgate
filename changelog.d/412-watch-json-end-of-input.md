### Fixed

- `callgate approvals watch --json` ends when its stdin ends: it answers every line it read,
  prints no request after the end of its input, and exits 0, so a program that drives it can
  stop it by closing stdin. Ctrl-C and SIGTERM end it with 130 and 143, and stdin that cannot
  be read ends it with 1 (`io_error`) (#412).
