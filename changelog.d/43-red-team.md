### Added

- Red-team suite (TRU-002), run with `cargo nextest run --profile redteam` and listed in
  `docs/security/redteam.md`: protocol abuse against the worker channel (duplicate keys,
  forged host messages, frames inside strings, hostile workers), injection against the
  policy (CEL-shaped, decision- and permit-shaped arguments, look-alike tool names, default
  deny for any call), and resource exhaustion through `matches()` patterns (ReDoS-shaped
  patterns decide in linear time; backreferences do not load).
- Red-team cases through `callgate serve`: one secret, plain, base64 and URL-encoded, reaches
  no answer, log or journal; tool text shaped like orders, MCP messages or permits changes no
  decision; and a worker that sends a call after `done` cannot hand it to a later run.
