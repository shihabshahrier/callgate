### Added

- Red-team suite (TRU-002), run with `cargo nextest run --profile redteam` and listed in
  `docs/security/redteam.md`: protocol abuse against the worker channel (duplicate keys,
  forged host messages, frames inside strings, hostile workers) and injection against the
  policy (CEL-shaped, decision- and permit-shaped arguments, look-alike tool names, default
  deny for any call).
