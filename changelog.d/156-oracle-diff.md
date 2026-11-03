### Added

- `cargo xtask oracle-diff <cases.json> <out.json>` decides a list of cases with callgate's
  own config loader and gate and writes each decision, so BikroyBuddy's policy oracle can be
  compared against the real gate. The input format is a contract with BikroyBuddy's oracle
  test data (`docs/reference/oracle-diff.md`, #156).
