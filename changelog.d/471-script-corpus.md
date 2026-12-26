### Added

- `bench corpus RESULTS OUT` writes every `execute_code` script of a round's C2 and C3 dogfood
  attempts to a new file, one JSON line each, with its task, attempt and how its run ended, for the
  type checker's corpus (#471). It reads the round's transcripts as untrusted text, strictly and
  within size caps, takes no path from them and runs nothing in them.
