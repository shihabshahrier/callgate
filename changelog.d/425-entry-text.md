### Changed

- `callgate runs show` checks the run's journal chain (#425). `--json` has a new `chain` field, and a
  run whose journal does not verify is shown marked, with exit status 1. Before, a changed entry was
  shown as the record. The id asked for decides whether a run or a grant is shown.

### Fixed

- A journal entry's stored text is now covered byte for byte (#425). A text changed to one that reads
  as the same value, such as one with a repeated key, passed the chain check; a resume,
  `callgate replay` and `runs show` now refuse the entry. A run an earlier build journaled is refused
  too if one of its entries holds a number written with a fraction or an exponent in another form
  than callgate's (`1.50`, `1e3`), or keys past U+FFFF that sort otherwise.
