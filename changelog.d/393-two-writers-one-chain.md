### Fixed

- A run resumed by one `serve` process after another appended to its journal chain no longer
  fails with `journal_error` (JRN-001, #393). Several processes can share one store, so a run
  stored by A, resumed by B and resumed by A again has records from both. The journal writer
  now drops what it keeps for a run once it stores the run's `run_finished` or `suspended`
  state, and when a live run loses its claim to a resume in another process. When the store refuses an append because the index is taken, the writer reads the
  run's stored head, builds the same records on it, and appends once more; it logs that at
  `info`. A second refusal, or any other store failure, still fails the run. The store's
  primary key still keeps two entries from sharing an index, so the chain never forks.
