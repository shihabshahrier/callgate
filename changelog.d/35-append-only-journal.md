### Added

- The journal (JRN-001, `callgate-journal`): append-only, hash-chained per run, with run, call, decision and result records. Hot-path writes are queued for a batching writer (never dropped, blocking only on a full queue); decisions are stored before `Gate::check` returns. Redacted calls store keyed MACs instead of plain hashes. A store error marks the run `journal_error`. Stores: in memory and SQLite (WAL, full sync, append-only triggers); `render` gives stable text for snapshot tests.
