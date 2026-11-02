# callgate-journal

> **Pre-alpha.** An internal crate of [callgate](https://github.com/shihabshahrier/callgate), published because the `callgate` library and the `callgate-cli` tool depend on it. Its API changes without notice; use the `callgate` crate instead.

It holds the append-only journal of runs, calls, decisions and results, hash-chained per run, in memory or SQLite (JRN-001), and the gate's decision log.
