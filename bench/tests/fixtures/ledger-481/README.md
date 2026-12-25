# Ledgers a run wrote itself before #481

Fixtures for `test_ben_001_ledger.py`'s tests of the architect's ruling on
#481 (8042999380): ledgers whose lines a run wrote itself, one per response,
at the response's time and with no `entry`, as `main`'s code wrote them
before #481, with the results directories of those runs.

- `own-run/`: one round (`own-run-481`, 3 records) and the ledger it wrote
  (`spent.jsonl`, 6 lines: two responses an attempt).
- `rerun/`: one round (`rerun-481`) run twice into two directories, both
  writing one ledger (`spent.jsonl`, 8 lines): `stopped/` stopped at its cap
  in its second attempt (2 records, the second costing nothing), and
  `rerun/` ran it again whole (3 records).

How they were made: the bench at `main` `85e13ceb` (before #481), its test
helper `paid_round` (`tests/test_ben_001_ledger.py`: 3 single-call dogfood
tasks in C2, the real callgate behind the test wrapper, the fake provider
answering as the recorded one), `CALLGATE_BIN` a debug build of the
#445 follow-up's branch (its Rust differs from `main` only in `runs show`).
`own-run` with a fresh ledger and a total of 100; `rerun` in another home
with a fresh ledger, first with a cap of 1.6 times the first attempt's cost
(exit 5), then again with no cap to speak of. Only `results.jsonl` and
`manifest.json` of each results directory are kept. No key is in them.
