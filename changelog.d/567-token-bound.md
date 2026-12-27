### Security

- A script under the 1 MiB limit could end `callgate serve` (#567). A list of `yield`s nests
  through its commas, which the pre-scan's counts start again at, so the parser recursed past
  the plan thread's 64 MiB stack onto segments of its own and, when it dropped a deep argument
  there, ran out of one: every client of that `serve` lost it, and a worker died the same way.
  Now every function that parses a script refuses one longer than 64 KiB before any lexer
  runs (#580), and a script of 64 KiB puts at most 87,385 tokens under the parser however it
  is lexed. The parser takes a token in each of its recursions, and the plan's thread, each
  worker and each type checker run on a stack of twice what 100,000 tokens cost it at their
  costliest: 361 MiB of address space in a release build (806 MiB in a debug one), touched only
  as deep as a script goes. No safety property rests on the pre-scan's counts any more: the
  parser re-lexes parts of a text (`x = f"""{"""`), so the scan can miss what follows.
- `serve` read every script's plan on a thread of its own, with nothing to bound how many at
  once (#567). Now it reads at most as many plans at once as the type checker has slots, at
  most one per CPU and at most 8, and the wait for a slot and the read together stay within the
  type check's bound, the smaller of 10 s and `wall_ms`. Past it nothing of the script runs,
  and it is answered `executor_unavailable` (a plan taken up again: `run_resuming` with
  `retry_after_ms` 0), so the same call may be made again. A plan thread that cannot start
  (strict overcommit, an address-space limit on `serve`) is answered the same way, never with
  `script_error` (#580).

### Changed

- `execute_code` takes a script of at most 64 KiB (65,536 bytes), in place of 1 MiB (#580).
  A longer one is refused with `limit_exceeded` (`script_bytes`), whose text now says to pass
  larger data to a tool directly, not in the script's text. The journal keeps a script's first
  64 KiB. A run stored by an earlier build with a longer script is not taken up again, and
  `callgate replay` refuses it, naming both sizes; the refusal no longer says the journal was
  changed, since an earlier build kept such a script whole.
- `callgate runs show` and `callgate replay` name the bytes the journal kept of a cut script
  by the stored script's own length, in place of "1 MiB" (#580).
- The type checker's address space is 768 MiB plus its stack, which is sized from the token
  bound (1,129 MiB in a release build), in place of 832 MiB.
- A worker's `too_deep` failure names at most twice the token bound as its depth (200,000), in
  place of the script size plus one; its `past_bound` can name `bytes`, for a script past the
  byte bound.
