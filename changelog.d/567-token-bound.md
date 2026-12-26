### Security

- A script under the 1 MiB limit could end `callgate serve` (#567). A list of `yield`s nests
  through its commas, which the pre-scan's counts start again at, so the parser recursed past
  the plan thread's 64 MiB stack onto segments of its own and, when it dropped a deep argument
  there, ran out of one: every client of that `serve` lost it, and a worker died the same way.
  Now one bound covers every path that parses a script: a script of more than 100,000 tokens is
  refused before any parse, with or without a plan, with `script_error` ("it has more than
  100000 tokens"). The parser takes a token in each of its recursions, and the plan's thread,
  each worker and each type checker run on a stack of twice what 100,000 tokens cost it at
  their costliest: 361 MiB of address space in a release build (806 MiB in a debug one),
  touched only as deep as a script goes.
- `serve` read every script's plan on a thread of its own, with nothing to bound how many at
  once (#567). Now it reads at most as many plans at once as the type checker has slots, at
  most one per CPU and at most 8, and the wait for a slot and the read together stay within the
  type check's bound, the smaller of 10 s and `wall_ms`. Past it nothing of the script runs,
  and it is answered `executor_unavailable` (a plan taken up again: `run_resuming` with
  `retry_after_ms` 0), so the same call may be made again.

### Changed

- The type checker's address space is 768 MiB plus its stack, which is sized from the token
  bound (1,129 MiB in a release build), in place of 832 MiB.
- A worker's `too_deep` failure names at most twice the token bound as its depth (200,000), in
  place of the script size plus one; its `past_bound` can name `tokens`.
