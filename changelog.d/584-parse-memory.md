### Security

- A script could hold memory outside its `memory_mb` by handing text to Python's parser while
  it ran (`eval`, `exec`, an annotation written as text): the parser's stack segments are not
  counted by the interpreter's allocator, and a worker's only other bound was a flat 4 GiB of
  address space (#584). Now a script's worker is started with the `memory_mb` of its runs and
  confines itself on Linux to an address space that follows it: the allocator's ceiling for
  that limit, the worker's stack and a measured fixed part of 96 MiB (717 MiB at the default
  256 MiB in a release build). The worker checks the limit from both sides once it is set, and
  refuses a run that asks for more memory than it was started for. A parse that the bound
  stops ends its run as the memory limit, in words of its own: the worker ran out of memory,
  and code a script parses while it runs takes room too. A parse that runs into a guard page
  of the parser's stack first still ends as `internal_error` (#599). Either way only that run
  ends, and the worker is replaced.
- On macOS 15.4 and later (Darwin 24.4), in an arm64 build, the script worker, the type checker
  and the schema worker now each have an address-space limit, the number each has on Linux counted from what
  it has mapped when it confines itself, checked from both sides once set (#584). Before
  macOS 15.4 none is set, since an exec under a limit can panic those kernels and the Seatbelt
  profile allows one exec: nothing bounds what a worker holds outside its memory limit there,
  and `callgate doctor` and `callgate check` say so. An x86_64 build sets none on any macOS,
  since under Rosetta 2 the kernel refuses the limit an x86_64 worker sets, and `doctor` and
  `check` say so with that reason (#623).

### Changed

- `callgate-worker` now needs `--memory-mb <M>` to serve, `M` from 1 to 4096; anything else
  stops it before it is ready. `callgate-worker probe` is unchanged. `callgate_exec`'s
  `PoolOptions` has a `memory_mb` (256 by default), and a pool refuses a run with a larger
  memory limit (`ExecError::MemoryAbovePool`). A run whose worker ran out of memory has
  `worker_out_of_memory` set on `RunOutcome::Failed`. `callgate_confine::address_space_rule`
  gives the rule by which a macOS kernel release gets the limit, and `callgate_exec`
  re-exports it.
- A stored run resumed after `memory_mb` was lowered keeps the limit it started with: it runs
  on a worker started for that limit, in a place of the pool, and the place gets an ordinary
  worker after it (`WorkerPool::run_resumed_started_by`). A new run above the pool's limit is
  still refused.
- A schema worker whose allocation the system refuses before its own 512 MiB count, as the
  address-space backstop can on macOS, now ends as its memory limit (exit status 7), not by
  abort: the compile is tried once more in a fresh worker, and a second limit refuses the
  schema, as on Linux.

### Fixed

- A resumed run that passed one of its limits was told the limit of the `serve` that resumed
  it, not the one it was held to: a run stored under `memory_mb = 512` and resumed under 256
  heard 256. A `limit_exceeded` answer now names the value enforced on that run, which for a
  resumed run is the limit it carries from its start (`wall_ms`, `cpu_ms`, `memory_mb`,
  `recursion`, `calls_per_run`).
