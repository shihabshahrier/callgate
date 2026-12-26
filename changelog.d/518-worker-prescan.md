### Changed

- With no approval channel, `execute_code` now refuses the scripts the plan already refused: more
  than 200 levels of brackets and blocks, a statement chaining more than 10,000 operators or
  10,000 attributes, calls and subscripts, or a tree the pre-scan finds deeper than 22,000 levels
  (#518). Before, such a script reached the worker unread by any plan and ran if Monty accepted
  it. The answer is the plan's own `script_error`, in its words, and the run ends in the journal
  as the plan's refusal does, so a script has one answer with or without a channel. A stored run
  replayed is read the same way.

### Security

- The script worker parsed a script with no bound but its 1 MiB size. The parser grows its own
  stack in 1 MiB segments, outside the allocator that `[execute.limits] memory_mb` counts, so a
  1 MiB script nested to the end could hold up to 1 GB while it was parsed in a release build
  (2.2 GB in a debug one), and eight workers could hold eight times that at once (#518). The
  worker now runs the plan's token pre-scan first, the same one the plan and the type checker
  run (`callgate_proto::prescan`, `Bounds::PLAN`), and a script past one of its bounds is never
  parsed. The worker answers a `failed` of the new kind `past_bound`, naming the bound and the
  count it reached, which the host reads strictly; the sandbox protocol goes to version 5 for it,
  so a worker and a host of different versions refuse each other at the handshake. A `too_deep`
  failure now also names no depth deeper than a script of 1 MiB can be.
