### Security

- A script from the model could make the script worker overflow its stack: a syntax tree as deep
  as the script is long, from one of #486's error-recovery shapes or from valid Python such as
  20,000 unary operators, was walked and dropped by recursion before the interpreter's own bound,
  on the stack the worker inherits from `callgate serve`. The worker died (`SIGSEGV`), and the
  caller got `internal_error`; with no approval channel any script up to 1 MiB reached it, and in
  a debug build so did scripts the plan accepts (#495). The worker now measures the tree before
  anything walks it, refuses a tree deeper than 22,000 levels itself, takes every tree apart
  without recursion, and serves on a 64 MiB stack of its own, so its answers do not depend on the
  `ulimit -s` `callgate serve` was started with. Its refusal is the plan's own, `script_error`
  naming the depth, recorded in the journal as the plan records one; the sandbox protocol goes to
  version 4 for it (the `too_deep` failure kind), so a worker and a host of different versions
  refuse each other at the handshake. A recording made before this change of a script past the
  bound, which Monty answered then as "too deeply nested" (`failure: syntax`), now replays as a
  mismatch, since the worker refuses the script first; no call is sent either way.
