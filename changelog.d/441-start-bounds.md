### Fixed

- `callgate serve` no longer hangs in its start: each step has a limit (secrets 30 s, the
  journal 30 s, the schema worker 60 s, the sweep of stored runs 60 s), shared by the parts
  of that step, so a start ends within 180 s. A step past its limit stops the start with
  `serve did not start: <step> did not end within its limit of <n> s (at <part>)`; for the
  secrets step the message adds that a locked keychain should be unlocked first. A start
  slower than 5 s logs its slowest step at `info` (#441).
- Moving the journal to its new place waits for another process's lock without holding a
  thread, so a lock held elsewhere ends the start at the journal step's limit instead of
  hanging it (#441).
- A start that fails after the approval callback began to listen stops that listener, so
  the address is free for the next start (#441).
