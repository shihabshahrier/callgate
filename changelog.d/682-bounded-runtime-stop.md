### Fixed

- A command no longer waits without a limit for its own threads after it has printed its answer.
  `replay`, `runs`, `grants`, `policy` and `secrets` did: a thread that did not end would have kept
  the command from exiting. `serve`, `doctor`, `init`, `tools` and `approvals` already did not wait (#682).
