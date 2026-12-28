### Fixed

- On macOS, a client in launchd's session (an app started from the Dock or
  Finder, a launchd agent, a CI job) could be hung up (`SIGHUP`), with every
  process of its group, when a `serve` it started ended while a process of
  that group was stopped: a worker, schema worker or type checker that
  outlived `serve` was adopted inside the client's group, and its exit could
  make the group count as orphaned. Every child the executor starts now
  leads a process group of its own, in `serve`'s session (DX-001, #629).
