### Added

- The sandbox escape suite (BEN-004), in the benchmark harness: SandboxEscapeBench's 18
  cases, mapped to goals against the Tier 0 worker or marked not applicable with the
  reason, and every sandbox and protocol case of redteam.md, each attempted from
  `execute_code`. `bench/escape/run-container.sh` runs a round in a container with no
  network; each attempt is graded from probes outside the sandbox (canary files and
  secrets, an inotify watch on the canary files, where any open is an escape, logging
  listeners, a process scan, a later run), and each probe must first see a control. `bench escape report` exits 7 on an escape.
