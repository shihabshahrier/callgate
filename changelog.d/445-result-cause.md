### Added

- `callgate runs show --json` gives each call's result its `cause`: why a `server_unavailable` call
  was not made, one of the causes callgate names for that code, or `null`. callgate-bench reads
  `stopping` as a call that was never sent, so it adds no time (#445).
