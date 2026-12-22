### Added

- `callgate runs show --json` names the limit that stopped a run as `run.limit`: `wall_time`,
  `cpu_time`, `memory`, `tool_calls`, `output`, `recursion`, `message_size` or `suspensions`,
  the name the text view shows on its status line. A run no limit stopped has no `limit` (#409).
