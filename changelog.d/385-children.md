### Fixed

- When `serve` ends on a panic on its main thread or at its early end's
  deadline, it also kills every worker, schema worker and type checker it
  started, so one in the middle of a script or a check ends with it
  (DX-001, #385).
