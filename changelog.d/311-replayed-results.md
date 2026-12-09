### Fixed

- A resumed run's replayed tool results now count toward `[limits] run_results_mb` again, in
  the order the run first got them, so a suspension no longer gives a script a second
  allowance. A result counts as the `size` its journal record holds: its canonical JSON.
- A resumed run keeps the `run_results_mb` it started with, as it keeps `calls_per_run`: a
  limit lowered while it waited no longer stops its replay as a divergence.
