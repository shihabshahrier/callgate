### Fixed

- The criterion benches' `execute_code` rows check each script with
  `callgate-typecheck` before it runs, as `serve` does, so their latency is
  the one a user gets; `Bench::open` takes the checker's path, and the
  benches stop before their first row when it does not answer
  (`Bench::type_check_runs`) (BEN-001, #661).
