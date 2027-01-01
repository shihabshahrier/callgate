### Changed

- The `gate_check` benchmark also times `Gate::check` with the protected paths `serve`
  sets, on the same call and on a call with just under 1 MiB of text in three shapes.
  `cargo xtask bench-check` reports these cases with no budget (#801); the budgets it
  held before are unchanged.
