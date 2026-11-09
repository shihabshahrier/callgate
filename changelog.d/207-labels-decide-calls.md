### Added

- Labels decide calls (GAT-003): the gate decides each call with its tool's labels, from the
  operator's `[[label]]` entries, else a trusted server's annotations, else the pessimistic
  default, plus the `when` entries that hold. `tool.sources` and `tool.sinks` evaluate
  normally, and each decision record lists the labels with their kind and where each came
  from. `callgate runs show` shows them, and `callgate tools` says `labels_in_effect: true`.
- `cargo xtask bench-check` times `Gate::check` with a 200-rule policy (`gate_check`)
  against overview.md's budget, p99 under 100 µs.

### Changed

- `[[label]]`, `[label_kinds]` and `trust_annotations` no longer warn in `callgate check`,
  and a condition that reads labels is no longer evaluated fail-closed.

### Security

- `callgate-policy` and `callgate-gate` refuse clock, file, network and environment calls
  in a `clippy.toml`, so a decision depends only on the policy and the call.
