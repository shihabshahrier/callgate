### Added

- Labels decide calls (GAT-003): the gate decides each call with its tool's labels, from the
  operator's `[[label]]` entries, else a trusted server's annotations, else the pessimistic
  default, plus the `when` entries that hold. `tool.sources` and `tool.sinks` evaluate
  normally, and each decision record lists the labels with their kind and where each came
  from. `callgate runs show` shows them, and `callgate tools` says `labels_in_effect: true`.
- `cargo xtask bench-check` times `Gate::check` with a 200-rule policy (`gate_check`)
  against overview.md's budget, p99 under 100 µs.

### Changed

- **From Phase 1:** a condition that reads labels is no longer evaluated fail-closed: it
  evaluates with the call's labels. A tool nothing labels, on a server without
  `trust_annotations`, carries the pessimistic labels, all six built-in ones: sources
  `untrusted` and `private`, sinks `write`, `egress`, `public` and `destructive`. A Phase 1
  rule on `"private" in tool.sources` or `"public" in tool.sinks` so still treats it as
  private and as publishing.
- Comparisons in policy conditions are typed: `==`, `!=`, `in` and orderings across types
  are an evaluation error, which never loosens a decision, except `== null` and `!= null`.
  Equality and `in` check the types of list and map elements at every depth too.
- `[[label]]`, `[label_kinds]` and `trust_annotations` no longer warn in `callgate check`.

### Security

- `callgate-policy` and `callgate-gate` refuse clock, file, network and environment calls
  in a `clippy.toml`, and a test that parses their sources refuses any path through the
  standard library's file, network, environment, process, thread, OS, I/O, channel and
  clock modules, its random hash state, `tokio`, `rand`, `getrandom` and `chrono`. So a
  decision depends only on the policy and the call.
