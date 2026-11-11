### Added

- Run taint (#208, GAT-004): a run remembers the source labels of every result it has read,
  and `run.seen(label)` tests them in any form (`run.seen("x")`, `"x" in run.seen`,
  `run.seen.size()`). A result adds its tool's source labels as resolved for its arguments,
  also for an `isError` result or a JSON-RPC error from the server, before the result reaches
  the script; callgate's own refusals and failures add nothing. A direct call is a run of its
  own, with no taint.
- Each decision record lists the run taint it read (`run_taint`, also in `runs show --json`),
  each result the labels it added (`labels_added`), and a `callgate.read_output` record the
  source run's taint the read added.
- An approval request's `why` names, for each label of the run's taint, the call that first
  added it.

### Changed

- `run.seen` is no longer evaluated fail-closed, and `callgate check` no longer warns about
  it. Conversation taint (`conv.seen`) still is, until GAT-005.

### Security

- A kept output carries its run's taint, so reading it in a later script does not shed the
  taint of the run that printed it.
