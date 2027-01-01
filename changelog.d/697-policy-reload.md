### Added

- `serve` reads its policy again when the config file or an included file changes (GAT-009):
  `[policy]`, `[[rule]]`, `[[label]]`, `[label_kinds]` and `include` reload, seen within about
  half a second of a write, by rename or in place, through links. Each call is decided under one
  policy whole, and its `policy_hash` is that policy's. A file that does not pass `check`
  changes nothing and is logged at `error`, once per change; a file that cannot be read changes
  nothing either, is logged once, and is tried again after 1 s, doubling to 60 s. A change to any
  other section is logged at `warn` as needing a restart, once per change of what it says, and
  is not applied. Runs in flight go on, each later
  call decided under the policy in force; an answer given under another policy counts only for
  the rules it was shown with, and the call is decided again. A request, or an approved plan,
  whose policy cannot be read answers nothing. Every file a reload reads, as its
  links lead, is a protected path from then on.
- Decisions carry `asked_policy_hash` when the call's request, or its run's approved plan, was
  shown under another policy than the one in force.

### Changed

- Results of code-mode runs are recorded whenever `[approvals] channels` names a channel,
  whatever the policy says, since a reload can make it ask while a run goes on.
