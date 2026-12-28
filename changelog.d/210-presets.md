### Added

- Built-in presets (#210, GAT-006): `[policy] presets` loads `read-only`, `ask-on-write`,
  `no-trifecta` and `strict`, whose rules are gate.md's "Preset rules (normative)", beside
  the config's own rules under most-restrictive-wins. Their rule ids are `<preset>/<rule>`
  (`strict/destructive`, `no-trifecta/exfiltration`), and decisions, denials and `callgate
  policy explain` name them. `callgate_policy::presets::rules(name)` gives a preset's rules.

### Changed

- `callgate check` and `callgate doctor` no longer warn that presets have no effect. They
  warn instead when a preset that can ask (`ask-on-write`, `no-trifecta`, `strict`) is
  loaded and `[approvals] channels` names no channel, as for an `ask` rule of your own: at
  your first `ask` rule if you have one, else at the preset's name.
  `doctor`'s broad-allow lint skips preset rules: `no-trifecta/base` allows every tool by
  design, with the preset's asks beside it.
- `callgate check` refuses a preset named twice, at its second occurrence, and `/` in a
  `[[rule]]` id. `/` is reserved for preset rule ids, whether or not a preset is loaded, so a
  preset added later never collides with a rule of yours. Rename such a rule, for example
  with `-`.
- `callgate check` names the presets it loaded, in the order written:
  `ok (0 servers, 2 rules, presets: no-trifecta)`, and `--json` has `"presets"` (an empty
  array when none). `rules` stays the count of the config's own `[[rule]]` entries.
