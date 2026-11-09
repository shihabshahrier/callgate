### Added

- Per-tool calling modes (EXP-004): `[expose] code_only` and `direct_only` tool patterns. A
  code-only tool is in no direct listing and a direct call to it is refused with
  `not_callable_directly`; a direct-only tool's stub says so and a script's call to it is
  refused with `not_callable_from_code` (`PermissionError` in the script). Both are refused
  before the gate and journaled. `callgate tools` shows each tool's real `calling_mode`.
- `[expose] mode = "hybrid"`: the meta-tools, plus the tools `[expose] direct` names.

### Changed

- **From Phase 1:** `check` accepts `hybrid`, and `[expose] direct` no longer warns.
- A call refused before the gate is stored in the journal before its answer goes out.
