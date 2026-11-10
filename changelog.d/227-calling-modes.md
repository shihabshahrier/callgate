### Added

- Per-tool calling modes (EXP-004): `[expose] code_only` and `direct_only` tool patterns. A
  code-only tool is in no direct listing and a direct call to it is refused with
  `not_callable_directly`; a direct-only tool's stub says so and a script's call to it is
  refused with `not_callable_from_code` (`PermissionError` in the script). Both are refused
  before the gate and journaled. `callgate tools` shows each tool's real `calling_mode`.
- `[expose] mode = "hybrid"`: the meta-tools, plus the tools `[expose] direct` names. A
  `server__tool` name that `direct` does not list is `unknown_tool`, pointing to `call_tool`.
- The calling mode is checked where every call passes, after its lookup and before the gate,
  whichever surface or entry point made the call. In passthrough, which offers no scripts, a
  code-only tool's refusal says so instead of pointing to `execute_code`.

### Changed

- **From Phase 1:** `check` accepts `hybrid`, and `[expose] direct` no longer warns.
- A call refused before the gate is stored in the journal before its answer goes out.
