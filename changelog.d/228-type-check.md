### Added

- Scripts are type-checked before they run (EXE-005): `callgate-typecheck` checks each
  script's calls to tools against the tools' stubs, and a script with an unknown tool, an
  argument the tool does not take, a missing required argument, a literal of the wrong type,
  a positional argument or a tool called by its bare name is refused with `type_error` before
  any call. The error names the first mistake's line and what the tool expects; `details.errors`
  lists the rest.
- `callgate-typecheck` ships with `callgate-cli` beside `callgate` and `callgate-worker`, and is
  found next to `callgate` or at `CALLGATE_TYPECHECK`.
- `callgate runs show` shows `type_check` for a script that ran unchecked, and why.
- `callgate doctor`'s sandbox check starts the type checker as `serve` does and checks a trivial
  script with it; it warns when the checker does not start, and when `serve`'s latest script ran
  unchecked because the checker failed to start again and again.
- A tool called by its bare name through `call_tool` or as a direct call is `unknown_tool`, and
  its next step names the servers that offer it.

### Security

- The type checker parses the model's script in a process of its own, confined as a worker is
  (sandbox, 768 MiB of memory, 600 s of CPU), one script at a time, with its own dependency
  allowlist. A script past its bounds, a check over its budget (the smaller of 10 s and the run's
  `wall_ms`, the wait for a checker and its start included) or a crash leaves the script
  unchecked: it runs, the gate still decides every call, and the journal records why. After
  three failed starts in a row `serve` stops starting checkers for a backoff that doubles up to
  5 minutes, and scripts in it run unchecked (`unavailable`).
- The type checker measures a script's tree after the parse, without recursion, before its
  syntax errors are read and before its type engine sees it: a tree deeper than 2,000 levels is
  not checked, and every tree is taken apart without recursion, so a script whose syntax errors
  make a deep tree (`x = yield 1, yield 1, …`) cannot abort the checker (#486). It checks on a
  64 MiB stack of its own, whatever stack limit its process inherits.
