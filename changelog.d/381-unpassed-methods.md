### Fixed

- `completion/complete` answers `-32601` (method not found), like the resource and prompt
  methods: `serve` declares no `completions` and passes on no server's. It answered an empty
  result before (#381).

### Added

- `callgate doctor`'s `servers` check names each server that declares resources, prompts or
  completions, which callgate does not pass on to its clients, and its `--json` gives them per
  server as `not_passed_on`. interface.md says what `serve` answers and why a server's
  resources, prompts and completions are not passed on (#381).
