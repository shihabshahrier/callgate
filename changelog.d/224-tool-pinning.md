### Added

- Tool pinning (CON-004). `callgate.lock`, beside the config, pins each tool by the SHA-256
  of its name, title, description, schemas and annotations. A tool that is new, or changed
  since it was pinned, is quarantined: it is hidden from `tools/list`, `search_tools`,
  `get_tool` and the script stubs, and every call to it is refused before the gate with
  `tool_quarantined`, which names what changed and never the new values.
- `callgate tools diff [<tool>]` shows each quarantined tool's pinned and listed values, and
  `callgate tools accept <tool> [--hash <pin>] | --all` pins what was reviewed. Neither starts
  a server. A running `serve` picks up an accepted tool from its next request.
- `callgate init` writes the first `callgate.lock`, pinning what each imported server lists.
- `callgate doctor` lists quarantined tools, and fails its config check on a lock that does
  not parse. Stub headers carry the lock's hash.

### Changed

- **From Phase 1:** a config with no `callgate.lock` has every tool quarantined. Run
  `callgate tools list`, review with `callgate tools diff`, and pin with `callgate tools
  accept --all`. A server added to a config later is quarantined the same way.
- `callgate tools list` and `search` leave quarantined tools out, and record what changed in
  the journal's store.

### Security

- A rug pull, a server changing a tool after it was trusted, no longer reaches the model or
  the server: the changed tool waits for an operator. Nothing a model, a script or a tool
  sends can write the lock.
