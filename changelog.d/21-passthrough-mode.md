### Added

- Passthrough mode (EXP-003): with `[expose] mode = "passthrough"`, `callgate serve` lists
  every downstream tool as `<server>__<tool>`, with its description and schemas unchanged,
  and sends each call through the gate. Each call is a run of its own in the journal: the
  run, the call, the gate's decision and the result. A call the policy does not allow
  never reaches its server.

- Errors for models (DX-002's type, `callgate_proto::errors`): refusals and failed calls
  come back as tool results with `isError: true`, a short text and `structuredContent`
  with `code`, `message`, `reason` and `next`. A denial names the rule that decided and its
  reason. The codes are listed in `docs/reference/errors.md`.

- The journal opens at `[journal] store = "sqlite:<path>"`, by default
  `callgate/journal.db` in the user data directory. Run records carry their mode and the
  client's name.

### Changed

- `callgate check` refuses an unknown `[expose] mode`, a `[journal] store` that is not
  `sqlite:<path>`, and, in every mode, a server name that contains `__`.

- `callgate serve` refuses to start in `hybrid` mode until EXP-004.

### Security

- The journal MAC key (`callgate.journal-mac`) is loaded when redaction can apply. A
  missing key is generated where the secrets backend can store it; otherwise startup fails
  and says how to create it, never printing a value.

- A call to a tool that is not offered is refused before the gate and still journaled: a
  run with a `rejected` call that keeps the requested name (bounded) and the arguments'
  hash, never the arguments.

- Errors for models never carry callgate's own messages about a failed call, which can
  name host paths and secrets; only a server's own protocol error text is passed on.
