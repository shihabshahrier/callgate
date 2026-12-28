### Added

- Fuzzing for the approval parsers (TRU-003 for APP-003): `approval_token` (the token's
  form, `callgate_gate::approvals::TokenForm`), `key_ring` (`callgate.approval-key` and
  `callgate.resume-key`, `callgate::KeyRingText`) and `request_state` (an MCP client's
  `requestState`, `callgate::RequestState`), each with seeds and an allocation bound, and
  in the nightly run.

### Changed

- A key ring secret with more than 8 lines is refused before its lines are collected, and a
  key field longer than a key's 44 base64 characters is refused before it is decoded. The
  refusal now says the ring "holds more than 8 lines" instead of giving the count.
- A `requestState` longer than 2,048 characters is refused before it is decoded. What
  callgate writes is about 250 characters, so no client that echoes it back sees a change.
