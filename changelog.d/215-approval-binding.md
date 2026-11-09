### Added

- Approval binding (APP-003, `callgate_gate::approvals`): an approval token authorizes one
  item of one request, for one tool, arguments hash, run and user, before its expiry, once.
  It is HMAC-SHA256 under `callgate.approval-key`, a ring of 1 to 8 keys, where the first
  signs and the others verify until they expire.
- Approval requests are rendered from the real call and its decision. Every argument is
  escaped and kept on its item's line, and a value over 200 characters is cut with a pointer
  to `callgate approvals show`.
- The model-facing code `approval_expired`.
- The approval engine (APP-003): pending requests as rows beside the journal, decided once
  and each approved item spent once by compare-and-set in the store; a seal that refuses a
  request whose binding was changed in the store; expiry; and the journal's `approval` and
  `approval_invalid` records, which `callgate runs show` lists. The engine is not yet called:
  an ask stays `approval_unavailable` until APP-005 brings the channels.
- `callgate serve` and `callgate doctor` need `callgate.approval-key` exactly when approvals
  are in use: the policy can ask and `[approvals] channels` names a channel. `serve` creates
  the key in the keychain. It names the key, with how to create it, where the `env` and `file`
  backends lack it, and stops on a ring that does not parse or whose signing key has expired.

### Changed

- Every run's `run_started` names its user, `local`, the one local principal until callers
  authenticate.
