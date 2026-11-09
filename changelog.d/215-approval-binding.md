### Added

- Approval binding (APP-003, `callgate_gate::approvals`): an approval token authorizes one
  item of one request, for one tool, arguments hash, run and user, before its expiry, once.
  It is HMAC-SHA256 under `callgate.approval-key`, a ring of 1 to 8 keys, where the first
  signs and the others verify until they expire.
- Approval requests are rendered from the real call and its decision. Every argument is
  escaped and kept on its item's line, and a value over 200 characters is cut with a pointer
  to `callgate approvals show`.
- The model-facing code `approval_expired`.
