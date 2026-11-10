### Added

- Approval binding (APP-003, `callgate_gate::approvals`): an approval token authorizes one
  item of one request, for one tool, arguments hash, run and user, before its expiry, once,
  whichever key signed it. It is HMAC-SHA256 under `callgate.approval-key`, a ring of 1 to 8
  keys, where the first signs and the others verify until they expire. A key's expiry is
  strict RFC 3339. When anything in a call's arguments is redacted, the approval binds their
  MAC under the journal MAC key instead of their hash, as the call's record does, so no plain
  hash of a redacted value is shown, stored or journaled.
- Approval requests are rendered from the real call and its decision. Every argument is
  escaped and kept on its item's line. A key or value over 200 characters is cut with a
  pointer to `callgate approvals show`, a line shows at most 50 arguments, and a string that
  reads as `true`, `false`, `null` or a number, an object and an array are quoted.
- `callgate_proto::text::raw_chars`, the fail-safe rule for showing untrusted text: only
  letters, marks, numbers, punctuation, symbols and U+0020 that are not default-ignorable are
  raw, and a mark only up to the third in a row. Approval requests follow it.
- The model-facing code `approval_expired`.
- The approval engine (APP-003): pending requests as rows beside the journal, decided once
  and each approved item spent once by compare-and-set in the store; a seal over each item's
  binding, the request text and the item's detail, which refuses a request changed in the
  store as `tampered` before it is shown, answered or journaled; expiry; and the journal's
  `approval` and `approval_invalid` records, which `callgate runs show` lists. A `why` names
  the run of the conversation that read each label when it is another run. No request is made
  once the signing key has expired. The engine is not yet called:
  an ask stays `approval_unavailable` until APP-005 brings the channels.
- `callgate serve` and `callgate doctor` need `callgate.approval-key` exactly when approvals
  are in use: the policy can ask and `[approvals] channels` names a channel. `serve` creates
  the key in the keychain. It names the key, with how to create it, where the `env` and `file`
  backends lack it, and stops on a ring that does not parse or whose signing key has expired.

### Changed

- The CLI escapes untrusted text by `raw_chars`, so variation selectors, tags, spaces other
  than U+0020, private-use and unassigned code points and a fourth stacked mark are escapes
  now too.
- A script sees an expired approval as `approval_expired`, its own error kind, still raised
  as `PermissionError`.
- Every run's `run_started` names its user, `local`, the one local principal until callers
  authenticate.
