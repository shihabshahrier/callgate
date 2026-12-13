### Added

- The journal says why an approval channel failed. The `mcp` channel records each failure as
  `approval_delivery_failed` with one of six fixed reasons (the client was not asked, went away,
  answered with an error or another result, or callgate refused its answer, read or unread), at
  most 16 times a request; the 16th says `capped`. A client that cancels its call, or whose
  session ends, while its request is pending has gone away; `serve` stopping records nothing. The closing `approval` record gains
  `delivery_failures`, the count of such records by channel, so an expired request whose only
  channel failed no longer looks like one nobody answered. Nothing a client sends is recorded
  (#350).

### Fixed

- Many approval requests expiring at once no longer leave some of them pending: the store's
  expiry took its write lock after reading, which SQLite refuses when another write lands in
  between (#350).
