### Added

- The journal counts each redacted call, rejected call, decision or result it writes with
  no MAC key, the defensive path that startup prevents (#70):
  `Journal::redacted_without_mac_key`, beside `Journal::queue_waits`, and an error-level log
  event at most once a minute, with no argument or result value. OPS-003 is to export it as
  `callgate_journal_redacted_without_mac_key_total`.
