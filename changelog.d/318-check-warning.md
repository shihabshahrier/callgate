### Fixed

- `callgate check`'s warning for a condition that reads taint names only conversation taint
  (`conv.seen`), the one still evaluated fail-closed until GAT-005. Run taint is tracked
  (GAT-004) and gives no warning, and approvals are in effect (#318).
