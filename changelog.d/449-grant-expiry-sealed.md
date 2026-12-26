### Fixed

- A scoped grant's expiry is now set once, when the grant is first made, and sealed into its
  approval request (#449). A grant made again later keeps that expiry whatever
  `[taint] conversation_ttl`, `[execute.limits] wall_ms` or `[approvals] timeout` say then. That
  happens when another `serve` takes the run up after the first was killed. A grant past its
  sealed expiry is not made again. Before, a revoked grant whose row the sweep had removed at its
  expiry came back, with a later expiry, when `serve` restarted with a longer setting and the run
  was claimed again. A sealed expiry changed in the store makes no grant and is journaled as
  `approval_invalid`.
