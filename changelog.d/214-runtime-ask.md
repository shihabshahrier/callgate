### Added

- Runtime ask (APP-002): a call that an approved plan does not cover asks a person when it runs,
  with a request of its own. This is a call whose arguments differ from the plan's, a call from
  a site the plan could not bind, or the same call made a second time. Coverage is exact: the
  tool, the hash of the call's canonical arguments, the run and the user. A plan item covers one
  call. No plan or approval turns a call the policy denies into an allow, whether a deny rule,
  no matching rule or a spent budget refused it.
- Each allow's decision record says what allowed the call (`allowed_by`). It is `"rule"` when
  the policy's rules allowed it with nobody asked. It is `"plan"` when the run's approved plan
  did, and `"approval"` when a person approved the call's own request, each with its
  `approval_id`. `callgate runs show --json` shows it.

### Changed

- `callgate policy test --json` and `policy explain --json` give `allowed_by: "rule"` for a call
  the policy allows, as its decision record does; it was `null`.
