### Added

- The gate (GAT-001, `callgate-gate`): `Gate::check` evaluates the policy, writes one decision record before it returns, and issues a `Permit` (not constructible, cloneable or defaultable outside the crate) only for an allow whose record was written; a failed record denies. Until approvals exist, ask is denied with `approval_unavailable`. `args_hash` is the SHA-256 of the canonical arguments (RFC 8785 with exact integers of any size); `policy_hash` ignores rule order.
