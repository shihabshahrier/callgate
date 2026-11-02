### Added

- The gate (GAT-001, `callgate-gate`): `Gate::check` evaluates the policy, writes one decision record before it returns, and issues a `Permit` (not constructible, cloneable or defaultable outside the crate) only for an allow whose record was written; a failed record denies. Until approvals exist, ask is denied with `approval_unavailable`. `args_hash` is the SHA-256 of the canonical arguments (RFC 8785 with exact integers of any size); `policy_hash` ignores rule order.
- Every way into a downstream call goes through `Gate::check` (GAT-001): passthrough and
  code mode's `call_tool`, over stdio and HTTP, and scripts, including calls a compromised
  worker makes up. Each call that reaches the gate leaves exactly one decision record, and
  only an allowed call reaches its server. End-to-end tests check this on every path.
