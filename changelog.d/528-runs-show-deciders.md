### Fixed

- `callgate runs show` now says who or what decided each call, as the journal records it (#528).
  `--json` gives a decision's `allowed_by` (`rule`, `plan`, `approval` or `grant`), the
  `approval_id` of the request that decided it (allowed, denied or expired) or of the plan that
  allowed it, the `grant_id` of the grant that allowed it, and, for a call that asked first, the
  ask as `asked: {"decision_id", "rules", "code"}`, with the unanswered plan as `plan` where the
  ask has one. Before, the view dropped all of these, and an ask was replaced by its answer, so an
  allow a person approved read the same as an allow the rules made. The text view shows the same
  under each call's decision line (`allowed by …`, `request …`, `asked …`).
