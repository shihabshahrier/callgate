### Fixed

- A script's call that waited for a person and was approved, then resumed after a grant came to
  cover it or the policy came to allow or deny it, now has its request's `approval` record
  journaled once, before the call is decided, as a one-call run's already had (#446). It used to
  be decided with no record of the person's answer. Nothing is spent for it: the grant or the
  rule decides the call.
- Each request of a resumed batch that a person answered now has its own `approval` record once,
  approved or denied, beside calls the gate allows outright (#503). Only the first such request
  of a run used to get its record.
