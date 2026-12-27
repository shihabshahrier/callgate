### Fixed

- An approval request whose row in the store cannot be read no longer hides the others (#588).
  `callgate approvals list` lists the rest, names it and exits 1 with the new code
  `approval_unreadable`; `approvals watch` names it once on stderr; an answer to it is refused with
  the same code. Its call waits as for any request and is refused at its expiry, and its run's
  journal says why (`approval_invalid` with `undecodable` or `wrong_type`). Before, one such row
  made every listing fail, and its run was claimed again and again and never ended.
- A call whose arguments could not be stored for approval and read back is refused with
  `invalid_arguments` before anyone is asked: arguments of a call that asks nest at most 123 deep.
