### Added

- Every downstream call carries its idempotency key (JRN-004), on passthrough, `call_tool`
  and script calls, as `_meta["io.callgate/idempotency-key"]`: the SHA-256 of the
  canonical `[run_id, sequence, tool, args_hash]`, from the plain arguments even when the
  journal keeps them redacted.
