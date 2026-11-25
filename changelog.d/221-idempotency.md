### Added

- Every downstream call carries its idempotency key (JRN-004), on passthrough, `call_tool`
  and script calls, as `_meta["io.callgate/idempotency-key"]`: the SHA-256 of the
  canonical `[run_id, sequence, tool, args_hash]`, from the plain arguments even when the
  journal keeps them redacted.
- Code-mode runs record each call's outcome, as the script saw it, sealed with
  XChaCha20-Poly1305 in the store's `results` table (JRN-004), when approvals are in use or
  `[journal] record_results = true`. Direct and passthrough calls record none. `serve`
  then needs `callgate.result-key`, handled as the journal MAC key is, and `doctor`
  checks it.
- The new model-facing code `unknown_outcome`: a resumed run's call that was sent and
  never recorded is not sent again, and the run stops. Resuming runs comes with APP-006.
- `runs show` gives each result `replayed`, how many times a resume served it from the
  recorded results, and shows a call of unknown outcome with status `unknown`.

### Fixed

- The journal writes each decision at its own call's sequence, which the gate's call now
  carries, instead of pairing it with the earliest waiting call of the same tool and
  arguments, so two identical calls in flight cannot have their decisions swapped.

### Security

- A resume reads a run's journal only once its chain verifies: a decision deleted or
  edited in the store refuses the resume with `journal_error`, and nothing is sent.
