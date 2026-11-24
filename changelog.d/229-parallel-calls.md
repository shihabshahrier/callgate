### Added

- Parallel tool calls from a script (EXE-006): `await asyncio.gather(svc.a(), svc.b())`
  runs the calls at once. A call written inside `gather(...)`, or awaited, is a future;
  every other call is a value, as before. The worker sends a gather's calls as one
  `calls` message (sandbox protocol version 2), at most 64 together. The host decides
  every call of a batch before it sends any, once it has every earlier call's outcome,
  sends the allowed ones at once, asks once for the batch's asking calls (one approval
  request, each item bound on its own), and gives the results back in `seq` order. A
  batch that would pass `calls_per_run` ends the run with none of it sent.
- `gather(..., return_exceptions=True)` is not supported yet: Monty's `gather` takes no
  keyword arguments. A refused call in a `gather` raises at the `await`.
