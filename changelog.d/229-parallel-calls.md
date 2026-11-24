### Added

- Parallel tool calls from a script, host side (EXE-006): the sandbox protocol's
  version 2 adds the `calls` message, every call of one `asyncio.gather`. The host
  decides each call of a batch before it sends any, sends the allowed ones at once,
  asks once for the batch's asking calls (one approval request, each item bound on
  its own), and gives the worker the results in `seq` order. A call is decided only
  once every earlier call's outcome is in. At most 64 calls are in flight, and a
  batch that would pass `calls_per_run` ends the run with none of it sent.
