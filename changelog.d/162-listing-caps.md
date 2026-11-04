### Added

- Four limits under `[limits]` bound what one downstream server's tool listing may hold:
  `listing_mb` (default 16, 1 to 256), `listing_tools` (2,000, 1 to 10,000),
  `tool_description_kb` (64, 1 to 1,024) and `tool_schema_kb` (64, 1 to 1,024). Each page is
  checked as it arrives, and no further page is requested once a limit is passed. A server over
  a limit fails with `listing_too_large`, naming the limit, in `doctor` and `callgate tools`;
  `serve` does not offer its tools, and a call to one is `server_unavailable` without being sent
  (#162).
- A stdio server's answer to a `tools/list` page over rmcp's 16 MiB bound on one message fails
  the listing at once with `listing_too_large`, instead of waiting for the timeout (#162).

### Changed

- callgate spawns stdio servers itself and builds rmcp's transport from their pipes, instead of
  rmcp's `TokioChildProcess`. Closing is unchanged: the input closes, the server has 3 s to
  exit, then it is killed (#162).
- `callgate check`'s error for a bounded integer of the wrong type names the range, as in
  `must be an integer from 1 to 256, found a float` (#162).
