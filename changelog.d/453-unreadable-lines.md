### Fixed

- A server's answer that callgate cannot read (not JSON, cut short, or a byte that is not
  UTF-8) fails its call at once with `protocol_error`, which says the server may have acted
  and to check before repeating the call, instead of the call waiting out its `timeout`
  (TRU-002, #453). This holds for a stdio line and for an HTTP answer's SSE event; an SSE
  event cut off by the end of its response is first asked for again, as rmcp does when it has
  an event id, and the call gets its answer when it comes. Any other such line is dropped and
  counted: the first is logged at `warn`, redacted, escaped and cut, and the total when the
  connection ends. A `timeout` gives how many came while it waited in
  `details.unreadable_lines`, a start that ends at its `timeout` says so too, and
  `callgate doctor` gives each server's count in `unreadable_lines`, with a note in its text.
- A client's stdio line that is not JSON is answered with a parse error, `-32700` with
  `id: null`, and the session goes on (#453). Before, rmcp dropped it unanswered.
