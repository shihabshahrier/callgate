### Fixed

- Every message from a downstream server is bounded at 16 MiB on every transport. An HTTP JSON
  body, and the body of an HTTP error, were read whole: callgate now has its own Streamable HTTP
  client that reads each body in chunks, no further than the bound, and refuses a
  `Content-Length` over it before reading any of the body (#170).
- An answer over the bound fails its call at once with `unsupported_response`
  (`details.cause` `message_too_large`), on stdio, SSE and JSON bodies alike, instead of waiting
  for the server's `timeout`; a listing page over it fails with `listing_too_large` on HTTP too.
  Any other message over the bound (a notification) is dropped and logged once at `warn` with
  the server and its size, and the connection stays up; on stdio, rmcp no longer logs an
  `ERROR` for it (#170).
