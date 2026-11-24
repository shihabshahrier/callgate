### Fixed

- Over Streamable HTTP, a 2026-07-28 client that declares `elicitation` is asked for an approval
  in the protocol (`input_required`), as it is over stdio (#301). A request's `_meta`
  capabilities now win over the `initialize` that rmcp makes up for a stateless request.
