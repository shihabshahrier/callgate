### Fixed

- A server's redirect of a request to a URL the `[servers]` lists refuse is `not_allowed`, a
  call not made, only for a 307 or a 308, which say the server did not handle the request
  (CON-006, #792). A 301, 302 or 303, after which the server may have run the call, was told
  to the model as a call that was not made. Such a redirect is not followed, wherever it
  leads, and nothing is sent to its target, as before. It now fails the call with
  `server_unavailable` and no cause, its outcome unknown, and the model is told that the
  server answered with a redirect (with its status) that callgate does not follow. A 307 or
  a 308 to an admitted URL on another origin, also not followed, is told the same way.
