### Changed

- The `client_messages` and `server_messages` fuzz targets fail on a message refused after the
  parse that does not hold what its refusal says: a float that is not finite must be a `null`
  in the message's first writing where the text had a number a 32-bit float cannot hold, and
  a key the parse made must be an object with that key where the text had a number (TRU-003,
  #756). What callgate refuses is unchanged. For them, `callgate_mcp::parsed_refusal_step`
  names the step that refused (the walk or the round trip), and
  `callgate_mcp::refusal_holds` checks the cause; both are for tests and the targets only.
