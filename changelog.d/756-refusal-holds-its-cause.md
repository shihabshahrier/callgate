### Changed

- The `client_messages` and `server_messages` fuzz targets fail on a message refused after the
  parse that does not hold what its refusal says (TRU-003, #756). A refusal for a float that
  is not finite must go away when each number of the text that a 32-bit float cannot hold is
  made `1.5`, with the message still read as the same kind; a key the parse made must hold a
  number of the text. What callgate refuses is unchanged. For them,
  `callgate_mcp::parsed_refusal_step` names the step that refused (the walk or the round
  trip), and `callgate_mcp::refusal_holds` checks the cause, given the function that refuses;
  both are for tests and the targets only.
