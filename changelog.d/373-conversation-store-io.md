### Changed

- A direct call reads its conversation's taint once and writes to the store only what is new
  (GAT-005, #373): the call is decided with the read made when its run joined the
  conversation, and its answer's taint is written only when the conversation lacks a label of
  it, is gone, or was last active more than the touch margin ago. A script's calls still read
  the taint again at each call.
- Conversation activity is stored at most once per touch margin, `min(60 s,
  conversation_ttl / 10)`, so a request in a conversation active within the margin reads and
  writes nothing. A conversation's taint now lasts `[taint] conversation_ttl` after its last
  activity and at most the margin more (6 s more for a TTL of one minute), never less.
- Within one `serve`, the store's writes take turns, so one write never waits in SQLite's busy
  handler, which sleeps a millisecond or more per try, for another write of the same process.
