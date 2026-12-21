### Changed

- A direct call reads its conversation's taint once, when its run joins the conversation, and
  its call is decided with that read (GAT-005, #373). A script's calls still read the taint
  again at each call.
- At delivery, a run's taint is written only when the conversation lacks one of its labels,
  is gone, or was last active more than the touch margin ago. A direct call also skips the
  read at delivery when the read at its start found the row, that row is still alive, it held
  every label of the run's taint, and the activity is within the margin. This rests on every
  `serve` on one store having the same `[taint] conversation_ttl`.
- Conversation activity is stored at most once per touch margin, `min(60 s,
  conversation_ttl / 10)`, so a request's activity in a conversation active within the margin
  is neither read nor written. A conversation's taint now lasts `[taint] conversation_ttl`
  after its last activity and at most the margin more (6 s more for a TTL of one minute),
  never less.
- Within one `serve`, the store's writes take turns, the pending tools' included, so one write
  never waits in SQLite's busy handler, which sleeps a millisecond or more per try, for
  another write of the same process. A write waits for its turn at most the store's busy
  timeout (5 s), then fails as a busy store's write does.
