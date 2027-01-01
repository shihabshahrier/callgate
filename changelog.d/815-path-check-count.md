### Changed

- The check of a call's arguments for protected paths (GAT-002) leaves the async threads by
  its own cost, not by the arguments' size (#815). It counts its work: one that takes more than
  about 1 ms is made again on a blocking thread, where at most half the machine's cores, and
  never more than 4, run such checks at once. One that takes more than about 10 ms there also
  waits for its turn: one at a time for each session, or, for a request without a session, for
  the conversation it names. No call is refused for its size or its cost.
- A call that ends while its arguments are checked ends the check too.
