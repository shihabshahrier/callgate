### Fixed

- A `callgate serve` that ends in order no longer leaves its scratch home, `callgate-serve-*`,
  when a worker's directory goes while it removes the home, or a worker start that was still
  going (a type checker's, or the pool's replacement of a killed worker) asks for a directory
  after it. The next process removed such a home, and nothing a script wrote was in it (#633).
- A worker start refused because `serve` was ending is answered as the stop, not as a failure:
  a script is told that callgate is stopping (`executor_unavailable`), not that the sandbox
  could not start on this machine, and a run whose own worker was refused is no longer
  answered and journaled as `internal_error`. A stored run ended that way is told that it
  ended and to run the script again (#633).
