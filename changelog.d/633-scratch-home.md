### Fixed

- A `callgate serve` that ends in order no longer leaves its scratch home, `callgate-serve-*`,
  when a worker's directory goes while it removes the home, or a worker start that was still
  going (a type checker's, or the pool's replacement of a killed worker) asks for a directory
  after it. The next process removed such a home, and nothing a script wrote was in it (#633).
