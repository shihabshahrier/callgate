### Fixed

- A killed `callgate serve` no longer leaves its workers' scratch directories in the system's
  temporary directory for ever. Each process keeps its workers' directories in one home of its
  own, `callgate-serve-*`, with a lock it holds while it lives, and removes the home when it
  stops; the next process to start a worker under the same root removes the homes whose lock no
  process holds. The sweep removes only this user's empty directories with callgate's names and
  follows no link (#422).
