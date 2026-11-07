### Fixed

- When a script worker fails to start, or stops, the error quotes what it wrote on stderr just
  before it exited (#201, EXE-001). The host quoted its stderr as soon as it saw the exit, while
  the rest was still being read, so the error could say "nothing on stderr"; on macOS it always
  did. It now waits up to 1 s for the rest.
