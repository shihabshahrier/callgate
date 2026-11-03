### Fixed

- A closed stdout or stderr, as `| head` leaves it, no longer crashes a command with a panic
  (exit 101): the command stops writing and exits 141 with no message. Any other failed
  write, such as a full disk, is reported on stderr and exits 1 (#155).
