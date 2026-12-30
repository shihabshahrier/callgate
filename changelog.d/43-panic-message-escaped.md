### Fixed

- A panic's message is escaped where the command prints it, as a log line's text is and on one
  line, after it is redacted: a control character, a bidirectional override or a line break in it
  no longer reaches the terminal as it is.
