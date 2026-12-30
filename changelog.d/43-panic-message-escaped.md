### Fixed

- A panic's message is escaped by the CLI's rule for untrusted text, on one line, where the command
  prints it, after it is redacted: a control character, a bidirectional override or a line break in it
  no longer reaches the terminal as it is.
