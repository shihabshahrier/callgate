### Fixed

- `serve`'s text log lines escape every character that does not draw as itself, as the rest
  of the CLI does: a bidirectional override, a line separator, a zero-width character or a
  tag in a server's error is written as `\u{…}`, and a tab as `\t`. They escaped control
  characters only. JSON log lines are unchanged (#772).
