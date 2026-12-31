### Fixed

- The protected paths' directory rule reads a string in every way the modelled readers read
  it, from any working directory: trimmed at either end as a trimming reader or a WHATWG URL
  reader trims it, without the quotes around it, up to its first `?` or `#`, cut at quotes
  and brackets alone, and as a URL whose path is absolute, also inside a quoted, JSON or
  shell string. ` file:p/state/x`, `file:p/state `, `{"u":"file:p/state/x"}` and
  `"/p/a=b/../state"` are refused. A string that is refused is also refused where it stands
  as a word of a longer string, split at every Unicode whitespace character, or at space,
  tab, LF, VT, FF and CR alone, so a command line with a tab between its words or on several
  lines is read word by word (#297).
