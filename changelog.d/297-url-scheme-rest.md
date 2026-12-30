### Fixed

- The protected paths' directory rule reads each string and token also with what a
  trimming reader drops at either end (Unicode spaces, control characters, U+FEFF) taken
  off, and reads a URL's path as absolute also when the URL stands inside a quoted, JSON
  or shell string: ` file:p/state/x`, `file:p/state ` and `{"u":"file:p/state/x"}` are
  read under `/p/state` (#297).
