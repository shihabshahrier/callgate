### Changed

- The test that checks a stored one-call run holds none of its call's arguments in the clear
  now looks for a word, not the four digits it looked for before. The row's text also holds a
  clock value, and a clock value that happened to contain those digits failed the test with
  nothing leaked (#710).
