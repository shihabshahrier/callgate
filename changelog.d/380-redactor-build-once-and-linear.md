### Fixed

- The redactor that keeps secret values out of logs, results and a panic's message is built once
  for a set of values, at its first use after they are added, not again for each value added; and
  its automata are built in time linear in the values' length, where a long repetitive value took
  time in about the square of its length.
- `callgate init` holds at most 1 MiB of values as secrets in one run, over every client file it
  reads; past it, it changes nothing and names the file it was reading.
