### Added

- `callgate doctor` warns of a `[[label]]` entry without `when` whose pattern has a `*` and whose
  labels have no sink, when it matches a listed tool its server does not mark read-only: such an
  entry replaces those tools' labels, so every preset reads them as reads. The warning names the
  entry and at most five of the tools, sorted, with the count of the rest; `--json` has them in
  the policy check's `details.wildcard_reads` (#346).
