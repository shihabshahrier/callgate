### Changed

- A tool schema may hold at most 256 patterns (`pattern` strings and `patternProperties` keys) and
  256 embedded ids (`$id` and `id` strings), counted wherever they are, and each pattern compiles
  within 256 KiB (down from 1 MiB). A schema past them is refused before it compiles, with
  `tool_schema_invalid` naming the count, so a schema that would take seconds and gigabytes to
  compile is turned away with a reason its server's author can act on (#340).
