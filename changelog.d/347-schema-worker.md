### Security

- callgate no longer runs the JSON Schema library on a tool server's schema in its own process.
  Every compile of a tool's input or output schema, and every check of a call's arguments or a
  result against one, runs in `callgate-schema-worker`, a child confined as a script's worker is,
  which callgate kills past 1 s of CPU time for a check, 5 s for a compile, ten times those in
  wall time, or 512 MiB. A schema built to stall or exhaust callgate now fails its own calls with
  `tool_schema_invalid`, naming the limit, and `serve` goes on (#347, ADR-019).

### Changed

- `callgate serve` needs `callgate-schema-worker` beside it (or `CALLGATE_SCHEMA_WORKER`) and
  refuses to start without it; `callgate doctor`'s sandbox check starts one.
