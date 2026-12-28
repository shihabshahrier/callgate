# callgate-schema

> **Pre-alpha.** An internal crate of [callgate](https://github.com/shihabshahrier/callgate), published so that installing callgate installs its schema worker. Its API changes without notice; use the `callgate` crate instead.

The schema worker of callgate (ADR-019): a confined child process that
compiles a tool server's JSON Schema and checks a call's arguments or a
result against it, so the schema library never runs on a server's schema in
callgate's own process. `serve` keeps a small pool of them, kills one that
passes its limits, and starts another. Not a public API: it is published so
that installing callgate installs its `callgate-schema-worker` binary beside
`callgate` and `callgate-worker`.
