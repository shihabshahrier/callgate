### Added

- Fuzzing coverage (TRU-003): `callgate_proto::UntrustedParser` marks each parser of
  untrusted input, and `cargo xtask check-fuzz` fails for a marked type with no fuzz target
  and for a target that names no marked type. It also fails for any place the trait's name
  is written other than its definition, a plain `use` and the trait of an `impl`, so no
  macro, bound, alias or renamed import can hide a mark. It refuses `#[path]`, `include!`,
  and a macro body that writes an `impl`, a `mod`, an attribute or a macro call from a
  metavariable. CI runs it and builds every fuzz target.
  Eleven targets cover the sandbox protocol, stdio lines, SSE events, the policy, the result
  normalizer, server and client messages, `tools/list` pages, HTTP bodies and the meta-tools'
  arguments, each with committed seeds.

### Changed

- Code mode checks a meta-tool's arguments before the tool acts, in one step
  (`MetaToolCall::parse`), and an HTTP server's answer body is read through the same steps
  the fuzz target reads (`BoundedBody`). What the model and the servers see is unchanged.
