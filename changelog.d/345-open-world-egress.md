### Changed

- A tool of a server with `trust_annotations = true` that is open-world (`openWorldHint` true or
  missing) now gets `egress` as well as `untrusted`, also when it is `readOnlyHint: true`. A
  fetch's URL or a search's query goes out to the world, and before this the `no-trifecta` preset
  let such a call through after untrusted and private data were both in play. So `read-only` now
  denies a trusted server's open-world read, `ask-on-write` and `strict` ask for it, and
  `no-trifecta` asks for it once both are seen. To keep the old behaviour for a tool you have
  checked, give it an operator entry: `[[label]]` with `tools = ["server.tool"]` and
  `add = ["untrusted"]` (#345).
