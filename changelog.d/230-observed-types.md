### Added

- Observed output types (TYP-004): for a tool without an `outputSchema`,
  `get_tool` and `search_tools` show the type its results have had, as a
  `TypedDict` marked `# observed from N results; may be incomplete`. A field in
  every result is required, one in two or more `NotRequired`, one in a single
  result is left out. Types are learned from every successful result, after
  redaction and normalization, kept in the journal's store by the tool's pin,
  and reset when the pin changes. No value is kept, and a key seen once is kept
  only as a salted hash.
