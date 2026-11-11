### Fixed

- **From Phase 1:** callgate connects to downstream servers of every 2025-era revision
  (CON-001, #269). A server that answers `initialize` with 2025-03-26 or 2025-06-18, as well
  as 2025-11-25, is used over stdio and Streamable HTTP. Before it was refused with
  `protocol_error`. A 2025-03-26 server's tools are read without `outputSchema` and its
  results without `structuredContent`, so results come from `content` and stubs type them
  as unknown. Any other revision is still refused, and the error names all four.
