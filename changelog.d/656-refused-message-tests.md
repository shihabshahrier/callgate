### Changed

- Tests only: a client's message that nests too deep is checked for the reason and the `id` its
  refusal has, on stdio and over HTTP, and an `id` at the edge of its range is checked too (#656).
