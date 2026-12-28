### Changed

- `execute_code` takes a script of at most 1 MiB (1,048,576 bytes of its `code` as UTF-8). A
  longer one is refused with `limit_exceeded`, naming `script_bytes`, before its plan preview and
  before any worker, so none of its tool calls is made; the run is journaled with the script cut
  at 1 MiB. The size is not a setting (#486).

### Security

- A script from the model could make the plan preview's parser build a syntax tree as deep as the
  script is long, for example with attributes that have no name (`x = a.. .. ..`), and the tree
  was then walked and dropped by recursion on a stack it could overflow, which would stop
  `callgate serve` for every client (#486). The plan now measures the real tree after the parse,
  without recursion, refuses a tree deeper than 22,000 levels with `script_error`, and takes every
  tree apart without recursion. The parser's own stack grows where a script makes it recurse deep.
