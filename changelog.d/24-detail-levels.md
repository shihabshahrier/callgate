### Added

- Detail levels and `get_tool` (DIS-002, DIS-003, `callgate-catalog`):
  `Catalog::describe` writes tools as `name` (`server.tool` per line), `signature` (one
  line of Python per tool with its first sentence, 20 tools in about 1,000 tokens) or
  `full` (each tool's stub), and `Catalog::get_tool` gives one tool's stub.
