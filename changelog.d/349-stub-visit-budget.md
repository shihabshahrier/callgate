### Security

- The stub generator stops a tool's walk after 65,536 visits, its input and output schemas
  together. It followed every `allOf` member and `$ref` again at each level, so a small schema
  (8 definitions with a fan of 32, about 5 KB) could stall `serve` for weeks while it wrote a
  stub for `execute_code`, `get_tool` or `search_tools`. A tool over the budget gets the stub a
  refused schema gets, `Any` with callgate's own reason, and `get_tool` shows its schemas
  themselves. A `type` list is no longer copied once per entry, which made a long one cost its
  length squared (#349).
