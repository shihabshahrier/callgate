### Changed

- A tool's stub now says when the tool takes keywords its input schema does not declare (TYP-001,
  #251). A schema with no `properties` that does not close the rest (`{"type": "object"}`, or no
  usable schema) gives `def <tool>(**kwargs: Any)`, and the docstring says "The server does not
  declare this tool's arguments."; `additionalProperties: T` gives `**kwargs: T`, after any
  declared parameters; `additionalProperties: false` still takes nothing undeclared. A stub cut
  by the schema bound or the visit budget takes `**kwargs: Any`. The type checker (EXE-005) then
  accepts any keyword such a tool takes, and still refuses a positional argument; its error names
  `**kwargs` among what the tool takes, and the keywords' type.
- The stubs of such tools change, and with them `get_tool`, `search_tools` and the `stubs_hash`
  that `run_started` records for a run that can call them.
