### Fixed

- In code mode, a quarantined tool's bare `def` could replace an offered tool's in a server's
  stubs (an offered `get-issue` and a changed `get_issue` both became `get_issue`), so the
  offered tool could not be called from scripts (#404). A server's tools are now named in one
  claim over the tools that have a pin, offered or changed: the stubs, the run's calls,
  `get_tool`, `search_tools` and `callgate tools show` all show the same name. A new tool, never
  accepted, has no name and changes no other tool's name until it is accepted. An offered tool
  whose name collides with a changed tool's may now carry a `_2` where it did not before.
- `get_tool`, `search_tools` and `callgate tools show` never name a tool apart from its server's
  other tools: a tool they cannot name is not shown. The names a stub is written with are
  checked, and a generated name is always an identifier of at most 64 characters (a long name
  that collides is cut before its `_2`).
