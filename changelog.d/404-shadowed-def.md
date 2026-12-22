### Fixed

- In code mode, a quarantined tool's bare `def` could replace an offered tool's in a server's
  stubs (an offered `get-issue` and a changed `get_issue` both became `get_issue`), so the
  offered tool could not be called from scripts (#404). A server's tools are now named in one
  claim over every tool it lists, offered or quarantined: the stubs, the run's calls, `get_tool`
  and `search_tools` all show the same name. A tool's name no longer depends on which other tools
  are quarantined; an offered tool whose name collides with another listed tool's may now carry
  a `_2` where it did not before.
