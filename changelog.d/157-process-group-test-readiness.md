### Fixed

- The process group tests and the server process tests wait for what they expect (a script
  that says it is ready, a group seen gone, a call that reached its server) instead of
  sleeping a fixed time, so they no longer fail on a loaded machine (#157).
