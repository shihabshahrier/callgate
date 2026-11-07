### Fixed

- On macOS, a server's process group is counted correctly (#201, CON-003): `proc_listpgrppids`
  returns a count of pids, which callgate read as bytes, so a live group of up to three
  processes looked gone and its stop was skipped, leaving its processes running.
