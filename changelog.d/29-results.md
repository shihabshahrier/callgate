### Changed

- Server names `callgate` and `tools` are reserved (EXE-004): in scripts, `callgate` holds
  callgate's own functions, such as `callgate.read_output`, and `tools` holds every server.
  `callgate check` refuses a server with either name.
