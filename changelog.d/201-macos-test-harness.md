### Fixed

- Test kit (`callgate-testkit`, not published): the scripted fake worker carries its script in
  its own copy of the binary and reads it from its own executable, so it works under the macOS
  sandbox, which lets a worker read only its own binary (#201). Its script can also write a line
  on stderr and exit, before `ready` or during a script, so stderr tests need no shell-script
  worker, which that sandbox cannot run. The `init` tests take the
  `file` store's path from `callgate`, so they pass on macOS, and the README and `cli.md` give
  the macOS config directory wherever they give the Linux one.
