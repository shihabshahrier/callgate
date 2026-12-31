### Fixed

- The answer to a script that uses a feature callgate's Python does not have names what is
  missing: `super()`, subclasses of built-in classes, metaclasses, method decorators,
  generator functions, `del`, `async with`, `async for`, third-party packages and several
  standard library modules. It said that classes with inheritance are missing, and a
  script's own classes may inherit from each other (EXE-004).
- A script that reads or calls a built-in of Python that callgate's Python does not have,
  such as `super()`, `callable` or `exit()`, is told so. A call of one was told that it
  "is not a tool this script may call" (EXE-004).
