### Fixed

- `callgate init` prints the names it reads from a client's config, a server's and a variable's,
  through the CLI's escape, on stdout and on stderr, as the other commands print such text. Its
  `--json` document escapes the characters a terminal would act on, as the other commands' do.
