### Fixed

- A panic's message is redacted of every secret value the command holds, in every encoding
  (plain, base64, URL-encoded), before it reaches stderr: `serve`, `tools` and `doctor` register
  what they load, and `init` and `secrets set` the values they read, with the command's panic
  hook. A message that cannot be redacted is withheld (#43, TRU-002).
