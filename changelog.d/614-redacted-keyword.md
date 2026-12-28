### Fixed

- A plan's `approval` item and a `site_refused` record say `redacted: true` whenever something the
  site shows was hidden. The flag was missing when the only hidden value was in a keyword argument
  of a site with a dynamic argument: a dynamic keyword that a `[journal] redact` path reaches or
  whose expression holds a loaded secret, or a literal one that holds a loaded secret. The value
  itself was hidden before too (#614).
