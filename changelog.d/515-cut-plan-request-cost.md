### Changed

- A plan request too large for the callback's limit is cut to its first sites with less work
  (APP-001): only the parts of the sites it shows are copied, and each request tried is
  measured once. What it shows does not change.
