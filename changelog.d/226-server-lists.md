### Added

- Server allow and deny lists (CON-006): `[servers]` in the main config, with `allow` and
  `deny` entries by name (glob), command (the canonical program it resolves to) or URL (origin
  and path prefix). An excluded server is never started; a call to its tools is refused with
  `server_unavailable`, `details.cause: "not_allowed"`, and journaled. `check` warns for each
  excluded server, and `doctor` and `callgate tools` say why.

### Security

- A stdio server matched by a command entry starts as the program it was matched as, and an
  HTTP server's redirect is followed only to a URL the lists allow.
- URLs are normalized before the lists compare them. A path segment with a `;`, an encoded
  `%`, `/` or `\`, or a dot segment in disguise is ambiguous: it matches every deny entry and
  no allow entry. A deny entry's path matches in any case.
