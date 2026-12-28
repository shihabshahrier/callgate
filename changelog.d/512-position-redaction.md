### Security

- A plan site's positional argument is redacted by the `[journal] redact` paths, as the call's
  arguments are (JRN-001, APP-001, #512). Before, no path reached a position: with
  `redact = ["args.password"]`, `auth.login('alice', 'hunter2')` showed the password in the
  approval text, the callback body, the MCP form, the stored request, the journal's `approval`
  record and `runs show`, while `auth.login(user='alice', password='hunter2')` showed
  `[redacted]`. Now:
  - a position is redacted as the property its tool's stub names for that place, as if written
    by that keyword;
  - a position with no such name (past the stub's parameters, or at or after a `*` position)
    is shown as `[redacted]` whenever any path is configured;
  - no path applies below a position's own value as if it were the arguments' root, so a
    literal `{'password': …}` given for `user` is no longer redacted by `args.password`, and
    the journal's record no longer runs the paths on a position's `{value, dynamic}` entry.

  A literal `**` mapping is redacted with its keys as the arguments' names and, for a key the
  tool's stub renames, also as the property it is: `auth.rotate(**{'old_secret': '…'})` with
  `args.old-secret` shows `[redacted]`, as the call itself is redacted. The journal's item
  says `redacted: true` when a position or a mapping was redacted. A plan request made before
  this change whose positions a path now redacts no longer matches its retry, which then asks
  again.
