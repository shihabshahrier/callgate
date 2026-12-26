### Fixed

- A plan site's argument is a keyword, a position or a `**mapping` by its kind, never by text in
  its key (#403). Before, a tool property named `#1` or `**` read as a position or a mapping:
  - a `deny` or `ask` on it was no longer certain at the preview;
  - a site that passed both a position and the property `#1` showed only one of them;
  - such a property was not offered in a grant.

  Now the preview decides on such a property like any other keyword, and offers it like any
  other. A plan request's item keeps a site's keywords in `arguments` and its positions and
  mappings apart, in `positional` and `mapping`. The text shows a position as `#<n>=` and a
  mapping as `**=`, which no property name can look like. A plan request made before this change
  still answers, but its sites offer no grant, and a retry of one whose site has positions is
  refused, since the plan it asked no longer matches. Two property names that would show alike, a
  character and its escape's text or two long names cut alike, are now shown apart: a cut name
  ends with 32 hex digits of the name's SHA-256.
