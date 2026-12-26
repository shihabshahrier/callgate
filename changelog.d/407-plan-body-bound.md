### Changed

- `callgate check` and `serve` refuse a config whose `[server.<name>]` name is longer than 64
  characters, whose rule `id` is longer than 64 bytes of UTF-8 (it was 64 characters), whose rule
  `reason` is longer than 256 bytes, or whose rule `id` or `reason` holds a control character, a
  line break included (#407). Such a config no longer loads: shorten the text.

### Fixed

- A plan's approval request could pass the callback's 1 MiB when many rules or labels applied to
  a script's calls, or a rule's `reason` was long, and the callback never got it (#407). The
  request now shows as many of the script's first calls as fit and counts the others. A call that
  is not shown is not approved with the plan: it is decided when it runs. A script whose first
  call alone does not fit is refused with `approval_unavailable`, and nobody is asked. The limit
  holds for every channel, whether or not a callback is configured: with the terminal alone, such
  a script now shows its first calls, or is refused, where it showed all of them before.
