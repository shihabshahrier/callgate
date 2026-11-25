### Changed

- `callgate check`, and loading at start and on reload, refuse a policy condition's label test
  that can never be true: a string literal in `x in tool.sources` or `x in tool.sinks` (or
  `tool["…"]`, negated or not) that is neither a built-in nor a declared label, or that is a
  label of the other kind. The error names the rule, the literal and the nearest label of the
  right kind. A deny rule on a typo such as `"destructve"` loaded before and never applied.
- Numbers in policy conditions compare exactly: an `int`, a `uint` and a `double` are equal
  only as the same value, and the orderings compare exact values, for `==`, `!=`, `in` and
  `<`, `<=`, `>`, `>=` at every depth. Before, `args.id == 1234567890123456789` held for
  `1.2345678901234568e18`, which is another number.
- A condition may call only CEL's own operator names; any other name starting with `_` is
  refused when the policy loads, instead of erroring on every call.
