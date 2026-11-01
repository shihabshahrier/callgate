### Added

- Policy evaluator (GAT-002, `callgate-policy`): default deny; allow, ask and deny rules on tool patterns and CEL conditions over `args`, `caller`, `tool` and `run`; the most restrictive matching rule wins, rule order does not matter, and a condition that cannot be evaluated never loosens a verdict. Unknown variables and functions (`now()` included) are load errors.
