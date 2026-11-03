# Oracle differential harness

BikroyBuddy's scenario oracle (`internal/scenario/oracle`, in the BikroyBuddy repository) predicts the decisions callgate's gate makes for its scenarios. The harness decides the same cases with callgate's own config loader (`config::load`) and gate (`Gate::check`), and writes what they decided. BikroyBuddy's test then compares its oracle's predictions with that output. Any difference is a bug in one of the two, or a decision to document (#156; BikroyBuddy #132).

```sh
cargo xtask oracle-diff <cases.json> <out.json>
```

The command builds and runs the harness (`crates/callgate/tests/oracle_diff.rs`, the test `oracle_differential`) with `ORACLE_CASES` and `ORACLE_OUT` set, and prints the path it wrote. Paths are relative to the current directory. It removes an earlier `out.json` first, so a failed run leaves no stale results. When the input is not in the format below, it exits `1`, and the harness's message names the case, the call and what is wrong. Without the two variables, `oracle_differential` does nothing, so `cargo test` skips it.

The harness makes no tool call, starts no server and resolves no secret: each case is decided by the policy alone, as `serve` would decide it before dispatching.

## Input: the cases file

**This format is a contract with BikroyBuddy's `internal/scenario/oracle` test data.** Change it only together with that data, in both repositories. The harness refuses any key it does not know, so a drift shows as an error, not as a silently ignored field.

The file is a JSON array of cases:

```json
[
  {
    "name": "shop-policy",
    "main": "main.toml",
    "files": {
      "main.toml": "version = 1\n\ninclude = [\"policy/rules.toml\"]\n\n[server.shop]\ncommand = \"shop-mcp\"\n",
      "policy/rules.toml": "[[rule]]\nid = \"read-orders\"\ntools = [\"shop.orders_*\"]\nverdict = \"allow\"\n"
    },
    "calls": [
      {"name": "list orders", "tool": "shop.orders_list", "args_json": "{\"page\": 1}", "caller": "direct", "run_calls": 0}
    ]
  }
]
```

| Key | Type | Meaning |
|---|---|---|
| `name` | string, required | The case's name, copied to the output |
| `files` | object, required | Each config file of the case: a relative path of plain names (no `..`, no leading `/`) and its text. Included files are given here too, at the paths the main file's `include` names |
| `main` | string, optional | The main config file, one of `files`; `main.toml` when left out |
| `calls` | array, optional | The calls to decide, in order; none when left out |

Each call:

| Key | Type | Meaning |
|---|---|---|
| `name` | string, required | The call's name, copied to the output |
| `tool` | string, required | The tool, as `server.tool` |
| `args_json` | string, optional | The call's arguments: a JSON object, as text; `{}` when left out |
| `caller` | string, optional | `direct` (the default), `code` or `adapter` |
| `run_calls` | integer, optional | The calls the run has made before this one (`run.calls` in conditions); 0 when left out |

Each call is decided on its own, in a run of its own. Taint and labels are not tracked yet (Phase 2), so conditions that read them evaluate fail-closed, as in `serve`.

## Output

A JSON array with one entry per case, in input order:

```json
[
  {
    "name": "shop-policy",
    "load": "ok",
    "calls": [
      {"name": "list orders", "verdict": "allow", "code": "", "rules": ["read-orders"], "rule": "", "reason": ""}
    ]
  }
]
```

- `load` is `ok`, or `error: ` followed by the config's diagnostics joined with ` | `, as `callgate check` reports them. A case that does not load has no calls.
- Each call has, from the gate's decision record:
  - `verdict`: `allow`, `ask` or `deny`. An ask stays `ask`, although Phase 1 enforces it as a deny.
  - `code`: `no_matching_rule`, `denied_by_rule` or `approval_unavailable`, or `""` for an allow.
  - `rules`: every matching rule's id, sorted.
  - `rule`: the deciding rule, `""` for an allow or when no rule matched.
  - `reason`: the deciding rule's reason, or `""` when it has none.

gate.md's "How a decision is made" says how each value is chosen.

## The committed example

`crates/callgate/tests/fixtures/oracle-diff/cases.json` has one case per kind of decision (allow, deny by rule with a reason, ask, no matching rule, a run-calls limit, a code caller) and a config that does not load. `expected.json` is its output. The harness's own tests check that the example still gives that output, that input outside the format is refused, and that a config that does not load reports its diagnostics.
