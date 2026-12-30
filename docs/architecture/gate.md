# The gate: policy, labels and approvals

Status: draft v0.1 · 2026-11-01 · requirements GAT-*, APP-*

The gate decides **allow**, **deny** or **ask** for every downstream tool call, whether it comes from `call_tool`, from a script, from passthrough mode or from a library adapter. This document specifies the policy model, how decisions are made, plan preview, and approvals.

## Design goals

1. **Deterministic.** The same call, run state and policy always give the same decision. No model judgement inside the gate.
2. **Order-independent.** Rules compose; reordering a file or adding a preset never makes a decision more permissive by accident.
3. **Explainable.** Every decision names the rules and labels that produced it (`callgate policy explain`).
4. **Testable.** Policies come with fixture files of calls and expected decisions (`callgate policy test`).
5. **Fast.** `Gate::check` p99 under 100 µs with 200 rules.

## Concepts

| Concept | Meaning |
|---|---|
| **Tool** | A downstream tool, named `server.tool` (for example `github.create_pull_request`) |
| **Call** | One request to a tool: tool, arguments, caller kind (`direct`, `code`, `adapter`), run id, user |
| **Run** | One `execute_code` script execution, or one direct call (a run with a single call) |
| **Conversation** | A sequence of runs for the same client conversation, identified by the client or minted by callgate |
| **Source label** | Describes data a tool returns: `untrusted` (text anyone could write: email, web, issues, tickets), `private` (data the user would not publish) |
| **Sink label** | Describes what a call does: `write`, `egress` (sends data outside, such as email or HTTP), `public` (makes data visible to others), `destructive` (deletes or cannot be undone) |
| **Run taint** | The set of source labels of results the run has read so far |
| **Conversation taint** | Source labels of data that has been returned to the model in this conversation |
| **Verdict** | `allow`, `ask` or `deny` |
| **Grant** | A temporary, narrow permission created by an approver ("allow `gmail.send` to `@acme.com` for this run") |

Custom labels are allowed (for example `finance`), and each must be declared as a source or a sink so the gate knows whether it enters taint:

```toml
[label_kinds]
sources = ["customer_message", "finance"]   # enter run and conversation taint, appear in tool.sources
sinks   = ["notify", "bulk"]                # describe what a call does, appear in tool.sinks
```

A label used in a `[[label]]` entry that is neither built in nor declared here is a configuration error.

When several `when`-less entries match one tool through different patterns, the most specific wins: an exact name (no `*`) beats any wildcard pattern, then the pattern with more literal characters wins, so `server.*` beats `*`. This lets `github.*` set defaults and `github.get_issue` override them, with `add = []` for a read the operator has checked. Two `when`-less entries whose patterns are equally specific and can match the same tool (`svc.read*` and `svc.*_doc` both match `svc.read_doc`) are a configuration error, which `callgate check` reports at the second, so one entry always wins.

An entry without `when` sets the tool's operator labels, and `add = []` is allowed there: it states that the tool has no labels, overriding annotations and the pessimistic default (use it for reads the operator has checked). An entry with `when` adds labels and must name at least one. Declared names follow the label-name grammar and may not redefine a built-in label. The built-in presets use only the six built-in labels; operators add rules for their own.

## Where labels come from

For each tool, in this order:

1. **Operator labels** in `callgate.toml`. If a `when`-less entry matches the tool, the most specific one's labels are authoritative.
2. **Annotations from a trusted server.** If the operator set `trust_annotations = true` for the server, labels are derived from MCP annotations, and a missing hint takes the MCP specification's default: `readOnlyHint` false, `destructiveHint` true, `openWorldHint` true.

   | Hint | Labels |
   |---|---|
   | `openWorldHint` (true when missing) | `untrusted` and `egress`, read or write: an open-world tool's results come from the world, and a write that echoes back a posted comment or a created issue's thread carries it to the model too; and its arguments go out to the world, a fetch's URL or a search's query as much as a post's body. A hint cannot tell "reads from the service" from "sends its arguments anywhere", so the gate takes the worse reading (the ruling on #345) |
   | `readOnlyHint` false (or missing) | `write`, and `destructive` unless `destructiveHint` is false |
   | `readOnlyHint` true | no `write`, no `destructive`; `destructiveHint` does not count |

   So a trusted tool with no hints gets `untrusted`, `write`, `destructive` and `egress`; a trusted `readOnlyHint: true` tool without `openWorldHint` gets `untrusted` and `egress`; and one with `openWorldHint: false` gets no labels from hints. For a search or a fetch the operator has checked sends nothing that matters, a `when`-less `[[label]]` entry such as `add = ["untrusted"]` is authoritative and takes the `egress` away.
3. **Pessimistic default.** Otherwise the tool gets all six built-in labels: sources `untrusted` and `private`, and sinks `write`, `egress`, `public` and `destructive` (R2 and R2.1 on #207). That is the worst case, since nothing says what the tool does. A Phase 1 rule that denies on `"private" in tool.sources` or `"public" in tool.sinks`, or allows on their absence, so still treats an unlabeled tool as private and as publishing. A trusted server's tool keeps the hint table above: MCP has no privacy or publishing hint, so mark a trusted server's private reads and public writes with an operator entry.

A custom label is only as good as the operator's entries: no default gives it, so a tool no entry labels never has it. `check` warns when an `allow` rule's condition reads a custom label negated (`!("finance" in tool.sources)`), since that allows every tool the entries miss.

Annotations from servers the operator has not marked trusted never change a tool's labels (threat-model invariant I5). Labels may depend on arguments: an entry with `when` adds its labels to each call whose arguments make the condition true, and to a call whose condition cannot be evaluated (a missing argument), so a label never loosens a decision. Its condition is CEL as a rule's, over `args`, `caller`, `tool.name` and `tool.server`: it cannot read labels or the run. `callgate tools list` and `tools show` print each tool's labels as this resolves them, and the gate decides each call with them (GAT-003).

```toml
[[label]]
tools = ["github.get_file", "github.get_issue"]
when  = 'args.owner == "acme" && args.repo in ["internal", "secrets"]'
add   = ["private"]
```

## Policy file

Policies live in `callgate.toml` or in files it includes ([interface.md](interface.md#included-files)); an included file holds only `[[label]]`, `[label_kinds]` and `[[rule]]`, so `[policy]` and `[limits]`, as below, stay in the main file. Every key is in [config.md](../reference/config.md). The file has one top-level `version = 1`; sections do not carry their own versions. Expressions use **CEL** (Common Expression Language), as decided in [decisions.md](decisions.md) (ADR-004), in a dialect that is narrower and stricter than stock CEL: every difference is listed under [Differences from stock CEL](#differences-from-stock-cel).

```toml
[policy]
presets = ["no-trifecta"]          # built-in rule sets, merged with the rules below

[[rule]]
id       = "read-anything"
tools    = ["*"]
when     = 'tool.sinks.size() == 0'
verdict  = "allow"

[[rule]]
id       = "github-own-repos"
tools    = ["github.*"]
when     = 'args.owner == "acme"'
verdict  = "allow"

[[rule]]
id       = "no-public-after-untrusted"
when     = 'run.seen("untrusted") && "public" in tool.sinks'
verdict  = "ask"
reason   = "This run read untrusted content and is about to publish something."

[[rule]]
id       = "never-delete-prod"
tools    = ["postgres.*"]
when     = '"destructive" in tool.sinks && args.database == "prod"'
verdict  = "deny"

[limits]
calls_per_run    = 100
denials_per_run  = 3               # APP-008
denials_per_conversation = 5       # APP-008, direct calls; integer 1 to 1000
```

`[limits]` also holds the four listing limits, which bound what one downstream server's `tools/list` may hold (#162): `listing_mb`, `listing_tools`, `tool_description_kb` and `tool_schema_kb`. data.md ("Downstream connections", "Listing limits") gives their defaults, bounds and what each counts.

A call's arguments are checked against its tool's `inputSchema` before the gate, within fixed bounds on the schema and the value (data.md, "Schema bounds"; #334), in a schema worker: a confined child that `serve` kills past 1 s of CPU time for a check, 5 s for a compile, ten times those in wall time (the only time bound on macOS), or 512 MiB of heap, failing the call closed (runtime.md, "The schema worker"; ADR-019, #347). The schema library never runs on a server's schema in `serve`'s own process.

### Expression context

| Name | Type | Meaning |
|---|---|---|
| `tool.name`, `tool.server` | string | Tool and server names |
| `tool.sources`, `tool.sinks` | list of strings | Labels as resolved above (including argument-dependent ones) |
| `args` | map | The call's arguments, after schema validation, under the tool's property names on every path: a script's call to a parameter its stub renamed (`from_=`) is mapped back to the property (`args.from`) before the gate (#399) |
| `caller` | string | `direct`, `code` or `adapter` |
| `run.seen(label)` | bool | Run taint contains the label |
| `run.calls` | int | Calls made so far in this run |
| `conv.seen(label)` | bool | Conversation taint contains the label |
| `user.id`, `user.groups` | string, list | Caller identity, in team mode (Phase 4). A condition that uses `user` is a load error until then |

No clock, randomness or I/O is available in expressions, which keeps decisions deterministic and replayable. The deciding crates (`callgate-policy`, `callgate-gate`) name no clock, I/O or randomness at all, which a test checks against an allowlist of standard library modules and dependencies. Their only I/O is through the host's trait objects, `DecisionLog` and `BudgetLedger`, by design, and what those return is recorded in the decision. `<string>.matches("<literal>")` (or `matches(s, "<literal>")`) is available with a **string-literal** pattern, compiled once at load by a linear-time regex engine (no backtracking, so no ReDoS), at most 1 MiB compiled and nested at most 64 deep; comprehensions (`exists`, `all`, `map`, `filter`) are refused until they can iterate deterministically. `callgate check` validates conditions with the same compiler the gate uses, so a file that passes `check` always loads.

Functions: `size`, `contains`, `startsWith`, `endsWith`, the conversions (`int`, `uint`, `double`, `string`, `bool`, `type`, `dyn`), and `matches()`.
- **`matches()`** (`s.matches("p")` or `matches(s, "p")`) takes a **string-literal** pattern in the syntax of Rust's `regex` crate. Matching is linear time, with no backtracking, so no ReDoS.
- Each pattern is compiled once, when the policy loads. It must compile to at most 1 MiB and nest at most 64 deep.
- A pattern that is not a literal, or does not compile, is a load error.
- **`\b \B \d \D \w \W \s \S` are load errors in a pattern**, and so are the other word boundaries (`\b{start}`, `\b{end}`, `\b{start-half}`, `\b{end-half}`, `\<`, `\>`). Rust's `regex` gives them their Unicode meanings:
  - `\d` matches Bengali digits as well as `0-9`;
  - `\b` sees no boundary between `com` and `এ`, so `bkash-bonus\.com\b` does not match `bkash-bonus.comএ`.

  An ASCII meaning would be just as wrong for someone who meant Unicode. So the pattern spells out the characters it means, and the error names the explicit form:

  | Instead of | ASCII | Every script |
  |---|---|---|
  | `\d`, `\D` | `[0-9]`, `[^0-9]`, or `[[:digit:]]` | `\p{Nd}`, `\P{Nd}` |
  | `\w`, `\W` | `[A-Za-z0-9_]`, `[^A-Za-z0-9_]`, or `[[:word:]]` | a class such as `[\p{L}\p{Nd}_]` |
  | `\s`, `\S` | `[ \t\n\v\f\r]`, `[^ \t\n\v\f\r]`, or `[[:space:]]` | `\p{White_Space}`, `\P{White_Space}` |
  | `\b` after a word | `(?:[^A-Za-z0-9_]\|$)` | the same, with a Unicode class |
  | `\b` before a word | `(?:^\|[^A-Za-z0-9_])` | the same, with a Unicode class |

  POSIX classes (`[[:digit:]]`, `[[:word:]]`, `[[:space:]]`) are ASCII in `regex` whatever the `u` flag, so they load. An escaped backslash before one of those letters (`\\d`: a backslash, then `d`) is not an escape and loads. The escapes are refused with the `u` flag off too (`(?-u)\w` is ASCII's), so a pattern reads the same whatever its flags.
- **`(?i)` folds case by Unicode's simple case folding,** so `(?i)k` also matches `K` (U+212A, the Kelvin sign) and `(?i)s` matches `ſ` (U+017F, the long s). That widens what the pattern matches. Where the match denies, it only widens what is denied; where it allows, in an allow rule or under a negation in any rule (`!args.host.matches("(?i)^shop\\.test$")` in a deny rule bounds an allowed set too), it admits a few look-alike values. So do not rely on `(?i)` to bound an allowed set: to bound one exactly, write the cases out with classes, or compare `lowerAscii` output once that function exists. `callgate check` warns about every rule with a `matches()` pattern that sets the `i` flag (`(?i)` or `(?i:…)`), whatever its verdict, naming the rule and the pattern.
- Comprehensions (`exists`, `all`, `map`, `filter`) are load errors for now, because map iteration order is not stable.
- **`run.seen` is the run's taint (GAT-004),** a list of labels, in every form: `run.seen("pii")`, `"pii" in run.seen`, `run.seen.size()`, `run["seen"]`. `run` is known in every form.
- **`conv.seen` is the conversation's taint (GAT-005),** in the same forms as `run.seen`: `conv.seen("pii")`, `"pii" in conv.seen`, `conv.seen.size()`, `conv["seen"]`. The host reads it from the store, with its expiry worked out by the host's clock, and hands the gate the labels; the gate reads no store and no clock.
- **`seen()` on anything but `run` and `conv`** (`args.seen("x")`, whose list the model writes) reads no taint. A condition with it evaluates fail-closed, by the same rule as a condition that fails at run time: false for an `allow` rule, true for an `ask` or `deny` rule (and an ask with no approval channel is enforced as a deny).
  - An index by a string literal reads as its field: `tool["name"]` is `tool.name`. An index by anything else (`tool[key]`) counts as another read.
  - Such conditions compile, and `callgate check` prints a warning for each rule whose condition has one.
- **Comparisons are typed (R1 on #207).** `==`, `!=`, `in` and the orderings between operands of different types are an evaluation error, not `false`: `args.repo == "secrets"` with `repo` set to `1`, `null`, a list or a map is an error, and so is `args.repo in ["internal", "secrets"]` with a list for `repo`. The check is recursive (R1.1): lists compare element types position by position, and maps compare their keys (all of one type across both maps) and the values under the keys both have, at every depth. So `args.tags == ["a"]` with `[1]`, `args.meta == {"repo": "secrets"}` with `{"repo": ["secrets"]}`, and `["secrets"] in args.lists` with `[[1]]` are errors. Lists of different lengths are unequal, not an error, and the types of the extra elements are not checked: `[1, "a"] == [1]` is `false`. Numbers (`int`, `uint`, `double`) compare with each other, and exactly (#261): a double equals an int or uint only when it is finite and integral, lies in that type's range, and is the same integer, so `args.id == 1234567890123456789` is false for `1.2345678901234568e18`, which is 1234567890123456768. The orderings (`<`, `<=`, `>`, `>=`) compare exact values too, and NaN orders against nothing (an error). This holds for `==`, `!=`, `in` and the orderings, at every depth. The one exception to typing is `==` or `!=` with the literal `null`, a null test: `args.x == null` holds when `x` is present and `null`, and a missing key is still an error; use `has()` for presence (`has(args.x)`). `in` has no such exception: `null in args.xs` is an error when `xs` holds a value that is not `null`. A rule condition that errors is handled as any evaluation error (false for an `allow` rule, true for an `ask` or `deny` rule), and a label's `when` that errors adds its labels.
- **Labels evaluate normally (GAT-003):** `tool.sources` and `tool.sinks` are the call's labels, resolved as "Where labels come from" says, and the decision record lists them with where each came from.

`callgate check` compiles every rule with the gate's own compiler (`Policy::new`): a policy it accepts is one the gate loads, and the reverse.

A rule's keys are `id`, `tools`, `when`, `verdict` and `reason`; any other key is a load error. A rule without `tools` applies to every tool. A rule without `when` applies to every call; `when = ""` (or only spaces) is a load error, not a condition that always holds. There is one way to write an exception: a negation in `when`, such as `when = '!(args.owner == "acme")'`.

### Differences from stock CEL

A condition is not everything CEL is. To keep a decision deterministic, replayable and fail-closed, the loader refuses some of CEL and the evaluator is stricter than the `cel` crate it is built on. Someone who knows CEL from Kubernetes or Envoy will meet each of these, so they are listed here in one place; the reasons and the details are in "Expression context" above.

| What | Stock CEL | A callgate condition |
|---|---|---|
| Comprehensions (`exists`, `all`, `exists_one`, `map`, `filter`) | Available | A load error: maps iterate in no stable order, so a decision could differ between two evaluations (#31) |
| Variables | Whatever the host declares, and the names of the types (`int`, `string`, `list` and the others) | `args`, `caller`, `tool`, `run` and `conv` only. `user` is kept for team mode and is a load error until then; any other name is a load error, a type's name among them: `type(args.n) == int` does not load. A type is compared with another value's type: `type(args.n) == type(1)` |
| Functions | The standard library, and often the extension libraries | `size`, `contains`, `startsWith`, `endsWith`, `int`, `uint`, `double`, `string`, `bool`, `type`, `dyn`, `matches` and `seen` only. Anything else is a load error: no `timestamp`, `duration` or other clock, no randomness, no I/O, and no string extension such as `lowerAscii` (#654) |
| `seen` | Not a CEL function | Ours: `run.seen(label)` and `conv.seen(label)` test the taint. On anything else, or with no receiver, it reads no taint, the condition evaluates fail-closed, and `check` warns |
| `matches()` | Any string as the pattern, in RE2 syntax | The pattern is a string literal, in the syntax of Rust's `regex`, compiled when the policy loads (at most 1 MiB compiled, nested at most 64 deep). `\b \B \d \D \w \W \s \S` and the other word boundaries are load errors (#149) |
| `==`, `!=` and `in` between different types | `false` (or `true` for `!=`) | An evaluation error, checked at every depth of lists and maps. The one exception is `==` or `!=` with the literal `null` (#207). `in` has no exception: `null in args.xs` is an error when `xs` holds a value that is not `null` |
| Orderings (`<`, `<=`, `>`, `>=`) | An error between different types, except between numbers; an ordering against NaN is `false` | The same error between different types. Numbers order by their exact values, and an ordering against NaN is an error |
| An int compared with a double | Compared as numbers; the `cel` crate compares them as floats, so two different large ids can be equal | Compared exactly: a double equals an int only when it is that integer (#261) |
| A condition that fails to evaluate, or whose value is not a bool (`when = 'args.n'` with `n` set to `1`) | The expression's result is the error, or that value; a host with a type checker refuses, when it loads, a condition whose type is known not to be a bool | The rule fails closed: `false` for an `allow` rule, `true` for an `ask` or `deny` rule. A condition that may not be a bool loads with no warning, and fails closed on each call where its value is not a bool. Where the value is a bool it is the condition's: `when = 'args.n'` holds when the call sends `true`, so the caller's argument decides. A label entry's `when` that fails, or is not a bool, adds its labels |
| Arguments nested more than 128 deep | No limit of its own | Every condition on that call fails closed |
| Type checking before evaluation | Optional in most hosts | None: the `cel` crate has no type checker. The loader checks the names a condition uses, and `callgate check` runs the same loader |

Everything else is the `cel` crate's: the syntax, the logical operators, `? :`, arithmetic, indexing and field selection, the literals for strings, numbers, lists and maps, and `has()` for presence.

## How a decision is made

```
0. Protected paths (#297; I4): if any string in the call's arguments names a path callgate keeps for itself,
   the decision is deny (`protected_path`), and steps 1 to 5 do not run: no rule, preset, grant, approval or
   budget is consulted. See "Protected paths" below.
1. Resolve the tool's labels (operator → trusted annotations → pessimistic default, plus argument-dependent labels).
2. Collect every rule whose `tools` pattern matches and whose `when` is true (rules from presets included).
3. Verdict = the most restrictive among matching rules:  deny > ask > allow.
   No matching rule → deny (`no_matching_rule`).
   With no approval channel (`[approvals] channels` names none, the default), an ask verdict is refused at once
   (`approval_unavailable`), so a policy that asks fails closed.
4. If the verdict is ask: a matching grant or an approved plan item for this exact call turns it into allow
   (grants: APP-004, "Grants"; plans: APP-001, "Plan preview"). Grants never override deny.
5. Apply budgets (`[[budget]]`, GAT-007), for a call the rules allow or ask about. A rule's deny is not checked, and
   keeps its own code and reason. The gate asks the host's `BudgetLedger`, which reads the host's clock, to check an
   ask, or to check and take an allow, in one store transaction. A spent budget → deny (`budget_exceeded`), before
   anyone is asked, and no approval or grant lifts it. An approved ask is an allowed call: its answer's decision
   checks and takes from the budgets, so a budget spent while it waited refuses it (`budget_exceeded`). A ledger that
   fails, or whose answer is not one use per budget
   → deny (`decision_log_unavailable`, reason "the budget counters could not be read"), and the host logs its error at
   `warn` with the budgets' ids. `calls_per_run` is not a budget: the executor enforces it as a hard limit
   (`limit_exceeded`).
6. Record the decision (verdict, matching rule ids, labels used, policy hash) before returning.
```

Most-restrictive-wins makes rules order-independent and lets presets be combined safely. To carve out an exception, narrow the restrictive rule's `when`, rather than adding a permissive rule that "wins".

Matching rules are sorted by id. For an ask or a deny, the **deciding rule** is the one with the smallest id among the most restrictive matching rules that have a `reason`, or, when none of them has one, the smallest id among the most restrictive. Its reason goes to the model. An allow has no deciding rule. The decision record lists every matching rule's id and, when the call was not allowed, a code:

| Code | When |
|---|---|
| `no_matching_rule` | No rule matched (default deny) |
| `protected_path` | The arguments name a protected path (step 0, #297); before any rule |
| `denied_by_rule` | The most restrictive matching rule is a `deny` |
| `approval_unavailable` | The verdict is ask, and no approval channel is configured (the default), or the request could not be made (#217) |
| `approval_denied` | The verdict is ask, and the approver refused. The model gets this code, not `denied`: a person refused, so it must not retry and should ask the user (#238 item 3) |
| `approval_expired` | The verdict is ask, and the approval request expired unanswered |
| `budget_exceeded` | A budget refused the call; the reason names the first refusing budget's id (GAT-007, #211) |
| `taint_unavailable` | The store could not return the conversation's taint (GAT-005, #209) |
| `too_many_denials` | The conversation's denial counter is spent (APP-008, #219) |
| `decision_log_unavailable` | The decision record could not be written, so the call is refused |

A **deny** returns an error to the script or model that says which rule denied the call and, when the rule provides one, a reason written for the model. An **ask** follows the approval flow below.

### Protected paths

No call may name a path callgate keeps for itself (#297; invariant I4). A sandboxed script cannot write callgate's files, but an allowed tool of a server with file access could, so the gate refuses such calls before its policy.

- **What is protected,** computed when `serve` starts (ruling (B) on #297):
  - **files**, always, by exact path and by name: the config file and every file it includes, `callgate.lock`, the journal's store with its SQLite side files (`-wal`, `-shm`, `-journal`), the `file` secrets backend's file, and callgate's state files in its state directory (`keychain-names`, the `keychain` backend's index, with its `.lock` and `.new`, and `init-undo.json`);
  - **callgate's own directories**, with everything under them: the journal's directory, the `file` secrets backend's directory, and callgate's state directory (`callgate/` in the user data directory).
  - A directory is **shared** when it is the config's directory or the working directory, an ancestor of either, the home directory or `/`. A shared directory protects only callgate's files in it: a call may write a new file beside a journal kept in the project, but not over the journal, its side files, the config or the secrets file. The default layout, with the journal in the user data directory, protects that directory whole.
  - Each path is taken as configured (made absolute against `serve`'s working directory) and canonical, with symlinks resolved.
- **What names one: the skeleton rule** (probe round 3 on #309). No server's reading of a string can be known: URL readers drop tabs and newlines, others trim controls or Unicode spaces, some read `~` literally, and the kernel follows `/proc` links before `..`. So the gate does not model the shape of a string. Any string in the arguments, a key or a value at any depth, is refused when **any** reading of it names something protected:
  1. **Readings, all linear.** The string, and the string with tab, CR and LF dropped, then, up to 3 rounds each, lossy percent-decoding (bytes that are not UTF-8 become U+FFFD) and lexical JSON-unescaping (`\uXXXX` with surrogate pairs, `\"`, `\\`, `\/`, `\n` and the rest, applied as text, with no JSON parser), each applied to every reading so far: at most 32 readings. Each reading is also read up to its first NUL, as a C reader reads it.
  2. **The skeleton** of a reading: NFKC, lower-cased, with every character that is not `[a-z0-9]` deleted. `~/Callgate.TOML`, `callgate%2Etoml`, `"\u0063allgate.toml"` and `c a l l g a t e . t o m l` all have the skeleton `callgatetoml`.
  3. **The file rule.** A string is refused when any reading's skeleton contains the skeleton of a protected file's name (`callgatetoml`, `callgatelock`, `callgatejournaldb`, `secretstoml`, an included file's), whatever surrounds it: separators, quotes, whitespace, control characters, URLs, JSON or `~`. This catches every spelling of a protected file, through any directory, symlink, rename, `/proc` link or reader, and a path split across two arguments in one string.
  4. **The `/proc` and `/dev` rule.** A string is refused when any reading, NFKC-folded and lower-cased with control characters removed, holds `/proc/`, `/dev/fd`, `/dev/std`, `/dev/tcp` or `/dev/udp` anywhere, also after doubled `/` and `/./` are collapsed. It is also refused when the reading, or a token of it cut out of quotes, JSON or a shell string, resolves to a path that starts with one: `..` resolved lexically (`"/dev/shm/../fd/1"`), a URL's path read as absolute (`file:proc/self/environ`), and a relative path read from each working directory (`proc/self/environ` when one is `/`). Each is read with `\` as `/` too, as a WHATWG URL reader reads `file:///proc\self\environ`. And it is refused when the reading, normalized lexically one step at a time (empty and `.` components dropped, each `..` taking off the component before it), holds one at **any step**: the kernel follows a link as soon as it reaches it, so a later `..` does not undo it (`/dev/x/../fd/..` passes `/dev/fd`, and `'/dev/=/../fd` does once a reader strips its quotes). No link is followed, and every check is linear: `/proc/self/cwd`, `/proc/thread-self/../../<pid>/environ` and `/dev/stdin` are all refused.
  5. **Directories.** A string is read in every way the modelled readers read it (the oracle of the `protected_paths` fuzz target, kept in the gate crate's `tests/it/protected_readers/readers.rs`, which a row also runs over generated spellings from two working directories), from any working directory. A reading, NFKC-folded or plainly lower-cased, with control characters removed or kept as the characters they are, and with `\` as it is or read as `/`, is refused when it holds a protected directory's absolute path anywhere (followed by its end, `/`, a quote, `#`, `?`, a space, `,`, `;`, `]` or `}`), or when it or a token of it resolves lexically to a protected directory or under one, both as the kernel resolves `.` and `..` and as a URL reader does before it decodes (an empty segment kept for `..` to take off, `%2e` a dot, `%2f` no separator), a relative path read against the working directory, and `~` read both as `serve`'s `HOME` and literally. Tokens are cut on whitespace, quotes, brackets and `,;=|:?#`; on those but not whitespace; both again but not on `:`, so a URL keeps its scheme; on quotes and brackets only, as rule 4 cuts; and on each quote mark alone, as a JSON or shell reader takes a string out. Each reading and token is read as it is; with what a trimming reader drops at either end taken off (Unicode spaces, controls, U+FEFF; a U+FFFD that was in the text stays); with only what a WHATWG URL reader drops there taken off (C0 controls and U+0020); without the quotes around it; each of those up to its first `?` or `#`; and as a URL: without what a trimming reader drops at its start, a leading `scheme:` and `//host` removed (with no scheme, a leading `//host`), its rest read as it is and as an absolute path (`file:p/state` as `/p/state`), whole and up to its first `?` or `#`. So ` file:p/state/x`, `file:p/state `, `"/p/a=b/../state"`, `file:///p/a,b/../state?q` and `//h/p/state` are refused from any working directory. The working directory, the project root and other ancestors are not refused themselves, so listing a project still works.
  6. **Size.** The work is linear, at most 32 readings of each string, so no call is refused for its size. A call whose strings and keys hold over 1 MiB is checked on a blocking thread (`spawn_blocking`), so a large argument cannot stall `serve`.
- **False positives** (ruled (a) on #309): text that merely mentions a protected name is refused, wherever it appears: a note saying "edit callgate.toml", a file `lint/rules.toml` when the policy includes a `rules.toml`, `callgate.toml.bak`, or a string whose letters happen to run into `secretstoml`. Give policy files distinctive names (`callgate-policy.toml` rather than `rules.toml`). `callgate check` warns about a protected file whose name has fewer than 10 letters and digits, since a short name refuses more.
- **Residuals** (documented, not patched; the ruling on #309):
  - **A new file in a protected directory** with a name that is not protected (`state/planted.txt`), written by a spelling rule 5 does not resolve. callgate never reads it: every file it reads is protected by name under rule 3.
  - **Relocation at run time** by a server with real file system access: a protected directory deleted or renamed whole, a symlink to the project made by one call, or the project renamed away and back. Only OS-level confinement closes this (#313). Rule 3 still refuses any later call that names a protected file, and a config in callgate's own config directory, which is protected whole, narrows it.
  - **Servers that expand `$VAR`** or run shell strings: rule 3 covers the file's name, not what the expansion gives.
  - **Windows paths** (Phase 5).
- **Checked, two ways.** The `protected_paths` fuzz target checks the gate against models of Node's and Python's path, URL and JSON readers and of Linux's `/proc` links. `cargo xtask protected-diff`, in CI's bench job, runs the gate against the real Node and Python readers: the corpus of earlier misses, then 100,000 new cases at seed 309. It counts misses by kind: protected files, process files and directories. Any file or process-file miss fails it. A directory miss is reported but does not fail it, since it is the first residual below: a new file in a protected directory, which callgate never reads.
- **Reported.** `callgate check` lists the protected paths and the shared directories. `callgate doctor`'s policy check warns of a stdio server whose command, arguments or working directory lie inside a protected directory, and of a config, journal or secrets file kept in a shared directory.
- **Deterministic.** The host gives the paths, its working directories and its home, as `/`-separated text. The gate reads only strings, never the file system, and does not use `std::path`.

## Presets

| Preset | Behaviour |
|---|---|
| `read-only` | Allow tools with no sink labels; deny everything else |
| `ask-on-write` | Allow tools with no sink labels; ask for any sink |
| `no-trifecta` | Allow reads. For sinks: ask when the run or conversation has seen `untrusted`, and has seen `private` or the call's own tool is a `private` source, and the call has `egress` or `public` (Meta's Rule of Two); always ask for `destructive` |
| `strict` | Ask for any sink; deny `destructive`; deny `egress` and `public` after `untrusted` has been seen |

Each preset ships with a fixture suite of at least 30 calls and expected verdicts (GAT-006).

A trusted server's open-world read has `egress` (the hint table above; #345), so `read-only` denies it, `ask-on-write` and `strict` ask for it, and `no-trifecta` asks for it once the run or conversation has seen `untrusted` and either has seen `private` or the tool itself is a `private` source, until an operator entry labels the tool.

### Preset rules (normative)

Presets are ordinary rules, merged with the operator's rules under most-restrictive-wins. In the expressions below, `seen(x)` stands for `(run.seen(x) || conv.seen(x))`. It is this section's shorthand, not part of the language: the presets are compiled with it written out, and an operator's rule writes it out too, since a `seen()` with no `run.` or `conv.` before it reads no taint and evaluates fail-closed ("Expression context"; a shorthand in the language is #654). With any preset loaded, every call matches a rule, so `no_matching_rule` never applies. What protects a tool nobody labelled is the pessimistic label default ("Where labels come from"): it has every built-in sink, `destructive` among them, so `read-only` and `strict` deny it, and `ask-on-write` and `no-trifecta` ask for it. `no-trifecta` allows every tool whose labels lack `destructive`, with no operator rule needed (`no-trifecta/base`), unless the call completes the trifecta. So a preset is only as safe as the labels its tools get from `[[label]]` entries and trusted annotations (F4 of the review of #286). A trusted server's open-world read gets `egress` from the hint table above (#345).

**An entry without `when` replaces a tool's labels** (#346). So an entry that gives only source labels makes every tool it matches a read for the presets: `tools = ["crm.*"]` with `add = ["private"]`, meant to say "the CRM holds private data", tells the gate that `crm.delete_customer` has no sink, and every preset allows it. To add a label and keep the rest, give the entry a `when` (`when = "true"` for every call): an entry with `when` adds its labels to the ones the tool already has. `callgate doctor` warns of a wildcard entry with no sink label that matches a listed tool its server does not mark `readOnlyHint: true` (cli.md, `doctor`). `check` cannot, since it does not list the servers' tools.

A preset rule's id is `<preset>/<rule>`, and decisions, denials and `policy explain` name it. `/` is reserved for these ids: `check` refuses it in an operator's rule id, whether or not a preset is loaded, so a preset added later never collides with an operator's rule. `check` also refuses a preset named twice (rulings 3 and 4 on #210).

```toml
# read-only
[[rule]]
id      = "read-only/reads"
tools   = ["*"]
when    = 'tool.sinks.size() == 0'
verdict = "allow"
[[rule]]
id      = "read-only/sinks"
tools   = ["*"]
when    = 'tool.sinks.size() > 0'
verdict = "deny"

# ask-on-write
[[rule]]
id      = "ask-on-write/reads"
tools   = ["*"]
when    = 'tool.sinks.size() == 0'
verdict = "allow"
[[rule]]
id      = "ask-on-write/sinks"
tools   = ["*"]
when    = 'tool.sinks.size() > 0'
verdict = "ask"

# no-trifecta: everything is allowed except the lethal trifecta and destructive calls
[[rule]]
id      = "no-trifecta/base"
tools   = ["*"]
verdict = "allow"
[[rule]]
id      = "no-trifecta/exfiltration"
tools   = ["*"]
when    = 'seen("untrusted") && (seen("private") || "private" in tool.sources) && ("egress" in tool.sinks || "public" in tool.sinks)'
verdict = "ask"
reason  = "This conversation has read untrusted content and private data, and this call sends data out."
[[rule]]
id      = "no-trifecta/destructive"
tools   = ["*"]
when    = '"destructive" in tool.sinks'
verdict = "ask"

# strict
[[rule]]
id      = "strict/reads"
tools   = ["*"]
when    = 'tool.sinks.size() == 0'
verdict = "allow"
[[rule]]
id      = "strict/sinks"
tools   = ["*"]
when    = 'tool.sinks.size() > 0'
verdict = "ask"
[[rule]]
id      = "strict/destructive"
tools   = ["*"]
when    = '"destructive" in tool.sinks'
verdict = "deny"
[[rule]]
id      = "strict/exfiltration"
tools   = ["*"]
when    = 'seen("untrusted") && ("egress" in tool.sinks || "public" in tool.sinks)'
verdict = "deny"
```

`no-trifecta` therefore allows plain writes and egress outside the trifecta: replying to the customer whose message the agent just read is allowed until the conversation has also read private data. Operators narrow it with their own `ask` and `deny` rules, for example an `ask` for a message to anything but one address in the shop's own domain (`!args.to.matches("^[^@,; ]+@shop\\.test$")`: one `@`, no separator before it, the shop's domain after it). `endsWith("@shop.test")` would not do: it lets through one string that holds several addresses and ends with the shop's. The rule also asks when `to` is missing or is a list, because a condition that fails to evaluate fails closed. A rule cannot yet say "anyone other than the conversation's own customer": no variable carries the conversation's identity (#654).

## Taint tracking

- **Run taint** (GAT-004) grows when the host receives a result: the tool's source labels are added. It never shrinks within a run.
  - The host keeps it in the run's state in memory, and adds a result's labels before the result goes back to the worker, so the next call is decided with them. The gate takes it as an input of `Gate::check` (`RunState::taint`) and never reads it from the journal (ruling 3 on #208).
  - The labels added are the call's source labels as resolved for its arguments: a `when` source label taints only where its condition holds. Declared custom sources taint like the built-in ones; sink labels never do.
  - Each decision records the run taint it read (`run_taint`, sorted), and each result the labels it added (`labels_added`; data.md, "Phase 2 records").
  - Each label keeps the call that first added it, so an approval request's `why` names it (ruling 5 on #215): "this run read untrusted content (github.get_issue)", or, for a label a read output carried in, the run that printed it.
  - A kept output (EXE-004) carries its run's taint at the run's end, and the conversation floor the run was decided with (#332): a script written by a tainted conversation's model has tainted output even when the run read nothing itself, as J3 holds for `resume_run`. The same holds for a `call_tool` result and a direct result in hybrid, kept by DAT-002. `callgate.read_output` adds that taint to the reading run, from any conversation and on every page (`offset`, `limit`), and its `read_output` record lists it as `labels_added`; a read of an unknown handle adds nothing (ruling 4 on #208).
  - A floor label has no call that returned it in the printing run, so it is kept as the conversation's, never under a tool's name: an approval's `why` in the reading run says "this run read output of run `<id>`, whose conversation had read untrusted content", naming no tool. A label the printing run added itself is attributed to its call, as before (the ruling on #332).
- **Conversation taint** (GAT-005) grows whenever data reaches the model: when a run returns output, the run's taint at that point is added to the conversation; when a direct call (`call_tool`, passthrough or an adapter) returns a result, the tool's source labels are added. It tracks every source label (`untrusted`, `private` and declared custom sources).
- **What taints.** Every result the host receives from a downstream tool adds the tool's source labels, including error results (`isError: true` or a JSON-RPC error with a message or data from the server, which callgate reports as `protocol_error`), because error text can carry untrusted content. Errors produced by callgate itself (denials, schema refusals, limits, `timeout`, `server_unavailable`, sandbox errors) add nothing.
- **Direct calls are one-call runs.** In passthrough and `call_tool` modes, conversation taint is what connects a send to the data read before it, so the trifecta rules depend on it there.
- The conversation id comes from the client, never from tool arguments: `_meta["io.callgate/conversation"]` on each request, which the client application sets and the model cannot write, or the `Callgate-Conversation` HTTP header. `execute_code` takes no conversation id, so a model cannot pick a fresh conversation to shed its taint (decision on #209). Without one, callgate uses the transport session (a stdio process, or a 2025-era HTTP session).
  - **A stateless request with no id** gets a minted id, returned in the result's `_meta`, and a later request that sends it back joins that conversation alone. Until it does, the request also joins its principal's conversation, which every request of that principal that names none shares, and `serve` logs once, at the first such request, that this client gets principal-wide conversation taint and has no conversation denial limit until it sends a conversation id. That over-taints by design and never under-taints (F2 of the review of #281). The principal's conversation holds taint only, never a denial count (see Escalation and fatigue).
  - **A run started with no conversation** at all (the bench, a later library binding) gets one minted for it, which reads and writes the store like any other (F4).
  - **Phase 4:** once HTTP clients authenticate, the store key must include the principal, so two principals that name the same id never share taint or APP-004's conversation grants.
- A client's id is 1 to 256 characters from `A–Z a–z 0–9 . _ : -`. Any other id is refused before any work is done: a JSON-RPC `-32602` error naming the `_meta` key, or HTTP 400 for the header. It is never cut, so two different ids never share a conversation, its grants or its denial counter. The store key is the id itself, or its MAC under the journal MAC key when redaction changed the id. A minted id is `conv_` and 128 random bits in Crockford base32, like an output handle (decisions on #209).
- Conversation taint is **persisted** in the store and expires after `[taint] conversation_ttl` of inactivity (default `24h`). Any MCP request or notification in the conversation is activity, `tools/list` and refused calls included, and so is each call the gate checks.
  - **The touch margin** (#373): activity is written only when the activity stored is more than `min(60 s, conversation_ttl / 10)` old, the touch margin, and a conversation lives `conversation_ttl` after its stored activity and the margin more. So the taint never ends before `conversation_ttl` after the last activity, and ends at most the margin later (6 s for a minute's TTL, 60 s for a day's). A process remembers the latest activity it read or wrote for each conversation, never later than the store's (a touch is remembered only when it moved a row), so a request's activity in a conversation active within the margin is neither read nor written. The run the request starts still reads the conversation's taint (below).
  - **What a direct call costs the store** (#373): a direct run reads its conversation when it joins it, and its one call is decided with that read. That read gives its APP-008 denial count too, so checking `denials_per_conversation` reads nothing more: **a request decides on its conversation as it was when the request began** (the ruling on the merge of main into #291). A script's calls read again at each call (F1 below), and so does a direct run's call when the read at its start failed.
  - **Delivery.** When a run's answer is delivered, its taint joins each of its conversations: the row is read, and written only when it lacks one of the labels, is gone (it expired while the run ran), or its activity is past the margin. A direct run skips that read for a conversation only when all four of these hold (the ruling on criterion 8 of #373, as corrected in the design review of #376):
    1. the run's own start read found the conversation's row (a conversation joined later, by a `requestState` retry, is read, and so is one whose row the start read did not find);
    2. that row cannot have died: the clock has not stepped back since that read, and the activity it found is still alive by the store's own rule (activity plus `conversation_ttl` plus the margin is ahead of now);
    3. every label of the run's taint is in that row's labels, the conversation's own;
    4. no touch is owed: the later of that activity and the one the process remembers is within the margin.
  - **What the skip rests on.** Every `serve` on one store has the same `conversation_ttl`: one with a shorter TTL could sweep a row the others still count as alive, which today's delivery read would heal and the skip does not. The expiry sweep is the only thing that deletes a conversation's row. A clock that steps back makes the delivery read. A script's delivery always reads.
  - **Write turns.** Within one `serve`, the store's writes take turns, the pending tools' included, so one never waits in SQLite's busy handler for another of the same process. A write waits for its turn at most the store's busy timeout, 5 s, and then fails as a write the busy timeout ends does.
  - **What survives a restart:** a conversation the client names survives a restart of `serve` and is shared by every replica on the store. A transport session's conversation (a stdio process, a 2025-era HTTP session) is minted in memory, so a restart or a reconnect starts it clean, whatever the previous one read (F3 of the review of #281; threat-model.md).
  - **Within a run, taint never shrinks.** A run is decided with the taint its conversation had when it started, and everything read since: each call of a script reads the conversation again and adds to that floor (a direct run's one call is decided with the read at its start), so `conversation_ttl` passing while a run runs (a slow call, an approval wait) never clears it (F1). A run stored to wait for a person keeps its floor in its sealed state, and its resume starts from it, so a wait longer than the TTL clears none of it either (J2 of the delta re-review of #281). If the store cannot return a conversation's taint, the call is denied with `taint_unavailable` before dispatch: it fails closed (decision on #209).
  - **A resumed run** belongs to the conversation it started in and to the one that resumes it, which may be another (another session, or a restart): it decides with the union of their taint and its floor, and its answer adds its own taint and its floor to both. The floor goes too because the script was written by a model that had seen it, so its output carries it even when the run read nothing (J3). The run's final answer is kept, sealed together with that taint. A later `resume_run`, from any conversation and after a restart, gets the answer only once that taint has joined the caller's conversation, and gets `taint_unavailable` if it cannot be joined (J1). The answer is kept as the run gave it, before any conversation took it, so one withheld when the run ended, because the store failed, is delivered by a later `resume_run` once the store works (L2 of the re-check of #281).
  - **A `requestState` retry** from another conversation that gets a waiting call's result joins its conversations first, for a direct call as for a script. If the run is still running, the retry's conversations join it the way a resumer's do. If it has ended (its result is kept for the retry), the taint its journal holds joins them. A retry whose conversations cannot take that taint gets `taint_unavailable` (L1).
- Taint is coarse on purpose for v0.1. Finer options are later features: opaque handles that keep untrusted values on the host (GAT-010) and value-level provenance inside the interpreter (GAT-011).

## Plan preview

Before a script runs (APP-001):

1. **Extract call sites.** Parse the script and find calls whose target is a tool stub. For each: the tool, each argument as a literal value or `dynamic(<expression text>)`, and its context (`once`, `in loop`, `conditional`).
2. **Simulate taint.** Assume every source call in the script may run before every sink call. This is conservative: the preview may ask where the actual run would not, never the reverse.
3. **Evaluate.** Each site gets a verdict. A condition that reads a dynamic argument evaluates to "depends on runtime value".
4. **Decide.**
   - Any certain `deny` → the script is rejected before it runs, with the rule and reason, so the model can rewrite it.
   - Any `ask` → one approval request listing every site and its verdict.
   - Otherwise → run.
5. **Bind.** Approving the plan creates approval entries for sites whose arguments are fully literal, each bound to its exact arguments hash. Dynamic sites are not pre-approved; at runtime they follow the normal flow (APP-002), unless the approver chose a scoped grant.

How `serve` does it (APP-001; rulings on #213 and on its testability review):

- **Where it runs.** Only with an approval channel configured: with none, nobody could be shown a plan, so the preview is skipped, each call is decided when it runs, and `run_started` records `plan: {"state": "skipped", "cause": "no_channel"}`. The run's states are `analyzing`, then `awaiting_plan_approval` when it asks, then `running`; a rejected run ends `denied` (or `failed` for a `script_error`) with no worker used. With no channel the run is still `analyzing` while the type check reads the script (EXE-005), then `running`; a `type_error` ends it `failed` in `analyzing` (criterion 8; E2 of the review of #251).
- **Its read (#567).** A plan is read in one of a few slots, and the wait for a slot and the read together stay within the type check's bound (the smaller of 10 s and `wall_ms`). Past it, or once `serve`'s stop has begun, nothing of the script runs: it is answered `executor_unavailable`, and a plan taken up again `run_resuming`, so the same call may be made again (runtime.md, "Parsing stacks").
- **What a site is.** A call under any name the worker binds (`server.tool`, `tools.server.tool`, after `import server`), found wherever the name is bound. A name bound more than once keeps every binding, so a call through it is a site of each tool it may be: more sites, never fewer (`if False: import bank as shop` makes `shop.refund` a site of `bank.refund` too). Other references to a tool or a tool module (`f = server.tool`, `getattr(…)`), and each use of the name `eval` or `exec`, which Monty runs, are counted as `unresolved`, and their calls are decided when they run. The count is of the names `eval` and `exec` only: another route to them (`getattr(x, "eval")`, `globals()["eval"]`, `__import__(…)`, `builtins.eval`) is not counted, and leaves its calls unlisted, each still decided when it runs, so nothing is allowed by it. A site of a tool that is not offered (quarantined) is left out: its call is refused when it runs.
- **Context.** `in loop` inside `for`, `while`, a comprehension or generator, or a `def`, `async def` or `lambda` body; `conditional` inside `if`/`elif`/`else`, `try`, `match`, a conditional expression, or the right of `and`/`or`; `once` otherwise. A loop anywhere around a site wins.
- **Protected paths first.** Each site is previewed as the gate checks a call, in the same order: a site whose known arguments name a protected path (#297) is a certain deny, also when its other arguments are dynamic, and rejects the script with `protected_path` and the site's line, before the policy is asked.
- **What refused a script is journaled** (#510). Each site that is a certain deny or names a protected path gets a `site_refused` record in the run's chain before `run_finished` (data.md, "Phase 2 records"): the answer names the first such site, the journal each of them, up to 256. The run ends `denied` only once they are stored; otherwise it ends `journal_error`, and the script does not run either way. The record is no `decision`, since no call was made.
- **Unknowns.** A rule whose condition reads a dynamic argument, a label that only a `when` on a dynamic argument adds (counted as added), the run's call count, or a label only the script's own calls may add (read by `run.seen`) is not decided: the site's verdict is that of the rules that are, marked "depends on runtime value", and a deny so marked is not certain. A site called with a position, a `**` mapping or a keyword given twice has every argument unknown. Whether an argument is a keyword, a position or a mapping is its kind, which the extractor records from the call's syntax (APP-001, #403): the preview reads a site's keywords under the tool's property names, and a site with a position or a mapping is marked as such, never by text in a key, so a property named `#1` or `**` is a keyword like any other and decides as one. A positional argument reaches a plan only in a script that ran unchecked (runtime.md, "Fail open"), since the type check refuses it before the preview otherwise (EXE-005; ruling 8083816106 on #251); a `**` mapping is not refused, so it reaches a plan from a checked script too. The simulated taint (every source site before every sink) still decides asks.
- **The request (ruling 9 of the review of #288).** Every site by line, each with its tool, arguments, verdict, rules, context and line. A site that binds (below) is shown in full, with its arguments' hash. Every other site is listed on one line, cut at 256 characters: `line N · context · verdict · decided when it runs · tool arguments`, at most 256 such lines; the rest are counted ("N more sites not shown; each is decided when it runs"), and so are unresolved references ("each call through them is decided when it runs"). A literal string is always quoted, and a dynamic argument shows as `dynamic("<expression text>")`, its text redacted, then cut at 256 characters in the stored arguments (a text the extractor already cut at 1,024 characters, before redaction, always ends with `…`, with the start of a secret at its end dropped, however short it is once redacted: R2 of the re-check of #288), then quoted and escaped as any string is, so no literal reads as one and no expression's text can end it and read as more arguments (R4 of the re-check of #288). The request's text shows at most 200 escaped characters of any key or value, a dynamic argument's text included, and says how many more there are. In a plan's quoted keys, values and literals every character outside printable ASCII is escaped as `\u{…}`, so a character that looks like a quote (U+FF02, U+201C, U+201D, U+02BA and others) never seems to close one (N5 of the re-check). A key that holds a secret is named as redaction renames it, and so it is looked up, shown and stored (N2). A site's positions and `**` mappings are redacted by the `[journal] redact` paths as a call's arguments are (#512): a position as the property the tool's stub names for its place, as if it were written by that keyword, and a position with no such name (past the stub's parameters, at or after a `*` position) shown as `[redacted]` whenever any path is configured, since no path names a tool; a literal mapping with its keys as the arguments' names, each also as the property the stub's parameter of that name is (the executor's lookup, #401; the ruling on #535): a value is redacted when a path names it under either, and the key is shown as written. No path applies below a position's own value as if it were the arguments' root. A dynamic keyword, a dynamic position the stub names, or a dynamic `**` mapping that a path starts at (at the keyword's or the position's property; every path, for a mapping, which is the arguments' root) is shown as `[redacted]` unless its expression's whole text is one ASCII name, since any other text can hold a literal the path points at (#571). Only the redaction reads the name: the site still shows and records each as a position. The item's stored `arguments` keep `"dynamic(<expression text>)"` as a JSON string. It is built from the sites only: the script's comments and strings reach it only as escaped argument values. A site's grant offer (Approvals, "The offer") is shown whole or not made: each of its keys and values uncut, and its constraints in at most 192 bytes on the offer line, escaped by the plan's rule (`MAX_OFFER_BYTES`; G2 of the review of `8d148ea7` on #289). A site whose offer does not fit offers no grant, in the text, in the body or to an answer. The body stays within the callback's 1 MiB whatever the policy and the script hold, measured on the body as it is written (#407). What does not fit gives way in this order: offers first (item 3 of the review of `2d47678b`), then sites. When every offer would take the body past it, offers are made in item order while it fits, each priced from what it adds to the body with a small margin (so the last few that would have fit to the byte can be left out), and every later item has `offer_left_out` sealed in its detail, so it offers no grant in the text, the body or to an answer, and the request says so once, on a line of its own ("Sites after N offer no grant: the request is at its size limit"). A plan's site with a literal its offer line would cut makes no offer at all (a single request leaves that argument free instead). When the body is past the limit with no offer at all, since any number of rules and labels can apply to a site, the request shows as many sites as fit, in line order from the first of those within the bounds above. The first that does not fit ends the list, even if a later one is smaller. The others are counted on the same line ("N more sites not shown; each is decided when it runs"), and such a request offers no grant. No site is shown in part: whoever approves a site sees every rule and label on it. When the first site alone does not fit, nobody is asked, the script does not run, and the answer is `approval_unavailable` (errors.md). The limit is applied once, as the request is made, so every channel shows the same sites. A rule's id is at most 64 bytes (`MAX_RULE_ID_BYTES`), since it is on every offer line its ask is answered by, and its `reason` at most 256 (`MAX_REASON_BYTES`), neither with a control character; a policy past either is refused at load. A server's name, which is in the tool of every site, is at most 64 characters (`MAX_SERVER_NAME`), and a config past it is refused at load.
- **What approving binds.** Each site whose arguments are all literal, whose verdict is `ask`, that is not `in loop`, and whose arguments are shown whole (no key or value cut, at most 50 of them) in at most 2,048 bytes, the first 64 such by line, gets a token bound to its tool, its arguments' hash, the run and the user, as a call's approval does (I3). What is not shown whole is never bound, and a site the request had no room for is not in it at all, sealed items included (#407): its call is decided when it runs. When a call of the run asks, the first unspent such site with the same tool and arguments allows it, once (`allowed_by: "plan"`), if each rule that asks now is among the rules the site was shown with; a second identical call asks. A call a live grant covers is answered by the grant (`allowed_by: "grant"`, step 4), never by a site, which stays unspent for a later call: one call spends one authority (ruling 1 of 22 Dec on #289). The host asks the gate whether the call asks (`Gate::asking`) and then checks it with the same live grants, read once for the call, so the two agree: a grant revoked after that read still answers the call, and is gone for the next one. An approved plan answers until its `timeout` from the approval: the `timeout` is sealed with each item when the request is made, and the answer's time when it is approved, and the end counts from the smaller of that time and now, never from the row's `created_ms` or `decided_ms`, which no seal covers (N1 of the re-check of #288). A retry on another `serve`, and the script that waits, read a decided plan only once every item's seal holds, and run the script only if its MAC, which names the request and the run as well as the script, verifies; a broken seal is journaled as `approval_invalid`, and no script runs (N3). Any other call that asks is decided at runtime (APP-002), and its ask's decision says why the plan did not answer (data.md, the `decision` record's `plan`).
- **Bounds.** A script longer than 64 KiB (`callgate_proto::MAX_SCRIPT_BYTES`, refused by the extractor itself before any lexer runs, though `execute_code` refused it first), nesting deeper than 200, an expression chaining more than 10,000 operators or 10,000 postfix operations (calls, attributes, subscripts), a syntax tree deeper than 22,000 levels, more than 10,000 sites or more than 1,000,000 syntax nodes is a `script_error` before any call, as is a script the parser refuses. A call with a literal argument that has a key serde_json keeps for itself is `invalid_arguments` there, with the call's line and column (#588; data.md, "One reading per message"). The bounds are deterministic. The nesting and the chains are counted by a scan of the tokens before the parse, the type check's scanner (`callgate_proto::prescan`; runtime.md, "Type checking"), one scanner for both, at the plan's bounds: a cheap first refusal, not a guarantee, and nothing rests on it (#580). The parser re-lexes in places the scan does not, so behind a line such as `x = f"""{"""` the rest of the script is one string to the scan and code to the parser. What the plan rests on is the script's length: the parser takes a token in each of its recursions, and a script of at most 64 KiB puts at most 87,385 tokens under its open frames however it is lexed, within the 100,000 (`callgate_proto::MAX_TOKENS`) the stack is sized for, whichever construct nests (the architect's ruling 8110750378 on #580, as amended by 8110955972). The parser builds a whole tree for a script with syntax errors too, and its error recovery can make one as deep as the script is long (#486). So the tree's depth is measured after the parse, without recursion, before its errors are read or anything recursive touches it, and every tree is taken apart without recursion. A long flat list or call is not deep, and is extracted (D3 of the review of #251). The parse, the walk and every drop of the tree run on one thread whose stack (`callgate_proto::STACK_BYTES`) is twice what 100,000 tokens cost the parser at its costliest (806 MiB in a debug build, 361 MiB in a release one; runtime.md, "Parsing stacks"), and only the plan or an error with no tree in it leaves that thread. So the parser never leaves the thread's stack for segments of its own (its `stacker` feature), where it once dropped a deep subtree with plain recursion and ended `serve`. The stack holds a tree of 22,000 levels; the walk also carries its depth, and reads a run of attributes once, without recursion (D-1 of the delta read of #251). A script reaches the parser only within `execute_code`'s 64 KiB. A thread that cannot start is no fault of the script: the plan is not read, and the script gets `executor_unavailable` (a stored run, `run_resuming` with a retry, keeping its plan and approval; runtime.md, "Parsing stacks").

The extractor is a parser over untrusted input, so it is fuzzed (TRU-003).

## Approvals

### Request

An approval request is built by callgate from the real calls, never from text the model wrote (APP-003):

```
Approval needed · run r_8f2c · user shihab · expires in 10 min
  1  github.create_pull_request   owner=acme repo=public-docs title="Sync notes" ...
     labels: write, public · rule: no-public-after-untrusted
     why: this run read untrusted content (github.get_issue) and private content (github.get_file)
  then tell the assistant: resume_run r_8f2c
  [approve] [deny] [grant: allow github.create_pull_request where owner==acme and repo==public-docs and title=="Sync notes" for this run or conversation, answering no-public-after-untrusted]
```

The `then tell the assistant` line is there for a stored run only (APP-006, #341), a script's or a one-call run's (#390): what the person gives the assistant if its client lost `approval_pending`. Where the surface offers `resume_run` (code mode, hybrid), it names the run: `resume_run <run_id>`. Passthrough offers none, so there the line is `then tell the assistant to make the same call again`, which joins the waiting call (C of the review of #396).

Each item has a fixed set of lines, whatever its arguments hold (`callgate_gate::approvals::render`):

- **Characters (R7.3 on #241).** A character is shown raw only when it draws as itself, by the rule the CLI follows too (`callgate_proto::text::raw_chars`). That is a letter, mark, number, punctuation mark, symbol or U+0020, that is not a default-ignorable code point, and a mark only up to the third in a row. Every other character is shown as `\u{…}`, and `\\`, `\"`, `\n`, `\r` and `\t` are escaped too.
- **Arguments (R7.4 on #241).**
  - An item's line shows at most 50 arguments, in sorted key order, then `… N more arguments not shown`.
  - Each key and each value is cut at 200 escaped characters, with `… (N more characters not shown)`.
  - A string is bare only when it is a plain ASCII word (`A-Z`, `a-z`, `0-9` and `_-./:@`) that does not read as `true`, `false`, `null` or a number. Otherwise it is quoted.
  - An object or array is shown as compact JSON, quoted like a string. A number, `true`, `false` or `null` is shown bare.

### Binding

An approval authorizes exactly one (tool, arguments hash, run, user) before its expiry and is used at most once (invariant I3). When anything in the arguments is redacted, their MAC under the journal MAC key stands in for the hash everywhere, and the item's last line reads `arguments: mac <hex> (redacted)` (R7.2 on #241). Each item is sealed when the request is made, over its binding, the request text and its detail, so whoever can write the store cannot change what an approver sees without the request being refused as `tampered` (R7.1 on #241; data.md, "Approvals"). Grants are narrowing rules with a scope (`run` or `conversation`) and an expiry; they can turn `ask` into `allow`, never `deny` into anything. "Grants" says how.

### Grants

A grant (APP-004; rulings on #216) lets later calls that would ask go ahead without asking, within limits an approver chose from what callgate offered:
- **The offer.** Each item of a request that asks offers one grant, as a last choice on the request's last line: `[grant: allow <tool> where <key>==<value> and … for this run or conversation, answering <rules>]`, numbered (`grant 2:`) when the request has several items. `answering` names the ids of the matching rules that ask, the rules whose ask the grant answers. An offer is a standing permission, so its whole line, a plan site's or a single request's, is escaped by the plan's rule: every character outside printable ASCII as `\u{…}`, so a value holding `”` or `]` cannot seem to end its constraint or the offer (G1 of the review of `8d148ea7` on #289). The item's own argument line keeps R7.3 of #241. The callback's and `watch --json`'s body carry the same as each item's `offer`, `scopes` and `rules`.
  - **A plan's request** (criterion 8 of #216; ruling 2 of 22 Dec on #289). Each site it lists whose verdict is `ask`, certain or "depends on runtime value", is an item that offers a grant, as an item of a one-call request does, on the line after the site's own lines (`[grant 2: …]`). A site that does not ask offers none, and nor does a site past the listed lines ("N more sites not shown"): nobody grants what the request does not show. Its equalities are the site's literal top-level arguments, never a dynamic one, whose shown value is its expression's text. A listed site's line shows no labels, while its grant carries the labels the preview gave the site (where a `when` on a dynamic argument counts as holding), so its offer names them: `[grant 2: … answering refunds with labels egress, public]` (G6 of the review of `8d148ea7`). A later call that adds a label asks again, as the person could foresee. Its item records the rules the request shows for that site, the policy's hash and the tool's pinned hash at analysis, so a grant made from it answers those rules only: a rule not decided at analysis that asks at runtime is a new reason, and the call asks. A site that binds may be granted too; a call both cover is answered by the grant (Plan preview, "What approving binds").
  - **Whole or not made.** A plan site's offer is shown whole, or the site offers no grant: the text, the callback's body (`offer`) and the answers the engine takes are one set, read from one function, so no person consents to a constraint they did not see, and no form describes a wider grant than the text (G2 and G3 of the review of `8d148ea7` on #289; the bound is under Plan preview, "The request").
  - **Equalities.** They are the call's top-level string, number and boolean arguments among those the item's line shows: the first 50 in sorted key order (F5 of the review of #289), each shown whole on the offer line. So a grant has at most 50 constraints. A value the offer line would cut is not offered, on a single request as on a plan, and the line says so: `(left free: <keys>)` (item 8 of the review of `2d47678b` on #289; it replaces finding 6 of the review of #273, which offered such a value as shown). A site's position or `**` mapping is not offered either: the gate sees named arguments, so such a grant could cover no call (item 7). It goes by the argument's kind (#403): an item's arguments are its named ones, so a property named `#1` or `**` is offered, and named `left free`, like any other, and a position or a mapping never is. A plan site's line shows its positions ahead of its keywords, out of the same 50, and only keywords the line shows are offered: when the positions leave no room for a keyword the site has, the item offers no grant (item 2 of the source read of #509). An argument that redaction touched is never offered (finding 6 of the review of #273), nor one whose key is shown other than it is, escaped or cut, in the item's line or by the offer line's plan rule, since an answer could only name its shown form (R8 of the re-check). With none to offer, it reads `with any arguments`.
  - **Scopes.** It names only the scopes that can cover a later call (F1 and F7 of the review of #289): `run` for a script's call, since a direct call is a run of its own, and `conversation` for a call whose run has a conversation of its own, which a context the front end gave no conversation has not (its minted id is returned to nobody; R8 of the re-check). An item with neither offers no grant.
  - **No offer** when two of the shown keys read the same, in the text or in the body (`k<ESC>` and the text `k\u{1b}`): what a person reads and what is granted are one list (F6 of the review of #289).
- **The answer** names the item, the scope, the constraints kept (any subset of those offered, including none) and an optional `expires` (APP-005's answer form, ruling 3 on #216). A grant constrains by key: the value kept is always the call's own, and a value the answer gives is not read (finding 6 of the review of #273). A grant for an item that offers none, a scope it does not offer, a key it does not offer, or an `expires` past the scope's cap, is refused with `invalid_answer`, and the request stays pending; it is refused whole, never narrowed to what was offered, wherever the answer comes from (R8 of the re-check of #289).
- **What it is.** One tool, never a pattern; equalities on top-level arguments, compared as canonical JSON, where a number that is not an integer literal equals something only when its text is exactly what canonical JSON writes for it (`1.5`), so `1.50`, `100.0`, `1e3` and `9007199254740993.0` equal nothing, on either side, since another text shares their double and their raw text goes downstream (N5 of the re-check of #289, which replaces R9's threshold); the ids of the rules whose ask it answered; the labels of the call its approver saw, sorted, as the request's sealed item holds them (R4 of the re-check of #289); a scope and an expiry; the hash of the policy and the tool's pinned definition hash it was given under. Those are the ones the request was made under: the item's sealed detail holds both from when the request was prepared, and a grant is made only while both are still in force when the asking run sees the answer (R2 of the re-check of #289). A run resumed after the policy or the tool's pin changed makes no grant, since no approver saw the rule text it would answer; the approval still answers its one call.
  - A `run` grant covers the run that asked, and ends with it, or sooner when the answer says, and lasts at most a run's wall time plus one wait for a person (R6 of the re-check of #289): it leaves the store when the run ends (F7 of the review of #289), where its `run_finished` is written, and not when the run is stored to wait for a person: it covers the run after its resume (R3 of the re-check).
  - A `conversation` grant covers the asking run's own conversation alone, on every replica on the store (F1 of the review of #289). That is the client's id, or the id minted for a stateless request, which covers later requests only when the client sends it back. It is never the principal's conversation that a stateless request also joins (GAT-005, F2 of #281), and never a conversation a retry or a resume joined: a stored run's own conversation is the one it started in, as its snapshot names it under its seal, whatever the request that continues it names (a resume, a replay, a stored plan taken up: F2 of the review of #289 at `ad454994`); a plan answered on another `serve` with no stored run counts the conversation it started in as its own only when the retry that takes it up names it, since there the journal does not say whether the client named it or callgate minted it (R8 of the re-check). It lasts what the answer says, else the smaller of `1h` and `[taint] conversation_ttl`.
  - Its time runs from when it was given, the answer's `decided_ms` (F8 of the review of #289), as an approved plan's does, not from when the asking run sees the answer.
  - Its expiry is set once (APP-004, the ruling on #449). The first make takes it from the answer and the configuration, as above, and seals it into the request's grant item, in a field of its own (`grant_expiry`) outside the item's detail and its seal, with a MAC under the approval key ring for its own purpose (`grant_expiry`) over the request, the item, the grant's id and the expiry. It is sealed before anything else is written, in one store transaction (`BEGIN IMMEDIATE`) that writes it only when the item has none, so two makers at once seal one value and the loser reads the winner's; then the `grant` record is journaled with it, then the row is inserted. Every later make of the grant, by a claimer after a crash or by a run claimed again after the sweep removed its revoked row, takes the sealed value, whatever `[taint] conversation_ttl`, `[execute.limits] wall_ms` or `[approvals] timeout` say now. A sealed value that is past makes nothing, and the call is decided as if no grant covered it. A sealed field that does not verify makes nothing either, and is journaled as `approval_invalid`. A seal with no row (a crash between the two) is completed by the next make. A make seals only while the store says the run is still its claimer's, checked for each grant before the seal and before a refusal's record; a claimer that loses its claim between that check and its write can still seal and complete that one grant, with the value its own configuration gives from the sealed answer time, which the next make would complete anyway, and writes nothing else for the run.
- **Matching (step 4).** An ask becomes an allow when a live grant names the call's tool, each of its constraints equals the call's argument, every rule asking for the call is among the grant's rules, and every label of the call is among the grant's labels, so a new reason to ask asks again: a `[[label]] when` that adds `egress, public` for one recipient asks for that recipient even under a grant with any arguments, since its approver saw only `write`. The host passes the gate only grants whose seal verifies (below), and whose policy hash and tool hash are the policy's and the tool's pinned definition's now (F4 of the review of #289): any change to the policy, or to that tool's pin, ends what the grant covers, and the call asks again. That compares two hashes; it does not decide whether the change mattered. The decision has `allowed_by: "grant"` and the grant's `grant_id`. A grant never changes a deny, a budget's refusal, or a verdict for another tool; it is never consulted for a call refused before the gate.
- **Made by people only.** A grant is made from a person's answer, by the run that asked, once it sees the answer: never from anything the model, a script or a tool sends. A plan's grants are made when its run takes the approved plan up, on the `serve` that asked or on the one whose retry claims it, each for its site's tool as that tool is pinned then. Its id comes from the request and the item, so two processes that see the same answer make one grant.
- **Kept and revoked.** Grants are rows of the store's `grants` table (data.md, "Scoped grants"); each is journaled as a `grant` record in the run that asked. `callgate grants list` shows the live ones and `callgate grants revoke <id>` ends one, journaled as `grant_revoked` with its revoker; a revoked grant matches no later call, on any replica. `callgate runs show` shows a grant's revocation with the grant, and `runs show <grant id>` shows the revocation alone.
- **Sealed** (F3 of the review of #289). Each row carries a MAC under the approval key ring, for its own purpose (`grant`), over everything that decides what it allows: its id, request, item and run, tool, constraints, rules, labels, scope and keys, expiry, the two hashes, and whether it is revoked. A row whose MAC does not verify grants nothing, and the call asks: a row a writer to the store made or widened, or whose revocation it cleared, or a row sealed under a key that has since left the ring. A row copied under another id grants nothing either: every read checks that its columns `grant_id`, `tool` and `run_id` are its sealed row's (N2 of the re-check of #289). Each such row is journaled once as `grant_invalid` and `grants list` lists it apart. A revocation seals the row again. What stays out of scope, as for approvals: a writer who puts back an earlier row that was sealed at the time (threat-model.md, B5).

### Channels

| Channel | When | How |
|---|---|---|
| MCP elicitation | Client declared elicitation (2026-07-28 `input_required`, or 2025-era elicitation) | The call (`execute_code`, `call_tool` or a passthrough call) returns `input_required` with the request and an authenticated `requestState`, and waits live for the short wait where runs are stored, else until the request's timeout; the client retries with the answer and gets the call's result, and a retry after the short wait resumes the stored run. A 2025-era client is sent the elicitation during the call; where runs are stored, its dialog is cancelled at the short wait, for a script and a direct or passthrough call alike (#397), so with `channels = ["mcp"]` alone nobody can answer its request after the short wait, and the request expires. The answer is a flat form of the callback's (interface.md, "Approval callback") |
| Out of band + `resume_run` | Client has no elicitation | The tool result says the run is waiting and how to approve (`callgate approvals approve <approval id>`, the local callback, a webhook or the web inbox); after approval the model calls `resume_run(run_id)` |
| Terminal | Owner runs `callgate approvals watch` in a terminal | Interactive prompt; works alongside a stdio client that owns the main terminal |
| Local callback | Phase 2: the operator's own approval screen, such as BikroyBuddy's | callgate POSTs each request to `[approvals.callback] url`: `http` or `https` to a literal loopback address (`127.0.0.0/8` or `[::1]`). A host name is refused, `localhost` included, with a hint to write `127.0.0.1`, so nothing is resolved; redirects are not followed. The approver answers with a POST to `/approvals/<id>` on `[approvals.callback] listen`, a loopback listener of its own, or with `callgate approvals approve <id>`. Both directions are signed with `Callgate-Signature` under `[approvals.callback] secret`, bounded and parsed strictly (interface.md, "Approval callback"; decisions on #217). A URL on another host is Phase 4's webhook |
| Library callback | Embedded use (Phase 4) | `gate.on_approval(fn)` in Rust, Python or TypeScript |
| Webhook | Team mode (Phase 4) | Signed POST to a public URL; answer through a signed callback with replay protection |
| Web inbox | Phase 5 | Approvals page in the web UI |

`[approvals] channels` names the channels in use: `terminal`, `mcp` and `callback` from Phase 2; `check` refuses `webhook` and `web` until their phases. With no channel, an ask gets `approval_unavailable` at once, which is the default, so a config without `[approvals]` keeps Phase 1's behaviour; otherwise the request waits until `[approvals] timeout`, 10 minutes by default. `callgate init` writes `channels = ["mcp", "terminal"]` into the configs it creates, and `check` warns when the policy can ask and no channel is listed. `callgate approvals approve` takes an approval id: a run id is refused, with a hint naming that run's pending approval id (decisions on #217).

Pending approvals fail closed: at expiry the call is denied with `approval_expired` and the model is told.

### Suspension

A call waits for an answer until `[approvals] timeout`, and its run's wall time does not count the wait (ruling 1 on #217; APP-005). Every answer is taken by compare-and-set in the store, so the first valid one, from any channel, decides; the answer is journaled once, by the process the run is in. An approval becomes a permit only through the approval engine, which verifies the item's token against the call and spends it (invariant I3), and the gate's second decision allows it with `allowed_by: "approval"`. A spend is given back in one case only, and by its spender only: a one-call run's claimer (a resume, or the live call that claimed its own row) whose own send the dispatcher refused because callgate is stopping, before any byte was written, gives back the spend its own decision made, by compare-and-set on that decision's id, before it gives its row back; the next claimer spends the item again as any call does (answer (i) on item 2 of #396; data.md, "Giving a spend back"). Nothing read from the journal ever gives a spend back. A direct or passthrough call waits as a script's call does: within the short wait live, past it stored as a one-call run (below; #390).

Waiting for a person must not hold resources or break on restarts (APP-006). A script's run is stored before its approval request goes out: its results so far, then its state, sealed (data.md, "Suspended runs"); a run that cannot be stored stops with `journal_error`, and no request exists. A direct or passthrough call that asks is stored the same way, as a one-call run (#390, below). A short wait (`[approvals] short_wait`, `0s` to `5m`, default `30s`) keeps the worker blocked on its read. An answer within it claims the stored run and continues the live run. Past it, the worker goes back to the pool, the run is `suspended`, and the client gets the error `approval_pending`, whose `details` name the request, the run and when the request expires (errors.md). `resume_run` continues the run once the request is answered, on any replica, by replay (see [runtime.md](runtime.md#suspend-and-resume)); the stored run is claimed once (decisions on #214 and #218). **The client is told only once the run can be resumed** (#405): `approval_pending`, and on the MCP channel `input_required` for a run stored with no live wait, go out after the run is stored, its worker is back and its row is marked as run by no process, so a retry or a `resume_run` sent at once, here or on another replica, claims it (interface.md, "The MCP channel"; data.md, "Suspended runs").

**A direct or passthrough call that waits (#390).** A `call_tool` or passthrough call is a run of its own, and when it asks, it is stored as a script's run is: its call (tool, server, the name the model used and the arguments) sealed in the run's state under `callgate.result-key`, with the run and its user, and its request in the same transaction. Within the short wait an answer continues the call live; past it the call answers `approval_pending` with the same three `details`, and its `next` names `resume_run` with the run id on the code-mode surface and the same call again on the passthrough surface, which offers no `resume_run`. It needs no worker to resume: `resume_run(run_id)`, a `requestState` retry, or the same call claims the run once, decides the call again with its request, as a replay decides its pending call, and sends it once. So the policy, the call's budget and its result's taint are what they would have been had it not waited, and a person's denial or an expiry stays final. The answer is kept on the run for every later resume. The same call is the same tool with the same canonical arguments (data.md, "Canonical arguments"), from the same user, in the same conversation, and it joins the waiting run by the rules a resubmitted script joins by (#368): while the request is open it gets `approval_pending` again, for the same request and run, and nothing is raised or sent; once approved, the call is sent once and its result answers; once denied or expired, that refusal answers the first such call and is gone, and the next is a new call that asks again. After the run ended with its answer delivered, the same call is a new call (an approval permits once, I3). A call with no conversation of its own joins nothing. The run is found by its call's key, a MAC under the script key with a domain tag of its own over the tool and the canonical arguments, never the arguments or an unkeyed hash of them, so a redacted argument stays redacted in the store (data.md, "Hashes must not undo redaction").

A client that lost `approval_pending` finds the run again in the conversation it started in (#341; interface.md, "Finding a stored run again"): the same script sent again joins the waiting run and answers as `resume_run` does, and `resume_run` with no `run_id` lists the conversation's runs. A join is decided as `resume_run` is, with the run's floor, the conversation's taint and budgets (and, from APP-008, `denials_per_conversation`), so it sheds no taint and gets around no refusal. The run is matched by a keyed MAC of its script, never the script, and by its own conversation, and both are checked against its sealed state before anything is answered. A client must name its conversation for this to work after a restart: a conversation callgate minted for a transport session or a stateless request does not survive one. Such a run is found by the person: `callgate runs list` lists it, and its approval request has `then tell the assistant: resume_run <run_id>` on the line before its `[approve] [deny]` line.

**A script waiting for its plan is a stored run too** (APP-001 and APP-006, #397). With the store of suspended runs (code mode with an approval channel), the run is stored with its plan's request, before the request goes out, as a run that asks is; no worker has run it yet. It waits the short wait: an answer within it claims the stored run and continues live. No other process, sweep or resume takes the run meanwhile (#630; data.md, "Plan waits"), so a plan refused within it is told as `approval_denied` or `approval_expired`, by the call that waits, or by the retry that carried the refusal to another `serve`. Past it, the client gets `approval_pending`, whose `details` name the plan's request, the run and when the request expires, and the run stays `awaiting_plan_approval` (it never was `running`). Its next continuation, a `resume_run`, a `requestState` retry with the run's script or the identical script sent again in its conversation, goes on with it as with any stored run: while the plan is pending, `approval_pending` again; approved, the run is claimed once and starts in a fresh worker under the plan, with the stubs, seed and clock it started with (bound sites allowed by `plan`, the rest decided when they run); denied or expired, its refusal, once in all; under way, `run_resuming`. Before it starts, the plan must still hold, checked in this order: every item's seal (a broken one answers `approval_unavailable` and is journaled as `approval_invalid`), the script's MAC, which must name the request and the run, and the script analyzed again with the catalog and policy now, which must give the plan the person answered (else `invalid_answer`: the plan changed since it was approved). A plan that no longer holds ends the run there, unrun: its answer is kept and given once, the identical script sent afterwards is a new script with a new plan request, and nothing ever runs under the old request, also when the change is reverted (criterion 8a). A `requestState` retry whose call is not the plan's script, or whose state is another run's, changes nothing: it gets `invalid_answer` before its answer is taken, the request stays as it was, nothing is journaled, and the run stays stored (criterion 8b). Without the store, a plan waits live until its answer or its expiry.

An approval is used only when the run resumes, and only before the request's `expires_at`: its token expires with the request. So an approved request past its expiry counts as expired, in `resume_run`, `serve`'s sweep, `runs list` and `doctor`. A run with no request open and no approval it can still use ends `approval_expired`, unreplayed, the first time `serve` sees it, as a run whose request expired with nobody answering does (A8 of the review of #280); its message says the request was approved but the run was not resumed before the approval expired, so whoever approved it can see their answer was not lost (F3 of the re-check of #285). A run resumed in time with some approvals usable is replayed, and each call whose request was refused gets its error.

At resume, the calls the run made are served from its recorded results, with no decision. The call that asked is checked again against the current catalog and pins (a quarantined tool is refused) and decided again under the current policy: its approval applies only if the verdict is still `ask` and the binding matches, and a new `deny` wins, its decision naming the new policy hash (ruling 6 on #218).

**A batch with several asking calls** (an `asyncio.gather`, EXE-006) suspends like a single call (K4 of the review of #285):

- Each asking call asks its own request, so each is answered on its own. The run is stored once, waiting on all of them, before any goes out; the `suspended` row holds the first, and `suspended_requests` the others (data.md, "Suspended runs").
- The live run waits for every answer within one short wait. If all come, it claims itself and each call is decided with its own answer. Otherwise it is suspended once, and `approval_pending` lists the requests still open in `details.approvals`, each with its call's `seq` and expiry; `approval_id` and `expires_at` name the first.
- `resume_run` answers `approval_pending` while any request is open. Once none is, a run whose every request refused its call ends unreplayed, with the first denial (else the first approval that expired unused, else the first expiry), as a single call does (A3 and A8 of the review of #280; F3 of its re-check). Otherwise the run is replayed, each call decided with its own request's answer: a refused call gets its error, which is final for it, and the others keep their answers. `serve`'s sweep and `runs list` read the requests the same way.
- A 2026-07-28 client holds one request at a time: it is handed the next once the one before is answered, live or by a `requestState` retry, and the retry that answers the last resumes the run.
- A script that can ask can always be stored: in code mode, a configured channel makes `serve` keep the store and need the result key (config.md, `[approvals]`). So every asking call of a batch asks its own request (F6 of the re-check of #285, which replaced ruling 6 on #229). One gather can raise up to 64 prompts, one per call, all at once.
- **One rule for a batch, however its calls came to be allowed** (F1 of the re-check of #285). Every call of the batch that is allowed, by the policy or by its own approval, goes out before any refusal of that batch reaches the script: an approval is never spent on a call that is not sent, and an approved call is sent exactly once. The script still fails fast: a refusal waits for its batch's allowed calls to be out, not for their results. It also waits for the batch's asking calls to be answered, or for the run to suspend, since one of them may be approved and must go out first: under a long `short_wait`, a refusal gathered with an asking call reaches the script only then. This holds live, after a short wait, and on replay.
- A 2026-07-28 client, which holds one request at a time, is asked in `seq` order: the batch's first asking call first, then each next one once the one before is answered.

### Escalation and fatigue

- **In a run,** the `denials_per_run`th denied call returns `too_many_denials`, with JRN-003's report, and the run ends with status `denied`: the worker is stopped, and `try`/`except` cannot save the run (APP-008; decisions on #219). With `denials_per_run = 3`, the 3rd denial ends the run.
- **A run counts its denials as they become known, and no call waits for an ask** (the batch ruling of the design review of #291). When a batch is decided, its certain denials (the gate's denies, `no_matching_rule`, `budget_exceeded`, `approval_unavailable`) count in `seq` order, before anything is sent. If one of them reaches the limit at call k, call k returns `too_many_denials` and the run ends: the calls after k are not sent, whatever was decided for them. An allowed one ends `abandoned` with `reason: not_sent` and is reported as not sent; an asking one is never asked; a denied one is journaled and counted in the conversation, and the script never gets it. Once a batch's certain denials have ended the run, no ask of that batch is asked, before or after call k. An allowed call before k is still sent; an ask before k is not asked. That is less than a script running the calls one by one would do, and the difference is on the safe side: nobody is asked to approve a call for a run that has already ended, and nothing more is sent on an approval for such a run. Such an ask ends `not_sent`, creates no request and is no denial, and the run ends at once with k's `too_many_denials` (R1 of the re-check of #291). Its end reaches the script last, once every call the batch sent is back and recorded and call k is recorded, since the worker gets its results in `seq` order and the run must not end while a call is still out (N1 of the re-check at `7030a333`). A refusal a resumed run finds in the store is taken as its ask is: once the batch's certain denials have ended the run, it is not acted on and is no denial (N5). Otherwise the batch goes as EXE-006 says: the allowed calls are sent at once, and the asking calls are asked.
- **Once a run's end at a denial is certain, it is the run's answer** (I1 and I2 of the ruling on #291's race). From that moment no call at or after the end's call, in `seq` order, is decided or sent (an allowed call before it is still sent, and its outcome recorded; F5 of the review of the race fixes on #291): the batch's calls after the end are not sent, and a call the script makes afterwards waits for the earlier calls to settle, which the end never does, so it is never decided or sent. If the run would conclude in any other way while that end has not yet reached its call's turn, it ends with the end instead. That covers the script finishing or failing, a request past `calls_per_run`, output past its cap, the worker exiting, a `run_results_mb` stop at its turn, and the wall time. The calls still out come back and are recorded first, except at the wall time: those calls end `abandoned` with `reason: run_wall_time`, and the run still ends `denied`. Two outcomes keep their own. A protocol violation keeps its outcome, so a misbehaving worker is never hidden, and nothing is sent either way. A halt at an ask (APP-006) that comes first in `seq` order stores the run, and its resume reaches the same end from the journal. A halt is the host's decision too: a run stored at an ask, or a resume that may not go on, halts there even if its script finishes or fails first, once the calls sent before it are back. Only a `run_results_mb` stop that comes first in `seq` order, the wall time, and a protocol violation keep their own outcome over a halt. A refusal counted after the run has concluded is not the run's: the conversation's count and the sweep handle it. Each call is in the run's report once: a denial the script never got, because its run ended another way, is listed `abandoned`, and the journal keeps its decision.
- An asking call counts when it is refused (denied, expired, or no channel), whenever that is. If that refusal is the run's `denials_per_run`th while the run is live, the call returns `too_many_denials` and the run ends; the calls already sent keep their outcomes. A batch's answers are acted on in `seq` order: after the call that ended the run, a later asking call of the batch is not acted on, even if a person approved it, and a later refusal does not count, live or resumed, as the live run acts on no answer after its end (N5 of the re-check of #291 at `7030a333`). It is not sent, its approval is not spent and resets no count, its request stays journaled as decided, and the call ends `abandoned` with `reason: not_sent`. Nothing is spent in the store before the batch acts on a call in `seq` order: an approval answered within the short wait is journaled as decided at once and spent only at its call's turn (R3 of the re-check of #291). A resumed run does the same with the answers it finds. Every request a person answered gets its `approval` record once, whether or not its call is sent: a resumed call the run ends before acting on journals its approved request then, and spends nothing (R4). A resumed batch's served outcomes reach the script only once the batch's calls are out, as a live run holds what sends nothing (F1), so the script cannot end the run before the batch's answers are acted on.
- An ask that suspends the run is no denial while it waits. A resumed run decides it again and counts it then. A person's refusal the resumed run finds in the store is an answer, not a certain denial: it is acted on in `seq` order with the batch's other answers, so a resumed run does what the live run would have done with the same answers (R2 of the re-check of #291). The certain denials counted at decision are the gate's own (a rule's deny, `no_matching_rule`, `budget_exceeded`, `approval_unavailable`). A resumed run also counts every denial it is served as it is served (A8 of the review of #280). A stored run is ended when every one of its requests has refused its call, not when someone next looks (R6 of the re-check of #291), by `serve`'s sweep, which runs as `serve` starts, every 10 seconds, and at once when one of `serve`'s own channels (`mcp`, `callback`) stores a denial; a resume finds it ended. So a denial through one of `serve`'s own channels ends the run at once, and a denial through the terminal channel (`callgate approvals`, which journals nothing and ends no run, so each run's records keep one writer) or an expiry ends it within 10 seconds. A script submitted inside those 10 seconds starts with the conversation's count one short, exactly as if the person had answered 10 seconds later. A stored batch with one request denied and another still open is ended when the other is answered or expires, or at a resume, so within `[approvals] timeout`. No sweep ends a run that some process still runs (N2 of the re-check at `7030a333`): a run whose request is refused while it still waits for its batch's other calls is ended once it suspends, never under the live run. Each process keeps the set of runs it runs, from their start to their end or suspension, and the stored row carries `live_until_ms`, the run's wall-time deadline at the latest, cleared when the run suspends or ends; every sweep, the one at start included, leaves a row before that time, so a process that died running one frees it by then. A stored run that a resume, or a sweep, ends at its refusal keeps its code, `approval_denied` or `approval_expired`, and each of its requests that a person denied or that expired counts one denial in its conversation, exactly once, when the stored run is ended. A stored run whose every request refused its call is ended unreplayed, by a sweep or by a `resume_run`, and that end counts each of its refused requests. Only the live run, or a replay of a run with one request at least approved, counts in `seq` order up to the run's end. So with `[ask 1, ask 2]` both denied and `denials_per_run = 1`, the end counts 2 where the live run, given the same answers within its short wait, counts 1: each is a refusal a person made, and counting in `seq` order would mean reading the journal of a run the end otherwise never opens (the ruling at `e3233663`; F6 of the re-check of #291 at `fc0021d5`). The run's limit is the one it started with.
- **In a conversation,** every gate denial counts toward `denials_per_conversation` (default 5), whether a script or a direct call caused it; a script that a certain deny rejects counts once. A script whose plan request (APP-001) a person denies, that expires, or that cannot be asked (`approval_unavailable`) counts once too, however many sites the plan lists: at the plan's `approval` record, by whoever sets the request's `counted` mark by compare-and-set, once the record is in the run's chain as the store holds it, whether the run waited for it live or its plan wait was stored (#397; data.md, "Suspended runs"; the delta read of #444). The mark and the count are one transaction, so the answer counts once. A run that no row stores (a plan answered live whose run could not be stored, or a `requestState` retry that runs the script with no stored run) has no later claimer, so a count its claimer cannot make is lost, never doubled (data.md, "Approvals", item 4 of the delta read of #444). An answer given to a request whose run has ended counts nothing, in either direction, since a run's end is final for its count: a plan whose run ended `approval_unavailable` while its request was still pending resets nothing when a person approves it later (the ruling on item 4 of the delta read of #444). A record not in the chain counts nothing, and the run is left to a later claimer that counts it; a broken seal and a chain that does not verify count nothing. A plan that cannot be asked (`approval_unavailable`) has no record, and counts when that refusal ends the run. A repeated `requestState` retry does not count it again, `denials_per_run` is untouched, the run ends with the plan's own code, and an approved plan resets the counter to 0 at its record, by the same mark, used or not (ruling 3 on the merge of #288 into #291; rule 1 of 7987645961 on #291, as the delta read of #444 amends it). The Nth denial keeps its own code. After it, every direct call and every new `execute_code` run in that conversation is refused with `too_many_denials`, whatever the policy would say, and such a script is refused before any worker is used. The counter lives as long as the conversation's taint, in the same store row, and any approved request in the conversation resets it to 0. Every counting decision counts once: a script that gathers five denials adds five, and a script that a certain deny rejects adds one. A budget is taken when the call is decided. A denial counts in one conversation only, the run's own: the one the run started in, for its whole life, whichever conversation later resumes it. For a fresh run that is the conversation its request named, or the id minted for a stateless request that named none. The run's count, limit and reset all use that conversation (F2 of the design review of #291). The principal's conversation, which such a request joins for taint, never holds a count, and an approval resets only the run's own conversation. So a stateless client that never sends a conversation id has no conversation denial limit for its direct calls: each request is in a new minted conversation. Each denial is still a denial and is journaled, budgets and `denials_per_run` still apply, and the client gets the limit by sending the minted id back (the ruling on the stateless client on #291).
- A denial is every refusal of a call by the gate: a deny by rule, `no_matching_rule`, `budget_exceeded`, an approval denied or expired, and `approval_unavailable` (ruling 1 on #291). A call refused before the gate (an unknown tool, invalid arguments, a quarantined tool, a protected path) never counts, and neither does a server's failure, a gate input the host could not read (`taint_unavailable`, `decision_log_unavailable`), an ask still waiting, or `too_many_denials` itself.
- **The conversation's count** is the host's: it reads it with the taint, from the same row, and gives the gate only that the conversation is spent, with the reason (`RunState::conversation_spent`), for every call that is not a script's: a direct call, and any kind added later. **A request decides on its conversation as it was when the request began:** a direct call and a new script are checked against the count that the read at their run's start found, so a denial another request records after that read counts from the next request on (the ruling on the merge of main into #291). The gate then denies with `too_many_denials` before any rule, after `protected_path` and `taint_unavailable`. A count the store cannot return fails the call closed as `taint_unavailable`, and a new script is then refused with `taint_unavailable` before any worker is used, with a complete run record. The spent check comes before the sandbox is started, so a sandbox that cannot start does not hide the refusal. A count the store cannot write is lost: the call keeps its outcome, and callgate logs the loss at error level. So is a stored run's count when the journal's flush fails after its `run_finished` was stored: the run is ended, and no later sweep or resume counts it again, since each counts only a run it ends first (R6 of the re-check of #291).
- The journal records each approval's latency and outcome; `callgate runs stats` (APP-009) counts them: requests per run, approve rate, time to decide, by tool and by rule, what grants covered, denials, and two signs of approval fatigue.

### Receipts

Each decision and approval can be written as an Ed25519-signed receipt containing the decision id, verdict, tool, arguments hash, run, user, approver, policy hash and time (APP-007). Receipts verify offline with the deployment's public key.

## Interfaces (Rust, sketch)

```rust
pub enum Verdict { Allow, Ask, Deny }

pub struct Decision {
    pub id: DecisionId,
    pub verdict: Verdict,
    pub rules: Vec<RuleId>,
    pub labels: LabelsUsed,
    pub policy_hash: PolicyHash,
    pub reason: Option<String>,
}

pub struct Gate { /* compiled policy, label resolver, approvals, limits */ }

impl Gate {
    /// Decide on a call. Writes the decision record before returning.
    pub async fn check(&self, call: &Call, run: &RunState) -> Outcome;
    /// Decide an ask again with its answer (APP-005). Writes the decision record before returning.
    pub async fn answer(&self, ticket: ApprovalTicket, answered: Answered) -> Outcome;
}

pub enum Outcome {
    Allowed(Permit),                 // only way to obtain a Permit
    Denied(Decision),
    NeedsApproval(ApprovalTicket),   // resolved later into Allowed or Denied
}

pub enum Answered {
    Approved(approvals::Approval),   // the only answer that allows
    Denied { approval_id: String },
    Expired { approval_id: String },
    Unavailable,
}

/// Proof that the gate allowed this exact call. Not Clone; cannot be built outside this crate.
pub struct Permit { decision: DecisionId, run: RunId, tool: ToolName, args_hash: ArgsHash, _private: () }

/// Proof that a person's approval of this exact call was verified and spent: only
/// `approvals::approve` makes one, after the item's token verified for its binding,
/// the binding matched the call, and the host spent the item. Not Clone; cannot be built
/// outside this crate. `Gate::answer` allows an ask with it only for the call it proves
/// (finding 11 of the review of #273).
pub struct Approval { approval_id: String, tool: String, args_hash: ArgsHash, run_id: String }
```

The dispatcher's only call method is `Dispatcher::call(&self, permit: Permit, call: Call)`, and it checks that the call's `args_hash` (SHA-256 of the [canonical arguments](data.md#canonical-arguments), exact for integers of any size) equals `permit.args_hash`.

## Testing the gate

- Property tests: verdicts are order-independent; adding a rule never makes a verdict more permissive unless it is an `allow` rule matching a call that had no matching rule; untrusted-server annotations never change verdicts.
- Snapshot tests: `policy explain` output for fixture calls.
- Preset fixture suites (GAT-006).
- Benchmark: `Gate::check` with 200 rules that all apply to the call, alone and with the four presets' rules beside them, and a call's label resolution (`gate_check`; [overview.md](overview.md#performance-budgets), "Performance budgets").
- Mutation testing on the evaluator (weekly).
