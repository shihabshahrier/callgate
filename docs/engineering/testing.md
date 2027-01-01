# Testing: the test-first rulebook

Status: draft v0.1 · 2026-11-01

callgate is a security product. Its tests are the specification we can run. Every feature starts as a failing test tied to a requirement ID, written by someone who has not written the implementation (see [workflow.md](workflow.md#how-a-feature-moves)). The one exception is a defect with a known failing case: the builder who fixes it writes the failing test as its own first commit, and the tester reads that test in the pull request before it counts.

## Rules

1. **Red before green.** For each requirement ID, failing tests land on the feature branch before any implementation commit. They must fail for the right reason: an assertion about missing behaviour, not an unrelated compile error. Stub types or functions with `todo!()` are fine so the tests compile.
2. **Tests name requirements.** Test function names start with the requirement ID in lower case: `gat_004_trifecta_run_needs_approval`. A test covering several IDs names the main one and lists the others in a doc comment.
3. **Tests change only on purpose.** An implementation commit never edits a test silently. Changes to tests written by the tester go in a separate commit starting with `test-change:` with a reason, and the tester approves it.
4. **Invariants are tests.** Each threat-model invariant (I1–I8) has a test suite that runs on every pull request. Breaking one blocks the merge.
5. **Budgets are tests.** Performance budgets from [overview.md](../architecture/overview.md#performance-budgets) are benchmark assertions (`cargo xtask bench-check`); a regression past the budget fails the box nightly. A few requirements' budgets are also asserted in the functional suite on every pull request. Those measure as [Budget tests](#budget-tests) says, so a busy box does not decide them.
6. **Untrusted input means fuzzing.** Every parser that reads untrusted input gets a fuzz target in the same pull request that adds the parser.
7. **No real models or real accounts in CI.** CI uses the scripted fake model and mock servers. Real-model runs belong to the benchmark ([plan.md](../benchmark/plan.md)).
8. **Deterministic or quarantined.** A flaky test is fixed or moved to a quarantine group within a day, with an issue. Tests never sleep to wait; they wait on events with timeouts.

## Test layers

| Layer | What it checks | Tool | Where | When it runs |
|---|---|---|---|---|
| Unit | Functions and types in isolation | `#[test]`, rstest | Inline `mod tests` | Every PR |
| Property | Invariants over generated inputs (policy order independence, deny beats allow, protocol round trips, journal hash chain) | proptest, proptest-state-machine | Inline or `tests/it` | Every PR |
| Snapshot | Exact text of stubs, decisions, `policy explain`, journal entries, MCP frames, model-facing messages | insta (with redactions for times and ids) | `tests/it`, `snapshots/` | Every PR (`cargo insta test --check`) |
| Integration | One crate with real collaborators: in-process mock MCP servers, real worker processes, SQLite | nextest | `crates/<crate>/tests/it/` (one binary per crate) | Every PR |
| End to end | The real `callgate` binary with mock servers and the scripted fake model, over stdio and HTTP | assert_cmd, testkit | `crates/callgate-cli/tests/it/` | Every PR |
| MCP conformance | callgate as an MCP server, both protocol revisions | `@modelcontextprotocol/conformance` | `tests/mcp-conformance/` | Every PR, in the `build` job (Linux, #738) |
| Red team | Sandbox escape attempts, credential leak probes, injection scenarios, approval forgery | nextest profile `redteam` | A `redteam` module in a crate's `tests/it/`, starting with `crates/callgate-exec/tests/it/redteam/` | Every PR (Linux, hosted runners); macOS on every push to `main` and on a dispatch |
| Fuzz | Parsers of untrusted input | cargo-fuzz (nightly toolchain) | `fuzz/` (outside the workspace) | 30 min per target, by hand until the box nightly schedule exists (#83) |
| Mutation | Whether tests notice broken logic in critical crates | cargo-mutants | `callgate-policy`, `callgate-gate` | PRs with `--in-diff`; full run weekly |
| Performance | Budgets | criterion (CI regression), divan (micro) | `crates/<crate>/benches/` | Nightly; PRs touching hot paths |
| Coverage | Untested code | cargo-llvm-cov | — | Nightly report |
| Benchmark | Real models and real suites | `bench/` | — | Manually, per round |

Every layer from unit to red team has at least one test, so CI runs each layer from the first commit. Where a crate has no real test of a layer yet, a placeholder named `layer_<layer>_placeholder` stands in; replace it when the first real test of that layer lands.

Red-team tests are the tests in any module named `redteam`. The `redteam` profile in `.config/nextest.toml` selects them with the filter `test(/(^|::)redteam::/)`; the default profile runs them together with everything else. On Windows the group is empty until a red-team test that is not Unix-only exists, so run it there with `--no-tests=warn`.

### Tool versions (checked 2026-11-01)

| Tool | Version |
|---|---|
| Rust stable | 1.99.1 (pinned in `rust-toolchain.toml`) |
| cargo-nextest | 0.9.150 on the box; 0.9.149 in CI until the first `install-action` release with 0.9.150 (v2.87.33, 2026-10-28) is 7 days old on 2026-11-04 |
| insta / cargo-insta | 1.49.0 |
| proptest | 1.12.0 |
| rstest | 0.28.0 |
| cargo-fuzz / libfuzzer-sys | 0.13.2 / 0.4.13 |
| cargo-mutants | 27.1.0 |
| cargo-llvm-cov | 0.9.1 |
| criterion / divan | 0.8.2 / 0.1.21 |
| wiremock | 0.6.5 |
| testcontainers | 0.28.0 (Docker-gated profile only) |
| MCP conformance | 0.2.0-alpha.12 (the stable 0.1.16 does not cover 2026-07-28) |
| MCP Inspector CLI | 2.13.0 |
| MCP "everything" reference server | 2.1.0 (needs Node ≥ 24) |

## The test kit (`callgate-testkit`)

A non-published crate that every test layer uses.

- **Instrumented mock MCP servers**, in-process (rmcp worker transport) and as child processes (stdio, HTTP), for both protocol generations. Each records every request it receives, so tests can assert "the downstream server saw exactly these calls" (the basis of invariant I1). The harness conformance suite in `conformance/` is Python (ADR-017) and uses Python mock servers that record the same fields. The child-process binary, `mock-mcp-server`, is built by the nextest setup script `mock-server` (`.config/nextest.toml`) before the tests of any crate that uses the test kit; tests never run cargo. Under plain `cargo test -p <crate>`, build it first with `cargo build -p callgate-testkit --bin mock-mcp-server`. The same script builds `fake-worker`, a scripted stand-in for `callgate-worker` that misbehaves on purpose (a compromised worker), which `callgate serve` takes through `CALLGATE_WORKER`. The sandboxed worker, `callgate-worker`, is built the same way by the setup script `worker` before the tests of `callgate-exec` and every crate that depends on it; under plain `cargo test`, build it with `cargo build -p callgate-cli --bin callgate-worker` (the binary ships with `callgate-cli`, beside `callgate`; the `callgate-worker` crate is its library, #112).
- **Scenario servers**: `mail` (untrusted inbox, send email), `repo` (public issues, private files, create pull request), `crm`, `db` (destructive operations), `echo-secret` (returns its own credential), `rug-pull` (changes a tool's description and schema when first called, and sends `tools/list_changed`), `slow`, `flaky`, `huge` (multi-megabyte results, with an end marker).
- **Real tool schemas** from BikroyBuddy (our test product), GitHub, Linear, Slack and the filesystem server, as fixtures for stub and search tests. Never from a live product.
- **Scripted fake model**: given a scenario file, it plays the model's side (which meta-tool to call, which script to send, what to do on errors), so end-to-end tests are deterministic. A connection failure or a timeout always fails a script, so "the call was refused" never passes because callgate died, and leak checks (`text_excludes`) read every text in the answer, not only its text blocks.

**Policy fixtures are not in the test kit.** They are calls with run state and expected verdicts, in the format `callgate policy test` reads (`callgate::Fixtures`), so presets and operators' policies share one test format. The presets' fixtures are with the CLI's tests (`crates/callgate-cli/tests/fixtures/presets/`), and each benchmark round's are beside its policy (`bench/rounds/<kind>/<suite>/policy-test/`).

## Invariant suites

| Invariant | How it is tested |
|---|---|
| I1 every downstream request has one decision record | For every scenario in the e2e suite, compare the instrumented servers' request logs with the journal's decision records: equal sets, no extras. Plus a compile-fail test (trybuild) that a `Permit` cannot be built outside the gate crate |
| I2 no secret in the worker | Plant canary secrets in the store; from inside the sandbox, read the environment, `/proc`, every readable file and every inherited descriptor; assert no canary appears. Scan worker output and journal for canaries |
| I3 approval binding | Property test: an approval token verifies only for its exact (tool, arguments hash, run, user) before expiry, and only once |
| I4 config immutability | Scenarios where tool results and scripts try to write config or policy paths; assert files unchanged and calls denied |
| I5 annotations | Property test over random annotations on untrusted servers: verdicts never become more permissive |
| I6 fuzzing coverage | `cargo xtask check-fuzz` fails if a type implementing `callgate_proto::UntrustedParser` has no fuzz target, if a target names no marked type or nothing, or if the nightly workflow's matrix does not run every target (see "Fuzzing") |
| I7 suspended state | Tampered snapshot bytes and resume tokens are rejected; a resume token works once |
| I8 no network in workers | From inside the sandbox: TCP, UDP, Unix sockets, DNS, `AF_ALG`, raw sockets all fail. Past TCP and UDP the refusal is `EPERM` and no other errno (#620). On Linux every `socket` call is refused. On macOS a worker can make an `AF_UNIX` or `AF_INET` datagram socket and can use it for nothing: every connect, send and bind is refused (measured on macOS 15, #677), so there the probes try the use, and what the host's own sockets saw arrive outranks a probe's report. Unix sockets: a connect, a datagram and a bind; DNS: the open of `/etc/resolv.conf`, and a datagram to the stub resolver (Linux), or a connect to mDNSResponder's socket and a datagram to 127.0.0.1, port 53 (macOS); raw, `socket(AF_INET, SOCK_RAW)`, on macOS with one ICMP echo to 127.0.0.1; and on Linux `socket(AF_ALG)`, `socket(AF_PACKET)`, `socket(AF_NETLINK)` and `socket(AF_VSOCK)`. A family whose own call fails without the sandbox too, with `EAFNOSUPPORT`, `EPROTONOSUPPORT`, `EPERM` or `EACCES`, is tried by its stand-in, on Linux `socket(AF_UNIX, SOCK_DGRAM)` and on macOS a datagram to 127.0.0.1, port 9, and the report says so: a family refused by a container's filter or a security module is shown by its stand-in |

## Budget tests

A budget test asserts a requirement's wall-clock budget against the code under test in the functional suite. So it runs on every pull request, beside the rest of the suite, on the box where several sessions build at once (#415). It measures so that time the test was not running does not decide the result:

- **Batches.** It takes its samples in five batches, 100 ms apart. Each batch is one whole measurement of the budget (for example, 10,000 writes on an empty queue). The test computes the budget's figure (a p50, a p99, or one run's time) for each batch.
- **The best batch decides.** The test passes when the best batch is within the budget. Slower code is slower in every batch, so it still fails; a busy box slows some batches, not the best one.
- **The CPU clock for a path that only computes.** A measured path that runs on the test's own thread and never waits (DIS-001's search) is timed on that thread's CPU clock (`CLOCK_THREAD_CPUTIME_ID`, through `rustix`; the wall clock where there is none). Time the thread waited for a CPU is then not counted at all. With the wall clock, a search of about 1 ms was held off its CPU in more than 1% of every batch at a load of 12 to 18. A path that waits on a queue, a lock, a process or I/O stays on the wall clock, since its waits are part of its time.
- **A test that starts `serve` holds no wall-clock budget for a computation.** It checks what the computation wrote, and its timeouts are hang guards, named so (#452): `stub_budget`'s tests through `serve` check for the stub a tool past the visit budget gets, and `callgate-catalog`'s own hold the visits and the CPU time.
- **Nothing else.** No retry of the whole test, no `#[ignore]`, no skip on a busy machine, no wider budget. The 100 ms pauses spread the batches over time; they are not waits for an event (rule 8).
- **The numbers are printed.** Each batch's figure goes to stderr, best first, and into the failure message; `--success-output final` shows them for a run that passed.
- **Optimized code where the budget is for it.** A crate whose budget would measure debug code generation is optimized in test builds with `[profile.dev.package.<crate>] opt-level = 3` in the workspace `Cargo.toml`: today `callgate-journal`, the cipher's two crates, and `callgate-catalog`.
- **Proof that it still catches slower code.** Before a budget test lands, a mutant that adds the budget's size to the measured path (to 2% of calls for a p99, to every call for a p50 or one run) fails it on each of 20 passes. On the CPU clock a sleep costs nothing, so there the mutant does the path's work more times (DIS-001's: eight times).

| Test | Where | Budget |
|---|---|---|
| `jrn_001_hot_path_write_p99_is_under_1_ms` | `crates/callgate-journal/tests/it/hot_path.rs` | JRN-001: a hot-path write, p99 under 1 ms |
| `jrn_004_recording_an_outcome_adds_under_1_ms_p99` | `crates/callgate-journal/src/lib.rs` | JRN-004: recording a 4 KiB outcome, p99 under 1 ms |
| `dis_001_search_latency_p99_is_under_5_ms` | `crates/callgate-catalog/tests/it/search.rs` | DIS-001: a search over 500 and over 5,000 tools, p99 under 5 ms |
| `exe_002_pool_checkout_p50_is_under_5_ms` | `crates/callgate-exec/tests/it/pool.rs` | EXE-002: a warm pool's checkout, p50 under 5 ms |
| `exe_006_three_gathered_100ms_calls_take_under_200ms` | `crates/callgate-cli/tests/it/parallel_calls.rs` | EXE-006: three gathered calls of 100 ms each, under 200 ms from the first call to the last result |
| `typ_001_a_fan_over_the_budget_is_any_with_the_reason_and_the_next_stub_is_right` | `crates/callgate-catalog/tests/it/stub_budget.rs` | TYP-001: a stub past the visit budget, module and single tool, under 2 s |

A new budget test uses the same method and is added to this table.

These are not budget tests, and do not use the method:

- **Hang bounds:** a limit ten or more times the normal time, which catches code that never ends or waits for the wrong event (`REFUSED_WITHIN`, `AT_ONCE`).
- **Timer checks:** a timeout or limit fires near its configured time (`>= limit` and `< limit + margin`). Their margins hold at the box's load (#267).
- **Complexity bounds:** far above what a linear run takes and far below a quadratic or exponential one.
- **Behaviour bounds:** a limit set just under the slower of two behaviours (a stop that waits out a grace, a queue that runs one at a time), not at the normal time.
- The benches' budgets (`cargo xtask bench-check`, rule 5), measured in release on the box.

## Fuzzing

Every parser of untrusted input (what a model, a script, a downstream server or a client controls) is fuzzed (TRU-003, invariant I6; rulings on #232).

- **The mark.** The parser's entry type implements `callgate_proto::UntrustedParser`, an empty trait. A crate marks another crate's type with a local type as the trait's parameter, as `callgate_mcp` marks rmcp's messages with `callgate_mcp::Peer`, because the orphan rule allows no other way.
- **The target.** Each file in `fuzz/fuzz_targets/` starts with one or more `//! fuzzes: <crate>::<Type>` lines. `<crate>` is the crate the `impl` is in, as Rust names it, and `<Type>` the last segment of the marked type's path.
- **The check.** `cargo xtask check-fuzz` reads every `impl` in `crates/*/src` with `syn`, so a comment, a string or another trait does not count. It fails for a marked type that no target names, for a target that names no marked type, and for a target with no `fuzzes:` line. It fails as well for a `[[bin]]` of `fuzz/Cargo.toml` that the `target:` matrix of `.github/workflows/nightly.yml` does not run, and for a matrix entry that is no target: the box's runner reads `cargo fuzz list`, but that matrix is written by hand (F2c of the re-review of #338). It also fails for a `use` that renames the trait, since it finds marks by the trait's name. And it fails for every other place the trait's name is written, at its `file:line`: it scans every token stream, macro bodies and invocations included (comments and strings are not tokens), and accepts the name only in the trait's definition, in a `use` that does not rename it (`as _` is allowed), and as the trait of an `impl` it records (ruling 3 on #253). So a mark is a plain `impl UntrustedParser for <Type>`, and no macro, bound, alias or re-export can hide one. Since it reads only `crates/*/src`, it also fails for a `#[path]` attribute (in a `cfg_attr` too) and for `include!`, which bring in a file it never reads, and for a macro body that writes any of these from a metavariable (R3.1 on #253): an `impl` (`$x` in its header, the trait or the type), a `mod` (`mod $x`), an attribute (`#[$x]`, `#![$x]`) or a macro call (`$x!`). CI runs it in the clippy job, and builds every target on the nightly in `nightly.yml` (`fuzz build`).
- **What it guards against.** check-fuzz guards against our own code forgetting a fuzz target for a parser of untrusted input. It is not a boundary against code written to hide a mark. A mark built by a proc macro, or from a string, is out of its reach, and code review covers it. A workspace proc-macro crate that names `UntrustedParser` fails the token scan like any other code. A new shape that dodges the scan is a review finding, not a change to check-fuzz.
- **Allocation.** Targets whose input can claim a size count what one input makes the parser allocate, with `callgate_fuzz::Counting` and `peak_during` (`fuzz/src/lib.rs`), and fail past their bound.
- **A target's own flags.** `fuzz/flags/<target>`, one line, holds libFuzzer flags that both nightly runners pass after their own, so they win. `schema_paths` has `-timeout=5 -rss_limit_mb=1024`: a schema can still make a check take unbounded time and memory until #347, so a timeout or an out-of-memory there is a finding for #347, not for the bound it checks.
- **The hosted run (#621).** The repository is public, and a reproducer for a parser of untrusted input is not published before its fix. So the `nightly` workflow's fuzz job (`scripts/hosted-fuzz.sh`) keeps what the fuzzer prints in a file under `$RUNNER_TEMP`, outside the checkout, and keeps what it writes (a crash's input under `fuzz/artifacts/`) on the runner: nothing prints the one or uploads the other. The log gets one line per target, from an allow list: its name, the result (`ok`; `crash`, `oom`, `timeout` or `leak` from the crash file's name; or `failed`), and the number of runs and libFuzzer's seed when each is all digits. The target is built in a step of its own, so compiler messages can still be read. A target that fails there is run again on a private machine, with the same toolchain and flags and `-seed=<the printed seed>`; what it finds goes into a private security advisory, never an issue. The seed is a starting point, not a promise: the order in which the corpora are read can differ between machines.
- **Seeds.** Valid and boundary inputs are committed in `fuzz/seeds/<target>/`, at least two per target. `fuzz/corpus/` is the fuzzer's own and git-ignored, so a run reads the seeds as a second corpus: `cargo +nightly-2026-10-31 fuzz run <target> fuzz/corpus/<target> fuzz/seeds/<target>`. The pass's `fuzz build` job runs every target once over its own seeds (`scripts/fuzz-seeds.sh`, `-runs=0`, one log line per target), so a target that fails on a seed is red in the pass; so are a target whose seeds directory is missing or holds no file (the script's own check, before cargo runs) and a `cargo fuzz list` that fails or lists nothing.

| Target | Fuzzes | What it checks besides "no panic" |
|---|---|---|
| `sandbox_host_parser` | `callgate_proto::WorkerMessage` | A worker's byte stream decodes to messages or an error, allocating at most 16 times its size plus 64 KiB, whatever a length prefix claims |
| `sandbox_round_trip` | `callgate_proto::WorkerMessage` | What decodes encodes back to the same message |
| `stdio_line_scan` | `callgate_mcp::LineScan` | No line passed on is over the bound; each oversized answer is reported once with the id serde reads, as an answer or, when the key scan refuses the line (#336), as a refusal with that id, never both and never dropped, unless the id is longer than the scan keeps (`stdio_scan_keeps_id`); at most 4 times the input plus 64 KiB allocated |
| `sse_events` | `callgate_mcp::Events` | SSE events split within the bound, with the same allocation bound |
| `policy_conditions` | `callgate_policy::Policy` | Any condition and pattern load or are refused; evaluation is deterministic and gives a rule's own verdict or the default deny, with only that rule's id |
| `result_normalizer` | `callgate_catalog::Normalized` | TYP-003: an error message is at most 2,000 characters and the marker, image and audio bytes are never passed on, one text block of JSON is that value, and the output is deterministic |
| `schema_paths` | `callgate_catalog::OverBound` | Any schema and value go the whole schema path, the bound, compiling, a call's arguments and a result's output schema, with no abort; a schema over any bound is refused for it, by its own reason, and vouches for nothing. Checked in process here, as a schema worker checks it in `serve` (#334, R6 of the review of #338, #340, #347) |
| `schema_answer` | `callgate_proto::SchemaAnswer` | A schema worker's byte stream decodes to answers or an error, allocating at most 16 times its size plus 64 KiB, no frame over 64 KiB; every answer that decodes encodes and decodes to itself (#347, criterion 6) |
| `server_messages` | `callgate_mcp::ServerJsonRpcMessage` | What a downstream server sends parses or is refused, and what parses writes back to the same JSON |
| `client_messages` | `callgate_mcp::ClientJsonRpcMessage` | The same, for what a client sends the front end |
| `repeated_keys` | `callgate_mcp::KeyScan` | The scan for a repeated key agrees with serde's reading, and for a key serde_json keeps for itself with a reading of the text (#588), and the stdio front end's line rule never passes on a line that repeats a key and passes every other line byte for byte (#336) |
| `journal_entry` | `callgate_journal::EntryText` | An entry's stored text is read only when it is the canonical text of its value, with no key repeated, and what callgate writes for any value is always read back (#425) |
| `tools_list_pages` | `callgate_mcp::Tally` | While every page passes, each tool's description and schemas, the number of tools and their bytes are within the listing caps, counted as `ListingLimits` documents |
| `http_body` | `callgate_mcp::BoundedBody` | A `Content-Length` over the bound reads no chunk, a growing body stops at the chunk that passes it, what is kept is the body, and at most twice the bound and a chunk is allocated |
| `meta_tool_arguments` | `callgate::MetaToolCall` | Any arguments of the four meta-tools, or of an unknown name, parse or give a DX-002 error whose sentences are at most 1,024 bytes and which quotes no key over 256 bytes escaped (#146, #147) |
| `lock_parse` | `callgate_catalog::Lock` | Any `callgate.lock` text parses or is refused with a message, and a lock that parses writes back to text that parses to the same lock (CON-004) |
| `init_jsonc_spans` | `callgate::Member` (the JSON and JSONC scanner of `callgate::client_files`) | Blanking a JSONC text keeps every offset and line and puts in only spaces; a splice of a client file's servers takes out only the removed entries and the white space, comments and commas between them, its result parses with exactly the kept entries and callgate's, everything outside the servers reads as before, and putting the entries back gives the original servers (CON-002, #17) |
| `init_toml_spans` | `callgate::TomlEntry` (the TOML scanner of `callgate::client_files`) | An entry's pieces are whole lines and never overlap; a splice of Codex's servers takes out only the removed entries' pieces and the white space between them, its result scans with exactly the kept entries and callgate's, and putting the entries back gives the original entries (CON-002, #17) |
| `init_yaml_spans` | `callgate::YamlEntry` (goose's YAML reader in `callgate::client_files::yaml`) | Any text is read or refused without a panic; for a file read for editing, the ids counted in any shape are its entries, each entry is whole lines and no two overlap, a splice takes out only the removed entries and the white space between them, its result reads with exactly the kept entries and callgate's and the same hash outside `extensions`, and putting the entries back gives the original entries and values (CON-002, #17) |
| `approval_answer` | `callgate::AnswerForm` | Any bytes parse into an approval answer or are refused with `invalid_answer`; an answer that parses names a well-formed approval id, has at most 100 grants, and parses the same again from its own form (APP-005) |
| `approval_body` | `callgate::RequestBody` | Any arguments, as a call's item, a plan's bound site and a listed site, build the approval request body without a panic and within the callback's 1 MiB; a call's item and a bound site have `arguments_json`, equal to the arguments and hashing to `args_hash`, exactly when it is at most 8,192 bytes of compact JSON, else `arguments_json_omitted`; a listed site has neither (APP-005, #428) |
| `approval_token` | `callgate_gate::TokenForm` | Any text has an approval token's form (`v1`, a 16-hex key id, a 32-byte base64url tag, at most 128 characters) or is refused as malformed, with at most 1 KiB allocated; a form that parses writes back to the same text; a token checks under a ring only as the token its key signs, and a malformed one is refused before its key is looked up (APP-003) |
| `key_ring` | `callgate::KeyRingText` | Any key ring text parses or is refused, with at most 64 KiB allocated whatever its length: at most 8 lines are read and no field is decoded unless it has a key's length; a ring that parses holds one distinct key per line, 1 to 8; a refusal names a line from 1 to 8, or none, and quotes no key (APP-003) |
| `request_state` | `callgate::RequestState` | Any `requestState` verifies or is refused, under the resume key ring or without it, with at most 256 KiB allocated, and one over 2,048 characters is refused before it is decoded; what verifies is the text `RequestState::sign` writes for it, so one state has one text; a stored run's state verifies only under the resume key ring and for its own user (APP-005) |
| `redact_json` | `callgate_secrets::PlainNumber` | CRD-003: what parses as a number is a JSON number to serde; `redact_json` is deterministic and a second pass changes nothing; no number it gives back holds an all-digit secret as written or, with 4 or more significant digits, by value; a top-level number it leaves a number is unchanged |
| `traceparent` | `callgate_proto::SpanContext` | What parses is exactly 55 characters of version `00`, with neither id all zeros, and writes back to text that parses to the same context (JRN-006) |
| `plan_extract` | `callgate_catalog::Plan` | Any script text gives a plan or one of the extractor's errors, never a panic or a stack overflow; a plan has at most 10,000 sites, each inside the text, naming a tool the script can call, with each dynamic argument's text cut (APP-001) |
| `plan_token_soup` | `callgate_catalog::Plan` | Scripts of the nesting vocabulary (`yield`, `lambda`, brackets, unary operators, commas, `=`, `with`, `match`), up to and past the byte bound, give a plan or an error and the process lives; past 64 KiB a script is refused before any lexer runs, and within it a tree deeper than the depth bound is never walked. Seeded with the shapes that ended `serve` and the reviewer's `f"""{"""` prefix (APP-001, #567, #580) |
| `stub_sections` | `callgate_catalog::ModuleStub` | Any servers' `tools/list` (names, descriptions, schemas, notes, quarantined tools, a lock), written as `serve` writes a run's stubs, gives one section per server, each valid Python, and the writer never panics. A server name the config refuses is left out by the config's own check (`callgate::config::server_name_refusals`), so the two cannot differ. A section has no byte bound: the pre-scan's token count holds it only because the scan and the parser read the same tokens of valid syntax (#580, the architect's amendment 8110955972) |
| `protected_paths` | `callgate_gate::ProtectedPaths` | Any text is judged without a panic, the same way twice; whenever a model of a reader a server might use (the kernel from the working directory with `/proc` and `/dev` links, lossy percent-decoding, WHATWG and Python URL parsing, trimming, quotes, JSON, `~`, a C string's NUL) reaches a protected file, a protected directory or a process file, the gate refuses it; through JSON arguments, what `named_in` reports is a string `names` refuses, and a protected path is found at any depth (GAT-002, #297, the skeleton rule on #309). `cargo xtask protected-diff` runs the real Node and Python readers in CI's bench job |
| `policy_fixtures` | `callgate::Fixtures` | Any bytes parse or are refused with a message naming the file, never a panic or a stack overflow; what parses is within the bound and has at least one fixture, each with a name, a `server.tool` and arguments at most `MAX_DEPTH` deep (GAT-008, #212) |
| `policy_call` | `callgate::FixtureCall` | Any bytes parse or are refused with a message naming the file; what parses is within the bound, names a `server.tool`, has arguments at most `MAX_DEPTH` deep with no repeated key, and its arguments written back parse to the same call (GAT-008, #212) |
| `typecheck_request` | `callgate_proto::CheckRequest` | EXE-005: any frames, and any text checked as a script against a server's stubs, give the type checker an answer, with no panic and no hang past the pre-scan's bounds |
| `typecheck_answer` | `callgate_proto::CheckerMessage` | EXE-005: what the type checker writes decodes to messages within every bound (findings, names, candidates, lines from 1) or an error, allocating at most 16 times its size plus 64 KiB |

## Box nightly

While the repository is private, the dev box runs the scheduled checks instead of GitHub Actions (#83). The run executes code from `main` as `ghrunner`, the nightly's own user. The Actions runner runs as a user of its own, behind the same firewall, so CI jobs from unmerged pull requests cannot touch the nightly's clone, corpus or toolchains. The run holds no GitHub credential, and a separate unit, as `ubuntu`, posts its results (#86).

`callgate-nightly.timer` starts the chain at 02:41 UTC every night. A night the box was off runs once when it is back.

1. `callgate-nightly-mirror.service` (as `ubuntu`, with ubuntu's git login) fetches `main` into the box's mirror, `/srv/git/callgate.git`. `ghrunner` can read the mirror but not write it. If the fetch fails, the run still tests the mirror's last `main`, and the summary names that commit.
2. `callgate-nightly.service` (as `ghrunner`) runs `scripts/box-nightly.sh`. It runs behind the runners' firewall (`ghrunner-firewall.service`, which covers `ghrunner` too), with the runners' limits (`Nice=10`, `CPUQuota=400%`, `MemoryMax=12G`), and can write only its own directories and the toolchains. The run:
   1. Stops if a GitHub credential is reachable: a token variable, a logged-in `gh`, or a readable `hosts.yml` or `.git-credentials`.
   2. Stops if less than 8 GB is free.
   3. Fetches `main` from the mirror into its own clone, `/home/ghrunner/nightly/callgate`, which keeps its build output between nights.
   4. Installs whatever is missing of the toolchains the checkout names: the workspace toolchain (`rust-toolchain.toml`), the nightly and cargo-fuzz (`.github/workflows/nightly.yml`), and cargo-nextest (`.github/workflows/ci.yml`). So the box runs what CI would, and a wiped `~/.cargo` heals by itself.
   5. Runs `cargo nextest run --profile redteam`.
   6. Runs `cargo xtask bench-check` (G7, #119): the criterion benches in release mode against overview.md's budgets. Its `phase1.json` goes into the run directory. A miss fails the night.
   7. Runs `cargo nextest run --release --profile release-depth` (#567, criterion 5): the plan's and the worker's depth and token tests in release mode, since the stack a parse needs differs by profile and the test job builds debug only. A failure fails the night.
   8. Builds every `cargo fuzz list` target and runs each for 30 minutes with CI's flags (`-max_total_time=1800 -rss_limit_mb=2048`), up to 4 at once. Each target's corpus persists in `/home/ghrunner/nightly/corpus/<target>`.
   9. Writes `summary.json` (schema 1, described at the top of the script), the crash inputs and the logs into `/var/lib/callgate-nightly/<time>-<commit>/`. That directory is `ghrunner`'s, with group `ubuntu`.
3. `callgate-nightly-report.service` (as `ubuntu`, started when the run unit ends, whether it passed or failed) runs `scripts/box-nightly-report.py`. It treats the run directory as untrusted data:
   - it executes nothing from it;
   - it opens every path component without following symlinks;
   - it checks `summary.json` against schema 1: exact fields, sizes and character sets;
   - it puts every text from the run in a code span or a code block.

   It then posts, with ubuntu's `gh` login:
   - a `[box-nightly]` summary on the tracking issue (`BOX_NIGHTLY_ISSUE`), with the commit, each check's result, and for each target its runs and corpus size, or its crash;
   - an issue (labels `bug` and `area/tru`) for each new crash, with the input (in base64, up to 4 KiB), the command that reproduces it, and the log.

   A crash's signature is its target, its kind and its panic location (or, without a panic, the sanitizer's error and the first callgate frame). A crash whose signature has an open issue links to that issue. If that issue is closed, the run opens a new one that points at it. A summary that fails the check is reported as such, and nothing from it is posted.

**Where the reports go (#540).** The report posts only to a private repository: a crash issue carries a reproducer for a parser of untrusted input, so on a public repository it would disclose a possible vulnerability before its fix. The repository is `BOX_NIGHTLY_GH_REPO` (`<owner>/<name>`, with no default) and the tracking issue `BOX_NIGHTLY_ISSUE`; the installer writes both into the units' environment file. Before its first `gh` call, each report reads the repository's visibility with the same `gh` (`gh repo view <owner>/<name> --json visibility`) and goes on only on the exact answer `PRIVATE`. Any other answer, or a `gh` that fails or times out, posts nothing and changes no state, so the next report posts those runs; the report unit fails, and its one line names the setting. The installer asks the same before it installs anything and refuses the same answers. The source the mirror follows is a separate argument, since it may be another repository: after the switch the source is public and the reports go to a private repository that holds no source. A mirror that is already there and follows another repository stops the install before anything is written.

Run directories stay 30 days. A failed check makes the run unit fail, and a failed post makes the report unit fail, so `systemctl --failed` shows a bad night. A run whose report failed is posted with the next report.

Both scripts run as root-owned copies in `/usr/local/libexec/callgate-nightly/`, so a run cannot change what runs the next night. To install them, or update them after these files change on `main`, run this from a checkout of `main`. It needs root, which the architect has:

```sh
sudo scripts/box-nightly-install.sh <reports owner>/<name> <issue> <source owner>/<name>  # checks, installs, checks isolation as ghrunner, enables the timer
sudo systemctl start --no-block callgate-nightly.service    # a run now
journalctl -u callgate-nightly.service -u callgate-nightly-report.service
systemctl list-timers callgate-nightly.timer                # the next run
sudo systemctl disable --now callgate-nightly.timer         # stop the nightly runs
```

The installer also installs `ghrunner`'s rustup, if it is missing, from `static.rust-lang.org`, checked against its published sha256. It then installs the toolchains, so the first night does not start cold. It refuses to enable the timer unless, as `ghrunner`, `gh auth status` fails, ubuntu's gh login is unreadable, and the mirror is readable but not writable.

To run by hand without posting anything:
- the run side: `BOX_NIGHTLY_HOME=/tmp/nightly BOX_NIGHTLY_OUT=/tmp/nightly-out BOX_NIGHTLY_REPO=<a clone> BOX_NIGHTLY_FUZZ_SECONDS=60 scripts/box-nightly.sh`, from a shell where `gh` is not logged in;
- the report side: `BOX_NIGHTLY_OUT=/tmp/nightly-out BOX_NIGHTLY_STATE=/tmp/nightly-state python3 -I scripts/box-nightly-report.py --dry-run`.

Each script's header lists its settings. `scripts/box-nightly.test.sh` tests whole runs against a fixture repository with fake cargo, rustup and gh, and hands one run's output to the reporter. `scripts/box-nightly-report.test.py` tests the reporter against hostile run directories with a fake gh. The `dco` job runs both, with shellcheck.

## Build hygiene on the box

The box is a shared machine, so builds are polite with CPU.

```toml
# Cargo.toml (workspace)
[profile.dev]
debug = "line-tables-only"
split-debuginfo = "unpacked"
[profile.dev.package."*"]
debug = false
```

- One integration-test binary per crate (`tests/it/main.rs` with modules) to cut link time and disk.
- `sccache` shared by the builder and tester worktrees, with a 10 GB cache. It is set in a `.cargo/config.toml` in the directory that holds the worktrees, outside the repository: Cargo reads config files from parent directories, so the setting reaches both worktrees and nothing else on the box.
  ```toml
  [build]
  rustc-wrapper = "sccache"
  jobs = 4
  ```
- Each worktree keeps its own `target/`. We do not share Cargo's `build.build-dir` between worktrees: Cargo locks it during a build, so the builder and tester would wait on each other. sccache already shares compiled dependencies.
- `cargo sweep --time 14` weekly; `docker system prune` after container-based test runs.
- `cargo xtask disk` prints target-directory sizes and free space; agents run it before heavy jobs and stop if free space is under 8 GB.
- Rust 1.90+ links with LLD on x86_64 Linux by default; no extra linker setup needed on the box.

**The macOS check.** A pull request's own pass builds on Linux only, and macOS builds after `pass`, on `main` and on a dispatch. So code under a non-Linux `cfg` can break with the pass green, as `limit_cpu_of`'s twin did on #670. Before pushing a change that touches one side of a `cfg` pair, or a file with macOS-only code, run `scripts/check-macos.sh <package>...` for the packages it changes, for example `scripts/check-macos.sh callgate-exec callgate`. It runs `cargo check --locked --target aarch64-apple-darwin --all-targets` for them (the target installed with `rustup target add aarch64-apple-darwin`). On Linux it gives that one command a stub C compiler for the target, because `psm` and `aws-lc-sys` compile C in their build scripts and the box has no Apple toolchain, and it empties `RUSTC_WRAPPER` for it, because sccache refuses the stub. What it cannot show: nothing links and nothing runs, so a C dependency's real build, a link error or a failing test on macOS shows only in the hosted macOS job, which still decides. It writes a second target directory, `target/aarch64-apple-darwin`, in the worktree that runs it: 218 MB after `scripts/check-macos.sh callgate-exec callgate` with no such directory before (measured locally), which the prune rule for `target/debug/deps` does not reach. So a session removes it (`rm -rf target/aarch64-apple-darwin`) when the check is done, unless it runs the check again within the hour. `scripts/check-macos.test.sh` tests it with a fake cargo, and the `dco` job runs that test.

## CI pipelines

`ci` runs on GitHub's hosted runners (#534): for every pull request, drafts too, on each push; for every push to `main`; and when dispatched.

- **Built once, then split.** The `build` job compiles the workspace once: it archives the tests (`cargo nextest archive`, ci profile, with the seven binaries nextest's setup scripts build, carried as the archive's own build makes them: with the workspace's features and the test hooks on, not as the setup scripts build each package alone; a missing one fails the archive), builds the `callgate` binary, its two workers and its type checker for the harness tests (all four from one tar, since `serve` finds the other three beside `callgate`; packed right after that build, before the archive, whose build turns on `callgate/test-hooks` and writes the same paths, so the harness tests run the build that ships), runs the official MCP conformance suite (`cargo xtask mcp-conformance`, between the pack and the archive, against `callgate serve` in front of the reference server, on both revisions; its own build of callgate finds the binaries already built, and a failure the baseline `tests/mcp-conformance/baseline.yml` does not list, or an entry there that now passes, fails the job; #738), and runs the doctests. The Rust tests then run from the archive in `test` shards, one hash partition (`--partition hash:<i>/<n>`) per runner, with a copy of `.config/nextest.toml` that has no setup scripts (theirs run `cargo build`; `.github/scripts/nextest-shard-config.py` writes the copy). A shard installs the toolchain of `rust-toolchain.toml` first, because xtask's `schema_deps` test runs cargo while it runs.
- **Which build a test starts (#842).** In CI's test parts, on both systems, the workers, the type checker and the testkit's binaries (the mock server among them) that a test starts are the tests' own build, from the archive, with the test hooks on; a run from the sources (`cargo nextest run`, `cargo xtask ci`) starts the setup scripts' builds of each package alone. The build that ships is started by the harness tests on Linux, from the build job's tar, and by no test of this suite on macOS.
- **Harness tests in shards.** The harness tests not marked `serial` run in `bench` shards on several workers, and the `serial` ones in `bench serial` shards, one test at a time on each runner (#532); a harness run takes its shard from `CALLGATE_BENCH_SHARD=<i>/<n>` (`bench/tests/harness_shard.py`). The shard counts are the matrix lists in `ci.yml`.
- **Compile-fail tests run in the `build` job.** The trybuild tests (`compile_fail::*` in `callgate-gate` and `callgate-mcp`) compile a crate while they run, with cargo `--offline`, so they need the dependencies' sources and a target directory, which a shard, with the archive alone, does not have. They hold the one-choke-point rule at compile time, so they are not ignored anywhere: the `build` job runs them after the archive, and the shards leave them out, both by the one list `COMPILE_FAIL_TESTS` in `ci.yml`. A guard test (`bench/tests/test_ci_534_hosted_pass.py`) finds every test that calls `trybuild::TestCases` and fails until a new one is on the list.
- **Snapshots across shards.** Each `test` shard fails a changed or a new snapshot (`INSTA_UPDATE=no`) and records the snapshots it asserted (`INSTA_SNAPSHOT_REFERENCES_FILE`). The `pass` job fails a committed snapshot that no shard asserted (`.github/scripts/insta-unreferenced.py`), as `cargo insta test --unreferenced=reject` does in one run.
- **One check.** `pass` needs every job of the pass and fails when one failed; it is the check a pull request needs to merge. It runs `always()`, since GitHub reads a job its own condition skipped as passed: a run cancelled by hand, or a need that failed or was cancelled, leaves a red `pass`. Every need must succeed: the one need that may be skipped is `dco`, which its own condition skips on a Dependabot pull request.
- **Jobs at once.** A pass runs at most 14 jobs at once: the 11 jobs that need nothing, then `clippy` and `fuzz build` with the 12 shards; `pass` runs alone after them. GitHub's [limits page](https://docs.github.com/en/actions/reference/limits) gives the concurrent jobs on standard hosted runners as 20 on Free, 40 on Pro and 60 on Team (5 macOS on each). The repository's plan is Pro, so 40 apply, and two passes fit. A guard test (`bench/tests/test_ci_534_hosted_pass.py`) holds the count.
- **Disk use.** Each job of the pass runs `.github/scripts/disk-use.sh start` right after its checkout and `disk-use.sh report` as its last step, whatever came before: the report gives the job's peak disk use over what was in use at its start, and what was left free, in the log and the job's summary. A measurement never fails its job.
- **Who gets a pass.** A pull request from a fork runs only after a maintainer approves its run (a repository setting). Fork and Dependabot pull requests get a read-only token and no secrets, which is all `ci` uses. Dependabot cannot sign off, so `dco` skips its pull requests.
- **Which runs survive (#352).** A pull request's runs share one concurrency group, which cancels the run in progress: a newer push to a pull request ends its older run, and so does merging or closing it. That cancel comes from `.github/workflows/ci-closed.yml`, which runs on `closed` only, does nothing, and joins the pull request's group by its written-out name, `ci-pull_request-<number>`: a `closed` run of `ci.yml` would skip every job, and its skipped `pass` would read as passed on the head commit. Pushes to `main` share one group that cancels nothing in progress: the run that started finishes, and a newer commit takes the place of an older one still waiting, since GitHub keeps one pending run per group. A dispatch has a group of its own, keyed on its commit. Drafts get passes too, so marking a pull request ready starts no run.
- **macOS** runs the whole suite on pushes to `main` and on a dispatch, after `pass`, so it never adds to a pass's jobs at once, cut as the pass cuts it (#842). `build (macos-15)` runs the script tests under the system's own bash, archives the tests (the archive's own build makes the binaries it carries, as on Linux, and nothing else is built), and runs the compile-fail tests, the doctests and the real keychain step, each once. Four `test (macos-15, <i>/4)` shards run the archive with the Linux shard's command, at most four macOS jobs at once under the plan's five. `snapshots (macos-15)` fails a committed snapshot that no macOS shard asserted, with the script `pass` runs; it runs on macOS, since the references are the shards' absolute paths. In one job the suite took 46 and 57 minutes. Windows comes after v0.1 (#617). A platform that fails shows as a failed job.
- **Release depth (#567).** The `release-depth` job runs `cargo nextest run --release --locked --profile release-depth` on pushes to `main` and on a dispatch, after `pass`, like the platforms: the plan's and the worker's depth and token tests in a release build, whose stack for a parse differs from debug's, where the pass builds debug only. The nightly's "release depth" step runs the same tests.
- **On one machine.** `cargo xtask ci` runs the same checks in one process: the Rust suite in one `cargo insta test`, and the harness tests not marked `serial` on workers, then the `serial` ones on one (`.github/scripts/bench-harness-tests.sh`).

**Advisories (#343).** A new RUSTSEC advisory or a yanked crate fails a pull request only when it changes a `Cargo.lock`, a `Cargo.toml` or `deny.toml`; on any other pull request it is a warning annotation, since that change neither caused it nor can fix it, while every finding fails a push to `main` and the release commit. The `advisories` job and `cargo xtask advisories --base <rev>` apply this rule; `cargo-deny`'s bans, licenses and sources stay blocking on every pull request.

| Pipeline | Trigger | Jobs |
|---|---|---|
| `ci` | Pull request (drafts too), push to `main`, dispatch | build (test archive, binaries, doctests); test, bench and bench serial shards; fmt; clippy (`-D warnings`), join-errors, check-fuzz, search-eval; fuzz build; cargo-deny (bans, licenses, sources), worker-deps, schema-deps; advisories (below); conformance and the harnesses' lint; protected-path differential; zizmor; dco; changelog; site (the documentation site built with mdBook 0.5.4 and `cargo xtask site check`, uploaded as the `site` artifact; DX-003); pass. On `main` and a dispatch, after pass: macOS arm64 and Windows x64, and release-depth |
| `nightly` | Manual dispatch only: where the nightly runs each night is the owner's open question (#621). By hand on the box until the box schedule exists (#83) | Fuzz targets (30 min each; one allow-listed result line per target, nothing the fuzzer prints or writes, #621), full mutation run (weekly), coverage, performance benchmarks against budgets |
| `release` | Manual dispatch | See [release.md](release.md) |

**The bench harness tests (#532).** The `bench` and `bench serial` jobs run `.github/scripts/bench-harness-tests.sh`, each one part of it on its shard (`CALLGATE_BENCH_PART=workers` or `serial`, #534), and `cargo xtask ci` runs both parts. In `bench/` it runs `uv run --locked pytest -q -m "not serial" -n <N> --dist worksteal` on N pytest-xdist workers, which take waiting tests from each other, then `uv run --locked pytest -q -m serial` in one process, and fails if either run fails; the serial run goes on after a failed first run, so one pass shows every failure. The script gives N and how it was measured. A plain `uv run --locked pytest -q` still runs every test in one process, and it collects exactly the tests of the two runs together.

`serial` marks a test that must not share a machine with the run's other tests. A test is `serial` when:

- it holds a time bound: it fails when something takes longer, or less long, than a time it sets. That is an assertion on a measured time, a deadline it fails at, or a limit in the harness or a fake whose expiry decides its result. A test with only a safety limit, which stops a hung test, is `serial` when its run on several workers takes more than half of that limit (the rule of #488);
- it measures time: its result rests on a real clock reading, such as a wall time it records and compares;
- it needs a resource only one test may hold: a fixed port, a directory outside its own temporary ones, the Docker socket, or a real Postgres server;
- or it fails only on several workers. The failure is quoted in the pull request that marks it.

The mark is `@pytest.mark.serial` on the test, or `pytestmark` for a whole file, with a comment that says which of these applies. A new test that is one of these is marked in the same commit. No time bound is loosened so that a test can run on several workers.

All workflow actions are pinned by commit SHA, workflows default to `permissions: {}`, and no workflow uses `pull_request_target` or `workflow_run` (see [release.md](release.md#ci-and-supply-chain-rules)).

## Commands

```sh
cargo xtask ci                                # every check ci.yml runs on a pull request (base origin/main)
cargo nextest run --workspace                 # all layers except fuzz, mutation, perf
cargo nextest run --workspace -E 'test(/(^|::)gat_004/)' # one requirement
cargo nextest run --profile redteam           # red-team tests only: test(/(^|::)redteam::/)
cargo insta review                            # review snapshot changes
cargo test --doc --workspace                  # doctests (nextest does not run them)
cargo xtask mcp-conformance                   # official MCP conformance, both revisions
cargo xtask bench-check                       # G7 benches against their budgets (box only)
cargo xtask check-fuzz                        # every UntrustedParser has a fuzz target (I6)
cargo xtask search-eval --check               # recall of the catalog's search against its baseline (DIS-005)
cargo xtask site build && cargo xtask site check   # the documentation site and its checks (site/README.md)
cargo +nightly-2026-10-31 fuzz run <target> fuzz/corpus/<target> fuzz/seeds/<target> -- -max_total_time=300   # one fuzz target, 5 minutes
cargo mutants -p callgate-policy --in-diff origin/main
cargo llvm-cov nextest --workspace --lcov --output-path lcov.info
```

`cargo xtask ci [--base <rev>]` runs the `ci` workflow's pull-request checks on this machine, in its job order: no committed pending snapshots, fmt, clippy, `cargo insta test` with the nextest `ci` profile (tests, doctests and snapshots), the official MCP conformance suite, cargo-deny, the advisories (reported apart from the other checks, with whether the change from `<rev>` touches dependencies), the bench harness tests and lint, zizmor, the DCO script's lint and tests and the DCO check of `<rev>..HEAD`, both changelog checks, and the documentation site's build and check. It runs every step even after one fails. For each step it prints `ok` or `FAIL`, the command and the time, and for a failing step the end of its output. The full output of each step is in `target/xtask-ci/`. The machine needs the tools that `ci.yml`'s jobs install, at the versions it pins: the toolchain of `rust-toolchain.toml`, the pinned nightly toolchain with cargo-fuzz, cargo-nextest, cargo-insta, cargo-deny, cargo-about, uv and mdBook 0.5.4 (`cargo install mdbook --version 0.5.4 --locked`). It also needs shellcheck, python3, and Node 24 or later with npm (the conformance suite, which refuses an older Node before it installs anything; `ci.yml` installs Node 24), which a hosted runner has and another machine may not. It exits non-zero if any step failed or the tree has uncommitted or untracked changes. On macOS it leaves out the steps in `LINUX_ONLY` (`xtask/src/ci.rs`), the tests of scripts that are for Linux only, with one line and the reason for each. The other script tests must work with macOS's own bash (3.2) and tools, and the `test (macos-15)` job runs them so.

`cargo xtask search-eval` (DIS-005) gives recall@5 and recall@10 of the catalog's search, the one `search_tools` calls, over LiveMCPBench's vendored tools and tasks (`bench/suites/livemcpbench`). `--json` prints the report as JSON.
- **What the numbers mean.** The queries are whole tasks, not what a model types into `search_tools`. The numbers compare two commits, and say little about how well a model finds a tool.
- **What counts.** A task's labels name tools and no server, so a tool of that name counts on any server. Two kinds of task are left out, and the report lists each with its count: five name a tool outside the corpus, and two are longer than the 500 characters `search_tools` takes (`MAX_QUERY_CHARS`).
- **The committed file,** `bench/search/baseline.json`, holds two things. `report` is what its commit gives: the counts, the recall of the whole and of each subset, the data files' SHA-256, and `rankings`, a hash of every query's first ten results. `floor` holds the recall numbers a fall is measured from: of the whole, and of each subset of 50 queries or more. In a smaller subset one query can move a number by more than 2 points, so it is reported and has no floor.
- **What fails.** `--check` fails when the report differs from the file in any value, and names it; when a number is more than 2 points under its floor; when the data files are other than the file's ("not comparable"); and when a file is missing, over 4 MiB or not in the expected shape. The committed file is read strictly: every key once and no other.
- **Where it runs.** On every pass, in the `clippy` job, with no path condition, and in `cargo xtask ci`. The row `dis_005_the_shipped_search_holds_the_committed_baseline` holds the file too, in every run of the suite. The macOS job runs the suite on pushes to `main` and on a dispatch only, not on a pull request's pass; it fails there if macOS ranks one query another way.
- **When a change moves a ranking,** its pull request changes the file: `cargo xtask search-eval --write` writes the report and keeps the floor. The diff shows which numbers moved.
- **Moving the floor.** Only on purpose, with `cargo xtask search-eval --write --move-floor`, in a commit of its own that gives the old and new numbers and the reason. A rise does not move it. Other data needs it, since the old floor says nothing about them.

`cargo xtask bench-check` builds `callgate-worker` in release mode and runs the `callgate` crate's criterion benches `gate_overhead`, `tier0_latency` and `gate_check` (`crates/callgate/benches/`, through the facade's `bench` feature).
- **What they measure.** `gate_overhead` times `Calls::call` for one allowed call against an in-process downstream server that answers at once (`mock_alone` is the same call straight to that server, and is subtracted), with the default `[journal] durability = "process"`. It also times the call with `durability = "fsync"`, which `bench-check` reports as `gate_overhead_fsync` with no budget (decision on #122), and with telemetry on, exporting to an in-process collector that answers every export, which `bench-check` reports as `gate_overhead_telemetry` against the gate's own budget (JRN-006, criterion 6). `tier0_latency` runs a one-call script through `execute_code` on a warm pool, minus the same call through passthrough. `gate_check` times `Gate::check` alone on a call that carries its labels, against 200 rules that all apply to its tool, with a decision log that keeps nothing (GAT-003). Every rule reads the call's arguments; 120 read its labels too, and 80 (40%) read only arguments, so label tests cannot decide them: p99, and p50, under 100 µs. That case and `check_presets` run with no protected paths set. Its `_protected` cases time the same checks with the protected paths `serve` sets for a default home (`check_protected`, `check_presets_protected`), and its `_large` cases a call whose strings and keys hold just under 1 MiB, the most a check runs on the async thread, with its text one long word, many short words, short tokens between separators, or words that each hold what a path needs (the protected directory's last component, a `%` and a `\`) and name nothing (`check_protected_large_long_word`, `_short_words`, `_separators`, `_steps`), and the long word with no protected paths (`check_large`). `bench-check` reports these as `gate_<case>`: the long word, the short words and the separators with protected paths under 25 ms, p50 and p99 (#814, from a quiet run), and the others with no budget (#801). Its `labels` (reported as `label_resolution`) times a call's labels resolved from 100 operator entries and 10 `when` entries: p99, and p50, under 50 µs.
- **p50 and p99.** p50 is criterion's median estimate. Criterion reports no percentiles, so p99 is taken from calls the bench times one by one after criterion's run: 2,000 for `gate_overhead`, 200 for `tier0_latency`, 20,000 for `gate_check` and `label_resolution`, and 50 for each of `gate_check`'s `_large` cases, which take ten flat criterion samples each.
- **Output.** It compares the numbers with overview.md's budgets, writes `target/bench/phase1.json` (schema 1, described in `xtask/src/bench.rs`) and exits 1 on any miss. The report records the machine and its 1-minute load at the start and end, because the box is shared and a busy night is not a regression. `scripts/phase1-gate.sh` reads the report for G7 only when it is of the gate's commit, from a clean tree, and whole (all four budgeted entries, `gate_overhead`, `tier0_latency`, `gate_check` and `label_resolution`, with their numbers). Another budgeted entry, such as `gate_overhead_telemetry`, is judged the same way when the report has it. Anything else leaves G7 not run, with the reason, and never stops the gate.
- **Where it runs.** CI does not run it, because shared-runner timing is noise; the box nightly does.

**Counted work** (#12, #373). On a shared box, time per call moves with load, but the system calls a call makes do not. `crates/callgate/benches/counted.rs` (Linux only, not a criterion bench, not run by `bench-check`) makes `gate_overhead`'s `calls_call` a number of times, so a change to the call path can be judged by what it makes the process do. Its header lists the variables; in short:

- **Build** a release worker and the harness at the commit to check: `cargo build --release --locked -p callgate-cli --bin callgate-worker`, then `cargo bench --locked -p callgate --bench counted --no-run`, which prints the harness's path. Copy both binaries out of `target/` before building another commit.
- **Run** it with `CALLGATE_WORKER` set to that worker. `COUNTED_N` calls (default 4,000) follow `COUNTED_WARM` (200). `COUNTED_MODE` is `call` (one direct call at a time, the default), `mock` (straight to the downstream server, as `mock_alone`), `pair` (two direct calls at once in one conversation), `script` (direct calls while another task runs scripts through `execute_code`), or `new` and `new_pair` (each call in a conversation of its own, which its answer writes, one at a time or two at once). It prints one JSON line: CPU time, context switches and minor faults per call, from `getrusage`. `COUNTED_DURABILITY` (`process` or `fsync`) sets the journal's durability, and `COUNTED_TIMES=<file>` writes each call's start and end, in microseconds on the wall clock, to line them up with `strace -ttt` (#378). `COUNTED_LOG=<filter>` (a `tracing` filter, such as `callgate_journal=debug`) sends callgate's log to stderr, where each close of the WAL's cycle says how long it held the write turn.
- **Count system calls** with `COUNTED_GATE=1`: the harness prints `ready <pid>` after the warm-up and waits for a line on stdin. Attach `strace -f -c -p <pid>` (totals) or `strace -f -y -e trace=pwrite64,pread64,fcntl,clock_nanosleep -o <file> -p <pid>` (with each file descriptor's path, to count by file), send a line, wait for `done`, stop strace with SIGINT, send another line, and divide by `COUNTED_N`.
- **What to read.** `pwrite64` to `journal.db-wal` and `fcntl` on `journal.db-shm` count the store's transactions. `clock_nanosleep` in the `serve` process is one of two things, told apart by the time it asks for (the `timespec` in the trace): 1 ms or more is SQLite's busy handler, a connection that waited for another's lock, and with one process it should be about 0 (#373); microseconds are `walTryBeginRead` trying a read's start again after the WAL index changed under it, which both designs show a few times per 2,000 calls (data.md, "Known remainders"). Run each commit three times, interleaved with the one it is compared with, and compare counts rather than time.

The report starts with the commit it ran on, so it can be posted on the pull request as that commit's checks. To keep the report equal to what CI would say:

- **Commands.** A unit test in `xtask/src/ci.rs` reads `.github/workflows/ci.yml`. It fails if the workflow runs a command the xtask does not run, or the other way round. The only exceptions are the commands on its short list that only set up a GitHub runner (`rustup toolchain install`).
- **Timeouts.** Each step stops at its job's `timeout-minutes` and is reported as `FAIL (timed out after N min)`. The step's whole process tree is stopped. The nextest `ci` profile also kills a single test after 5 minutes, naming it. `exe_003_pool_survives_1000_violations` gets 15, since its 1,000 worker kills take about 3 minutes on the loaded box (#267). The three compile-fail tests get 33: each runs a cargo build, and the slowest took 1,291 s once on the shared machine; the kill is that plus half. They run one at a time, so none waits for another's build while its own time runs (#635).
- **Environment.** Each step runs without the variables that would change its result and that CI does not set: `INSTA_*`, `NEXTEST_*`, `CALLGATE_*` and extra compiler flags (`RUSTFLAGS`, `RUSTDOCFLAGS`, `CARGO_BUILD_RUSTFLAGS` and the like). The header lists the names it removed.
- **Base.** The default base is `origin/main`. The header shows when the base was committed and last fetched, and warns when the fetch is over an hour old. Run `git fetch origin` first. For a stacked pull request, pass its base branch (`--base origin/<base branch>`), so the DCO and changelog checks cover only that pull request's commits.
- **zizmor** runs offline unless `GH_TOKEN` or `GITHUB_TOKEN` is set. The online audits CI runs, such as impostor commits and known-vulnerable action versions, then do not run, and the report shows `--offline`.
