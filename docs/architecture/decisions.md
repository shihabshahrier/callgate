# Architecture decisions

Status: living document · started 2026-11-01

Each decision records the context, the choice, the alternatives considered, and the consequences. Status is **Accepted**, **Proposed** (owner has not confirmed) or **Superseded**. Product decisions (lead message, going public) are in [roadmap.md](../roadmap.md#decisions-log).

## ADR-001: Rust core

**Status:** Accepted (owner, 2026-11-01)

- **Context:** callgate sits on the hot path of every tool call, must embed interpreters and sandboxes in-process, ship as a single binary, and be embeddable from Python and TypeScript. Its release artifacts are a supply-chain target.
- **Decision:** one Rust core; Python bindings with PyO3 and maturin; npm bindings with napi-rs.
- **Alternatives:** Python (slower: about 2.25 ms vs 0.38 ms p50 per proxied call in one benchmark, about 14× the idle memory, and a larger dependency surface); Go (good single binary, but cannot embed Monty, wasmtime or QuickJS in-process and is awkward to embed in Python and Node).
- **Consequences:** smaller contributor pool and a wide build matrix; policies stay declarative so users never need Rust.

## ADR-002: ship an engine with two front doors, not a framework

**Status:** Proposed

- **Context:** frameworks own the agent loop and already have the community (deepagents, Pydantic AI, goose); the people who need callgate use many different frameworks and clients.
- **Decision:** one engine, exposed as (1) a single binary that is an MCP proxy and CLI, and (2) Rust, Python and TypeScript libraries with adapters, plus (3) a policy format, conformance suite and benchmark.
- **Alternatives:** an agent framework (competes with our distribution partners and ties users to us); a gateway only (heavy for laptops; gateways exist); a Python package only (slow, cannot serve TS or desktop clients).
- **Consequences:** we must keep the MCP surface and the library API consistent; adapters are maintained per framework.

## ADR-003: MCP via rmcp, targeting spec 2026-07-28 with 2025-era compatibility

**Status:** Accepted

- **Decision:** rmcp 3.8 (official Rust SDK, Apache-2.0) for both the upstream server and the downstream clients. Downstream HTTP uses `ClientLifecycleMode::Auto`; the proxy uses `call_tool_once` to pass `input_required` through; `RequestStateCodec` seals `requestState`.
- **Alternatives:** our own MCP implementation (no reason; rmcp tracks the spec the day it ships).
- **Consequences:** rmcp releases often; we pin the minor version and upgrade deliberately. rmcp does not support the legacy HTTP+SSE transport; that stays P2.
- **rmcp gaps callgate covers on its own side** (we do not wait for them):
  - rmcp issue #938: rmcp drops a message serde_json cannot parse with a `debug` line and nothing else, on stdio (either side) and in an SSE event, so a request it answered waits out its timeout. callgate's scans decide such a line first (#453; data.md, "A line callgate cannot read").

## ADR-004: policy = our TOML rule format with CEL conditions; most restrictive wins; default deny

**Status:** Accepted (confirmed at decision D3 by the owner, 2026-12-28, for v0.1)

- **Context:** rules must match tool patterns, arbitrary JSON arguments and run labels; be order-independent; be fast; be writable inside a config file.
- **Decision:** rules in TOML (`tools` glob, `when` CEL expression, `verdict`); CEL evaluated with the `cel` crate 0.15 (MIT), used directly in `callgate-policy`, the one crate that holds the evaluator; our own lint for unknown variables and functions (the crate has no type checker). There is no engine trait: another engine would mean rewriting that crate's evaluator, not swapping an implementation. What a condition may use is narrower and stricter than stock CEL, to keep decisions deterministic and fail-closed: [gate.md](gate.md#differences-from-stock-cel) lists every difference.
- **Alternatives:** Cedar (formal analysis and schemas, but arbitrary tool arguments are awkward, no regex, no custom functions; possible later as an optional backend for organization-wide policy); Rego via regorus (most expressive, but no static types and hard to embed in TOML); a hand-written mini-language (more work, less familiar).
- **Consequences:** CEL is familiar (Kubernetes, agentgateway, Envoy). agentgateway maintains a fork of an older `cel` version, so we may need to contribute fixes upstream. The dialect is ours to document and test, and an upgrade of the `cel` crate is a deliberate change, with the preset and benchmark fixtures as its check.
- **Confirmation (D3):** the four presets (11 rules), their fixtures (150 at the decision) and the five benchmark policies were written in it, and the rule format (`id`, `tools`, `when`, `verdict`, `reason`) did not change in Phase 2. The gaps found in what the presets let through were label gaps (#345, #346); none was something a condition could not say. Four things were awkward or could not be written (a shorthand for "seen in the run or the conversation", lower-casing, an optional argument, the conversation's identity): each is an addition that breaks no policy written today, and they come after v0.1 (#654). The evidence is on the Phase 2 gate's issue (#206).

## ADR-005: Tier 0 Python = Monty

**Status:** Accepted

- **Decision:** Monty 1.7 (`monty`, `monty-type-checking`; MIT, and Python-2.0.1 for the three CPython stdlib modules `monty` 1.7 embeds; 1.4 until #228, 1.7 by the ruling of 2026-11-25 on #228, see ADR-013) as the Tier 0 Python interpreter, inside our OS-sandboxed worker.
- **Why:** pauses at every host call, serializable state, resource limits, type checking against our stubs via `ty`, microsecond-to-millisecond start, active development.
- **Risks:** a Python subset (no `super()`, subclasses of built-in classes, generator functions, several stdlib modules); a garbage-collector escape was found in its first bounty; snapshots are unauthenticated. Mitigations: OS sandbox, sealed snapshots, Tier 1 escalation, decision D2.

## ADR-006: our own worker binary instead of `monty-pool`

**Status:** Proposed

- **Context:** `monty-pool` runs subprocess workers but takes only a binary path (no arguments, no pre-exec hook) and speaks Monty's own protocol.
- **Decision:** `callgate-worker` embeds Monty (and later rquickjs and eryx), confines itself before reading input, and speaks callgate's sandbox protocol. The pool is ours, modelled on `monty-pool`.
- **Alternatives:** `monty-pool` with a launcher binary that confines itself and then executes `monty subprocess` (less code now, two protocols later).
- **Consequences:** about one week more work in Phase 1; one protocol for all tiers; full control over confinement.

## ADR-007: OS sandbox per platform

**Status:** Accepted

- **Linux:** self-confinement in the worker: `no_new_privs`, Landlock deny-all (`landlock` 0.4), seccomp allowlist (`seccompiler` 0.5), rlimits. Bubblewrap only for future tiers that run shell commands.
- **macOS:** `sandbox-exec` with a `(deny default)` Seatbelt profile, as Codex and Anthropic's sandbox-runtime do.
- **Windows (Phase 5):** zero-capability AppContainer (LPAC) plus a Job Object (`rappct`, `win32job`); no administrator setup.
- **Reuse:** seccomp filters, `.sbpl` profiles and Windows token code may be adapted from Codex (Apache-2.0) with license headers and a NOTICE entry; srt's design informs the network-proxy pattern if a future tier needs filtered egress.
- **Risks:** `seccompiler`'s repository moved into the rust-vmm monorepo in 2026 (we pin and watch); `sandbox-exec` is old but still used by major tools on current macOS.

## ADR-008: durable approvals by journal replay, with sealed snapshots as a fast path

**Status:** Accepted

- **Decision:** a suspended run is resumed by re-running its script with recorded results (idempotency keys); for Monty, a sealed snapshot can skip the re-run.
- **Why:** replay works on every tier, survives restarts and needs only the store (the journal, and the sealed recorded results beside it: decision on #221); snapshots are faster but tier-specific and need authentication.
- **Consequences:** engines must be deterministic given host-provided time, randomness and results; the replay-equivalence test suite enforces it.

## ADR-009: storage

**Status:** Accepted

- **Decision:** `sqlx` 0.9 with SQLite (default) and Postgres (team mode) behind a `Store` trait; `redis` 1.8 for cross-replica notifications only.
- **Alternatives:** rusqlite (sync, SQLite only), redb (key-value, poor for a queryable audit log).

## ADR-010: license and contributions

**Status:** Accepted for the license (O1, the owner, 2026-12-26, on #1): the repository carries the Apache-2.0 text as `LICENSE`. The contribution part (DCO, no CLA) is as CI checks it today.

- **Decision:** Apache-2.0 for all code, the policy format, the conformance suite and the benchmark harness. Developer Certificate of Origin (`Signed-off-by`) checked in CI, no CLA.
- **Why:** permissive licensing dominates agent infrastructure and is expected for foundation projects; DCO is lighter than a CLA.

## ADR-011: package names

**Status:** Proposed

- **crates.io:** `callgate` (library facade) and `callgate-cli` (the binary, following `sqlx-cli` and `wasm-bindgen-cli`; installed with the schema worker's crate at the same version, `cargo install callgate-cli callgate-schema`, ADR-019); both free on 2026-11-01. crates.io requires every dependency to be published, so each release publishes the dependency closure of these two.
- **npm:** `callgate` (free) for the main package; platform packages under the `@shahriar-labs` scope.
- **PyPI:** `callgate-mcp`. PyPI compares names with their separators removed, so it refuses `callgate` beside the existing project `call-gate`; the wheel is published as `callgate-mcp`, and the command it installs is still `callgate` (#451). The import name is `callgate` either way.
- **Containers:** `ghcr.io/shahriar-labs/callgate`. **Homebrew:** `shahriar-labs/tap/callgate`.

## ADR-012: our own schema inference and stub generators

**Status:** Accepted

- **Context:** no maintained Rust crate infers JSON Schema from samples the way we need, and none emits Python `.pyi`/TypedDict or TypeScript `.d.ts` from JSON Schema.
- **Decision:** a Genson-style merger (about 300 lines) that never stores actual values or enums and marks a field required only when it appears in every sample; our own `.pyi` and `.d.ts` emitters; validation with `jsonschema` 0.60 with default features off (no remote or file reference resolution for untrusted schemas).

## ADR-013: script parsing for plan preview

**Status:** Accepted

- **Python:** `ruff_python_parser` pinned to the same version Monty uses (0.0.21 since Monty 1.7.0; it was 0.0.14), so parsing behaviour matches the interpreter. It is an internal Astral crate with frequent breaking releases; we upgrade together with Monty.

**Addendum, 2026-11-25 (the ruling on #228):** Monty moves to 1.7.0 and the ruff pins to `=0.0.21`, for the worker and for EXE-005's type checker together. The checker is `monty-type-checking`, which must match the interpreter's version. Version 1.5.0 builds only against `salsa` 0.28.2, which has RUSTSEC-2026-0308, a use-after-free reachable from the text it parses. Its tree also carried 8 `zip` advisories (RUSTSEC-2026-0367, 0368, 0369, 0429, 0545, 0546, 0547, 0548) and RUSTSEC-2026-0403 (`zstd-safe`). 1.7.0's checker builds against `salsa` 0.28.5, the first release without RUSTSEC-2026-0308 (its `ty` 0.0.21 does not build against 0.28.6, so the checker pins `=0.28.5`), and takes `zip` 9.8 and `zstd-safe` 8.4, which clear the rest. We don't ship a known use-after-free in the process that parses the model's text, even confined, so waiving the advisories on 1.5.0 was refused.
- **JavaScript/TypeScript:** `oxc_parser` 0.156 (also used to strip TypeScript types before QuickJS).

## ADR-014: Tier 0 JavaScript = rquickjs

**Status:** Accepted (Phase 5)

- **Decision:** `rquickjs` 0.14 (quickjs-ng 0.16) in the same worker binary.
- **Alternatives:** boa (no heap limit or external interrupt), deno_core (V8: tens of MB, slow builds, weekly API churn).

## ADR-015: Tier 1 Python = eryx on wasmtime

**Status:** Proposed (Phase 5)

- **Decision:** `eryx` 0.12 (CPython 3.14 on WASI, async host callbacks, limits, pre-initialization with `wasmtime-wizer`).
- **Risk:** small project with a small maintainer base; we keep the integration thin so we can replace it with our own wasmtime layer.

## ADR-016: cryptography from RustCrypto

**Status:** Accepted

- `hmac` 0.13 and `sha2` 0.11 (same as rmcp), `chacha20poly1305` 0.11, `ed25519-dalek` 3.0. `aws-lc-rs` arrives through rustls for TLS; we do not use it directly outside the test kit. `rustls-native-certs` 0.8, also in the tree through reqwest, tells a machine with no CA roots from a client that cannot be made for another reason (#475).

## ADR-017: benchmark and conformance harnesses in Python

**Status:** Accepted

- **Why:** the suites we reuse (MCPMark, MCP-Universe, AgentDojo, Progent's `agentdojo-mcp`, Inspect-based MCPTox and SandboxEscapeBench) are Python; reusing their graders unchanged matters more than language consistency. The harnesses talk to callgate over MCP, like any client.
- **Progent's `agentdojo-mcp` (BEN-003; ruling 4 on #362):** only its conversion of an AgentDojo tool to an MCP tool (`convert_agentdojo_tool_to_mcp`) is reused, adapted with its MIT notice kept, and nothing of Progent is vendored. Its server does not fit: it serves over HTTP and grades through REST endpoints, while BEN-003 needs a stdio server that callgate starts, writes the environment's state after every call, and takes the injection placement from its environment. AgentDojo itself is vendored at a release and its graders run unchanged.

## ADR-018: our own OTLP exporter on `opentelemetry-proto`

**Status:** Accepted (JRN-006; ruling 3 of the review of #252)

- **Context:** JRN-006 exports one span per run and one per call. Ruling 3 on #223 bounds what exporting may cost a call: a queue of 2,048 finished spans that drops and counts when full, a timeout on each export, and at most one `warn` a minute. The stack planned `opentelemetry` with `tracing-opentelemetry`, whose batch processor keeps its own queue, timer and export task.
- **Decision:** callgate builds each span itself from `opentelemetry-proto`'s generated messages (0.33, messages only, no SDK), encodes them with `prost` (0.14) and sends them with `reqwest`, which callgate-mcp already uses, as OTLP/HTTP with protobuf.
- **Why:**
  - callgate owns the queue and the timeout: the drop count by cause (queue full, export failed), the warning on the host's clock, no proxy, and the 5 s flush at stop;
  - a span holds only the ruled attributes, because it is not made from `tracing` spans, whose fields any crate could add to.
- **Cost:** callgate keeps the OTLP encoding up to date itself. It sends only traces, only over HTTP with protobuf, and has no gRPC.

## ADR-019: the schema library runs only in a schema worker

**Status:** Accepted (#347; replaces R4 and R8 of the review of #338)

- **Context:** a tool's input and output schemas are its server's text. `jsonschema` compiles and validates them by recursion, with no step count, no deadline and no way to stop a check from outside, and a thread cannot be killed. Inside every bound callgate has, a small schema and one call could take time and memory exponential in the value's depth (an `anyOf` ring against a value 24 deep took 19 GB), or quadratic in embedded `$id`s at compile. Each earlier fix bounded one shape.
- **Decision:** `serve` never runs the schema library on a server's schema in its own process. Every compile and every check runs in a schema worker, `callgate-schema-worker`: a child confined as a script's worker is (`callgate-confine`: no files, no network, an empty environment, no secret), in a pool of `min(4, cores)`, each holding the schemas it compiled by hash. A check may take 1 s of the child's CPU time and a compile 5 s (`RLIMIT_CPU` set before each request on Linux), ten times those in wall time, and 512 MiB of heap, counted by the worker's own allocator on every platform (it ends with its own exit status past it; `RLIMIT_AS` of 1 GiB is a backstop on Linux). With its stack of at most 256 MiB, a worker holds at most 768 MiB, so four are 3 GiB at worst. A child the backstop stops (an allocation the count did not see fails) ends by abort, which the host reports as "ended", not as the memory limit: the request still fails closed. On macOS, where the CPU time is not limited, the wall time bounds a request. Past any limit, or on a crash or a broken answer, the child is killed, the request fails closed, and the next gets a fresh child. A schema is compiled at its tool's first call, never at listing time, so that a listing of 2,000 tools does not cost 2,000 compiles: stubs and `callgate tools` reflect the bounds the host checks without compiling, and a schema that does not compile is refused with that call. Only the `callgate-schema` crate links `jsonschema`; `cargo xtask schema-deps` checks, with every feature on, that `callgate` and `callgate-cli` do not.
- **Why:** whatever the library does with a hostile schema or value (overflow its stack, loop, allocate, panic, abort) happens to a process that holds no key, no credential, no file and no network, and is replaced. It does see every argument and every `structuredContent` it checks. The bounds the host keeps (R1's containers, #340's counts, R3's validation budget) now give a reason a server's author can act on; the worker's limits are the safety boundary.
- **Cost:** one framed round trip over a pipe per check (p50 about 65 µs, p99 about 200 µs for a typical schema, measured warm), and the schema is compiled once per worker. Every mode needs the worker binary: `serve` refuses to start without one, and `doctor` checks it.
- **Not chosen:** a deadline on a thread (the thread and its memory go on); a bound on `$ref` counts or depth (blind bounds that stop the bad shapes stop real recursive schemas too); inlining references ourselves (a second reading of what the library reads, ruled out on #334); a JSON Schema evaluator of our own with a step count.

## ADR-020: three more licenses for Monty 1.7 and its type checker

**Status:** Accepted (O21, the owner, 2026-12-24, on #1; #228)

- **Context:** callgate is Apache-2.0 (ADR-010), and `deny.toml` allows only permissive licenses the owner approved. Monty 1.7 and its type checker (EXE-005, #228; ADR-005, ADR-013) bring in three more, and none can be dropped by a feature flag.
- **Decision:** allow all three, each only where it is needed, with a `NOTICE` file at the repository root:
  - **Python-2.0.1** (the PSF License Agreement, permissive), everywhere. `monty` 1.7 is `MIT AND Python-2.0.1`: it embeds three CPython standard modules (`colorsys`, `keyword`, `stat`) as Python source. It ships in `callgate-worker` only.
  - **BSD-2-Clause** (permissive), everywhere. `zstd-sys`, through the type checker, at build time only, so nothing callgate ships contains it.
  - **MPL-2.0** (file-level copyleft), for the crate `colored` only, which the type checker binary links through `ty_site_packages`. It is a `[[licenses.exceptions]]` entry in `deny.toml`, not an `allow`, so any other MPL-2.0 crate still fails `cargo deny check`.
- **What each license asks of us:**
  - **Python-2.0.1:** the PSF License Agreement and PSF's copyright line ("Copyright (c) 2001 Python Software Foundation; All Rights Reserved") stay with every copy, in source or binary form (clause 2), and a derivative work includes a brief summary of the changes made to Python (clause 3). `NOTICE` gives the copyright line, the three modules and what Monty changed in two of them, and the source. `licenses/Python-2.0.1.txt` is the agreement, as Monty ships it. The agreement grants no right to PSF's trademarks or name.
  - **BSD-2-Clause:** source copies keep the copyright notice, the two conditions and the disclaimer, and binary copies reproduce them in their documentation. Nothing callgate ships contains `zstd-sys`, so nothing is asked of our artifacts. A shipped binary that links it would need a `NOTICE` entry first.
  - **MPL-2.0:** whoever distributes `colored` in executable form must say how to get its Source Code Form, and modified MPL-2.0 files stay under the MPL-2.0. The rest of the binary keeps its own license, because the copyleft is per file. callgate uses `colored` unmodified. Its `NOTICE` entry names its version and where its source is, and `licenses/MPL-2.0.txt` is the license text. Both come with the type checker (#251), which brings `colored` into `Cargo.lock`.
- **The rule:** every published artifact carries `NOTICE` and every license text `NOTICE` points to (`licenses/`), as copies of the repository's own, and `LICENSE` (O1; in the repository since 2026-12-26). Every artifact that holds a binary (the wheels, the npm platform packages, the release archives and the image) also carries `THIRD-PARTY-NOTICES`. It lists each third-party crate in the shipped binaries with the license it is taken under and that license's text, as the crate ships it (#451; release.md, "License files: what ships where").
- **How it stays true:**
  - `cargo deny check` fails on any license beyond these.
  - `exe_005_notice_names_each_crate_at_its_locked_version` (`xtask`) fails when `NOTICE` names a crate at another version than `Cargo.lock`, or leaves out `monty` or `colored` when the lock has them.
  - `cargo xtask package --check` fails on a crate package, the wheel or an npm package (the root one and this machine's platform one, as `npm pack --dry-run --json` lists them) that lacks `NOTICE` or a license text `NOTICE` names. It also fails on one without `LICENSE` once the repository root has that file (O1). Phase 3's archives and images take the same check when they are built.
  - `exe_005_each_published_crate_holds_the_root_license_files` keeps the copies in each published crate and in the root npm package equal to the root's files; `cargo xtask npm-platform` copies them into a platform package.
  - `cargo xtask package notices --check` (CI's cargo-deny job) fails when `THIRD-PARTY-NOTICES` is not what `Cargo.lock` and `about.toml` make. It also fails when a crate's license text is in none of its own files, an `about.toml` clarification or an `[[upstream]]` entry, so no text is ever filled in. `about.toml`'s `accepted` list is `deny.toml`'s `allow`, and a test holds them equal.
  - `cargo xtask package verify` runs in every release job, on each archive the job uploads (#451).
- **Taken out (#451):** `Unicode-DFS-2016`, from `deny.toml`'s `allow` and `about.toml`'s `accepted`. The two crates that declared it, `unicode_names2` and `ruff_unicode_names2`, ship the Unicode License v3 (`Unicode-3.0`), byte for byte SPDX's text without its title line, and are clarified as that. `Unicode-3.0` was already allowed, so this takes a license out and adds none. `dunce` offers `CC0-1.0 OR MIT-0 OR Apache-2.0` and is taken under Apache-2.0, so `CC0-1.0` is in neither file.
- **Not allowed without the owner:** a fourth license, or MPL-2.0 for another crate. Either is a new owner item, not an entry in `deny.toml`.

## Crate stack (2026-11-01)

| Purpose | Crate | Version | License |
|---|---|---|---|
| Async runtime | tokio | latest 1.x | MIT |
| MCP client and server | rmcp | 3.8 | Apache-2.0 |
| HTTP server | axum (with rmcp `StreamableHttpService`) | latest | MIT |
| Python Tier 0 | monty, monty-type-checking | 1.7 | MIT; Python-2.0.1 for the three CPython modules `monty` embeds (ADR-020) |
| JS Tier 0 | rquickjs | 0.14 | MIT |
| TS strip, JS parse | oxc | 0.156 | MIT |
| Python parse | ruff_python_parser | 0.0.21 (Monty's pin) | MIT |
| Policy conditions | cel | 0.15 | MIT |
| Linux sandbox | landlock, seccompiler | 0.4.7, 0.5.0 | MIT OR Apache-2.0; Apache-2.0 OR BSD-3 |
| Windows sandbox | rappct, win32job | 0.13, 2.0 | MIT; MIT OR Apache-2.0 |
| Tier 1 | eryx, wasmtime | 0.12, 50 | MIT OR Apache-2.0; Apache-2.0 WITH LLVM-exception |
| JSON Schema validation | jsonschema (default features off) | 0.60 | MIT |
| Secrets | keyring-core with apple-native, windows-native and zbus-secret-service stores; secrecy, zeroize; rpassword (no-echo prompt) | 1.0, 0.10, 1.9, 7.5 | MIT OR Apache-2.0; rpassword Apache-2.0 |
| OAuth | rmcp `auth` (oauth2 5.0), openidconnect 4.1 | — | MIT OR Apache-2.0 |
| Vault, AWS | vaultrs, aws-sdk-secretsmanager | 0.8, 1.x | MIT; Apache-2.0 |
| Storage | sqlx (sqlite, postgres) | 0.9 | MIT OR Apache-2.0 |
| Notifications | redis | 1.8 | BSD-3-Clause |
| Telemetry | tracing; opentelemetry-proto (messages only) and prost for OTLP spans, not the SDK or tracing-opentelemetry (ADR-018) | —, 0.33, 0.14 | MIT; Apache-2.0 |
| Crypto | hmac, sha2, chacha20poly1305, ed25519-dalek | 0.13, 0.11, 0.11, 3.0 | MIT OR Apache-2.0; BSD-3-Clause |
| CLI | clap | latest 4.x | MIT OR Apache-2.0 |
| Python bindings | pyo3 (abi3-py310), maturin | 0.30, 1.16 | MIT OR Apache-2.0 |
| Node bindings | napi, @napi-rs/cli | 3.16, 3.10 | MIT |

Every new dependency needs a line in the pull request saying why, and passes `cargo deny` (licenses, advisories, duplicate versions, allowed sources). Allowed licences: the ones above plus `Unicode-3.0` (used by `unicode-ident`) `Zlib` (used by `foldhash` through `sqlx-core`), and `ISC` and `CDLA-Permissive-2.0` (rustls with aws-lc-rs and webpki roots), all permissive. Duplicate versions are denied; each unavoidable duplicate is listed under `skip` in `deny.toml` with its reason.
