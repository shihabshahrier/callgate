# Planned

What callgate does not do yet, and the phase each part is planned for. Nothing on this page is on `main`: the other pages describe only what is. The [roadmap](roadmap.md) has each phase's features and the conditions it must pass, and [requirements.md](product/requirements.md) each feature's acceptance criteria.

## Phase 3: v0.1

Next, once Phase 2 (the gate) has passed its gate. Until v0.1, the config format, the journal's storage and the CLI can change without notice.

| What | Feature |
|---|---|
| Published packages: the shell installer, Homebrew, `pipx install callgate-mcp`, `npm install -g callgate`, `cargo install`, and the image in a registry. None is published yet: build from a clone meanwhile, as the [quickstart](../README.md#quickstart) says | TRU-004 ([#538](https://github.com/shihabshahrier/callgate/issues/538)) |
| Signed releases, provenance attestations and an SBOM | TRU-004 |
| Reloading the policy while `serve` runs | GAT-009 ([#697](https://github.com/shihabshahrier/callgate/issues/697)) |
| Code-mode prompts tuned per model, for small open models | DX-004 ([#703](https://github.com/shihabshahrier/callgate/issues/703)) |
| Search quality measured on ToolRet and LiveMCPBench in CI | DIS-005 ([#699](https://github.com/shihabshahrier/callgate/issues/699)) |
| Windows: `callgate` does not compile for Windows yet. The proxy, passthrough and direct calls come right after v0.1; scripts on Windows need the Windows sandbox, below | [#617](https://github.com/shihabshahrier/callgate/issues/617) |

## Clients

| What | Where |
|---|---|
| goose, for `callgate init` | [#17](https://github.com/shihabshahrier/callgate/issues/17) |

## Phase 4: embedding and team mode

| What | Feature |
|---|---|
| A Rust library API (`Gate`, `Run`, `Executor`, `Decision`) | EXP-005 |
| Python (PyO3) and Node (napi-rs) packages of that API, with callbacks for approvals and policy | EXP-006 |
| Adapters for Anthropic's and OpenAI's programmatic tool calling | EXP-007 |
| Approval callbacks from the library, and public webhooks (`[approvals] channels = ["webhook"]`, refused until then) | APP-005 |
| Each decision and approval as an Ed25519-signed receipt | APP-007 |
| Secrets in HashiCorp Vault and AWS Secrets Manager | CRD-001 |
| OAuth to downstream servers (`oauth`, refused until then) | CRD-004 |
| Team mode: each caller authenticated, using their own credentials | CRD-005, OPS-002 |
| Retention, export and redaction policies for the journal | JRN-007 |
| Stateless replicas of `serve --http`, with run state in Postgres or Redis | OPS-001 |
| Health and Prometheus metrics endpoints | OPS-003 |

## Phase 5: depth and 1.0

| What | Feature |
|---|---|
| Local embedding search, merged with keyword search | DIS-004 |
| Scripts in full CPython (WASI), and moving a script there when Monty cannot run it | EXE-007, EXE-008 |
| JavaScript and TypeScript scripts | EXE-009 |
| gVisor on Linux servers | EXE-010 |
| A microVM tier (Firecracker, or E2B or Hyperlight of your own), for hostile inputs on shared machines | EXE-011 |
| State kept between runs, by choice | EXE-012 |
| Skills: a working script saved as a named, reviewed function | EXE-013 |
| The Windows sandbox (AppContainer and Job Objects) | EXE-014 |
| Opaque handles for untrusted values, and value-level provenance (research) | GAT-010, GAT-011 |
| PII replaced by typed placeholders before the model sees it | DAT-001 |
| A Helm chart, a web UI (approvals inbox, run inspector, policy view; `[approvals] channels = ["web"]`), multi-tenant policies, and recipes for agentgateway and Kong | OPS-005 to OPS-008 |
| The remaining framework adapters: Pydantic AI, deepagents, Vercel AI SDK, Mastra | EXP-007 |
| Observed schemas exported for server authors | TYP-005 |
| Warnings for tokens broader than the policy needs | CRD-006 |
| An external security audit and a sandbox-escape bounty | TRU-005 |
