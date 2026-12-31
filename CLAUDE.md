# CLAUDE.md: callgate

callgate is an open-source (Apache-2.0), model-neutral MCP proxy and library written in Rust. It gives agents code mode (`search_tools`, `call_tool`, `execute_code` in a sandbox) and passes every tool call, direct or from inside a script, through one gate: default-deny policy with data-flow labels, human approvals, a credential vault, and an append-only journal. Owner: Shihab Shahriar (Shahriar Labs).

Status: pre-alpha, Phase 2 (see `docs/roadmap.md`).

## Read before working

1. `docs/engineering/workflow.md`: roles (owner, architect, builder, tester, reviewer), the feature flow, review depth, rules for agents.
2. `docs/engineering/testing.md`: test-first rules, test layers, commands, build hygiene.
3. `docs/product/requirements.md`: every feature has an ID (for example `GAT-004`) and acceptance criteria.
4. The architecture doc for the area you touch: `docs/architecture/{overview,gate,runtime,data,interface,decisions}.md`.
5. `docs/security/threat-model.md` before changing anything in policy, gate, exec, worker, secrets or journal.

## Non-negotiable rules

- **Test-first.** Failing tests named after the requirement ID (`gat_004_...`) land before implementation. The builder never edits the tester's tests silently; use a separate `test-change:` commit with a reason.
- **One choke point.** Only the dispatcher talks to downstream servers, and only with a `Permit` minted by the gate. Never add another path.
- **No secrets** in the worker, in model-visible output, in logs, in the journal, or in git. Never print secret files or pass secrets on a command line.
- **Untrusted input** (model output, scripts, tool results, tool descriptions, snapshots, protocol messages) is parsed strictly, bounded, and fuzzed.
- **Determinism** in the gate: no clock, randomness or I/O in policy evaluation.
- **Quality bar (owner, 2026-11-01).** No light work: every feature is implemented end to end, with no stubs, placeholder behaviour or "good enough for now". Each phase ends with an end-to-end test of the whole system before the next phase starts.
- Never push to `main`. Only the **architect** merges, by squash, after CI is green, the tester has reviewed, the reviewer has given its second read and the architect has reviewed the design (owner decisions, 2026-11-01 and 2026-12-27); a security fix merged from an advisory's page is merged by the owner, or by a person with the admin role whom the owner names (`docs/security/response.md`, 6.1). Publishing packages, creating releases, changing repository settings, deleting a repository, making the repository public or moving it, and spending money stay **owner** actions.
- On a shared development machine: do not touch other repositories or other sessions; check free disk (`df -h ~`) before heavy builds and stop under 8 GB free.
- When the spec is unclear, ask on the issue and move to the next unblocked item. Do not choose product direction alone.
- Never test against a live product or real user data. The test product is **BikroyBuddy** (separate repository), with seeded data and simulated channels.

## Commands

```sh
cargo nextest run --workspace                         # tests (not doctests)
cargo nextest run --workspace -E 'test(/(^|::)gat_004/)' # one requirement
cargo test --doc --workspace                          # doctests
cargo insta review                                    # snapshot changes
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all
cargo deny check
```

## Layout

`crates/` (Rust workspace: proto, policy, gate, catalog, mcp, exec, worker, journal, secrets, callgate facade, cli, testkit), `bindings/` (Python, Node; Phase 4), `bench/` and `conformance/` (Python harnesses), `fuzz/` (outside the workspace), `xtask/`, `docs/`.

## Writing

Docs and user-facing text: plain, specific English. Commit messages: `<REQ-ID>: <what changed>` where a requirement applies, conventional style otherwise, with `Signed-off-by`.
