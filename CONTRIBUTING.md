# Contributing to callgate

callgate is pre-alpha and working toward v0.1. Help is welcome. This page says what is easiest for us to take right now and what a change needs before it merges.

## Before you start

- **A question, a bug, an idea:** open an issue. For a bug, give the commit you built, your operating system, the config (with secrets removed), what you did and what you expected.
- **A security problem:** not in an issue. [SECURITY.md](SECURITY.md) says how to report it privately.
- **A small fix** (a typo, a wrong sentence in the docs, an obvious bug with a test): send the pull request.
- **Anything larger:** open an issue first and wait for a maintainer's answer. Every feature has an ID and acceptance criteria in [requirements.md](docs/product/requirements.md), and the design is written down in [docs/architecture/](docs/architecture/overview.md). A pull request that changes behaviour with no requirement behind it will be asked for one.

Until v0.1 the roadmap's own queue comes first, so a review can take several days.

## Build and test

You need [Rust](https://rustup.rs) (the toolchain in `rust-toolchain.toml` is installed on the first build), [cargo-nextest](https://nexte.st) and [cargo-insta](https://insta.rs). The benchmark and conformance harnesses in `bench/` and `conformance/` are Python and use [uv](https://docs.astral.sh/uv/).

```sh
cargo nextest run --workspace                            # the tests (not doctests)
cargo nextest run --workspace -E 'test(/(^|::)gat_004/)' # one requirement's tests
cargo test --doc --workspace                             # doctests
cargo insta review                                       # snapshot changes
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all
cargo deny check
cargo xtask ci                                           # every check CI runs on a pull request
```

[testing.md](docs/engineering/testing.md) describes the test layers, the test kit and the rest of the commands.

## What a pull request needs

1. **Tests first.** A failing test named after the requirement ID (`gat_004_...`) comes in its own commit, before the commit that makes it pass. If an existing test is wrong, change it in a separate commit whose message starts with `test-change:` and says why.
2. **The invariants hold.** They are short, and a change that breaks one is not merged:
   - Only the dispatcher talks to downstream servers, and only with a permit from the gate. There is no second path.
   - No secret reaches the worker, anything the model sees, a log, or the journal.
   - Untrusted input (model output, scripts, tool results, tool descriptions, protocol messages) is parsed strictly and bounded, and its parser has a fuzz target.
   - Policy evaluation uses no clock, no randomness and no I/O.

   Read the [threat model](docs/security/threat-model.md) before changing the policy, gate, exec, worker, secrets or journal crates.
3. **No stubs.** A feature is implemented end to end, or it is not in the pull request.
4. **Docs.** Behaviour a user can see is documented under `docs/reference/`, and the architecture docs change when the design does.
5. **A changelog fragment.** A change to `crates/`, other than one confined to a crate's `tests/`, adds `changelog.d/<issue>-<slug>.md` ([changelog.d/README.md](changelog.d/README.md)). Do not edit `CHANGELOG.md`.
6. **Signed-off commits.** Every commit ends with a `Signed-off-by` line (`git commit -s`) whose name and address are the commit author's. It certifies the [Developer Certificate of Origin](https://developercertificate.org). There is no contributor license agreement.
7. **Commit messages.** `<REQ-ID>: <what changed>` where a requirement applies (`GAT-004: run taint`), conventional style otherwise (`fix:`, `docs:`, `test:`).
8. **Green CI.** The `pass` check is green: it needs every job of the pass. A pull request from a fork runs CI once a maintainer has approved the run. The run executes the pull request's code (its build scripts, its tests, its changes under `.github/`), so a maintainer reads the change first. It runs on GitHub's hosted runners, with a read-only token and no secrets.

## Review and merge

A maintainer reviews the design and the tests, and merges by squash. The core team is one owner and several Claude Code sessions in fixed roles; their comments start with the role (`[architect]`, `[builder]`, `[tester]`, `[reviewer]`). [workflow.md](docs/engineering/workflow.md) describes how they work, and you do not need it to contribute.

## Conduct and license

Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md). callgate is licensed under [Apache-2.0](LICENSE), and what you contribute is under the same license.
