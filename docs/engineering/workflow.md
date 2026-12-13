# How we work

Status: draft v0.1 · 2026-11-01

callgate is built by one human owner and several Claude Code sessions. This file says who does what, where the work happens, and how a feature moves from requirement to merged code. Testing rules are in [testing.md](testing.md); release rules in [release.md](release.md).

## People and agents

| Role | Who | Where | Does | Never does |
|---|---|---|---|---|
| **Owner** | Shihab Shahriar | Mac, phone | Product decisions; approves anything outward-facing (publishing packages, releases, making the repo public, spending money, repository transfer, repository settings); may review any pull request after merge and revert | — |
| **Architect** | Claude Code on the Mac (this repository's main session) | Mac, drives the box over SSH | Writes and updates specs, breaks work into issues, answers spec questions, reviews design, **squash-merges** pull requests after green CI and tester review, keeps the box sessions' queues full across phases | Long builds (the Mac has 8 GB of RAM) |
| **Builder** | `claude` on the box (account 1, shahriar@letx.app) | tmux session `cg-build`, worktree `~/github/callgate-wt/build` | Implements features until the tester's failing tests pass | Edits tests written by the tester without a flagged commit; merges; publishes |
| **Tester** | `claude2` on the box (account 2, sy@letx.app) | tmux session `cg-test`, worktree `~/github/callgate-wt/test` | Writes failing tests from requirement IDs before implementation; reviews builder pull requests; runs red-team, fuzzing and benchmark jobs | Writes implementation code for a feature it is testing |

Two separate accounts give two separate usage budgets and, more importantly, two separate contexts: the agent that writes a test has not seen the implementation, so the test checks the requirement rather than the code.

## The dev box

The box is `letx-devbox` (EC2 `m8i.2xlarge`, ap-south-1, Ubuntu 24.04, 8 vCPU, 30 GB RAM, `/dev/kvm` available). Its setup lives in the `second-pc` repository.

- Connect: `ssh letx-devbox` (wakes the box if it is off). Cost: about $0.45 an hour while on.
- Repositories live in `~/github`. callgate's main checkout is `~/github/callgate`; agents work in worktrees under `~/github/callgate-wt/`.
- Rust: rustup toolchain in `~/.cargo` (installed 2026-11-01, Rust 1.99.1).
- The box also runs other projects (for example tmux sessions `film-a`, `film-b`, `music`). callgate sessions never touch them, and nobody runs `box down` while those are working without asking the owner.
- Nightly checks: `callgate-nightly.timer` runs the red-team suite and every fuzz target on `main` at 02:41 UTC as `ghrunner`, which holds no GitHub credential. A unit running as `ubuntu` then posts a summary on the pinned tracking issue (#85) and opens an issue for each new crash ([testing.md](testing.md#box-nightly)). A crash issue is a bug in `main`: fix it before new work in that area.
- Disk: 500 GB root volume (grown from 200 GB on 2026-11-01; about 319 GB free after the resize). Build-cache rules are in [testing.md](testing.md#build-hygiene-on-the-box).

### Session layout

```
tmux session        account    worktree                          purpose
cg-build            claude     ~/github/callgate-wt/build        builder
cg-test             claude2    ~/github/callgate-wt/test         tester
cg-autoresume       —          —                                 claude-autoresume cg-build cg-test
```

Files outside the repository, in `~/github/callgate-wt/` on the box:

| File | Purpose |
|---|---|
| `start.sh <builder\|tester>` | Starts `claude` or `claude2` in the role's worktree with `--permission-mode auto` and the role prompt |
| `prompts/builder.md`, `prompts/tester.md` | Role, rules and the current task queue (issue numbers in order); the architect updates them each phase |
| `.cargo/config.toml` | sccache wrapper and job limit for both worktrees (see [testing.md](testing.md#build-hygiene-on-the-box)) |
| `~/.config/claude-autoresume/cg-build.msg`, `cg-test.msg` | What `claude-autoresume` types into an idle session: check the queue, take the next unblocked item, or reply `idle: waiting on <what>` |

Start them (from `ssh letx-devbox`):

```sh
cd ~/github/callgate
git worktree add --no-track -b wt/build ../callgate-wt/build origin/main
git worktree add --no-track -b wt/test  ../callgate-wt/test  origin/main
tmux new -d -s cg-build 'bash -lc "~/github/callgate-wt/start.sh builder"'
tmux new -d -s cg-test  'bash -lc "~/github/callgate-wt/start.sh tester"'
tmux new -d -s cg-autoresume 'bash -lc "claude-autoresume -i 20 cg-build cg-test"'
```

The first start in a new worktree shows Claude Code's folder-trust question; answer it once (`tmux attach`, choose "Yes, I trust this folder"). `claude-autoresume` never answers questions on its own.

Watch them from the Mac with `ssh letx-devbox -t tmux attach -t cg-build` (detach with Ctrl-b d), or from the phone through Claude Code Remote Control.

## Where work is tracked

- **Requirements:** [requirements.md](../product/requirements.md). Every feature has an ID such as `GAT-004`.
- **Issues:** one GitHub issue per feature ID (or small group), titled `GAT-004: run taint`, with labels `area/gate`, `phase/2`, `P0`. The issue body copies the acceptance criteria and links the spec section.
- **Branches:** a feature's branch is the tester's, `test/<id>-<slug>`, for example `test/gat-004-run-taint`: the tester pushes the failing tests there, and the builder implements on the same branch. Work that starts without the tester's tests (a fix found in review, tooling, docs) uses `feat/<slug>`, `fix/<slug>`, `docs/<slug>` or another conventional prefix.
- **Decisions:** product decisions in [roadmap.md](../roadmap.md#decisions-log); architecture decisions in [decisions.md](../architecture/decisions.md).

## How a feature moves

```
 1 spec       architect   spec section + issue with acceptance criteria
 2 red        tester      branch test/<id>-<slug>, commits failing tests only
 3 green      builder     same branch, implements until tests pass
 4 refactor   builder     cleans up with tests green
 5 review     tester      reviews implementation against the requirement
              architect   reviews design and docs
 6 merge      architect   squash-merges to main
```

Rules for each step:

1. **Spec.** The issue states the requirement ID, acceptance criteria, the spec section, and anything out of scope. If the tester or builder finds the spec ambiguous, they ask on the issue instead of guessing.
2. **Red.** The tester's first commits on the branch touch only test code, fixtures and snapshots. Each test name carries the requirement ID (`gat_004_trifecta_needs_approval`). The tester pushes and confirms the tests fail for the right reason (not a compile error in unrelated code).
3. **Green.** The builder makes the tests pass with the simplest correct implementation. If a test looks wrong, the builder does not edit it silently: it either asks on the issue or makes a separate commit whose message starts with `test-change:` and explains why; the tester must approve that commit in review.
4. **Refactor.** Allowed only with every test green.
5. **Review.** The tester checks that the implementation meets the requirement, not just the tests, and adds tests for gaps found. The architect checks the design, the docs and the threat model.
6. **Merge.** Only the architect merges to `main` (owner decision, 2026-11-01), and only with CI green, the tester's review and the architect's design review done. Squash merge, subject `GAT-004: run taint (#123)`, keeping GitHub's default body so the commits' `Signed-off-by` lines stay in the squash commit (the DCO job checks the pull-request commits). The owner can review any merged pull request and revert it.

The two box sessions run as a pipeline: while the builder implements feature N, the tester writes tests for feature N+1. When a phase's work is merged, the tester runs the phase's end-to-end test (the roadmap gate); once it passes, the architect loads the next phase's queue without waiting.

## Definition of done

A pull request is done when:

- Every acceptance criterion of its requirement IDs is covered by a test that failed before the change and passes after it.
- CI is green: format, lint with warnings as errors, all test layers, dependency checks, performance budgets. While GitHub Actions cannot run (see [testing.md](testing.md#ci-pipelines)), the evidence is a passing `cargo xtask ci` report for the pull request's head commit, posted on the pull request.
- Snapshot changes are intentional and explained in the description.
- User-facing behaviour is documented; architecture docs updated if the design changed.
- Security-relevant changes cite the threat they address or update [threat-model.md](../security/threat-model.md).
- A change to `crates/`, other than one confined to a crate's `tests/`, adds a changelog fragment, `changelog.d/<issue>-<slug>.md`, in the format [changelog.d/README.md](../../changelog.d/README.md) describes; CI checks it. Pull requests do not edit `CHANGELOG.md` itself.

## Rules for agents on the box

- Never push to `main` and never merge (the architect merges). Never publish to a package registry, create releases or change repository settings: those are owner actions.
- No light work: implement features end to end, with no stubs or placeholder behaviour. A phase is done only when its end-to-end test passes.
- Never print, copy or commit secrets. Benchmark API keys live in `~/.config/callgate/bench.env` (mode 600) and are loaded by the harness.
- Run untrusted code (sandbox-escape tests, benchmark scripts written by models) only through callgate's sandbox or inside a container, never directly on the box.
- Do not touch other repositories or other tmux sessions on the box.
- Keep the disk healthy: follow the build hygiene rules in [testing.md](testing.md#build-hygiene-on-the-box).
- A new advisory or yanked crate is no pull request's fault: it fails only a pull request that changes dependencies, and a push to `main`, and the fix is a lock-only pull request of its own ([testing.md](testing.md#ci-pipelines), "Advisories"). Do not fold a lock fix into an unrelated pull request.
- When blocked on a decision, write it on the issue and stop; do not pick a product direction alone.

## Communication

- The architect hands work to box sessions by pointing them at an issue: "Pick up #12 (GAT-004). You are the tester." Each session reads `CLAUDE.md`, the issue, and the linked spec.
- Status lives on the issue and pull request, not in chat, so any session (or the owner on a phone) can pick up where another left off.
- All box sessions use the owner's GitHub login, so every comment starts with the role: `[builder]`, `[tester]`, `[architect]`.
- Weekly: the architect writes a short progress note in `docs/progress/<yyyy-mm-dd>.md` (phase, done, blocked, next).
