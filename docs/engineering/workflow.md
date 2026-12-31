# How we work

Status: draft v0.1 · 2026-11-01

callgate is built by one human owner and several Claude Code sessions. This file says who does what and how a feature moves from requirement to merged code. Outside contributors start with [CONTRIBUTING.md](../../CONTRIBUTING.md), which says which of these rules apply to them. Testing rules are in [testing.md](testing.md); release rules in [release.md](release.md).

## People and agents

| Role | Who | Does | Never does |
|---|---|---|---|
| **Owner** | Shihab Shahriar | Product decisions; approves anything outward-facing (publishing packages, releases, making the repository public, spending money, repository transfer, repository settings, deleting a repository); in a security response, merges a fix from the advisory's page or names an admin who does, and chooses how a fix that no release has lands ([response.md](../security/response.md)); may review any pull request after merge and revert | — |
| **Architect** | A Claude Code session | Writes and updates specs, breaks work into issues, answers spec questions, reviews design, **squash-merges** pull requests after green CI, the tester's review and the reviewer's second read, keeps the other sessions' queues full across phases | Long builds |
| **Builder** | One or more Claude Code sessions, each in its own worktree | Implements features until the tester's failing tests pass | Edits tests written by the tester without a flagged commit; merges; publishes |
| **Tester** | A Claude Code session in its own worktree | Writes failing tests from requirement IDs before implementation; reviews builder pull requests; runs red-team, fuzzing and benchmark jobs | Writes implementation code for a feature it is testing |
| **Reviewer** | A Claude Code session in its own worktree (since 2026-12-27) | Gives every pull request its second read of the source: every way out of each state the change touches, the rules in `CLAUDE.md`, wrong results, and whether each criterion has a test that fails without the source | Writes source or tests on anyone's branch; commits, pushes or merges |

The tester and the builders are separate sessions with separate contexts: the agent that writes a test has not seen the implementation, so the test checks the requirement rather than the code. When a builder has to write a test (a fix found in review, or a defect with a known failing case), the tester reads it before it counts. The reviewer is a third context: it has written neither the test nor the source it reads.

## The dev box

The builder and tester sessions run on one Linux development machine, "the dev box" in these docs, each in its own git worktree of this repository and with a role prompt that names its queue of issues. The box's own setup (its host, the accounts, the start scripts and the role prompts) is kept outside this repository. What the rest of the docs rely on:

- Benchmarks that a document says were measured "on the dev box" ran there, on 8 cores, beside other work; the budgets in [overview.md](../architecture/overview.md) leave room for that.
- The box runs the scheduled checks ([testing.md](testing.md#box-nightly)): the red-team suite and every fuzz target on `main`, under a user that holds no GitHub credential. A crash it finds is a bug in `main`: fix it before new work in that area.
- Build-cache and disk rules are in [testing.md](testing.md#build-hygiene-on-the-box).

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
              reviewer    second read of the source
              architect   reviews design and docs
 6 merge      architect   squash-merges to main
```

Rules for each step:

1. **Spec.** The issue states the requirement ID, acceptance criteria, the spec section, and anything out of scope. If the tester or builder finds the spec ambiguous, they ask on the issue instead of guessing.
2. **Red.** For requirement work, the tester's first commits on the branch touch only test code, fixtures and snapshots. For a defect with a known failing case, the builder writes the failing test as its own first commit, named after the requirement, and the tester reads it in the pull request. Each test name carries the requirement ID (`gat_004_trifecta_needs_approval`). Whoever writes the failing tests pushes them and confirms they fail for the right reason (not a compile error in unrelated code); for a builder's, the tester's read checks that.
3. **Green.** The builder makes the tests pass with the simplest correct implementation. If a test looks wrong, the builder does not edit it silently: it either asks on the issue or makes a separate commit whose message starts with `test-change:` and explains why; the tester must approve that commit in review.
4. **Refactor.** Allowed only with every test green.
5. **Review.** The tester checks that the implementation meets the requirement, not just the tests, and adds tests for gaps found. The reviewer reads the source at the pull request's head and posts one comment, `[reviewer, second read] <commit>: nothing fails` or its findings, each with the case that fails. The architect checks the design, the docs and the threat model. How deep each read goes is in [Review depth](#review-depth-and-what-holds-a-pull-request).
6. **Merge.** Only the architect merges to `main` (owner decision, 2026-11-01), and only with CI green, the tester's review, the reviewer's second read and the architect's design review done. One exception: a security fix merged from an advisory's page is merged by the owner, or by a person with the admin role whom the owner names ([response.md](../security/response.md), 6.1). Pull requests that have all three go into CI together, as one combined run, and are merged on it one after another. Squash merge, subject `GAT-004: run taint (#123)`, keeping GitHub's default body so the commits' `Signed-off-by` lines stay in the squash commit (the DCO job checks the pull-request commits). The owner can review any merged pull request and revert it.

The sessions run as a pipeline: while a builder implements feature N, the tester writes tests for feature N+1. When a phase's work is merged, the tester runs the phase's end-to-end test (the roadmap gate); once it passes, the architect loads the next phase's queue without waiting.

## Review depth and what holds a pull request

These rules date from 2026-12-27. Before them every finding held its pull request and every area was read at full depth, and the list of open work stopped shrinking.

- **Five critical areas get full depth:** the gate and policy, approvals, the journal, the executor and worker, and secrets. There the builder posts a design note on the issue before writing source (15 lines at most: the states, every way out of each one, including suspend, resume, replay, kill, a second `serve` and stopping, and what the client is told), and the architect answers it before the build. Elsewhere (bench, conformance, CLI text, docs, CI, packaging) one read for wrong results and broken rules is enough.
- **Lanes.** Each builder owns areas of the tree, listed on the phase's tracking issue, so two builders do not change the same files in the same week.
- **Size.** A pull request changes about 400 lines of source at most (tests and docs do not count). A larger change is split along its steps.
- **Ready for batch.** The author says it when the branch is merged with `main`, built and tested, and the pull request lists each way out with its test and at least two mutants a criterion, and when it has the tester's read, the reviewer's second read and the architect's yes. A head that differs from the commit that was read only by a merge of `main` with no hand-resolved hunk keeps its reads; the architect checks the merge. Any other new commit is read again, the new commits only.
- **What a finding may hold.** A finding holds a pull request only when it is about that pull request's own issue. A defect found outside it becomes an issue of its own only if it is a crash, a security hole, a wrong result or a flaky gate test; anything else is one line under "notes, no change asked".
- **What holds a release.** v0.1 is held only by a crash, a security hole, a wrong result or record, a way round the gate, or something the launch needs in order to exist: packages, licenses, docs that are true, CI (roadmap D10). Everything else goes to the "After v0.1" milestone and ships as a known issue, listed in the release notes.

## Definition of done

A pull request is done when:

- Every acceptance criterion of its requirement IDs is covered by a test that failed before the change and passes after it.
- CI is green: format, lint with warnings as errors, all test layers, dependency checks, performance budgets. While GitHub Actions cannot run (see [testing.md](testing.md#ci-pipelines)), the evidence is a passing `cargo xtask ci` report for the pull request's head commit, posted on the pull request.
- Snapshot changes are intentional and explained in the description.
- User-facing behaviour is documented; architecture docs updated if the design changed.
- Security-relevant changes cite the threat they address or update [threat-model.md](../security/threat-model.md).
- A change to `crates/`, other than one confined to a crate's `tests/`, adds a changelog fragment, `changelog.d/<issue>-<slug>.md`, in the format [changelog.d/README.md](../../changelog.d/README.md) describes; CI checks it. Pull requests do not edit `CHANGELOG.md` itself.

## Rules for agents on the box

- Never push to `main` and never merge (the architect merges). Never publish to a package registry, create releases, change repository settings or delete a repository (an advisory's temporary private fork included): those are owner actions.
- No light work: implement features end to end, with no stubs or placeholder behaviour. A phase is done only when its end-to-end test passes.
- Never print, copy or commit secrets. A benchmark round's keys are read by the harness from the environment or its own key file ([bench/README.md](../../bench/README.md)), and are on the box only for a round the owner has confirmed.
- Run untrusted code (sandbox-escape tests, benchmark scripts written by models) only through callgate's sandbox or inside a container, never directly on the box.
- Do not touch other repositories or other sessions on the box.
- Keep the disk healthy: follow the build hygiene rules in [testing.md](testing.md#build-hygiene-on-the-box).
- A new advisory or yanked crate is no pull request's fault: it fails only a pull request that changes dependencies, and a push to `main`, and the fix is a lock-only pull request of its own ([testing.md](testing.md#ci-pipelines), "Advisories"). Do not fold a lock fix into an unrelated pull request.
- When blocked on a decision, write it on the issue and stop; do not pick a product direction alone.

## Communication

- The architect hands work to the sessions by pointing them at an issue: "Pick up #12 (GAT-004). You are the tester." Each session reads `CLAUDE.md`, the issue, and the linked spec.
- Status lives on the issue and pull request, not in chat, so any session (or the owner) can pick up where another left off.
- The sessions post through one GitHub login, so every comment of theirs starts with the role: `[builder]`, `[tester]`, `[reviewer]`, `[architect]`. Comments and commits never name hosts, accounts, addresses or anything else about the private setup.
