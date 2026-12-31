# Security response: from a report to a published advisory

Status: draft v0.1 · 2026-12-31 · requirement TRU-006

This page says what we do with a report of a vulnerability in callgate, step by step, until its advisory is public. [SECURITY.md](../../SECURITY.md) is what we promise a reporter; this page is how we keep it. What GitHub does at each step is from its documentation, read on 2026-12-28 and 2026-12-31 ([References](#references)), or, where the page says so, observed.

The rule behind every step: **nobody learns of a hole from us before there is a release that closes it**, unless waiting [no longer protects anyone](#time-limits), or the hole is a critical one in a [0.0.x package](#before-a-release-has-it), whose fix is on `main` first. The repository is public, so every branch, pull request, commit, issue and CI log is too.

## Who does what

| Role ([workflow.md](../engineering/workflow.md#people-and-agents)) | In a response |
|---|---|
| **Owner** | Reads both channels. Approves the release and the publication of the advisory. Merges a fix from the advisory's page, or names a person with the admin role who does ([6.1](#6-release)). Chooses, for each fix that no release has, how it lands ([Before a release has it](#before-a-release-has-it)). Deletes an advisory's temporary private fork |
| **Architect** | Handles the report: acknowledges, triages, gives out the work, reads the fix, checks that it is ready to land and has it landed, writes the advisory, keeps the dates |
| **Builder, tester, reviewer** | The test, the fix and the reads, as for any change, but only on the advisory and its private fork |

Everything about a report is kept on its advisory: the triage, each date, each decision, the test output. A comment there is visible to the reporter unless it is marked **Confidential**, which only people with write access can read.

## 1. Intake

There are two channels, and the owner reads both. The owner hands an emailed report to the architect the day it arrives, since the 3 days run from its arrival:

- **GitHub private vulnerability reporting.** The report is an advisory in state `Triage` from the start.
- **Email** to the address in SECURITY.md. The architect opens a draft advisory with the report's content that same day. If the reporter has a GitHub account and agrees, they are added to it as a collaborator; otherwise they are answered by email, and what is agreed is copied to the advisory.

What we find ourselves, and what a fuzz target finds, enters here too, as a draft advisory ([Crashes of parsers](#crashes-of-parsers)).

**A report made in public by mistake** (an issue, a pull request, a comment):

1. Open a draft advisory with its content, and ask the reporter to go on there.
2. Remove the public text. Editing is not enough, since GitHub keeps the earlier text in the edit history: delete the issue or the comment. A pull request cannot be deleted from its page, and its commits stay readable: close it, delete the revisions of its text and its workflow runs, and ask GitHub Support to remove it.
3. Leave nothing in its place that says why it went.
4. Treat the hole as known. Notification emails with the text have gone out, and copies may exist. Triage starts at once, and the fix does not wait for a planned date.

## 2. Acknowledgement, within 3 days

Within 3 days of the report's arrival the reporter gets an answer from a person. It says:

- that we have the report, and the advisory it is tracked on;
- what happens next, and that they will hear the result of triage;
- that a critical issue is fixed within 14 days, counted from this answer;
- that we ask them not to make it public before the release that fixes it, and will tell them that date;
- whether they want to be credited, and under what name.

It does not say yet whether we agree, unless we already know.

## 3. Triage

The architect answers five questions on the advisory, in this order, and then writes to the reporter.

**1. Does it happen?** Someone other than the reporter makes it happen, on the version reported and on `main`, on a private machine and with no real credential or data. If we cannot, we ask the reporter for what is missing. A report is not closed because one attempt failed.

**2. Is it in scope?** The list is in [SECURITY.md](../../SECURITY.md#scope), and the threat model says [what callgate does not protect against](threat-model.md#what-callgate-does-not-protect-against). For a report that is out of scope, the reporter is told which line of either it falls under, and the advisory is closed. A hole in a downstream server or a dependency goes to that project, privately. If callgate should still have stopped it, it is in scope. A report that is a bug but not a vulnerability becomes an ordinary issue, once the reporter has been told.

**3. How severe is it?** Two things are written down:

- **What it breaks:** the [security invariant](threat-model.md#security-invariants) (I1 to I8), or, when none is broken, the asset and the threat it touches, and which attacker (A1 to A6) can do it.
- **The CVSS vector**, version 4.0 or 3.1, filled in on the advisory. GitHub works out the score and the level from it.

An issue is **critical** when either says so:

- CVSS gives 9.0 or more; or
- one of the invariants I1 to I5, I7 or I8 is broken, by an attacker the threat model names, in a configuration the docs describe. (I6 is a rule about our tests. A parser that crashes is rated by CVSS.)

When the two disagree, the higher one counts, and the advisory says why its CVSS level is lower.

**4. Which versions?** The first version that has it and the last, by running the reproduction on releases, not by reading the history alone. The advisory lists every affected version, supported or not. A 0.0.x package is listed too, but is not a release in what follows. When no release is affected, see [Before a release has it](#before-a-release-has-it).

**5. When will it be fixed?** The date from [Time limits](#time-limits), or one we set. The date leaves room for [the full pass](#how-it-is-tested) and for one repeat of it.

The reporter then hears the result: whether we agree, the severity and why, the affected versions, and the date.

## 4. The fix, in private

The fix is made on the advisory's **temporary private fork** (**Start a temporary private fork** on the advisory's page). It is not pushed to a branch of the public repository, not even under a neutral name. The one exception is a fix that no release has, when the owner chooses to land it as an ordinary pull request ([Before a release has it](#before-a-release-has-it)).

1. **The regression test comes first**, as for any defect: its own commit, seen to fail for the right reason. It is in the same pull request as the fix, on the private fork.
2. **The fix** is the smallest change that closes the hole. A wider clean-up is an ordinary pull request, after publication.
3. **One pull request for each branch it lands on:** one for `main`, and one for the release branch of each supported version that `main` no longer is. GitHub merges all of a fork's open pull requests together, and only one of them may target `main`.
4. **The reads** are the ones every change has: the tester's, the reviewer's second read, the architect's. They are posted as reviews of the fork's pull request: GitHub's API refuses an ordinary comment there and accepts a review.

### How it is tested

GitHub runs no workflow and no status check on a private fork, so nothing is green there by itself. Before the fix lands, the full pass is run by hand on a clean checkout of the fork's pull request, with the public `main` of that day merged into it.

**What the machine needs first.** The tools that the jobs of [`ci.yml`](../../.github/workflows/ci.yml) install, at the versions it pins: the toolchain of `rust-toolchain.toml`, the pinned nightly toolchain with cargo-fuzz, cargo-nextest, cargo-insta, cargo-deny, cargo-about, uv and mdBook 0.5.4. It also needs shellcheck and python3, which a hosted runner has and another machine may not.

**What the pass costs,** as measured once, in a drill of this page, on an 8-core machine that was busy with other work:

- **Time:** 2.5 hours.
- **Disk:** about 9 GB of build output, the fuzz build's own not counted.
- **Memory:** the fuzz build ran out of it under a limit of 12 GB. Under one of 20 GB it did not, but its time limit of 40 minutes stopped it before it was done.

The release-depth run needs more disk on top, and was not measured.

**The checkout:**

```sh
git clone <the fork's URL> fix && cd fix
git fetch origin pull/<number>/head && git checkout --detach FETCH_HEAD
git remote add public https://github.com/shihabshahrier/callgate.git
git fetch public main
git rev-parse public/main     # the full commit: --base takes it, and the output names it
git merge public/main
git push origin HEAD:<the pull request's branch>
git rev-parse HEAD            # the pull request's head: what the pass runs on
```

The tree that lands must be the tree that was tested:

- The merge of the public `main` is pushed to the fork's pull request before the pass. So the pass runs on the pull request's head, and the output names that head.
- From the start of the pass until the fix lands, the architect merges nothing else into the public `main`.
- If the public `main` did move, the merge and the pass are done again.

For a release branch, the same holds with that branch in place of `main`.

**What is run:**

- the pass: `cargo xtask ci --base <the full commit of the public main>`;
- the jobs that a push to `main` runs after the pass, with the commands of `ci.yml`. On Linux: `cargo nextest run --release --locked --profile release-depth`. On macOS arm64 ([below](#macos)): `NEXTEST_PROFILE=ci cargo insta test --workspace --test-runner nextest --check --unreferenced=reject`, then `cargo nextest run -p callgate-secrets --run-ignored only -E 'test(real_keychain)'`;
- the same, for each release branch the fix lands on.

The output is attached to the advisory, with the full commit it ran on, the full commit of the public branch merged into it, and without the machine's name, account or paths. A fix that changes after its run is run again.

**A check that failed.** Its log is read first. It may be run again alone only when the log shows a cause outside the change:

- it was stopped by its time limit, with no error printed; or
- the test has an open public issue that says it fails now and then; or
- it fails the same way on the public `main` that was merged in, on the same machine.

Both outputs are kept, the failed one and the repeat. Any other failure means that the fix is not ready: it is changed, and the whole pass is run again. A fix does not land while a check is red.

**A check that was not run has not passed.** The output names it as not run, with the reason. The fix lands without it only when the architect writes on the advisory why that check cannot bear on the change. Step 2 of [section 6](#6-release) is then its first run.

#### macOS

Hosted runners are the only macOS this project runs, and a private fork gets none. So:

- **A fix that changes nothing built only for macOS:** the two macOS commands are checks that were not run, as above, and the macOS job of step 2 of section 6 is their first run.
- **A fix that changes code built only for macOS, the keychain store or a snapshot** needs a macOS run before it lands. No machine is set up for that, so the owner decides at that time which one it is.

## 5. Words in public, before publication

Until the advisory is published, no issue, pull request, branch name, commit message, test name, changelog line, release note or CI log says that there is a hole, or names it. This includes the private fork's commits and pull request title, since they become public when the fix lands, or at the push, when it lands as an ordinary pull request.

A **commit message may say** what the code does after the change, in the words of an ordinary change, with the requirement it belongs to: `EXE-001: a frame's length is checked against the bytes left`. It is true and complete about the behaviour.

**It may not hold:**

- the words "security", "vulnerability", "exploit", "attack" or "bypass", or a `GHSA-` or `CVE-` number;
- what could be done before the change, by whom, or with what input;
- the reporter's name, or a link to the advisory;
- a reason that is false. When a reader asks about the change, the answer is "details follow with the release", never an invented one.

The same holds for:

- **the regression test**, which is public from the moment the fix lands. Its name and comments say what must hold, not what went wrong. A complete exploit is not committed: the test holds the smallest input that fails;
- **the changelog fragment** that a change to `crates/` needs. It goes under `### Fixed`, in the same neutral words, with the number of the public issue of the requirement it belongs to;
- **a dependency's hole that is already public** is the exception. Its RUSTSEC or CVE number may be named, since our silence would hide nothing. How it reaches callgate, if that is not public, may not.

The diff itself is public once it lands, and people read diffs. The words only avoid pointing at it. What protects users is a short time between landing and release, so steps 6 and 7 are done in one go, on one day.

## 6. Release

**Before the fix lands**, everything after it is ready: the reads, the test output, the advisory's text, the release pull request's content, and the CVE number.

- **The CVE** is requested through the advisory (**Request CVE**) as soon as the severity and the versions are filled in. The request does not make the advisory public. GitHub usually answers within 72 hours, so it is asked for early.
- **The advisory's text** has: what an attacker can do and what they need for it, the affected versions, the patched versions, the CVSS vector, the CWE, a workaround if there is one, how to see in the journal whether it was used if that can be seen, and the reporter's credit, unless they declined.

Then, in this order:

1. **The fix lands**, from the advisory's page: **Merge pull request(s)** merges all the fork's open pull requests at once. GitHub gives this merge to anyone with admin permissions on the advisory, and its API has no call for it, so a person does it on the page: the owner, or a person with the admin role whom the owner names. GitHub does not enforce the branch's rules on this merge, neither the required checks nor the reviews. So the architect first checks that the test output on the advisory is of the pull request's head, that the public branch is still the commit that head merged in, that no check is red and each one not run has its written reason, that all three reads are there, and that the commits are signed off. Then the architect asks for the merge, on the advisory.
2. **CI on `main` is green** for that commit, the macOS job included. If it is not, the repair is an ordinary pull request in neutral words, at once.
3. **A patch release is cut** for each supported version (SECURITY.md, "Supported versions"), by the [release process](../engineering/release.md#release-process). An affected version that is no longer supported gets none; the advisory names the supported version to move to.
4. **The release is checked where users get it:** the new version installs from each registry, and the reproduction no longer works on it.
5. **Only then is the advisory published**, with the patched versions filled in, and the owner's approval. GitHub then publishes the CVE, and Dependabot alerts the projects that depend on callgate. Publishing deletes the private fork, so what must be kept from it is on the advisory before.
6. **The reporter is told**, with the links to the release and the advisory. They may publish their own account from then on.

If one supported version's release fails, the advisory waits for it. If it cannot be repaired that day, the advisory is published with the versions that are patched and a workaround for the other, because the diff is already public.

### Before a release has it

Releases start at v0.1. A **0.0.x package** on a registry is a pre-alpha snapshot, not a supported release: a hole in one is fixed on `main`, and no patch release of 0.0.x is promised.

A hole that no release has goes through steps 1 to 5 in the same way, but for what the second way below says of the pass by hand, and there is no patch release. Its fix lands in one of two ways, and the owner chooses which, for each fix:

- **From the advisory's page**, as in step 6 (6.1).
- **As an ordinary pull request.** The fork's commits are pushed unchanged to a branch of the public repository, and land as an ordinary pull request that the architect merges. What this gives: hosted CI runs on it before the merge, and the branch's rules apply, which the merge from the advisory's page does not give. A pull request's run has no macOS job; a dispatch of [`ci.yml`](../../.github/workflows/ci.yml) on its branch adds it. Hosted CI is then the whole-workspace pass, so the pass by hand of [section 4](#how-it-is-tested) is not run. Before the push, the fix's own rows and its crate's rows are run on the fork's head, so that what becomes public is not red on its own rows. The price: the diff is public for the length of a CI run before it lands. This way may be chosen only while no release and no published package has the hole.

Either way, nothing else changes: the three reads are on the fork's pull request, the words are those of [section 5](#5-words-in-public-before-publication), and the advisory is closed or published only once CI on `main` is green for the fix (6.2). What follows depends on where the hole is:

- **Only on `main`, or in a 0.0.x package and not critical:** no CVE is requested, and the advisory is closed without being published, once 6.2 is done. The reporter is told, and credited in the changelog entry if they wish.
- **Critical, and in a published 0.0.x package:** people may have that package installed, so the advisory is published, with a CVE and the owner's approval, once 6.2 is done. It names the affected 0.0.x versions, and says that the fix is on `main` and in which release it will first be. That release is added as the patched version when it is out.

**Closing an advisory leaves its temporary private fork.** Publishing deletes the fork (6.5); closing does not, and the fork stays until it is deleted by hand. GitHub's documentation says nothing of this; it is observed. Deleting a repository is the owner's. What must be kept from the fork, the reviews of its pull request, is saved on the advisory, or where the project keeps its private records, before it is deleted.

## Time limits

| What | Limit |
|---|---|
| Acknowledgement | 3 days from the report's arrival |
| A critical issue | fixed within 14 days of the acknowledgement: the patch release is out, or, when no release is affected, the fix is on `main` |
| Any other issue | no limit is promised. It gets a date at triage, and the reporter is told it |
| The advisory | the day of the release; for a critical hole in a 0.0.x package, the day CI on `main` is green for the fix |

**When a limit cannot be met**, the reporter is told before it passes, not after: that it will be missed, why, and the new date. The same is written on the advisory. If a workaround exists they get it then. A second new date needs the owner's agreement, and we then ask whether users should be warned before there is a fix.

**When waiting no longer protects anyone** (the hole is described in public, is being used, or the reporter's own deadline comes first), we do not wait for the planned date. The advisory is published with what users can do now, a setting to change or a version to go back to, and the fix follows as fast as it can be tested. The owner decides this.

## Afterwards

Within a week of publication, in an ordinary pull request that may now name everything:

- **The changelog:** a fragment under `### Security` that says what was fixed, in which version, with the `GHSA-` and `CVE-` numbers and the credit.
- **The regression row names the advisory:** a comment on the test with its `GHSA-` number. If the hole crossed one of the red-team suite's lines, a row in [redteam.md](redteam.md) too.
- **The threat model**, if an assumption in it was wrong or a mitigation did not hold: the row is corrected, or a residual risk is added.
- **The cause:** whether the same mistake is elsewhere. If it is, that is a new draft advisory, not an issue.
- **This page**, if a step of it was wrong or missing.

## Crashes of parsers

A parser of untrusted input that crashes, hangs or takes unbounded memory under fuzzing (TRU-003, [testing.md](../engineering/testing.md#fuzzing)) is a possible vulnerability with a reproducer attached. It follows this same path, from a draft advisory on, whoever finds it:

- The input, its reduced forms, the stack and the log stay on the advisory and on the private machine that made them. They go in no issue, artifact or CI log.
- The crashing input is added to `fuzz/seeds/` or to a test with the fix, not before it.
- Several crashes with one cause are one advisory.
- In what we write in public (a gate's report, a status, a release note), only their **count** appears: how many were found, how many are open. The hosted fuzz job's own result line, which testing.md limits to the target, the result, the number of runs and the seed, is the one other thing that is public.

## References

GitHub's documentation, read on 2026-12-28, and on 2026-12-31 for the merge and the REST API:

- [Managing privately reported security vulnerabilities](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/fix-reported-vulnerabilities/manage-vulnerability-reports)
- [Collaborating in a temporary private fork](https://docs.github.com/en/code-security/tutorials/fix-reported-vulnerabilities/collaborate-in-a-fork): no CI and no status checks there, all pull requests merged together, no branch protection on that merge, and the merge given to anyone with admin permissions on the advisory, from its page (**Merge pull request(s)**)
- [REST API endpoints for repository security advisories](https://docs.github.com/en/rest/security-advisories/repository-advisories): no endpoint merges a temporary private fork or its pull requests
- [Publishing a repository security advisory](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/fix-reported-vulnerabilities/publish-repository-advisory): the CVE request, and the fork's deletion at publication
