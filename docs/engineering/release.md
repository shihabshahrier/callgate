# Releases, supply chain and repository hardening

Status: draft v0.1 · 2026-11-01 · requirements TRU-004, TRU-006, OPS-004

callgate holds credentials for every connected service, so a compromised release is the worst thing that can happen to its users. LiteLLM's PyPI package was compromised twice in 2026 (March: a CI token stolen through a compromised Trivy action; October: stolen GitHub CLI tokens, branch protection overridden, a release built from a lookalike repository). Every rule below exists because of an incident like these.

## Artifacts

| Artifact | Targets | Built with | Published to |
|---|---|---|---|
| `callgate` binary | macOS arm64, macOS x86_64, Linux x86_64 and arm64 (static, so they run on glibc and musl systems alike); Windows x86_64 after v0.1 (#617). Each is an archive, `callgate-<version>-<target>.tar.gz`, with the four binaries and the license files | cargo, `cargo xtask package archive` | GitHub Release (immutable) |
| Installer | `callgate-installer.sh`, for macOS and Linux; PowerShell with Windows; a Homebrew formula in its own repository | our own script, `packaging/install.sh`, with the version and the checksums written in by `cargo xtask release installer` | GitHub Release |
| Python package | abi3 wheels (CPython 3.10+) for the same targets | maturin 1.16, PyO3 0.30 | PyPI (`callgate-mcp`; the command is `callgate`) |
| npm package | `callgate` (root, with a `bin` shim) and one package per platform under `@shahriar-labs/` | napi-rs 3.16, @napi-rs/cli 3.10 | npm |
| Rust crates | `callgate-cli` and `callgate-schema` (the binaries, installed together at the same version with `cargo install callgate-cli callgate-schema`), `callgate` (library facade) and the crates they depend on | cargo | crates.io |
| Container image ([docker.md](../reference/docker.md)) | linux/amd64, linux/arm64 | `scripts/image-build.sh`: `docker build` on `scratch`, from the static musl binaries of the npm platform packages (#692); `cargo xtask release image` makes one index of the two | GitHub's container registry |

### License files: what ships where (#451, ADR-020)

| Artifact | `LICENSE`, `NOTICE`, `licenses/` | `THIRD-PARTY-NOTICES` |
|---|---|---|
| Rust crates (`.crate`) | yes | no: a crate ships no compiled dependency |
| Root npm package | yes | no, for the same reason |
| Wheels, npm platform packages | yes | yes, a byte-equal copy of the root's |
| Release archives, container image (#538) | yes | yes, a byte-equal copy of the root's |
| A bare binary | never published: it travels in one of the archives above | |

- **`THIRD-PARTY-NOTICES`**, at the repository root, is the one file for everything we ship. It covers the third-party crates of `callgate`, `callgate-worker`, `callgate-schema-worker` and `callgate-typecheck` on every target of the table above, without build and dev dependencies. It also lists `webpki-root-certs`, whose certificates are the container image's CA roots (`cargo xtask package roots`, #692) and which no binary links. For each crate it gives the license the crate is taken under and that license's text. Where a crate offers a choice, `about.toml`'s `accepted` order decides.
- **How it is made.** `cargo xtask package notices` generates it, with cargo-about 0.9.3 (`cargo install --locked cargo-about --version 0.9.3 --features cli`), offline, from `Cargo.lock`, `about.toml` and the downloaded crate sources. Never edit it by hand. A dependency change shows its licenses in the same pull request's diff, and CI's cargo-deny job runs `cargo xtask package notices --check`, which fails on any difference and names the crates that differ.
- **Every text is the crate's own.** It comes from a license file of the crate's package. If cargo-about does not match that file, a clarification in `about.toml` names it and its sha256. A clarification that changes the license a crate is taken under (`unicode_names2`, `ruff_unicode_names2`) is in `deny.toml` too, pinned by cargo-deny's own hash (xxHash32 of the file with LF line ends and a final newline). When the file changes, the generation fails, and cargo-deny ignores its clarification without a word and checks the crate's own `license` again.
- **A file with no text is none.** A license file whose whole content is a relative path (a link written out as text), or that is shorter than 256 bytes, never counts as a text. When that leaves a license the crate is taken under with no text, the generation fails, naming the crate, the license and the file. A statement beside a whole text (a short `COPYING` next to the license file) passes. A clarification may not name such a file.
- **One crate has no text of its own.** `dunce` offers `CC0-1.0 OR MIT-0 OR Apache-2.0` and packages only the CC0-1.0 text, a license we do not take. It is taken under Apache-2.0: that text is the same file for every project and has no copyright line, and dunce packages no `NOTICE`. Its line in `THIRD-PARTY-NOTICES` says what it offers and points to the Apache-2.0 text the other crates ship; nothing is fetched for it. `about.toml` names it, at its version, in an `[[apache-without-text]]` entry, which xtask reads and cargo-about is not given. The generator allows that only for a crate so named and only when its package holds no `NOTICE` and no `COPYRIGHT` file. Any other crate with no text fails by name.
- **A crate whose package holds no license text.** An `[[upstream]]` entry in `about.toml` gives the file of its repository at the commit the crate was published from (its `.cargo_vcs_info.json`, else the version's tag), with the file's sha256. The file is kept under `packaging/notices/upstream/<owner>/<name>/<commit>/`. The entry is for one crate at one version, so a version bump fails the generation until it is renewed. The generator still reads what the package holds: each license file with a text is listed beside the upstream text, under every license it holds (`ty_vendored`'s vendored typeshed `LICENSE`), and the notices say "its package holds no license file" only when that is so, and "no license text" when it holds only files with none (`sqlx-core`, `sqlx-sqlite`). Whoever reads such a pull request for the tester fetches each new upstream file at its commit and compares the hash; that is the only step that uses the network. A license text that the generator finds in none of these places fails the generation, naming the crate. The generator never fills in a text.
- **What a wheel holds.** The four binaries in `<name>-<version>.data/scripts/`; `METADATA`, `WHEEL` and `RECORD`; and `LICENSE`, `NOTICE`, the texts `NOTICE` names and `THIRD-PARTY-NOTICES`. `package verify` refuses a wheel with any other file, or with a symbolic link under any name, and names it. It holds no SBOM: maturin's own (`[tool.maturin.sbom]`, turned off) lists the crates of three of the four binaries. The GitHub release has a true one for each binary (below).
- **Verified on what is uploaded.** Every job of `prerelease-build` runs `cargo xtask package verify` on each archive before it uploads it. The verifier uses the same predicate as `package --check`. An archive holds a binary when it is a wheel, an npm package that names an `os` or a `cpu`, or any archive with a member whose first bytes are an executable's, whatever its name says; such an archive needs `THIRD-PARTY-NOTICES`. A license file counts only as a regular file, not a link, a hard link or a directory of its name. A missing or empty license file, or a copy of `THIRD-PARTY-NOTICES` anywhere in an archive that differs from the root's, fails the job and names the archive and the file. The container image is read from its saved archive (`.oci.tar`, an OCI layout), as its layers leave it: whiteouts and links count, each blob is checked against its digest, each layer must be whole, the image must be for the architecture the archive's name ends with, and its license files are in `/usr/share/doc/callgate/`. An archive in a form the verifier does not know fails; it never passes one it did not read (#692). Given a bare executable, the verifier refuses it as not a publishable artifact. The workflow's `check` job runs `cargo xtask package notices --check` before anything is built, so the root file the copies are compared with is itself what `Cargo.lock` makes.

## Release process

1. Run `cargo xtask release prepare <version>`. It writes the version wherever the tree holds the workspace's (both lock files and the packages' READMEs too), and moves the `changelog.d/` fragments into `CHANGELOG.md` under it. One version serves every artifact.
2. Open a release pull request with that; CI must be green on all platforms. It also removes the README quickstart's "Not released yet" line, and with it the words of step 1 that say the other channels are not published yet ("Once published", "none of them is published yet"), and `prerelease-build` runs on its head: its `quickstart` job runs the README's quickstart from the site's page on Linux and macOS, installing the wheel it built, and fails past 60 seconds (DX-003, #693).
3. The owner merges it. The merge starts the [`release`](../../.github/workflows/release.yml) workflow: its first job sees that the version rose and that no release has it. Every other push to `main` ends there. The workflow is dispatched by hand, on `main` and with the version, only for a dry run (the default) or to finish a release that stopped.
4. The workflow builds every artifact with `prerelease-build`'s own jobs. A job of its own makes the SBOMs, since the tool that writes them is other people's code and never runs beside the release's files. Each job records the digest of the files it uploads, and a file is published only with that digest. The `files` job takes them all but the container images by those digests, writes the installer, and compares every file with its digest again before it writes `SHA256SUMS`. The installer then runs on Linux and macOS. The `image-index` job takes the two container images by their digests and makes one index of them, for both platforms, whose digest is known before any job has a token. It compresses the layers and keeps each image's config as it is, so the image that was tested is the one that is published. There is no release yet. Meanwhile it waits for the `ci` run of that commit's push to `main`, all of it: one that failed, was cancelled, has a job that was skipped, or has not passed in 130 minutes stops the release. From the merge until that run has passed, nothing else is merged into `main` and no run of that commit is cancelled.
5. Publishing jobs run in a `release` GitHub environment that requires the owner's approval, with "prevent self-review" on; each of the five jobs asks for it in its turn. They publish through trusted publishing: first crates.io, then PyPI, then npm (the platform packages, then `callgate`), then the container image, then the GitHub release. A failure stops those after it, and the run's summary says what is published and what is not.
6. The image's job pushes the index under the version's tag with the runner's own `skopeo` (the log names its version), which gets the job's token through a file and never as an argument. It reads the index and both images back, compares their digests with the recorded ones, and signs the index's digest. `latest` moves last: only when anyone can read the image without a token, never to a pre-release, and never back to a lower version. A tag that holds another image stops the release.
7. The last job makes a **draft** release, attaches every file, and publishes it once GitHub shows each one with our digest. The tag `v<version>` comes with it, is protected by a tag ruleset, and the release is immutable from then on. Its notes name the container image by its digest.

The Homebrew tap is another repository, so no job here writes to it.

**A pre-release** (`0.2.0-rc.1`) goes the same way and is never what a plain install takes: crates.io and PyPI (as `0.2.0rc1`) give it only to who asks for it, npm has it under the tag `next` and not `latest`, the container image has only its version's tag, and GitHub marks it as a pre-release.

**When a release stops.** "Re-run failed jobs" on the same run finishes it: the files are the same, what a registry holds already is skipped, and nothing is overwritten. An upload to the draft that broke off is taken out of the draft and made again. When the reason was the commit's `ci` run (the next push to `main` cancels one that is still going), re-run that first. A new dispatch builds everything again, and a new build of a binary is not promised to be the same bytes. So a dispatch finishes only a release that stopped before anything was published; after that it stops at the first file a registry holds with other bytes. A release that cannot be finished is followed by one with the next version.

## Provenance and signing

- GitHub artifact attestations (`actions/attest`) for every file of the release: each crate, wheel, npm tarball, archive and SBOM, and the installer. Users verify with `gh attestation verify <file> --repo shihabshahrier/callgate`. `SHA256SUMS`, in the release, has the digest of each.
- The installer downloads over HTTPS only. It checks the archive against the checksum written into it before it unpacks anything, and takes only the files it expects. It replaces the four binaries together, or puts back what was there. It asks for no other rights, and changes no shell profile.
- PyPI attestations (PEP 740) are added automatically by `pypa/gh-action-pypi-publish`; npm provenance is automatic with trusted publishing.
- The container image has an attestation of the same kind, for the digest of its index. `actions/attest` makes it and stores it beside the image in the registry (`push-to-registry`). Users verify with `gh attestation verify oci://<image>@<digest> --repo shihabshahrier/callgate`; the release's notes have the image and its digest.
- SBOMs in CycloneDX format, one for each binary and target, attached to each release (`cargo xtask release sboms`). `cargo-cyclonedx` 0.5.10 writes them from the whole workspace's features, which names crates that a binary does not hold, so each is cut to what `cargo tree` resolves for the release's build. A binary's file lists the crates of its package: `callgate`, `callgate-worker` and `callgate-typecheck` share one. They do not list the Rust standard library or musl (#575). They describe the binaries of the release archives, which are the npm platform packages' and the image's too. A wheel's binaries are built by another job, for glibc on Linux and with `callgate-schema` on its own; each crate in one of them is in the SBOM of the same binary for that system and architecture.
- The binaries are not built with `cargo-auditable`, so `cargo audit bin` finds no list of crates in them. That comes after v0.1 (#763).
- Immutable releases enabled on the repository.

## Trusted publishing

No long-lived registry tokens anywhere.

| Registry | Status (2026-11-01) | Setup |
|---|---|---|
| crates.io | GitHub trusted publishing available; a crate's first publish needs a token | First publish with a one-day, crate-scoped token; then configure trusted publishing for `shihabshahrier/callgate`, workflow `release.yml`, environment `release`; turn on "trusted publishing only" |
| PyPI | A "pending publisher" can create the project (it does not reserve the name) | Configure the pending publisher for the project `callgate-mcp`, with the same repository, workflow and environment |
| npm | Trusted publishing needs the package to exist first; each napi platform package needs its own configuration; new configurations default to staged publishing with 2FA approval | First publish with an interactive `npm login` session; then trusted publishing on every package. In each of the five configurations the owner allows `npm publish`: the default allows only a staged publish, which waits for a person. Then "require 2FA and disallow tokens" |

The container registry is GitHub's own: the job's token pushes to it, with `packages: write` for that job only.

Trusted publishing is bound to the exact repository, workflow file and environment, so a lookalike repository cannot publish. It is not bound to a branch: see the `release` environment under [Repository hardening](#repository-hardening).

### The first release

GitHub's documentation does not agree with itself on whether a new container package starts public, so the workflow takes it as private. If it is, the image's job stops after the push and the signature, with "the image cannot be read without a token". The owner then opens the package's settings, makes it public under "Change visibility" (which cannot be undone), and presses "Re-run failed jobs": the image is there already, `latest` moves, and the GitHub release follows.

## Reserving the names (Phase 0)

All three registries remove packages that exist only to hold a name. We reserve legitimately with a small but real 0.0.1:

- A `callgate` binary that prints its version and validates a `callgate.toml` against the draft schema (`callgate check <file>`).
- README marked pre-alpha, repository link, Apache-2.0 license.
- The repository stays visibly active.
- We do not reserve `callgate-*` variants in bulk.

Registry accounts needed before this step: crates.io (GitHub login, verified email), PyPI (account with 2FA), npm (account with 2FA, and the `@shahriar-labs` organization).

### Building and publishing 0.0.1 (owner)

What ships:

| Registry | Packages |
|---|---|
| crates.io | 14 crates: `callgate` (the library), `callgate-cli` (the binaries `callgate`, `callgate-worker` and `callgate-typecheck`) and `callgate-schema` (the binary `callgate-schema-worker`, #347), with the workspace crates they depend on: today `callgate-proto`, `callgate-confine`, `callgate-policy`, `callgate-gate`, `callgate-journal`, `callgate-catalog`, `callgate-exec`, `callgate-mcp`, `callgate-secrets`, `callgate-worker` and `callgate-typecheck` (decisions.md: each release publishes the dependency closure). A crates.io install takes two crates, `cargo install callgate-cli callgate-schema`, at the same version: `callgate-cli` must not link `jsonschema` (`cargo xtask schema-deps`, ADR-019), so the schema worker cannot be its binary, and `serve` refuses a schema worker of another version. Each npm platform package and each wheel carries **the four binaries** side by side: `callgate`, `callgate-worker`, `callgate-schema-worker` and `callgate-typecheck` (decision on #112). The others have `publish = false` until the facade depends on them. `cargo xtask package --check` packages exactly this set (`PUBLISHED_CRATES` in `xtask/src/package.rs`). |
| PyPI | `callgate-mcp` (`[project].name` in `crates/callgate-cli/pyproject.toml`): maturin `bin` wheels for four targets (Linux and macOS, each on x86_64 and arm64), each with the four binaries (crates.io row). No sdist: one built from a maturin `bin` package cannot build `callgate-schema-worker`, another crate's binary (ADR-019), so other Linux and macOS platforms install with `cargo install callgate-cli callgate-schema`, at the same version (#602). PyPI compares names with their separators removed, so it refuses `callgate` beside the existing `call-gate`. The command the wheel installs is still `callgate` (`uvx --from callgate-mcp callgate`). |
| npm | `callgate`, a launcher in `packaging/npm/callgate`, plus one `@shahriar-labs/callgate-<platform>` package per target with the four binaries (crates.io row) in its `bin/`. The targets are `linux-x64`, `linux-arm64` (static musl), `darwin-arm64` and `darwin-x64`: 5 packages in all. Windows comes right after v0.1 (#617), so there is no `win32-x64` package yet. |

Steps:

1. Locally, run `cargo xtask package notices --check` and `cargo xtask package --check`. The first compares `THIRD-PARTY-NOTICES` with what `Cargo.lock` and `about.toml` make. The second validates versions, READMEs, `cargo package`, the wheel build (the wheel must hold the four binaries of the table above; `callgate-schema-worker` is built first and staged in `crates/callgate-cli/wheel-data/scripts/`, which maturin's `data` directory installs beside the others, as `.github/scripts/stage-schema-worker.sh` does on the release runners), and `npm pack --dry-run`. Every crate package, the wheel and each npm package must hold `LICENSE`, `NOTICE` and each license text `NOTICE` names under `licenses/` (ADR-020): each published crate and `packaging/npm/callgate/` keep copies of them, which `check` holds equal to the root's (refresh them with a copy when `LICENSE`, `NOTICE` or a text changes), and `cargo xtask npm-platform` copies them into a platform package. `cargo xtask install-check` installs `callgate-cli` and `callgate-schema` into a temporary root, checks the four binaries (`xtask/src/package.rs`'s `BINARIES`), and runs `execute_code` from it. It warns if the `LICENSE` file is missing; the repository has it since 2026-12-26 (O1).
2. Dispatch the `prerelease-build` workflow, only on a commit of `main` whose `pass` check is green (#451: a ref CI did not pass could carry a stale `THIRD-PARTY-NOTICES` or a broken build; the workflow's own `check` job runs `cargo xtask package notices --check` too). It builds every artifact on its own runner, smoke-tests it there, and uploads it. Each darwin binary's smoke test also runs `callgate doctor`, whose sandbox check starts a script worker and a type checker (under Rosetta 2 for `darwin-x64`), and fails unless that check passes or warns and the checker checked a script: from macOS 15.4 each sets its own address-space limit and checks it, which `--version` and `check` never reach (#584). The `image` job takes the `binary` job's Linux archives, builds and saves the container image on a runner of each architecture, verifies the archive, loads it again and runs `scripts/image-smoke.py` on it (#692). It cannot publish: its token is read-only and it has no secrets.
3. Download the artifacts: `crates`, `wheel-*`, `binary-*` (platform `.tgz` files) and `npm-callgate`, only from a run in which every job succeeded: the build jobs do not wait for `check`, so a run whose checks failed still uploads them.
4. Publish, in this order:
   1. `cargo publish` with a `-p` for each crate in `PUBLISHED_CRATES` (cargo publishes them in dependency order), with a one-day token scoped to those crates. Each crate's first publish creates its name on crates.io.
   2. Upload the wheels to PyPI (`uv publish` or `twine upload`). Their project is `callgate-mcp`; the first upload creates it.
   3. `npm publish` for each platform `.tgz`.
   4. `npm publish` for `callgate-0.0.1.tgz` last, because it depends on the platform packages.
5. Then set up trusted publishing for later releases, as described above.

## CI and supply-chain rules

| Rule | Why |
|---|---|
| Every action pinned by full commit SHA; SHA pinning enforced by repository policy | Tags can be moved (tj-actions 2025, Trivy 2026) |
| Workflows default to `permissions: {}`; each job asks only for what it needs | Limits what a compromised step can do |
| Publishing jobs are separate and get only `id-token: write`; scanners and test jobs never see publishing credentials | The LiteLLM March 2026 path: a scanner stole a publishing token |
| No `pull_request_target`, no `workflow_run` | Classic injection paths (Nx 2025); crates.io refuses them for trusted publishing |
| No AI agent runs in CI with secrets on untrusted input | Agents in Actions have leaked secrets |
| `zizmor` (v1.31) lints every workflow in CI | Catches unpinned actions, template injection, dangerous triggers |
| `cargo-deny` (0.20): licenses, advisories, bans, sources | Dependency hygiene. Advisories block a pull request only when it changes dependencies, and always block `main` and a release commit (#343) |
| `cargo-audit` (0.22) on built binaries | Known vulnerabilities in what we ship |
| `cargo-vet` (0.10) once the dependency set stabilizes | Reviewed dependencies |
| OpenSSF Scorecard action | Public signal; catches regressions |
| Dependabot with grouped updates and a 7-day cooldown; majors, and the dependencies below, outside the groups ([Grouped updates](#grouped-updates)) | Avoids pulling a freshly compromised version; a group is one change to review, and lands whole |
| Lockfiles committed (`Cargo.lock`, Python and Node lockfiles) | Reproducible builds |

### Grouped updates

Dependabot proposes updates once a month, for releases at least 7 days old, in one wide group for each ecosystem: `cargo`, `github-actions` and `bench` ([`.github/dependabot.yml`](../../.github/dependabot.yml), #818). Monthly keeps the number of open update pull requests small. A group holds only what can land as one change, so a major version never comes in a wide group; it comes in a pull request of its own.

Dependabot reads a version as `major.minor.patch`, so it counts `0.14` to `0.15` as a minor update. A wide group can hold such a `0.x` update, which may break as a major one does, so its pull request is read with that in mind.

These dependencies are outside the wide groups:

- **In the workspace**, each proposed alone and reviewed as a change of its own:
  - the crates that parse untrusted input: `rmcp`, `serde_json`, `sse-stream`, `jsonschema`, `reqwest`, `http`, `axum`, the TLS crates and the trust roots, the parsers of the MCP clients' files that `init` edits (`saphyr-parser`, `toml_parser`), `base64`, `num-bigint` and `icu_properties`;
  - the crates that evaluate policy: `cel`, `regex`, `regex-syntax`, `toml` (which parses `callgate.toml`, the policy's rules among it) and `unicode-normalization`;
  - the crates that confine the worker: `nix`, `seccompiler`, `landlock`, `rustix` and `libc`;
  - the crate that drives the store: `sqlx`;
  - the crates that keep secrets, or that the gate's records rest on: `aho-corasick`, the keyring stores, `secrecy`, `zeroize`, `rpassword`, `chacha20poly1305`, `hmac`, `sha2` and `getrandom`.
- **Three families in the workspace**, each in a group of its own, majors included, since a family cannot land one crate at a time: the `ruff_*` crates, which parse the model's scripts; the `monty*` crates, which run them in the worker; and the `salsa*` crates, the script type checker's engine. Each family is pinned exactly and moves only by hand, with the source change its version needs. A proposal is closed with that reason, or taken over by hand.
- **In the bench:**
  - `yfinance` is proposed alone. It is pinned to the version in MCP-Universe's server image, and moves only with that image and the yahoo suite's cache change, by hand.
  - `deepdiff` and `docstring-parser` are proposed together, in a group of their own. They are in AgentDojo's graders and tool schemas, and they move by hand between rounds, never inside one, with the suite's rows run.
  - A proposal for any of these pins is closed with the pin's reason, or taken over by hand when the pin moves.
  - No bench dependency moves before the measured round declared on #12 has run. After it, the rest may move. `mcp` and `httpx2`, the harness's client, move with the bench suite run by the tester.

`open-pull-requests-limit` (5) bounds how many version-update pull requests of each ecosystem are open at once, these single proposals among them. A wide group is one of them.

None of these is listed under `ignore`, which would stop its version updates altogether. GitHub's documentation says that `ignore` applies to security updates as well ([Controlling which dependencies are updated by Dependabot](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/manage-your-dependency-security/controlling-dependencies-updated)), and none of these may lose its security update. A group for version updates does not group security updates, and neither the cooldown nor that limit applies to them ([Dependabot options reference](https://docs.github.com/en/code-security/dependabot/working-with-dependabot/dependabot-options-reference)).

#### How an update lands

A Dependabot pull request is the signal for an update, not the change that lands (#835). Its lock is resolved to the newest releases that match, past the cooldown that chose the versions it names; it does not regenerate `THIRD-PARTY-NOTICES`; and a duplicate it brings has no entry in `deny.toml`. So a builder takes its updates into a train:

1. **One pull request from `main`**, which may take the month's proposals together. Each crate the bot named is moved with `cargo update -p <crate> --precise <version>`, so nothing else moves. Every release the lock changes is at least 7 days old when the commit is made: a newer one that comes with it (a crate's own dependency at its newest) is set back to one that is. The fuzz lock, `fuzz/Cargo.lock`, moves with the workspace's for every crate both hold, to the same version, with `cargo update --manifest-path fuzz/Cargo.toml -p <crate> --precise <version>` under the same rule; the `fuzz build` job is its check. The pull request lists each changed crate of either lock with its publication date on crates.io.
2. **The checks of the lock:** `cargo deny check` passes, each new duplicate having its `skip` entry with a reason, or the crate that brings it staying back; `THIRD-PARTY-NOTICES` is regenerated (`cargo xtask package notices`), and `cargo xtask package notices --check` passes.
3. **The reads:** the reviewer reads the new versions. A change in a release that callgate's use rests on is named in the pull request with the rows that hold that use, and the run includes every platform job those rows run on.
4. **The bot's pull request is closed** with a comment naming the train.

A bench or uv update lands the same way, with its own lock and checks.

#### A proposal that cannot be taken yet

Some proposals cannot be taken when they come: those of the `ruff_*` and `salsa*` families until #836, and the bench's while the measured round declared on #12 has not run. Such a proposal is closed, as the lines above say, with a comment that names the reason and the issue that carries the wait. It is not left open, since an open proposal counts toward `open-pull-requests-limit`. Closing a group's proposal ignores nothing; the bot says so on each one closed: "This pull request was built based on a group rule. Closing it will not ignore any of these versions in future pull requests." So the next monthly run proposes it again, and it is closed again in the same way while the wait holds; once the issue is done, a train takes it. `ignore` is not used for these, for the reason given above: it would stop their security updates too.

## Repository hardening

| Setting | Value |
|---|---|
| `main` ruleset | Pull request required; 1 approval (the owner's) plus green status checks; dismiss stale approvals; require approval of the most recent push; linear history; no force push or deletion; empty bypass list |
| Tag ruleset `v*` | No updates and no deletions, with an empty bypass list. Creation is not restricted: the workflow's token makes the tag when it publishes the draft. Immutable releases are on. This leaves one thing open: whoever can push can make a `v*` tag, and `decide` then refuses every version that is not above it, so a release stops and nothing wrong is published |
| `release` environment | Required reviewer: the owner. Deployment branches: selected, `main` only. A trusted publisher is bound to the repository, the workflow file and the environment, not to the branch, and `decide` is the branch's own code. Without this rule, a branch with a changed `release.yml` would have only the approval between it and the registries |
| Allowed actions | This repository's own, GitHub's own (`actions/*`), and those of [`.github/allowed-actions.txt`](../../.github/allowed-actions.txt), which this setting must equal; each pinned by full commit SHA. GitHub starts no job of a workflow that names any other, so an action that is not in the setting stops every release before its first job. A test holds the workflows to the file. The owner sets it, and the architect compares the two at each change of the file |
| CODEOWNERS | `crates/callgate-policy/`, `crates/callgate-gate/`, `crates/callgate-exec/`, `crates/callgate-worker/`, `.github/`, `docs/security/` → owner |
| Commit signing | Required on `main` (squash merges are signed by GitHub) |
| SECURITY.md | How to report, response times, supported versions |
| Private vulnerability reporting | On |
| DCO | `Signed-off-by` checked by a CI job (the DCO GitHub App is unmaintained) |
| Organization admins | As few as possible; 2FA required for all members |

## CI runners and cost

| Target | Runner | Private repository price |
|---|---|---|
| Linux x86_64 | `ubuntu-24.04` | $0.006/min |
| Linux arm64 | `ubuntu-24.04-arm` | $0.005/min |
| macOS arm64 | `macos-15` | $0.062/min |
| Windows x86_64, after v0.1 (#617) | `windows-2025` | $0.010/min |
| musl targets | the Linux runner of each architecture, with the distribution's `musl-tools` as the C compiler (`CC_<target>=musl-gcc`) and Rust's own static musl target; no cargo-zigbuild (#575, #602) | — |

Standard runners are free for public repositories. macOS runs on pushes to `main` and on a dispatch ([testing.md](testing.md#ci-pipelines)); the dev box runs the heavy suites for free (beyond its hourly cost).

## Security response (TRU-006)

The steps, from a report to its published advisory, are in [response.md](../security/response.md). In short:

- Reports arrive through private vulnerability reporting or the address in SECURITY.md.
- Acknowledge within 3 days; fix critical issues within 14 days of the acknowledgement.
- Publish a GitHub security advisory with a CVE for every vulnerability that affects a release, and for a critical one in a published 0.0.x package.
- Supported versions, from v0.1 (a 0.0.x package is a snapshot, not a supported release): the latest minor release until 1.0; afterwards, the latest two minor releases.
