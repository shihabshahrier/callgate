# Distribution and launch plan

Status: draft v0.1 · 2026-11-01

## Where people get callgate

| Channel | Command | Built from | Phase |
|---|---|---|---|
| Homebrew | `brew install shahriar-labs/tap/callgate` | Signed release binaries | 3 |
| Shell installer (macOS, Linux) | `curl --proto '=https' --tlsv1.2 -LsSf <release URL>/callgate-installer.sh \| sh` | Signed release binaries | 3 |
| PowerShell installer (Windows) | `irm <release URL>/callgate-installer.ps1 \| iex` | Signed release binaries | After v0.1, with Windows (#617) |
| PyPI launcher | `uvx --from callgate-mcp callgate` / `pip install callgate-mcp` (PyPI refuses `callgate` beside `call-gate`) | Binary wheels | 3 |
| npm launcher | `npx callgate` | Root package plus `@shahriar-labs/*` platform packages | 3 |
| crates.io | `cargo install callgate-cli callgate-schema` (the binaries, both crates at the same version); `callgate` (library crate) | Source | 3 |
| Docker | `docker run -i --rm <image>`, with the flags of [docker.md](reference/docker.md) | The static musl binaries, on an empty base; the index has a GitHub attestation (#538) | 3 |
| Python library | Import name `callgate`. Its PyPI name is decided at Phase 4: PyPI refuses `callgate`, and `callgate-mcp` is the launcher | PyO3 wheels | 4 |
| npm library | `npm i callgate` (same package, library API) | napi-rs packages | 4 |
| MCP Registry | listing as a server | — | 3 |

Release mechanics, signing and supply-chain rules: [release.md](engineering/release.md).

`callgate init` is the real distribution channel: it finds the user's existing MCP setup (Claude Code, Claude Desktop, Cursor, Codex, VS Code, goose) and puts callgate in front of it in one step, with a backup and `--undo`.

## Launch sequence

### Before launch (Phases 0–2)

- Reserve `callgate` on crates.io, PyPI and npm (Phase 0).
- Collect before-and-after numbers on callgate's test kit and the benchmark suites. BikroyBuddy (our test product, separate repository) runs behind callgate only at the integration gate, after callgate is complete (roadmap D6).
- Talk to outside teams; recruit 2–3 for the private alpha.
- Join the MCP Progressive Disclosure working group; share the approach and the conformance check list early, so our conventions can feed the spec instead of competing with it.

### Private alpha (two weeks, at the start of Phase 3; D8)

- Any outside teams. BikroyBuddy joins at the integration gate (roadmap D6).
- Weekly releases; every bug becomes a test first.
- Exit: no open P0 bugs; quickstart under 60 seconds on clean machines.

### Public v0.1 (end of Phase 3)

Before the repository is made public: the self-hosted CI runner is removed or restricted to non-fork events, and crash issues are moved to private security advisories (roadmap, Phase 3).

Launch kit, all ready before the day:

1. **README** with a 60-second quickstart, the one-line pitch, the threat model summary, and what callgate does not protect against.
2. **Demo video (90 seconds):** replay of the 2025 GitHub MCP incident. Without callgate the agent leaks a private file into a public pull request; with callgate the plan preview shows the public write, flags it, and the leak never happens.
3. **Benchmark report:** tokens, success, attack success and approvals per task across frontier and small open models; reproducible configs and raw transcripts.
4. **Conformance results** for five harnesses, published after maintainers have had two weeks with them.
5. **Threat model** and security policy.
6. **Blog post** explaining the gap: code mode works, but calls from code escape the controls teams rely on.
7. **Advisories clean at the release commit:** `cargo xtask advisories --base ""` passes there, held to every finding whatever the release changed (#343; [release.md](engineering/release.md)).

Where we post:

- Show HN (the benchmark report and demo, not a feature list).
- r/mcp, r/LocalLLaMA (small-model results), r/ClaudeAI.
- MCP community Discord and the Progressive Disclosure working group.
- X and Bluesky, tagging the people whose public posts shaped the problem statement only where the post is relevant.
- dev.to / personal blog cross-post.

### After launch (Phases 4–5)

- Integration pull requests to Pydantic AI, deepagents, goose, Mastra, the Vercel AI SDK.
- Talks: MCP Dev Summit, AI Engineer.
- Benchmark rounds on every minor release.
- External audit and escape bounty, then 1.0.
- Agentic AI Foundation Sandbox application once outside organizations use it.

## What we promise users

- Apache-2.0, forever, for the core.
- No telemetry by default. If we ever add opt-in telemetry, it is off unless the user turns it on, and the docs list every field.
- Works offline and self-hosted; no account with us.
- A published compatibility policy for the config format and library API from 1.0.

## Open questions

- Project domain and docs site host (GitHub Pages under the organization is enough for v0.1).
- Whether Shahriar Labs offers paid support or a hosted version later. Not before 1.0.
