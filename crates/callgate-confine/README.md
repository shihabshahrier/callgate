# callgate-confine

> **Pre-alpha.** An internal crate of [callgate](https://github.com/shihabshahrier/callgate), published because the binaries that `callgate-cli` ships depend on it. Its API changes without notice; use the `callgate` crate instead.

The start-up confinement of callgate's sandboxed processes (ADR-007;
runtime.md, "Start-up sequence"): `callgate-worker`, which runs a script,
`callgate-schema-worker`, which compiles and checks a server's JSON Schema
(ADR-019), and `callgate-typecheck`, which type-checks a script (EXE-005).
Before such a process reads any input it closes every inherited descriptor
above stderr, sets its resource limits, and on Linux applies Landlock with
every access handled and none allowed, then a seccomp allowlist. Not a
public API: it is published only because the binaries that `callgate-cli`
ships depend on it.
