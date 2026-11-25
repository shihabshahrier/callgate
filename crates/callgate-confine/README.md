# callgate-confine

The start-up confinement of callgate's sandboxed processes, the worker (`callgate-worker`) and the
type checker (`callgate-typecheck`): inherited descriptors closed, resource limits, and on Linux
`no_new_privs`, Landlock deny-all and a seccomp allowlist (ADR-007). Each process applies it before
it reads any input. Not a public API.
