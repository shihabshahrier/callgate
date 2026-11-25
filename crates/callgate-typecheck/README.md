# callgate-typecheck

The type checker of scripts (EXE-005): a process `callgate serve` starts beside its workers, which
confines itself as a worker does (`callgate-confine`), then checks one script at a time against the
stubs the worker gets for its run. It answers with the mistakes at tool call sites only, or says it
did not check. Its dependencies stay on their own allowlist (`cargo xtask typecheck-deps`). Not a
public API.
