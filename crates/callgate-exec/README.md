# callgate-exec

> **Pre-alpha.** An internal crate of [callgate](https://github.com/shihabshahrier/callgate), published because the `callgate` library and the `callgate-cli` tool depend on it. Its API changes without notice; use the `callgate` crate instead.

It runs scripts: the sandbox protocol's host end (EXE-001), and Tier 0 Python in a pool of OS-sandboxed `callgate-worker` processes behind the `Executor` trait (EXE-002).
