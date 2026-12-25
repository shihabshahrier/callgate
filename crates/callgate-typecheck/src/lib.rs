//! The type checker of scripts (EXE-005; runtime.md, "Type checking"; the
//! rulings on #228). `callgate serve` starts it beside its workers, as a
//! process of its own: it parses untrusted text (the model's script) with a
//! large parser and type engine, so it runs confined as a worker does
//! (`callgate-confine`), and only a crash of its own can come of a bug in
//! them.
//!
//! **Pre-alpha.** The `callgate-typecheck` binary that runs it ships with
//! `callgate-cli`, beside `callgate` and `callgate-worker`. Its dependencies
//! stay on their own allowlist (`cargo xtask typecheck-deps`).
//!
//! It confines itself, says `ready`, then answers one check at a time
//! (`callgate_proto::typecheck`): the script's mistakes at tool call sites,
//! or that it did not check it. It runs on its main thread, starts none, and
//! opens no file: its typeshed is built in.
#![warn(missing_docs)]

use std::process::ExitCode;

mod check;
mod serve;

pub use check::Checker;

/// The checker's resource limits (callgate-confine; D2 of the architect's
/// review of #251). Measured under the confinement on Linux, on one thread
/// (ty starts none to check): a checker's address space peaks at about
/// 100 MB on ordinary scripts and on the pre-scan's worst shapes, and at
/// 221 MB with 1,200 tools in 20 servers (2.7 MB of stubs) and a
/// 140 KB script. 768 MiB is that largest case with a margin of 3.5 times,
/// and about 7.5 times an ordinary check; the host replaces a checker past
/// half of it in resident memory (`callgate`'s `MEMORY_MARK_BYTES`,
/// 384 MiB) after its check. macOS does not enforce the address space.
/// The CPU seconds cover its life; the host's budget per check comes
/// first, and replaces it.
pub const LIMITS: callgate_confine::Limits = callgate_confine::Limits {
    address_space_bytes: 768 * 1024 * 1024,
    cpu_seconds: 600,
};

/// The stack the checker checks on (ruling 8044945570 on #251): a named
/// size, never the limit its process inherits (a host's `ulimit -s`, a
/// container's default). Allocated on the main thread before the
/// confinement, which counts it in the address space. The tests check the
/// deepest scripts the type check's bounds admit on a thread of exactly
/// this stack.
pub const STACK_BYTES: usize = 64 * 1024 * 1024;

/// The checker's entry point: what the `callgate-typecheck` binary runs.
pub fn main() -> ExitCode {
    serve::main()
}
