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
/// 140 KB script. [`STACK_BYTES`] is mapped whole before the confinement
/// and counts on top (with the 64 MiB stack of #251: 164 MB on an ordinary
/// check and 283 MB at the largest). The limit is the 768 MiB D2 ruled,
/// plus the stack, mapped whole and of no use to anything else (the
/// architect's read of `6b650915` on #251): since #567 the stack is sized
/// from the token bound, 806 MiB in a debug build and 361 MiB in a release
/// one, so the limit is 1,574 MiB and 1,129 MiB.
/// A checker's memory grows with a script's tokens, not its bytes, and the
/// type check's token bound (`Bounds::TYPE_CHECK.tokens`, 100,000) keeps a
/// check within the limit: at the bound, the worst of nine shapes, `f(a)`
/// lines, peaks at 261 MiB resident, under a third of it (the ruling on
/// #251's 1 MiB finding). The limit is about 5.3 times an ordinary check. The host replaces a checker past half of the 768 MiB
/// in resident memory (`callgate`'s `MEMORY_MARK_BYTES`, 384 MiB), which
/// the stack's unused pages do not count in, after its check. On macOS
/// the address space is bounded from 15.4 only, over what the checker has
/// mapped when it confines itself (#584).
/// The CPU seconds cover its life; the host's budget per check comes
/// first, and replaces it.
pub const LIMITS: callgate_confine::Limits = callgate_confine::Limits {
    address_space_bytes: 768 * 1024 * 1024 + STACK_BYTES as u64,
    cpu_seconds: 600,
};

/// The stack the checker checks on (ruling 8044945570 on #251): a named
/// size, never the limit its process inherits (a host's `ulimit -s`, a
/// container's default). Allocated on the main thread before the
/// confinement, which counts it in the address space. Its parse holds the
/// type check's token bound, `Bounds::TYPE_CHECK.tokens`, which is every
/// parser's ([`callgate_proto::MAX_TOKENS`]), at the most a token costs,
/// twice over (#567). The type engine's walks need less: the deepest
/// scripts the type check's bounds admit need at most 15.4 MiB of it in a
/// debug build and 5.2 MiB in release (200 calls around 998 operators).
/// The tests check those scripts on a thread of exactly this stack.
pub use callgate_proto::STACK_BYTES;

/// The checker's entry point: what the `callgate-typecheck` binary runs.
pub fn main() -> ExitCode {
    serve::main()
}
