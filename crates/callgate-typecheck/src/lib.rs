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

/// The checker's resource limits (callgate-confine): the spike's largest
/// script needed 40 MB, and the host restarts a checker past its memory mark
/// long before the address space runs out. The CPU seconds cover its life;
/// the host's wall-time limit per check comes first, and restarts it.
pub const LIMITS: callgate_confine::Limits = callgate_confine::Limits {
    address_space_bytes: 2 * 1024 * 1024 * 1024,
    cpu_seconds: 600,
};

/// The checker's entry point: what the `callgate-typecheck` binary runs.
pub fn main() -> ExitCode {
    serve::main()
}
