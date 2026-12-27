//! The sandboxed worker process (runtime.md, "The worker"). Depends only on
//! callgate-proto and the interpreter.
//!
//! **Pre-alpha.** This crate is the worker's code; the `callgate-worker`
//! binary that runs it ships with `callgate-cli` beside `callgate`, which
//! finds it next to itself (decision on #112). Its dependencies stay on an
//! allowlist (`cargo xtask worker-deps`, ADR-006).
//!
//! - `callgate-worker` serves the sandbox protocol on stdin and stdout: it
//!   confines itself, says `ready`, then runs one script per `start`.
//! - `callgate-worker probe <name> [port]` confines itself the same way and
//!   attempts one forbidden operation (decision on #27).
#![warn(missing_docs)]

use std::ffi::OsString;
use std::process::ExitCode;

mod gather;
mod script;
mod serve;
mod value;

/// The script worker's resource limits (ADR-007): the interpreter's memory
/// limit is enforced by its allocator, well below this address space, which
/// bounds everything else; the CPU seconds are over the worker's life (it
/// serves at most a few dozen runs, and the host kills a run that outlives
/// its wall-clock limit).
pub(crate) const LIMITS: callgate_confine::Limits = callgate_confine::Limits {
    address_space_bytes: 4 * 1024 * 1024 * 1024,
    cpu_seconds: 3600,
};

/// The stack the worker serves on (#495). The worker grows it on its main
/// thread before it confines itself, since a confined worker can start no
/// thread. So what a script may need of the stack does not depend on the
/// `ulimit -s` of whoever started `serve`, which the worker inherits.
///
/// Both of the worker's parses, its gather's and Monty's, one after the
/// other, run on it, and each holds [`callgate_proto::MAX_TOKENS`] tokens
/// at the most a token costs the parser, twice over, with what the parser
/// drops while it parses (#567): 806 MiB in a debug build, 361 MiB in a
/// release one. A script longer than [`callgate_proto::MAX_SCRIPT_BYTES`]
/// is refused before either, and one within it puts fewer tokens than that
/// under the parser, however it is lexed (#580). The
/// rest of a run needs less: measured on #495's twelve shapes, at most
/// 20.2 MiB in a debug build (the walk of a valid tree at [`MAX_DEPTH`])
/// and 2.0 MiB in a release one (Monty compiling 190 nested lambdas,
/// inside its own bound). The stack counts in the worker's address space
/// (`LIMITS`, 4 GiB); only the pages a run touches are memory.
pub use callgate_proto::STACK_BYTES;

/// The deepest syntax tree the worker reads (#495): the one bound of
/// `callgate_proto::tree`, which the plan's extractor reads too, so a
/// script has one depth rule whether or not a plan read it. A deeper
/// script is answered by the worker itself, before the interpreter, naming
/// its depth.
pub use callgate_proto::tree::MAX_DEPTH;

/// Every allocation is counted, so the interpreter's memory limit holds and
/// a worker over its hard ceiling exits with `OOM_EXIT_CODE` (EXE-003). The
/// allocator is the library's, so every binary that runs the worker gets it;
/// only the worker's binary links this crate.
#[global_allocator]
static ALLOCATOR: monty_alloc::LimitedAllocator = monty_alloc::LimitedAllocator;

/// The worker's entry point: what the `callgate-worker` binary runs, with
/// its command-line arguments.
pub fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match args.split_first() {
        None => serve::main(),
        #[cfg(unix)]
        Some((command, rest)) if command == "probe" => ExitCode::from(
            callgate_confine::probe::main("callgate-worker", LIMITS, rest),
        ),
        Some(_) => {
            eprintln!("usage: callgate-worker [probe <name> [port]]");
            ExitCode::from(2)
        }
    }
}
