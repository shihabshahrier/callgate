//! The sandboxed worker process (runtime.md, "The worker"). Depends only on
//! callgate-proto and the interpreter.
//!
//! - `callgate-worker` serves the sandbox protocol on stdin and stdout: it
//!   confines itself, says `ready`, then runs one script per `start`.
//! - `callgate-worker probe <name> [port]` confines itself the same way and
//!   attempts one forbidden operation (decision on #27).

use std::ffi::OsString;
use std::process::ExitCode;

mod confine;
#[cfg(unix)]
mod probe;
mod script;
mod serve;
mod value;

/// Every allocation is counted, so the interpreter's memory limit holds and
/// a worker over its hard ceiling exits with `OOM_EXIT_CODE` (EXE-003).
#[global_allocator]
static ALLOCATOR: monty_alloc::LimitedAllocator = monty_alloc::LimitedAllocator;

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match args.split_first() {
        None => serve::main(),
        #[cfg(unix)]
        Some((command, rest)) if command == "probe" => ExitCode::from(probe::main(rest)),
        Some(_) => {
            eprintln!("usage: callgate-worker [probe <name> [port]]");
            ExitCode::from(2)
        }
    }
}
