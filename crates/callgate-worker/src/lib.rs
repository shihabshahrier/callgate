//! The sandboxed worker process (runtime.md, "The worker"). Depends only on
//! callgate-proto and the interpreter.
//!
//! **Pre-alpha.** This crate is the worker's code; the `callgate-worker`
//! binary that runs it ships with `callgate-cli` beside `callgate`, which
//! finds it next to itself (decision on #112). Its dependencies stay on an
//! allowlist (`cargo xtask worker-deps`, ADR-006).
//!
//! - `callgate-worker --memory-mb <M>` serves the sandbox protocol on stdin
//!   and stdout: it confines itself to an address space that follows `M`,
//!   the memory limit of every run it will serve (#584), says `ready`, then
//!   runs one script per `start`.
//! - `callgate-worker probe <name> [port]` confines itself the same way, at
//!   the default memory limit, and attempts one forbidden operation
//!   (decision on #27).
#![warn(missing_docs)]

use std::ffi::{OsStr, OsString};
use std::process::ExitCode;

mod builtins;
mod gather;
mod script;
mod serve;
mod value;

/// The fixed part of the script worker's address space (#584, criterion 2):
/// what it maps beside its stack and its allocator's ceiling. It covers the
/// binary and its libraries, the allocator's own overhead at the ceiling,
/// and the baseline the allocator counts the ceiling from. Measured as the
/// worker's peak size (`VmPeak`) less its stack and its ceiling, for a
/// plain script and for scripts that fill the memory limit, at limits of
/// 1, 256 and 4096 MiB: at most 41 MiB in a debug build and 29 MiB in a
/// release build. This is twice the larger (the #488 rule), rounded up to
/// a multiple of 32 MiB. What is left over the fixed part is room for the
/// parser's stack segments. The table is on the pull request of #584.
const FIXED_BYTES: u64 = 96 * MIB;

const MIB: u64 = 1024 * 1024;

/// The memory limit of a worker that serves no script: a probe's (the
/// default of `[execute.limits] memory_mb`).
#[cfg(unix)]
const PROBE_MEMORY_MB: u64 = 256;

/// The script worker's resource limits (ADR-007) when every run it serves
/// has a memory limit of `memory_mb` MiB (#584).
///
/// - The address space is the allocator's hard ceiling for that limit,
///   by the function the worker arms it with
///   ([`monty_types::memory_limit_with_headroom`], condition 1 of
///   8115414003), the worker's stack ([`STACK_BYTES`]) and the fixed part
///   ([`FIXED_BYTES`]). So the interpreter's own limit is met first, and
///   the address space bounds what the allocator does not count: the
///   parser's stack segments above all, which `memory_mb` never sees.
/// - The CPU seconds are over the worker's life (it serves at most a few
///   dozen runs, and the host kills a run that outlives its wall-clock
///   limit).
pub(crate) fn limits(memory_mb: u64) -> callgate_confine::Limits {
    let memory = usize::try_from(memory_mb.saturating_mul(MIB)).unwrap_or(usize::MAX);
    let ceiling = monty_types::memory_limit_with_headroom(Some(memory), false)
        .map_or(u64::MAX, |bytes| u64::try_from(bytes).unwrap_or(u64::MAX));
    callgate_confine::Limits {
        address_space_bytes: ceiling
            .saturating_add(STACK_BYTES as u64)
            .saturating_add(FIXED_BYTES),
        cpu_seconds: 3600,
    }
}

/// `--memory-mb`'s value: a whole number of MiB from 1 to
/// [`callgate_proto::MAX_MEMORY_MB`], as `[execute.limits] memory_mb`
/// allows, in decimal digits with no sign, no leading zero and nothing
/// around it (condition 1 of 8115414003).
fn memory_mb(text: &OsStr) -> Option<u64> {
    let text = text.to_str()?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) || text.starts_with('0') {
        return None;
    }
    text.parse::<u64>()
        .ok()
        .filter(|mb| (1..=callgate_proto::MAX_MEMORY_MB).contains(mb))
}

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
/// ([`limits`]); only the pages a run touches are memory.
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
    match args.as_slice() {
        [flag, value] if flag == "--memory-mb" => match memory_mb(value) {
            Some(memory_mb) => serve::main(memory_mb),
            None => usage(&format!(
                "--memory-mb takes a whole number of MiB from 1 to {}, as \
                 `[execute.limits] memory_mb` does",
                callgate_proto::MAX_MEMORY_MB
            )),
        },
        #[cfg(unix)]
        [command, rest @ ..] if command == "probe" => ExitCode::from(
            callgate_confine::probe::main("callgate-worker", limits(PROBE_MEMORY_MB), rest),
        ),
        // No bound to confine itself to without a memory limit.
        _ => usage("a worker serves only with --memory-mb, the memory limit of its runs"),
    }
}

/// Refuses the command line, before anything else: `why`, then the usage.
fn usage(why: &str) -> ExitCode {
    eprintln!(
        "callgate-worker: {why}\nusage: callgate-worker --memory-mb <1..={}> | callgate-worker \
         probe <name> [port]",
        callgate_proto::MAX_MEMORY_MB
    );
    ExitCode::from(2)
}
