//! Executor trait, worker pool, OS sandbox setup and tier drivers.
//!
//! - EXE-001: the host's end of the sandbox protocol, [`WorkerChannel`],
//!   which every executor uses to talk to its worker over the worker's pipes.
//! - EXE-002: Tier 0 Python. [`Sandbox`] starts confined `callgate-worker`
//!   processes, [`WorkerPool`] keeps them warm and runs scripts on them
//!   behind the [`Executor`] trait, and [`Sandbox::probe`] checks the
//!   confinement from inside a worker.
//! - #347 (ADR-019): [`SchemaPool`] keeps confined `callgate-schema-worker`
//!   children, started by the same [`Sandbox`], and sends every compile and
//!   check of a server's JSON Schema to one of them.

mod channel;
mod executor;
#[cfg(unix)]
mod pool;
#[cfg(unix)]
mod sandbox;
#[cfg(unix)]
mod schema_pool;
#[cfg(unix)]
mod scratch;
mod support;

pub use callgate_proto::LimitKind;
pub use channel::{ExecError, WorkerChannel};
pub use executor::{
    BatchCall, DEFAULT_CPU_MS, DEFAULT_LIMITS, DEFAULT_MAX_CALLS, Ending, Executor, OutputRead,
    Outside, RunOutcome, RunRequest, RunStats, ToolHost, ToolOutcome, Violation, ViolationKind,
};
#[cfg(unix)]
pub use pool::{
    DEFAULT_MEMORY_MB, MAX_IN_FLIGHT, MAX_RUNS, PoolMetrics, PoolOptions, PooledWorker, WorkerPool,
};
#[cfg(unix)]
pub use sandbox::{
    Owned, Probe, ProbeReport, ProbeResult, ProgramDir, Sandbox, children_waited,
    finish_child_waits, kill_all_now as kill_all_children_now,
    start_no_more as start_no_more_children, wait_for_spawns as wait_for_child_spawns,
};
#[cfg(unix)]
pub use schema_pool::{
    CHECK_CPU, CHECK_WALL, COMPILE_CPU, COMPILE_WALL, MAX_SCHEMA_WORKERS, SCHEMA_MEMORY_MIB,
    SCHEMA_WORKER_LIFETIME, SCHEMA_WORKER_VERSION, SchemaFailure, SchemaPool,
};
#[cfg(unix)]
pub use scratch::release_scratch;
#[cfg(unix)]
#[doc(hidden)]
pub use scratch::sweep_scratch_as;

/// Removes this process's workers' scratch homes (EXE-003). There are no
/// workers off Unix (Phase 5), so there is nothing to remove.
#[cfg(not(unix))]
pub fn release_scratch() {}
pub use support::{LANDLOCK_ABI, Support, support};

/// The kernel's release, as the workers read it.
#[cfg(target_os = "macos")]
pub use callgate_confine::kernel_release;
/// Whether a macOS kernel release bounds the workers' address space
/// (#584): the rule the workers confine themselves by, for `doctor` and
/// `check`.
pub use callgate_confine::{AddressSpaceRule, BOUNDED_FROM, address_space_rule};
