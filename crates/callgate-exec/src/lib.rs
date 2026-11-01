//! Executor trait, worker pool, OS sandbox setup and tier drivers.
//!
//! EXE-001 provides the host's end of the sandbox protocol: [`WorkerChannel`],
//! which every executor uses to talk to its worker over the worker's pipes.

mod channel;

pub use channel::{ExecError, WorkerChannel};
