//! Integration and red-team tests for the executor (one integration-test binary
//! per crate). Red-team tests live in `redteam/` and run in the `redteam`
//! nextest profile as well as in the default run.

mod channel;
// Tier 0 runs on Linux and macOS until Windows support (Phase 5).
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod pool;
mod redteam;
// The schema workers (#347), on the same platforms.
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod schema_pool;
// Workers' scratch directories (EXE-003, #422).
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod scratch;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod support;
// Symlinked worker paths (#144).
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod symlinks;
