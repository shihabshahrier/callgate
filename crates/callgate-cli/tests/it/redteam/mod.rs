//! Red-team tests through the `callgate` binary (TRU-002): resource
//! exhaustion by scripts (EXE-003), credential leaks, injection, and a
//! worker that talks after `done`. Every test in a module named `redteam` is
//! selected by `cargo nextest run --profile redteam`; each case is listed in
//! docs/security/redteam.md.

// Tier 0 runs on Linux and macOS until Windows support (Phase 5).
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod limits;

// These run scripts too.
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod approvals;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod budgets;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod common;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod conversation;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod injection;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod leaks;
// Hostile JSON where callgate reads it from outside (#331).
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod json_advisories;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod protocol;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod resume;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod rug_pull;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod sandbox;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod taint;
