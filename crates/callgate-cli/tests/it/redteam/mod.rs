//! Red-team tests through the `callgate` binary (TRU-002): resource
//! exhaustion by scripts (EXE-003). Every test in a module named `redteam` is
//! selected by `cargo nextest run --profile redteam`; each case is listed in
//! docs/security/redteam.md.

// Tier 0 runs on Linux and macOS until Windows support (Phase 5).
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod limits;
