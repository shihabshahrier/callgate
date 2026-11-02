//! Red-team tests: sandbox escape attempts, credential leak probes, injection
//! scenarios (TRU-002). Every test in a module named `redteam` is selected by
//! `cargo nextest run --profile redteam`. Each case is listed, with the
//! threat-model entry it covers, in docs/security/redteam.md.

mod protocol;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod sandbox;
