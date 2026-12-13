//! GAT-002: default deny; allow, ask and deny rules matched on tool name
//! patterns and argument conditions (docs/architecture/gate.md).
//!
//! The API these tests expect is listed in the pull request description.

// The crate's clippy.toml keeps clocks and I/O out of the code that decides
// (GAT-003, ruling 3 on #207); these tests read the docs they check.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

mod conditions;
mod default_deny;
mod followups;
mod load;
mod patterns;
mod presets;
mod properties;
mod redteam;
mod support;
