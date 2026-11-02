//! GAT-002: default deny; allow, ask and deny rules matched on tool name
//! patterns and argument conditions (docs/architecture/gate.md).
//!
//! The API these tests expect is listed in the pull request description.

mod conditions;
mod default_deny;
mod load;
mod patterns;
mod properties;
mod redteam;
mod support;
