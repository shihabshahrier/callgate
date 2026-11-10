//! GAT-001: every downstream call goes through `Gate::check`, which writes one
//! decision record before it returns; a `Permit` is the only proof of an allow
//! (docs/architecture/overview.md, "The central invariant"; gate.md).
//!
//! The API these tests expect is listed in the pull request description.

mod approval_text;
mod approval_tokens;
mod approvals;
mod args_hash;
mod check;
mod compile_fail;
mod support;
