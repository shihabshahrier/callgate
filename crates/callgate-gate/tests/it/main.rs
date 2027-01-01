//! GAT-001: every downstream call goes through `Gate::check`, which writes one
//! decision record before it returns; a `Permit` is the only proof of an allow
//! (docs/architecture/overview.md, "The central invariant"; gate.md).
//!
//! The API these tests expect is listed in the pull request description.

// The crate's clippy.toml keeps clocks and I/O out of the code that decides
// (GAT-003, ruling 3 on #207); these tests read the files they check.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

mod approval_text;
mod approval_tokens;
mod approvals;
mod args_hash;
mod budgets;
mod check;
mod clippy_probe;
mod clock_free;
mod compile_fail;
mod conversation_taint;
mod grant_asking;
mod grant_offers;
mod protected_dirs;
mod protected_forms;
mod protected_readers;
mod protected_strings;
mod protected_today;
mod protected_walk;
mod protected_words;
mod run_taint;
mod source_paths;
mod support;
