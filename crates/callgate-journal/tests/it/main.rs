//! JRN-001: append-only journal of runs and calls (docs/architecture/data.md,
//! "Journal" and "Storage").
//!
//! The API these tests expect is listed in the pull request description.

mod approvals;
mod chain;
mod claims;
mod entry_text;
mod fail_closed;
mod hot_path;
mod idempotency_key;
mod persistence;
mod records;
mod redaction;
mod snapshot;
mod store_format;
mod support;
mod two_writers;
mod writer_gone;
