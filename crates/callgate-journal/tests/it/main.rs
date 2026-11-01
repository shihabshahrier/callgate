//! JRN-001: append-only journal of runs and calls (docs/architecture/data.md,
//! "Journal" and "Storage").
//!
//! The API these tests expect is listed in the pull request description.

mod chain;
mod hot_path;
mod persistence;
mod records;
mod snapshot;
mod support;
