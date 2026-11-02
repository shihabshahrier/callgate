//! End-to-end tests for the `callgate` binary (one integration-test binary per
//! crate, see docs/engineering/testing.md).

mod check;
mod headers;
mod meta_tools;
mod passthrough;
mod secrets;
mod serve;
mod smoke;
mod support;
mod version;
