//! End-to-end tests for the `callgate` binary (one integration-test binary per
//! crate, see docs/engineering/testing.md).

mod check;
mod conventions;
mod headers;
mod passthrough;
mod redteam;
mod secrets;
mod serve;
mod smoke;
mod support;
mod version;
