//! Integration and red-team tests for the executor (one integration-test binary
//! per crate). Red-team tests live in `redteam/` and run in the `redteam`
//! nextest profile as well as in the default run.

mod channel;
mod redteam;
