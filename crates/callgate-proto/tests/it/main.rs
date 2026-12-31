//! EXE-001: the sandbox protocol between the host and a worker
//! (docs/architecture/runtime.md, "Sandbox protocol").
//!
//! The API these tests expect is listed in the pull request description.

mod batch;
mod catalog;
mod framing;
mod handshake;
mod number_key;
mod round_trip;
mod schema;
mod strategies;
mod text;
mod tokens;
mod value_depth;
mod wire;
