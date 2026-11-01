//! Downstream MCP connection manager and the upstream MCP front end.
//!
//! [`FrontEnd`] is callgate as an MCP server (EXP-001): over stdio, or over
//! Streamable HTTP on a loopback address, for 2026-07-28 and 2025-11-25
//! clients.

mod front;

pub use front::{FrontEnd, FrontEndError, HTTP_PATH, HttpFrontEnd};
