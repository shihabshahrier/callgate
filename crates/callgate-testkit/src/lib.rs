//! Test kit: instrumented mock MCP servers, scripted fake model and fixtures. Not published.
//!
//! - [`MockServer`]: an in-process MCP server with scripted tools that records
//!   every request, for both protocol generations (2025-11-25 sessions and
//!   2026-07-28 stateless), over an in-process pipe or Streamable HTTP.
//! - [`Recorder`]: the request log, with assertions such as
//!   [`Recorder::assert_called_once_with`] and [`Recorder::assert_never_called`].
//! - [`stdio`]: the same server as a child process (`mock-mcp-server`), for code
//!   that starts its own servers over stdio or connects over HTTP.

#![warn(missing_docs)]

pub mod balancer;
mod capture;
mod mock;
mod recorder;
pub mod stdio;

pub use mock::{
    Client, HttpServer, MockServer, MockServerBuilder, MockTool, Response, Revision, connect_http,
};
pub use recorder::{Call, Channel, Outcome, Recorder, Request};
