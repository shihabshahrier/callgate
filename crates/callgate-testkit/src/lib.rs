//! Test kit: instrumented mock MCP servers, scripted fake model and fixtures. Not published.
//!
//! - [`MockServer`]: an in-process MCP server with scripted tools that records
//!   every request, for both protocol generations (2025-11-25 sessions and
//!   2026-07-28 stateless), over an in-process pipe or Streamable HTTP.
//! - [`Recorder`]: the request log, with assertions such as
//!   [`Recorder::assert_called_once_with`] and [`Recorder::assert_never_called`].
//! - [`stdio`]: the same server as a child process (`mock-mcp-server`), for code
//!   that starts its own servers over stdio or connects over HTTP.
//! - Scenario servers ([`stdio::Scenario::builtin`]): `mail`, `repo`, `crm`, `db`,
//!   `echo-secret`, `rug-pull`, `slow`, `flaky` and `huge`.
//! - [`fake_worker`]: a scripted stand-in for `callgate-worker` that
//!   misbehaves on purpose (a compromised worker).
//! - [`outside_group`]: a helper that starts a program outside the caller's
//!   process group, for a server child that escapes it.
//! - [`refuse_sockets`]: a helper that runs a program where chosen families
//!   of sockets are refused, as a container's filter refuses them.
//! - [`gate`]: a gate's decision with a run's state that a test gives.
//! - [`home`]: a config a test writes, with the lock and secrets callgate
//!   needs beside it.
//! - [`otlp`]: a test OpenTelemetry collector (OTLP/HTTP, protobuf).
//! - [`protected_strings`]: the strings of the protected-path differential.
//! - [`source_text`]: this repository's source code as a call's text.
//! - [`model`]: the scripted fake model, which plays the model's side of an
//!   MCP session from a script file.

#![warn(missing_docs)]

pub mod balancer;
mod capture;
pub mod fake_worker;
pub mod gate;
pub mod home;
mod mock;
pub mod model;
pub mod otlp;
pub mod outside_group;
pub mod protected_strings;
mod recorder;
pub mod refuse_sockets;
pub mod replay;
pub mod source_text;
pub mod stdio;
pub mod tls;

pub use mock::{
    Client, GeneratedTools, Heard, HttpServer, Listener, ListeningClient, MockServer,
    MockServerBuilder, MockTool, Notice, Response, Revision, StderrLine, call_tool_tracked,
    connect_http, connect_http_listening, connect_http_with, connect_http_with_headers,
};
pub use recorder::{Call, Channel, Outcome, Recorder, Request};
