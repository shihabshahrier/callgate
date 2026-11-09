//! Downstream MCP connection manager and the upstream MCP front end.
//!
//! [`Dispatcher`] is the only component that talks to downstream servers
//! (overview.md, "The central invariant"): a tool call goes out only with
//! the [`Permit`](callgate_gate::Permit) the gate issued for it, and only if
//! the call is the one the permit allows.
//!
//! [`FrontEnd`] is callgate as an MCP server (EXP-001): over stdio, or over
//! Streamable HTTP on a loopback address, for 2026-07-28 and 2025-11-25
//! clients.

mod child;
mod connection;
mod dispatcher;
mod error;
mod front;
mod group;
mod http;
mod line;
mod listing;
mod progress;
mod server;
mod server_lists;
mod sse;
mod stderr;

pub use connection::{Health, INHERITED_ENV, Revision};
pub use dispatcher::{Answer, Dispatcher, inheritable};
pub use error::DispatchError;
pub use front::{
    CallContext, FrontEnd, FrontEndError, HTTP_PATH, HttpFrontEnd, MAX_CLIENT_NAME_CHARS, Session,
    Surface, error_result,
};
pub use group::{GRACE as SERVER_STOP_GRACE, stop_all as stop_all_servers};
#[doc(hidden)]
pub use line::scan_lines as scan_stdio_lines;
pub use listing::{ListingLimits, MAX_MESSAGE_BYTES};
pub use progress::{MAX_MESSAGE_CHARS, MAX_PER_SECOND, ProgressSink, Update};
pub use server::{Configured, DEFAULT_CONCURRENCY, DEFAULT_TIMEOUT, ServerConfig};
pub use server_lists::{Admission, Entry as ServerEntry, ServerLists, UrlEntry};
#[doc(hidden)]
pub use sse::split_events as split_sse_events;
pub use stderr::{LINES_PER_SECOND, LineRedactor, MAX_LINE_BYTES};
