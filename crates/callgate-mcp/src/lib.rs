//! Downstream MCP connection manager and the upstream MCP front end.
//!
//! [`Dispatcher`] is the only component that talks to downstream servers
//! (overview.md, "The central invariant"): a tool call goes out only with
//! the [`Permit`](callgate_gate::Permit) the gate issued for it, and only if
//! the call is the one the permit allows.

mod connection;
mod dispatcher;
mod error;
mod server;

pub use connection::{Health, INHERITED_ENV};
pub use dispatcher::Dispatcher;
pub use error::DispatchError;
pub use server::{DEFAULT_CONCURRENCY, DEFAULT_TIMEOUT, ServerConfig};
