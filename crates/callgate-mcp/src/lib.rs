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
mod finite;
mod front;
mod group;
mod http;
mod keys;
mod line;
mod listing;
mod probe;
mod progress;
mod roots;
mod server;
mod server_lists;
mod sse;
mod stderr;
mod syntax;
#[doc(hidden)]
pub mod test_hooks;

pub use connection::{Health, INHERITED_ENV, Revision, quietly};
pub use dispatcher::{
    Answer, CallError, Checking, Dispatcher, Listed, NOT_PASSED_ON, Page, Recheck, TtlHint,
    inheritable, page_of,
};
pub use error::DispatchError;
pub use finite::parsed_refusal;
// TRU-003's message fuzz targets check that a refusal holds what it says (#756).
#[doc(hidden)]
pub use finite::{ParsedMessage, RefusalStep, parsed_refusal_step, refusal_holds};
pub use front::{
    CONVERSATION_HEADER, CONVERSATION_META_KEY, CallContext, ClientAsk, Conversation,
    ConversationSource, FrontEnd, FrontEndError, HTTP_PATH, HttpFrontEnd, InputSender,
    MAX_CLIENT_NAME_CHARS, MAX_CONVERSATION_ID_CHARS, Retry, Session, StoredWaits, Surface,
    error_result, is_conversation_id, random_id,
};
pub use group::{
    GRACE as SERVER_STOP_GRACE, kill_all_now as kill_all_servers_now,
    start_no_more as start_no_more_servers, stop_all as stop_all_servers,
    wait_for_spawns as wait_for_server_spawns,
};
// TRU-003's fuzz target `http_body` reads bodies as the HTTP client does.
#[doc(hidden)]
pub use http::{BoundedBody, read_sse_events};
#[doc(hidden)]
pub use keys::{
    KeyScan, MAX_NESTING, Refusal, is_refused_answer, refusal, refuse_lines, repeated_key,
};
// TRU-003's fuzz target `stdio_line_scan` scans lines as the reader does.
#[doc(hidden)]
pub use line::{
    ScannedLines as ScannedStdioLines, keeps_id as stdio_scan_keeps_id,
    scan_lines as scan_stdio_lines,
};
pub use listing::{ListingLimits, MAX_MESSAGE_BYTES};
// TRU-003's fuzz target `tools_list_pages` counts pages as listings do.
#[doc(hidden)]
pub use listing::{Over as ListingOver, Tally};
pub use progress::{MAX_MESSAGE_CHARS, MAX_PER_SECOND, ProgressSink, Update};
// How callgate makes every HTTP client of its own (#475): for the facade's
// callback, exporter and `doctor`, not an interface for others.
#[doc(hidden)]
pub use roots::HttpClient;
pub use server::{Configured, DEFAULT_CONCURRENCY, DEFAULT_TIMEOUT, ServerConfig};
pub use server_lists::{Admission, Entry as ServerEntry, ServerLists, UrlEntry};
#[doc(hidden)]
pub use sse::split_events as split_sse_events;
pub use stderr::{LINES_PER_SECOND, LineRedactor, MAX_LINE_BYTES};

/// The local type of this crate's marks on rmcp's message types (TRU-003):
/// what a downstream server sends is read as rmcp's `ServerJsonRpcMessage`
/// and what a client sends as its `ClientJsonRpcMessage`. The orphan rule
/// lets a crate mark another crate's type only with a type of its own in
/// the `impl` ([`callgate_proto::UntrustedParser`]).
#[doc(hidden)]
#[derive(Debug)]
pub enum Peer {}

impl callgate_proto::UntrustedParser<Peer> for rmcp::model::ServerJsonRpcMessage {}
impl callgate_proto::UntrustedParser<Peer> for rmcp::model::ClientJsonRpcMessage {}

/// The future `make` returns, on the heap, made in a frame of its own that
/// is gone before it is first polled (#783). A caller that wrote
/// `Box::pin(f())` would hold `f()`'s future in its own frame, which every
/// poll of the caller takes in a debug build; this holds a pointer.
/// `callgate::stack::boxed` is the same for the crates above this one.
#[inline(never)]
pub(crate) fn boxed<F: std::future::Future>(make: impl FnOnce() -> F) -> std::pin::Pin<Box<F>> {
    Box::pin(make())
}
