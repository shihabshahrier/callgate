//! callgate: code mode with one gate for every MCP tool call.
//!
//! **Pre-alpha.** It contains [`config`], strict validation of a
//! `callgate.toml` (the same check `callgate check` runs), and [`serve`], the
//! MCP front end `callgate serve` runs. The gate, executor and journal arrive
//! in later releases.
//!
//! ```
//! use std::path::Path;
//!
//! let config = b"version = 1\n\n[server.github]\ncommand = \"github-mcp-server\"\n";
//! let summary = callgate::config::check(Path::new("callgate.toml"), config).unwrap();
//! assert_eq!(summary.servers, 1);
//!
//! let typo = b"version = 1\n\n[server.github]\ncomand = \"github-mcp-server\"\n";
//! let problems = callgate::config::check(Path::new("callgate.toml"), typo).unwrap_err();
//! assert!(problems.iter().any(|p| p.hint.as_deref().unwrap_or("").contains("command")));
//! ```
#![warn(missing_docs)]

pub mod config;

/// The MCP front end (EXP-001), as `callgate serve` runs it: stdio, or
/// Streamable HTTP on a loopback address, for 2026-07-28 and 2025-11-25
/// clients.
pub mod serve {
    pub use callgate_mcp::{FrontEnd, FrontEndError, HTTP_PATH, HttpFrontEnd};
}
