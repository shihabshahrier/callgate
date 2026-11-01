//! callgate: code mode with one gate for every MCP tool call.
//!
//! **Pre-alpha.** Version 0.0.1 contains only [`config`]: strict validation of
//! a `callgate.toml`, the same check `callgate check` runs. The gate, executor,
//! journal and MCP front end arrive in later releases.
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
