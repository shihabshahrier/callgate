//! Tool catalog: pinning, search, stubs and observed types.
//!
//! Today it holds Python stubs from tool schemas (TYP-001, TYP-002):
//! [`python_stub`] and [`python_tool_stub`]; and result normalization
//! (TYP-003): [`normalize`] turns a downstream tool's result into what a
//! script gets.

mod normalize;
mod stubs;

pub use normalize::{MAX_ERROR_CHARS, Normalized, normalize};
pub use stubs::{MAX_DEPTH, python_stub, python_tool_stub};
