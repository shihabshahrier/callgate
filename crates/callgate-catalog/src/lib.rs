//! Tool catalog: pinning, search, stubs and observed types.
//!
//! Today it holds result normalization (TYP-003): [`normalize`] turns a
//! downstream tool's result into what a script gets.

mod normalize;

pub use normalize::{MAX_ERROR_CHARS, Normalized, normalize};
