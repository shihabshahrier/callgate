//! Tool catalog: pinning, search, stubs and observed types.
//!
//! Today it holds tool search (DIS-001): a [`Catalog`] ranks tools for a
//! query; and result normalization (TYP-003): [`normalize`] turns a
//! downstream tool's result into what a script gets.

mod normalize;
mod search;

pub use normalize::{MAX_ERROR_CHARS, Normalized, normalize};
pub use search::{Catalog, Hit, MAX_RESULTS};
