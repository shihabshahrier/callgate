//! Tool catalog: pinning, search, stubs and observed types.
//!
//! Today it holds Python stubs from tool schemas (TYP-001, TYP-002):
//! [`python_stub`] and [`python_tool_stub`]; tool search and discovery
//! (DIS-001 to DIS-003): a [`Catalog`] ranks tools for a query, describes
//! them at a [`Detail`] and gives one tool's stub; and result normalization (TYP-003):
//! [`normalize`] turns a downstream tool's result into what a script gets;
//! and argument checks (#113): [`InputSchemas`] checks a call's arguments
//! against its tool's input schema before the gate; and tool pinning
//! (CON-004): [`lock::Lock`] reads and writes `callgate.lock` and checks each
//! listed tool against its pin.

mod arguments;
mod bounds;
mod checks;
pub mod lock;
mod normalize;
pub mod observed;
pub mod plan;
mod search;
mod stubs;

pub use arguments::{ArgumentsError, InputSchemas, MAX_VALUE_CHARS};
pub use bounds::{
    MAX_SCHEMA_CONTAINERS, MAX_SCHEMA_IDS, MAX_SCHEMA_PATTERNS, OverBound, check_bounds,
};
pub use checks::{
    CheckFuture, CheckPath, Failure, MAX_VALIDATION_COST, Problem, SchemaCheck, SchemaOutcome,
    schema_hash,
};
pub use normalize::{
    MAX_ERROR_CHARS, Normalized, OutputSchemas, Vouch, normalize, normalize_redacted,
    parse_structure,
};
pub use observed::Observed;
pub use plan::Plan;
pub use search::{Catalog, Detail, Hit, MAX_QUERY_CHARS, MAX_RESULTS};
pub use stubs::{
    MAX_DEPTH, MAX_STUB_VISITS, ModuleStub, NameError, Note, ObservedType, Parameters, ToolStub,
    python_functions, python_module_stub, python_module_stub_named, python_noted_stub,
    python_noted_tool_stub, python_stub, python_stub_pinned, python_stub_with, python_tool_stub,
    python_tool_stub_checked, python_tool_stub_named, python_tool_stub_pinned,
    python_tool_stub_with, stub_visits,
};
