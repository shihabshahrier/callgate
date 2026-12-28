//! Integration tests for callgate-catalog (one integration-test binary per crate).

mod arguments;
mod discovery;
// The schema work in this process, as `serve` asks a worker for it (#347).
mod in_process;
mod naming;
mod normalize;
mod number_key;
mod parameter_map;
mod schema_bounds;
mod schema_counts;
mod search;
mod stub_budget;
mod stubs;
mod undeclared_arguments;
