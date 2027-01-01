//! #823: a read of a call's arguments comes from `Gate::read_paths` alone,
//! so no decision is made without one.

use std::sync::Arc;

use callgate_gate::{PathsRead, ProtectedPaths};

fn main() {
    let _ = PathsRead {
        args: Arc::new(serde_json::json!({})),
        protected: Arc::new(ProtectedPaths::default()),
        named: false,
    };
}
