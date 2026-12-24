//! The schema work in this process, for the catalog's tests (#347): in
//! `serve` it runs in a schema worker, which these tests do not start.
//! `callgate_schema::InProcess` answers at once, so its futures are ready
//! when first polled.

use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use callgate_catalog::{ArgumentsError, InputSchemas, Normalized, OutputSchemas};
use rmcp::model::CallToolResult;
use serde_json::{Map, Value};

/// `future`'s output, which must be ready at once.
pub(crate) fn now<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the in-process check was not ready at once"),
    }
}

fn checker() -> Arc<callgate_schema::InProcess> {
    Arc::new(callgate_schema::InProcess::new())
}

/// `arguments` checked against `schema`, as `serve` checks them.
pub(crate) fn check_args(
    schema: &Map<String, Value>,
    arguments: &Value,
) -> Result<(), ArgumentsError> {
    now(InputSchemas::new(checker()).check(schema, arguments))
}

/// `result` normalized for a tool whose output schema is `output_schema`,
/// as `serve` normalizes it.
pub(crate) fn normalize(result: &CallToolResult, output_schema: Option<&Value>) -> Normalized {
    now(OutputSchemas::new(checker()).normalize(result, output_schema, None))
}
