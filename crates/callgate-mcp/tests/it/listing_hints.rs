//! CON-005 (#225), criterion 8: the catalog has its own cache, so rmcp's
//! response cache stays off and the dispatcher asks the server on every
//! `tools/list`, even when the server's result says it may be kept
//! (`ttlMs`). Keeping a listing is the catalog's decision, never the
//! connection's.

use callgate_mcp::Dispatcher;
use callgate_testkit::stdio::{Scenario, StdioMock};
use serde_json::json;

use crate::support::{stdio_config, within};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_005_the_dispatcher_lists_on_every_request_whatever_ttl_ms_says() {
    let mock = StdioMock::new(
        &Scenario::from_json(
            &json!({"name": "hinted",
                    "tools": [{"name": "echo", "inputSchema": {"type": "object"}}],
                    "list_result": {"ttlMs": 3_600_000, "cacheScope": "public"}})
            .to_string(),
        )
        .expect("a valid scenario"),
    );
    let dispatcher = Dispatcher::new(vec![stdio_config("hinted", &mock)]).expect("valid");
    for _ in 0..3 {
        within(dispatcher.list_tools("hinted"))
            .await
            .expect("listed");
    }
    let listings = mock
        .requests()
        .iter()
        .filter(|r| r.method == "tools/list")
        .count();
    assert_eq!(
        listings, 3,
        "the connection answered a listing from a cache"
    );
}
