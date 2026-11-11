//! GAT-004 with APP-005: an approval request names, for each label of the
//! run's taint, the call that first added it (ruling 5 on #215), from the
//! taint the host keeps in the run's state.

use std::time::Duration;

use callgate_testkit::Revision;
use serde_json::Value;
use tokio::io::AsyncBufReadExt;

use crate::approval_flows::{Setup, script_in_background, stop};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_004_an_approval_request_names_the_calls_that_tainted_the_run() {
    // `svc` has no labels, so each of its results adds the pessimistic
    // default's sources, `private` and `untrusted`. The first `svc.ping()`
    // adds them; the second adds nothing new, and the request still names
    // the first. The refund asks, and the request says why: in its text,
    // and in each item's `why` (`watch --json`, the callback's body).
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup.serve_with((), Revision::V2026_07_28).await;
    let mut watch = setup.watch(&["--json"]);
    let mut lines = tokio::io::BufReader::new(watch.stdout.take().expect("stdout")).lines();
    let script = script_in_background(
        &client,
        "svc.ping()\nsvc.ping()\ntry:\n    svc.refund(order='o-1')\nexcept PermissionError:\n    print('denied')\n",
    );
    let line = tokio::time::timeout(Duration::from_secs(30), lines.next_line())
        .await
        .expect("a request in time")
        .expect("read")
        .expect("watch printed a line");
    let request: Value = serde_json::from_str(&line).expect("a JSON request");
    assert_eq!(
        request["items"][0]["why"],
        "this run read private content (svc.ping) and untrusted content (svc.ping)",
        "{request}"
    );
    let text = request["text"].as_str().unwrap_or_default();
    assert!(
        text.contains("why: this run read private content (svc.ping)"),
        "{text}"
    );
    let id = request["id"].as_str().expect("id").to_owned();
    assert_eq!(setup.callgate(&["approvals", "deny", &id]).code, Some(0));
    let _ = script.await;
    let _ = watch.start_kill();
    let _ = watch.wait().await;
    stop(child, client).await;
}
