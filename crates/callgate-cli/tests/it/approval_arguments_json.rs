//! APP-005, #428: a program that answers approvals decides from
//! `arguments_json`, each item's arguments as JSON values, in the body the
//! callback gets and `approvals watch --json` prints.
//!
//! - **One body for both** (criterion 7): a request through the callback and
//!   through `watch --json` at once arrives as the same JSON, key for key,
//!   `arguments_json` included, with a list, an empty list and `null` as the
//!   values they are, beside `arguments` as a person is shown them.

use std::time::Duration;

use callgate_testkit::Revision;
use serde_json::{Value, json};
use tokio::io::AsyncBufReadExt as _;

use crate::approval_flows::{
    answer, call_in_background_with, callback_setup, free_port, receiver, stop, text,
};

const LIMIT: Duration = Duration::from_secs(30);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_watch_json_and_the_callback_get_the_same_body() {
    let receiver = receiver(0).await;
    let listen = format!("127.0.0.1:{}", free_port());
    let setup = callback_setup(&receiver, &listen, "[\"callback\", \"terminal\"]", "60s");
    let (child, client) = setup.serve_with((), Revision::V2026_07_28).await;
    let mut watch = setup.watch(&["--json"]);
    let mut lines = tokio::io::BufReader::new(watch.stdout.take().expect("stdout")).lines();

    let arguments = json!({
        "order": "o-1",
        "recipients": ["a@x.org", "b@x.org"],
        "cc": [],
        "note": null,
        "subject": "\u{1b}[31mred\u{9b}2J \u{202e}gnp.exe",
    });
    let call = call_in_background_with(&client, "refund", arguments.clone());
    let delivered: Value =
        serde_json::from_slice(&receiver.delivery(1).await.body).expect("a JSON request");
    let line = tokio::time::timeout(LIMIT, lines.next_line())
        .await
        .expect("a request in time")
        .expect("read")
        .expect("watch printed a line");
    // `watch --json` writes the line through `escape::json`: no raw ESC,
    // CSI or U+202E from an argument reaches the terminal, and parsing the
    // line gives the argument back exactly (the architect on #434).
    for raw in ['\u{1b}', '\u{9b}', '\u{202e}'] {
        assert!(!line.contains(raw), "a raw {raw:?} in the line: {line:?}");
    }
    let watched: Value = serde_json::from_str(&line).expect("a JSON request");
    assert_eq!(watched["items"][0]["arguments_json"], arguments, "{line}");

    assert_eq!(watched, delivered, "the two channels' bodies differ");
    let item = &delivered["items"][0];
    assert_eq!(item["arguments_json"], arguments, "{delivered}");
    assert_eq!(
        item["arguments"]["recipients"],
        json!(r#"["a@x.org","b@x.org"]"#),
        "`arguments` is shown as before: {delivered}"
    );

    let id = delivered["id"].as_str().expect("id").to_owned();
    let (status, body) = answer(&listen, &id, &json!({"id": id, "answer": "approve"})).await;
    assert_eq!(status, 204, "{body}");
    let answered = tokio::time::timeout(LIMIT, call)
        .await
        .expect("the call ended")
        .expect("task");
    assert_eq!(text(&answered), "refunded", "{}", text(&answered));
    let _ = watch.start_kill();
    let _ = watch.wait().await;
    stop(child, client).await;
}
