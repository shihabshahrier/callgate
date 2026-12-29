//! APP-005 (#217): what an answer may say, and what a request shows, from
//! the architect's review of #273 at `3b184df`.
//!
//! - **Finding 6 (ruling):** a grant constrains by key. The value kept is
//!   always the call's raw value, taken server-side. An echoed value equal
//!   to the raw value or to the shown form is accepted, and any other value
//!   is ignored as a value: the key still counts. A key not offered is still
//!   refused. `offer` leaves out a value redaction touched, by the host's
//!   redaction, not by how the shown value starts.
//! - **Finding 7:** an answer with a repeated key, at any depth, is refused
//!   in every channel that reads raw bytes (the callback and the terminal).
//!   MCP's answer arrives already parsed by the protocol layer.
//! - **Finding 3, APP-003 criterion 6:** a redacted argument never reaches
//!   an approver (the MCP message, `watch --json`) or the store.

use std::time::Duration;

use callgate_testkit::Revision;
use rmcp::model::CallToolRequestParams;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

use crate::approval_flows::{
    SVC_TOKEN, Setup, answer, call_in_background, call_in_background_with, callback_setup,
    free_port, now_s, post, receiver, signature, stop, text,
};
use crate::approval_mcp::{
    answering_client, approve, complete, input_required, object, once, retry, texts,
};

// --- finding 6: a grant constrains by key ---------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_grant_constrains_by_key_whatever_value_it_echoes() {
    // The call's `order` is `o-1`. A grant that echoes another value for the
    // offered key is taken: the value is ignored, the key counts, and the
    // grant keeps `o-1`. A grant naming a key that was not offered is still
    // `invalid_answer`. (Applying the grant is APP-004's; here it approves
    // the call.)
    let receiver = receiver(0).await;
    let listen = format!("127.0.0.1:{}", free_port());
    let setup = callback_setup(&receiver, &listen, "[\"callback\"]", "60s");
    let (child, client) = setup.serve_with((), Revision::V2026_07_28).await;
    let call = call_in_background(&client, "refund");
    let request: Value =
        serde_json::from_slice(&receiver.delivery(1).await.body).expect("a JSON request");
    let id = request["id"].as_str().expect("id").to_owned();

    // A direct call is offered its conversation's grant only, since a run
    // grant would cover no later call (F7 of the review of #289).
    let not_offered = json!({"id": id, "answer": "grant", "item": 1, "scope": "conversation",
                             "constraints": {"amount": 5}});
    let (status, body) = answer(&listen, &id, &not_offered).await;
    assert_eq!(
        (status, body["code"].clone()),
        (400, json!("invalid_answer")),
        "a key not offered: {body}"
    );
    assert_eq!(setup.received("refund"), 0);
    // A refund the refused answer let go could still be on its way, so the
    // count above may pass without proving it (#555): the refund must come
    // after a marker made before the next answer, checked once it answered.
    let marked = setup.marker(&client).await;

    let other_value = json!({"id": id, "answer": "grant", "item": 1, "scope": "conversation",
                             "constraints": {"order": "o-2"}});
    let (status, body) = answer(&listen, &id, &other_value).await;
    assert_eq!(status, 204, "an offered key with another value: {body}");
    assert_eq!(text(&call.await.expect("task")), "refunded");
    assert_eq!(setup.received("refund"), 1);
    assert!(
        setup.positions("refund").iter().all(|&at| at > marked),
        "the refund reached svc on the refused answer: {:?}, the marker at {marked}",
        setup.positions("refund")
    );
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_an_argument_holding_a_secret_is_not_offered() {
    // `svc` gets a credential, so it is a loaded secret, which redaction
    // replaces wherever it appears. The model puts it inside an argument:
    // `Bearer <secret>`.
    // The request shows it redacted (`Bearer [REDACTED:…]`), and `offer`
    // leaves the key out, though the shown value does not start with the
    // marker: redaction decides, not the text's first characters.
    let receiver = receiver(0).await;
    let listen = format!("127.0.0.1:{}", free_port());
    let setup = callback_setup(&receiver, &listen, "[\"callback\"]", "60s");
    let config = setup.path().join("callgate.toml");
    let text_of = std::fs::read_to_string(&config).expect("config");
    let with_env = text_of.replacen(
        "\n\n[[rule]]\nid = \"ping\"",
        "\nenv = { SVC_TOKEN = \"secret:svc-token\" }\n\n[[rule]]\nid = \"ping\"",
        1,
    );
    assert_ne!(
        with_env, text_of,
        "the config has no `[[rule]]` after `svc`"
    );
    std::fs::write(&config, with_env).expect("write the config");
    let (child, client) = setup.serve_with((), Revision::V2026_07_28).await;
    let call = call_in_background_with(
        &client,
        "refund",
        json!({"order": format!("Bearer {SVC_TOKEN}")}),
    );
    let delivered = receiver.delivery(1).await;
    let shown = String::from_utf8_lossy(&delivered.body).into_owned();
    assert!(!shown.contains(SVC_TOKEN), "the secret was delivered");
    let request: Value = serde_json::from_slice(&delivered.body).expect("a JSON request");
    let item = &request["items"][0];
    assert!(
        item["arguments"]["order"]
            .as_str()
            .is_some_and(|order| order.starts_with("Bearer ") && order.contains("REDACTED")),
        "{item}"
    );
    assert!(
        item["offer"].get("order").is_none(),
        "a redacted value is offered: {item}"
    );
    let id = request["id"].as_str().expect("id").to_owned();
    let (status, body) = answer(&listen, &id, &json!({"id": id, "answer": "deny"})).await;
    assert_eq!(status, 204, "{body}");
    let _ = call.await;
    stop(child, client).await;
}

// --- finding 7: a repeated key is refused ---------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_an_answer_with_a_repeated_key_is_refused() {
    // `{"answer":"deny","answer":"approve"}` is not an approve: a strict
    // parser refuses a repeated key, at the top and inside `constraints`,
    // through the callback and through `watch --json`. Each refusal leaves
    // the request pending, and a deny then decides it.
    let receiver = receiver(0).await;
    let listen = format!("127.0.0.1:{}", free_port());
    let setup = callback_setup(&receiver, &listen, "[\"callback\", \"terminal\"]", "60s");
    let (child, client) = setup.serve_with((), Revision::V2026_07_28).await;
    let call = call_in_background(&client, "refund");
    let request: Value =
        serde_json::from_slice(&receiver.delivery(1).await.body).expect("a JSON request");
    let id = request["id"].as_str().expect("id").to_owned();
    let path = format!("/approvals/{id}");
    let repeated = [
        format!(r#"{{"id":"{id}","answer":"deny","answer":"approve"}}"#),
        format!(
            r#"{{"id":"{id}","answer":"grant","item":1,"scope":"run","constraints":{{"order":"o-1","order":"o-1"}}}}"#
        ),
    ];
    for body in &repeated {
        let bytes = body.as_bytes();
        let signed = signature("answer", now_s(), bytes);
        let (status, refused) = post(
            &listen,
            &path,
            None,
            &[("Callgate-Signature", signed)],
            bytes,
        )
        .await;
        assert_eq!(
            (status, refused["code"].clone()),
            (400, json!("invalid_answer")),
            "{body}: {refused}"
        );
    }
    assert_eq!(setup.received("refund"), 0);

    let mut watch = setup.watch(&["--json"]);
    let mut lines = tokio::io::BufReader::new(watch.stdout.take().expect("stdout")).lines();
    let mut stdin = watch.stdin.take().expect("stdin");
    let line = tokio::time::timeout(Duration::from_secs(30), lines.next_line())
        .await
        .expect("a request in time")
        .expect("read")
        .expect("watch printed a line");
    assert!(line.contains(&id), "{line}");
    for body in &repeated {
        stdin
            .write_all(format!("{body}\n").as_bytes())
            .await
            .expect("a repeated-key line");
    }
    stdin
        .write_all(format!("{}\n", json!({"id": id, "answer": "deny"})).as_bytes())
        .await
        .expect("the deny");
    let answer = call.await.expect("task");
    assert_eq!(
        answer.error_code().as_deref(),
        Some("approval_denied"),
        "a repeated key decided the request: {}",
        text(&answer)
    );
    assert_eq!(setup.received("refund"), 0);
    drop(stdin);
    let _ = watch.start_kill();
    let _ = watch.wait().await;
    stop(child, client).await;
}

// --- finding 3, APP-003 criterion 6: a redacted argument --------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_redacted_argument_never_reaches_an_approver() {
    // A word, never digits: the watch line and the journal hold clock values
    // and ids, which can hold any six digits by chance (#710).
    const ORDER: &str = "order-kept-out-of-sight";
    // `[journal] redact` names `args.order`. The approver sees `[redacted]`
    // in the MCP message and in `watch --json`'s line, which binds the item
    // by `args_mac`, never by a plain hash of the value; the call is still
    // made with the real value, and the value never reaches `journal.db`
    // (APP-003 criterion 6, moved to the channels by ruling 1 on #215).
    let setup = Setup::new("channels = [\"mcp\", \"terminal\"]\ntimeout = \"60s\"", "");
    let config = setup.path().join("callgate.toml");
    let text_of = std::fs::read_to_string(&config).expect("config");
    std::fs::write(
        &config,
        text_of.replacen("[journal]\n", "[journal]\nredact = [\"args.order\"]\n", 1),
    )
    .expect("write the config");
    let (child, client) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let mut watch = setup.watch(&["--json"]);
    let mut lines = tokio::io::BufReader::new(watch.stdout.take().expect("stdout")).lines();
    let call = CallToolRequestParams::new("call_tool").with_arguments(object(
        json!({"tool": "svc.refund", "arguments": {"order": ORDER}}),
    ));
    let asked = input_required(once(&client, call.clone()).await);
    let shown = serde_json::to_string(&asked).expect("json");
    let line = tokio::time::timeout(Duration::from_secs(30), lines.next_line())
        .await
        .expect("a request in time")
        .expect("read")
        .expect("watch printed a line");
    assert!(!shown.contains(ORDER), "the MCP request: {shown}");
    assert!(!line.contains(ORDER), "watch --json: {line}");
    assert!(
        line.contains("args_mac") && !line.contains("args_hash"),
        "{line}"
    );
    let state = asked.request_state.clone().expect("a requestState");
    let result = complete(once(&client, retry(call, &state, approve())).await);
    assert_eq!(texts(&result), "refunded", "{result:?}");
    let _ = watch.start_kill();
    let _ = watch.wait().await;
    stop(child, client).await;
    assert!(
        !setup
            .journal_bytes()
            .windows(ORDER.len())
            .any(|w| w == ORDER.as_bytes()),
        "the redacted value is in the store"
    );
}
