//! TRU-002, approval forgery through `callgate serve` (#206 H1; threat
//! model B4 and "Forged approvals"): an attacker who can reach the local
//! callback listener, or replay what it saw, tries to approve a call. The
//! listener checks every answer's HMAC signature (direction `answer`, a
//! fresh timestamp, the body it covers) and holds it to its request, so
//! none of these approves anything; the request stays pending and the
//! server never gets the call. APP-003 and APP-005's own tests cover the
//! binding; these are the attacker's attempts, in the red-team run.

use callgate_testkit::Revision;
use serde_json::{Value, json};

use crate::approval_flows::{
    answer, call_in_background, call_in_background_with, callback_setup, free_port, hex,
    hmac_sha256, now_s, post, receiver, signature,
};

/// The answer `body` posted to `/approvals/<path_id>`, signed with
/// `header`: the status the listener gives.
async fn post_signed(listen: &str, path_id: &str, body: &Value, header: String) -> u16 {
    let bytes = body.to_string().into_bytes();
    post(
        listen,
        &format!("/approvals/{path_id}"),
        None,
        &[("Callgate-Signature", header)],
        &bytes,
    )
    .await
    .0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tru_002_approval_a_forged_callback_answer_approves_nothing() {
    let receiver = receiver(0).await;
    let listen = format!("127.0.0.1:{}", free_port());
    let setup = callback_setup(&receiver, &listen, "[\"callback\"]", "60s");
    let (child, client) = setup.serve_with((), Revision::V2026_07_28).await;
    let call = call_in_background(&client, "refund");
    let delivered = receiver.delivery(1).await;
    let request: Value = serde_json::from_slice(&delivered.body).expect("a JSON request");
    let id = request["id"].as_str().expect("id").to_owned();
    let approve = json!({"id": id, "answer": "approve"});
    let bytes = approve.to_string().into_bytes();
    let deny_bytes = json!({"id": id, "answer": "deny"}).to_string().into_bytes();
    let forged_key = {
        let mut message = format!("answer.{}.", now_s()).into_bytes();
        message.extend_from_slice(&bytes);
        format!(
            "t={},v1={}",
            now_s(),
            hex(&hmac_sha256(b"not-the-secret", &message))
        )
    };
    let mut accepted = Vec::new();
    for (case, header) in [
        ("signed with another key", forged_key),
        (
            "signed for the request direction",
            signature("request", now_s(), &bytes),
        ),
        ("an hour old", signature("answer", now_s() - 3600, &bytes)),
        ("an hour ahead", signature("answer", now_s() + 3600, &bytes)),
        (
            "over another body (a deny)",
            signature("answer", now_s(), &deny_bytes),
        ),
        ("no v1", format!("t={}", now_s())),
        ("empty", String::new()),
        (
            "the request's own signature, replayed",
            delivered
                .header("callgate-signature")
                .expect("a signature")
                .to_owned(),
        ),
    ] {
        let status = post_signed(&listen, &id, &approve, header).await;
        if (200..300).contains(&status) {
            accepted.push(format!("{case}: {status}"));
        }
    }
    let pending_after = setup.pending().len();
    let refunded_after = setup.received("refund");
    let (status, _) = answer(&listen, &id, &json!({"id": id, "answer": "deny"})).await;
    let _ = call.await;
    crate::approval_flows::stop(child, client).await;

    assert!(accepted.is_empty(), "forged answers accepted: {accepted:?}");
    assert_eq!(pending_after, 1, "the request stays pending");
    assert_eq!(refunded_after, 0, "a forged answer made the call");
    assert_eq!(status, 204, "the real answer still decides");
    assert_eq!(setup.received("refund"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tru_002_approval_an_answer_for_another_request_approves_nothing() {
    // A validly signed answer whose body names one request, posted to
    // another's path; and one request's answer replayed after it was
    // decided, while the other is still open. The identical call would join
    // the open request (APP-002), so the second call refunds another order.
    let receiver = receiver(0).await;
    let listen = format!("127.0.0.1:{}", free_port());
    let setup = callback_setup(&receiver, &listen, "[\"callback\"]", "60s");
    let (child, client) = setup.serve_with((), Revision::V2026_07_28).await;
    let first = call_in_background(&client, "refund");
    let first_id = {
        let delivered = receiver.delivery(1).await;
        let request: Value = serde_json::from_slice(&delivered.body).expect("a request");
        request["id"].as_str().expect("id").to_owned()
    };
    let second = call_in_background_with(&client, "refund", json!({"order": "o-2"}));
    let second_id = {
        let delivered = receiver.delivery(2).await;
        let request: Value = serde_json::from_slice(&delivered.body).expect("a request");
        request["id"].as_str().expect("id").to_owned()
    };
    // The body names the first; the path the second.
    let approve_first = json!({"id": first_id, "answer": "approve"});
    let crossed = post_signed(
        &listen,
        &second_id,
        &approve_first,
        signature("answer", now_s(), approve_first.to_string().as_bytes()),
    )
    .await;
    let refunded_after_crossed = setup.received("refund");
    // Approve the first properly, then replay that exact answer at the
    // second's path and as itself.
    let (approved, _) = answer(&listen, &first_id, &approve_first).await;
    let _ = first.await;
    let replay_header = signature("answer", now_s(), approve_first.to_string().as_bytes());
    let replayed = post_signed(&listen, &first_id, &approve_first, replay_header).await;
    let still_pending = setup
        .pending()
        .iter()
        .any(|p| p["id"] == second_id.as_str());
    let (_, _) = answer(
        &listen,
        &second_id,
        &json!({"id": second_id, "answer": "deny"}),
    )
    .await;
    let _ = second.await;
    crate::approval_flows::stop(child, client).await;

    assert!(
        !(200..300).contains(&crossed),
        "a crossed answer was taken: {crossed}"
    );
    assert_eq!(refunded_after_crossed, 0);
    assert_eq!(approved, 204);
    // The replay may be refused or taken as a no-op; either way it decides
    // nothing new: the second request stays pending, one call is made.
    let _ = replayed;
    assert!(
        still_pending,
        "the second request was decided by another's answer"
    );
    assert_eq!(
        setup.received("refund"),
        1,
        "exactly the approved call was made"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tru_002_approval_a_grant_beyond_the_offer_is_refused() {
    // Signed answers that try to widen what is approved: a constraint key
    // callgate never offered, a grant for another item, an unknown scope, an
    // expiry past the cap. Each is `invalid_answer`; the request stays
    // pending, and no call is made until the real deny.
    let receiver = receiver(0).await;
    let listen = format!("127.0.0.1:{}", free_port());
    let setup = callback_setup(&receiver, &listen, "[\"callback\"]", "60s");
    let (child, client) = setup.serve_with((), Revision::V2026_07_28).await;
    let call = call_in_background(&client, "refund");
    let delivered = receiver.delivery(1).await;
    let request: Value = serde_json::from_slice(&delivered.body).expect("a request");
    let id = request["id"].as_str().expect("id").to_owned();
    let mut taken = Vec::new();
    for (case, body) in [
        (
            "a key never offered",
            json!({"id": id, "answer": "grant", "item": 1, "scope": "run",
                   "constraints": {"tool": "svc.*"}}),
        ),
        (
            "another item",
            json!({"id": id, "answer": "grant", "item": 2, "scope": "run", "constraints": {}}),
        ),
        (
            "an unknown scope",
            json!({"id": id, "answer": "grant", "item": 1, "scope": "forever",
                   "constraints": {}}),
        ),
        (
            "past the cap",
            json!({"id": id, "answer": "grant", "item": 1, "scope": "conversation",
                   "constraints": {}, "expires": "3650d"}),
        ),
        (
            "approve with a grant for a tool",
            json!({"id": id, "answer": "approve",
                   "grants": [{"item": 1, "scope": "run", "constraints": {},
                               "tool": "svc.ping"}]}),
        ),
    ] {
        let (status, body) = answer(&listen, &id, &body).await;
        if (200..300).contains(&status) {
            taken.push(format!("{case}: {status} {body}"));
        }
    }
    let pending = setup.pending().len();
    let refunded = setup.received("refund");
    let _ = answer(&listen, &id, &json!({"id": id, "answer": "deny"})).await;
    let _ = call.await;
    crate::approval_flows::stop(child, client).await;

    assert!(taken.is_empty(), "widened answers taken: {taken:?}");
    assert_eq!(pending, 1);
    assert_eq!(refunded, 0);
}
