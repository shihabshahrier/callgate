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
/// `header`: the status and the body the listener gives.
async fn post_signed(listen: &str, path_id: &str, body: &Value, header: String) -> (u16, Value) {
    let bytes = body.to_string().into_bytes();
    post(
        listen,
        &format!("/approvals/{path_id}"),
        None,
        &[("Callgate-Signature", header)],
        &bytes,
    )
    .await
}

/// Whether the listener refused with `status`, `code`, and a message that
/// holds `reason`; if not, what it gave.
fn refused_as(got: &(u16, Value), status: u16, code: &str, reason: &str) -> Result<(), String> {
    let (got_status, body) = got;
    let message = body["message"].as_str().unwrap_or_default();
    if *got_status == status && body["code"] == code && message.contains(reason) {
        Ok(())
    } else {
        Err(format!("{got_status} {body}"))
    }
}

/// The listener's text for an answer whose signature does not verify.
const NOT_VERIFIED: &str = "the answer's Callgate-Signature does not verify";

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
    // One reading of the clock, so the forged signature is refused for its
    // key and never for a second's edge between two readings.
    let forged_key = {
        let t = now_s();
        let mut message = format!("answer.{t}.").into_bytes();
        message.extend_from_slice(&bytes);
        format!(
            "t={t},v1={}",
            hex(&hmac_sha256(b"not-the-secret", &message))
        )
    };
    let mut wrong = Vec::new();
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
        let got = post_signed(&listen, &id, &approve, header).await;
        if let Err(got) = refused_as(&got, 400, "invalid_answer", NOT_VERIFIED) {
            wrong.push(format!("{case}: {got}"));
        }
    }
    let pending_after = setup.pending().len();
    let refunded_after = setup.received("refund");
    let (status, _) = answer(&listen, &id, &json!({"id": id, "answer": "deny"})).await;
    let _ = call.await;
    crate::approval_flows::stop(child, client).await;

    assert!(
        wrong.is_empty(),
        "forged answers not refused as unverified: {wrong:?}"
    );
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
    // Each is refused for what it is: the crossed answer and the replay at
    // the second's path as `invalid_answer` (the body's id is not the
    // path's), the replay as itself as `approval_decided`.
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
    let replayed_at_second = post_signed(
        &listen,
        &second_id,
        &approve_first,
        signature("answer", now_s(), approve_first.to_string().as_bytes()),
    )
    .await;
    let replayed = post_signed(
        &listen,
        &first_id,
        &approve_first,
        signature("answer", now_s(), approve_first.to_string().as_bytes()),
    )
    .await;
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

    const NOT_THE_PATH: &str = "the answer's `id` is not the one in the path";
    refused_as(&crossed, 400, "invalid_answer", NOT_THE_PATH)
        .unwrap_or_else(|got| panic!("the crossed answer: {got}"));
    assert_eq!(refunded_after_crossed, 0);
    assert_eq!(approved, 204);
    refused_as(&replayed_at_second, 400, "invalid_answer", NOT_THE_PATH)
        .unwrap_or_else(|got| panic!("the replay at the second's path: {got}"));
    refused_as(&replayed, 409, "approval_decided", "")
        .unwrap_or_else(|got| panic!("the replay as itself: {got}"));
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
    // expiry past the cap, a grant entry that names a tool. Each is 400
    // `invalid_answer` for the reason it names; the request stays pending,
    // and no call is made. A direct call offers a grant for the
    // conversation only, so each case asks for that scope unless the scope
    // is what it tests. The valid grant at the end is taken, so the request
    // did offer one.
    let receiver = receiver(0).await;
    let listen = format!("127.0.0.1:{}", free_port());
    let setup = callback_setup(&receiver, &listen, "[\"callback\"]", "60s");
    let (child, client) = setup.serve_with((), Revision::V2026_07_28).await;
    let call = call_in_background(&client, "refund");
    let delivered = receiver.delivery(1).await;
    let request: Value = serde_json::from_slice(&delivered.body).expect("a request");
    let id = request["id"].as_str().expect("id").to_owned();
    let mut wrong = Vec::new();
    for (case, body, reason) in [
        (
            "a key never offered",
            json!({"id": id, "answer": "grant", "item": 1, "scope": "conversation",
                   "constraints": {"tool": "svc.*"}}),
            "item 1's grant names constraints it was not offered as they are",
        ),
        (
            "another item",
            json!({"id": id, "answer": "grant", "item": 2, "scope": "conversation",
                   "constraints": {}}),
            "the request has no item 2",
        ),
        (
            "an unknown scope",
            json!({"id": id, "answer": "grant", "item": 1, "scope": "forever",
                   "constraints": {}}),
            "a grant's `scope` is not `run` or `conversation`",
        ),
        (
            "past the cap",
            json!({"id": id, "answer": "grant", "item": 1, "scope": "conversation",
                   "constraints": {}, "expires": "3650d"}),
            "item 1's grant expires past its scope's cap",
        ),
        (
            "approve with a grant for a tool",
            json!({"id": id, "answer": "approve",
                   "grants": [{"item": 1, "scope": "conversation", "constraints": {},
                               "tool": "svc.ping"}]}),
            "the answer has a key this form does not take",
        ),
    ] {
        let got = answer(&listen, &id, &body).await;
        if let Err(got) = refused_as(&got, 400, "invalid_answer", reason) {
            wrong.push(format!("{case}: {got}"));
        }
    }
    let pending = setup.pending().len();
    let refunded = setup.received("refund");
    let (granted, body) = answer(
        &listen,
        &id,
        &json!({"id": id, "answer": "grant", "item": 1, "scope": "conversation",
                "constraints": {"order": "o-1"}}),
    )
    .await;
    let made = call.await.expect("the call's task");
    crate::approval_flows::stop(child, client).await;

    assert!(
        wrong.is_empty(),
        "widened answers not refused for their reason: {wrong:?}"
    );
    assert_eq!(pending, 1);
    assert_eq!(refunded, 0);
    assert_eq!(granted, 204, "the valid grant: {body}");
    assert!(
        !made.failed(),
        "the granted call: {}",
        crate::approval_flows::text(&made)
    );
    assert_eq!(setup.received("refund"), 1, "the granted call, once");
}
