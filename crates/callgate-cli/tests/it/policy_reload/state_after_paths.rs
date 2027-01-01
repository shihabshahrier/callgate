//! #823 (GAT-005, APP-004, APP-008): a call is decided with the state read
//! after its protected-path check. Each row holds that check at the test
//! stage `path_checking`, which a call over 1 MiB comes to, changes what the
//! decision reads, lets the check go on, and reads the decision's record.
//! Nothing here waits for a time to pass: the clock of the expiry row is the
//! test clock.

use super::*;

/// The number of a script's call, which a row writes into its code.
const N: u64 = 9001;

/// More text than is checked on `serve`'s async threads.
fn large() -> Value {
    json!({"pad": "x".repeat(1_100_000)})
}

/// A large `svc.send` as a script's call.
fn large_send() -> String {
    format!("svc.send(n={N}, pad='x' * 1100000)")
}

/// A refund asks, and the one grant a person gives covers its conversation.
async fn granted(setup: &Setup, serve: &Serve<'_>, conversation: &str) {
    let (_, asked) = serve.begin(conversation, "svc.refund", json!({}));
    setup.grant(&setup.asked("call").await).await;
    let answer = asked.await.expect("the call");
    assert_eq!(refused(&answer), None, "{answer}");
}

/// The large refund of number `n` asked a person, who says no: nothing but
/// the small one before it was sent. Its answer, for the row to read.
async fn assert_asked(setup: &Setup, n: u64, answer: JoinHandle<Value>) -> Value {
    let decided = setup.decision(n).await;
    assert_eq!(decided["verdict"], "ask", "{decided}");
    assert!(decided["grant_id"].is_null(), "{decided}");
    let id = setup.asked("call").await;
    let denied = setup.callgate(&["approvals", "deny", &id]);
    assert_eq!(denied.code, Some(0), "{}", denied.stderr);
    let answer = answer.await.expect("the call");
    assert_eq!(setup.received("refund"), 1, "{answer}");
    answer
}

fn refunds_ask() -> String {
    policy(&[&rule("refunds", "svc.refund", "ask")])
}

#[rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_grant_revoked_during_the_path_check_answers_no_call(
    #[values("direct", "script")] how: &str,
) {
    let setup = Setup::new();
    let stage = Stage::new(&setup, "path_checking");
    let conf = setup.asking("5m", refunds_ask());
    let serve = setup.serve_with(&conf, &[stage.env()]).await;
    granted(&setup, &serve, "script").await;

    let (n, answer) = if how == "direct" {
        serve.begin("script", "svc.refund", large())
    } else {
        serve.sandbox().await;
        // Through an alias, which the plan cannot follow, so the call asks
        // when it is made.
        let code = format!(
            "refund = svc.refund\n\
             try:\n\
             \x20   print(refund(n={N}, pad='x' * 1100000))\n\
             except PermissionError:\n\
             \x20   print('refused')\n"
        );
        (N, serve.script(&code))
    };
    stage.held().await;
    let grant = setup.grants().remove(0);
    let id = grant["grant_id"].as_str().expect("an id");
    let revoked = setup.callgate(&["grants", "revoke", id]);
    assert_eq!(revoked.code, Some(0), "{}", revoked.stderr);
    stage.put("release");

    let answer = assert_asked(&setup, n, answer).await;
    serve.stop().await;
    if how == "direct" {
        assert_eq!(refused(&answer), Some("approval_denied"), "{answer}");
    } else {
        assert!(text(&answer).contains("refused"), "{answer}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_grant_that_ends_during_the_path_check_answers_no_call() {
    let setup = Setup::new();
    let stage = Stage::new(&setup, "path_checking");
    let conf = setup.asking("5m", refunds_ask());
    // The clock stands at the time it is, since the answer comes from
    // another process, and then two hours on: the grant lasts one.
    let clock = setup.path().join("clock");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("past 1970")
        .as_millis();
    let now = u64::try_from(now).expect("a time");
    let set = |ms: u64| {
        let at = callgate::runs::rfc3339(ms).expect("a time");
        let new = setup.path().join("clock.new");
        std::fs::write(&new, at).expect("write the clock");
        std::fs::rename(&new, &clock).expect("set the clock");
    };
    set(now);
    let env = [
        stage.env(),
        ("CALLGATE_TEST_CLOCK", clock.display().to_string()),
    ];
    let serve = setup.serve_with(&conf, &env).await;
    granted(&setup, &serve, "asking").await;

    let (n, answer) = serve.begin("asking", "svc.refund", large());
    stage.held().await;
    set(now + 2 * 3_600_000);
    stage.put("release");

    let decided = setup.decision(n).await;
    assert_eq!(decided["verdict"], "ask", "{decided}");
    assert!(decided["grant_id"].is_null(), "{decided}");
    assert_eq!(setup.received("refund"), 1, "{decided}");
    answer.abort();
}

#[rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_005_a_label_the_conversation_gains_during_the_path_check_is_decided_with(
    #[values("direct", "script")] how: &str,
) {
    let setup = Setup::new();
    let stage = Stage::new(&setup, "path_checking");
    let conf = setup.conf(policy(&[
        &label("svc.read", "untrusted"),
        &label("svc.send", "egress"),
        &rule_when(
            "no-egress",
            r#"conv.seen("untrusted") && "egress" in tool.sinks"#,
            "deny",
        ),
    ]));
    let serve = setup.serve_with(&conf, &[stage.env()]).await;
    let (n, answer) = if how == "direct" {
        serve.begin("script", "svc.send", large())
    } else {
        serve.sandbox().await;
        (N, serve.script(&format!("print({})\n", large_send())))
    };
    stage.held().await;
    let (_, read) = serve.call("script", "svc.read").await;
    assert_eq!(refused(&read), None, "{read}");
    stage.put("release");

    let decided = setup.decision(n).await;
    assert_eq!(
        decided["conversation_taint"],
        json!(["untrusted"]),
        "{decided}"
    );
    assert_eq!(decided["verdict"], "deny", "{decided}");
    assert_eq!(decided["rules"], json!(["base", "no-egress"]), "{decided}");
    let answer = answer.await.expect("the call");
    serve.stop().await;
    assert_eq!(setup.received("send"), 0, "{answer}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_conversation_spent_during_the_path_check_refuses_the_call() {
    let setup = Setup::new();
    let stage = Stage::new(&setup, "path_checking");
    let conf = setup
        .conf(policy(&[&rule("no-refund", "svc.refund", "deny")]))
        .with("limits", "[limits]\ndenials_per_conversation = 2");
    let serve = setup.serve_with(&conf, &[stage.env()]).await;
    let (n, answer) = serve.begin("spent", "svc.send", large());
    stage.held().await;
    for _ in 0..2 {
        let (_, denied) = serve.call("spent", "svc.refund").await;
        assert_eq!(refused(&denied), Some("denied"), "{denied}");
    }
    stage.put("release");

    let decided = setup.decision(n).await;
    assert_eq!(decided["code"], "too_many_denials", "{decided}");
    let answer = answer.await.expect("the call");
    serve.stop().await;
    assert_eq!(refused(&answer), Some("too_many_denials"), "{answer}");
    assert_eq!(setup.received("send"), 0, "{answer}");
}

/// A batch's calls are all decided before any goes out, so a sibling's
/// result can come during a path check only when a call is decided again: an
/// answer given after a reload (GAT-009).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_004_a_label_the_run_reads_during_the_path_check_is_decided_with() {
    let setup = Setup::new();
    let stage = Stage::new(&setup, "path_checking");
    let mut sibling = Held::new(&setup, "sibling");
    let asks = [
        label("held.wait", "untrusted"),
        rule("sends", "svc.send", "ask"),
    ]
    .concat();
    let conf = setup.asking("5m", policy(&[&asks]));
    let serve = setup.serve_with(&conf, &[stage.env()]).await;
    serve.sandbox().await;
    // Through aliases, which the plan cannot follow, so the call asks when
    // it is made.
    let run = serve.script(&format!(
        "import asyncio\n\
         wait = held.wait\n\
         send = svc.send\n\
         print(await asyncio.gather(wait(op='read', path='{}'), {}))\n",
        sibling.path.display(),
        large_send().replacen("svc.send", "send", 1)
    ));
    // Its first decision, then the stage is as new for its second.
    stage.held().await;
    stage.put("release");
    let id = setup.asked("call").await;
    sibling.reached().await;
    for what in ["release", "held"] {
        std::fs::remove_file(stage.dir.join(format!("path_checking-{what}"))).expect("remove");
    }
    let new = policy(&[&asks, &rule("no-refund", "svc.refund", "deny")]);
    let new = serve.reload(&conf.policy(new)).await;
    setup.approve(&id);
    stage.held().await;
    sibling.release();
    let until = Instant::now() + LIMIT;
    while !setup
        .records(&["result"])
        .await
        .iter()
        .any(|(_, _, result)| result["labels_added"] == json!(["untrusted"]))
    {
        assert!(Instant::now() < until, "the sibling has no result");
        tokio::time::sleep(PAUSE).await;
    }
    stage.put("release");
    let answer = run.await.expect("the script");
    serve.stop().await;

    let decided = setup.decision(N).await;
    assert_eq!(decided["policy_hash"], new, "{decided}");
    assert_eq!(decided["run_taint"], json!(["untrusted"]), "{decided}");
    assert_eq!(decided["verdict"], "allow", "{decided}");
    assert_eq!(setup.received("send"), 1, "{answer}");
}

/// What the journal holds of a call does not depend on where it was cut off:
/// one that `serve` ends during its path check has its run's start and its
/// call record (criterion 4 of #823).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_call_cut_off_during_its_path_check_is_in_the_journal() {
    let setup = Setup::new();
    let stage = Stage::new(&setup, "path_checking");
    let serve = setup
        .serve_with(&setup.conf(policy(&[])), &[stage.env()])
        .await;
    let (n, answer) = serve.begin("cut-off", "svc.send", large());
    stage.held().await;
    // Its client leaves, so no answer comes.
    answer.abort();
    serve.stop().await;

    let calls = setup.records(&["call"]).await;
    let [(run, _, call)] = calls.as_slice() else {
        panic!("not one call: {} records", calls.len());
    };
    assert_eq!(call["arguments"]["n"], json!(n));
    let starts = setup.records(&["run_started"]).await;
    assert!(
        starts.iter().any(|(started, _, _)| started == run),
        "{run} has no start"
    );
    assert_eq!(setup.received("send"), 0);
}

/// Criterion 3 of #823: in a run with an approved plan a call is asked about
/// before it is decided, and its arguments are read for protected paths once
/// for both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_call_of_an_approved_plans_run_has_its_paths_checked_once() {
    let setup = Setup::new();
    let stage = Stage::new(&setup, "path_checking");
    let conf = setup.asking("5m", refunds_ask());
    let serve = setup.serve_with(&conf, &[stage.env()]).await;
    serve.sandbox().await;
    let run = serve.script(&format!("svc.refund(n=1)\nprint({})\n", large_send()));
    setup.approve(&setup.asked("plan").await);
    stage.held().await;
    // The mark goes before the check does, so a second check makes it again.
    let held = stage.dir.join("path_checking-held");
    std::fs::remove_file(&held).expect("remove");
    stage.put("release");
    let answer = run.await.expect("the script");
    serve.stop().await;

    let decided = setup.decision(N).await;
    assert_eq!(decided["verdict"], "allow", "{decided}");
    assert_eq!(setup.received("send"), 1, "{answer}");
    assert!(!held.exists(), "the arguments were read again");
}

/// Row 11 of #815: a plan's preview reads a site's known arguments for
/// protected paths, in a slot when they take more than the first count, and
/// then the taint the site is decided with (#823). A label the conversation
/// gains meanwhile denies the site, so the script never runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_label_gained_during_a_sites_path_check_is_previewed_with() {
    let setup = Setup::new();
    let stage = Stage::new(&setup, "path_checking");
    let conf = setup.asking(
        "5m",
        policy(&[
            &label("svc.read", "untrusted"),
            &label("svc.send", "egress"),
            &rule_when(
                "no-egress",
                r#"conv.seen("untrusted") && "egress" in tool.sinks"#,
                "deny",
            ),
        ]),
    );
    let serve = setup.serve_with(&conf, &[stage.env()]).await;
    serve.sandbox().await;
    // The argument is written out, so the preview knows it.
    let pad = "x".repeat(40_000);
    let run = serve.script(&format!("print(svc.send(n={N}, pad='{pad}'))\n"));
    stage.held().await;
    let (_, read) = serve.call("script", "svc.read").await;
    assert_eq!(refused(&read), None, "{read}");
    stage.put("release");
    let answer = run.await.expect("the script");
    serve.stop().await;

    assert_eq!(setup.received("send"), 0, "{answer}");
    let calls = setup.records(&["call"]).await;
    let sent = |call: &Value| call["arguments"]["n"] == json!(N);
    assert!(
        !calls.iter().any(|(_, _, call)| sent(call)),
        "the script ran: {answer}"
    );
}
