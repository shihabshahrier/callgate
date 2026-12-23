//! GAT-004 with APP-005: an approval request names, for each label of the
//! run's taint, the call that first added it (ruling 5 on #215), from the
//! taint the host keeps in the run's state.

use std::time::Duration;

use callgate_testkit::Revision;
use callgate_testkit::model::Answer;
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
        "svc.ping()\nsvc.ping()\ntry:\n    svc.refund(order='o-' + '1')\nexcept PermissionError:\n    print('denied')\n",
    );
    // The plan's request comes first (APP-001, ruling on #288): approved,
    // it does not approve the refund, whose argument is dynamic, and the
    // refund asks when it runs, with the run's taint.
    let plan = next_request(&mut lines).await;
    assert_eq!(plan["kind"], "plan", "{plan}");
    let plan_id = plan["id"].as_str().expect("id").to_owned();
    assert_eq!(
        setup.callgate(&["approvals", "approve", &plan_id]).code,
        Some(0)
    );
    let request = next_request(&mut lines).await;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_004_a_request_names_the_call_that_first_added_each_label() {
    // Ruling 5 on #215: each label names the call that FIRST added it, and
    // a label `callgate.read_output` carried in names the run that printed
    // the output. Run A pings (the pessimistic default's `private` and
    // `untrusted`) and prints enough to be kept under a handle. Run B reads
    // A's output, then pings: both labels came first from run A. Run C
    // pings, then reads A's output: both came first from C's own ping. A
    // later call that adds a label the run has replaces nothing.
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup.serve_with((), Revision::V2026_07_28).await;
    let mut watch = setup.watch(&["--json"]);
    let mut lines = tokio::io::BufReader::new(watch.stdout.take().expect("stdout")).lines();
    let kept = script_in_background(&client, "svc.ping()\nprint('x' * 100000)\n")
        .await
        .expect("the script's task");
    let Answer::Result(kept) = kept else {
        panic!("run A failed: {kept:?}");
    };
    let structured = kept.structured_content.clone().unwrap_or_default();
    let run_a = structured["run_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no run_id: {structured}"))
        .to_owned();
    let handle = structured["truncated"]["handle"]
        .as_str()
        .unwrap_or_else(|| panic!("no handle: {structured}"))
        .to_owned();
    let read = format!("callgate.read_output({handle:?}, offset=0, limit=10)\n");
    // The refund's argument is dynamic, so the plan, which comes first and
    // is approved, does not approve it, and it asks when it runs: with the
    // run's taint, `callgate.read_output`'s included (APP-001, ruling on
    // #288).
    let refund =
        "try:\n    svc.refund(order='o-' + '1')\nexcept PermissionError:\n    print('denied')\n";
    let both = "private content (svc.ping) and untrusted content (svc.ping)";
    for (code, why) in [
        (
            format!("{read}svc.ping()\n{refund}"),
            format!("run {run_a} in this conversation read {both}"),
        ),
        (
            format!("svc.ping()\n{read}{refund}"),
            format!("this run read {both}"),
        ),
    ] {
        let script = script_in_background(&client, &code);
        let plan = next_request(&mut lines).await;
        assert_eq!(plan["kind"], "plan", "{code}\n{plan}");
        let plan_id = plan["id"].as_str().expect("id").to_owned();
        assert_eq!(
            setup.callgate(&["approvals", "approve", &plan_id]).code,
            Some(0)
        );
        let request = next_request(&mut lines).await;
        assert_eq!(
            request["items"][0]["why"],
            why.as_str(),
            "{code}\n{request}"
        );
        let text = request["text"].as_str().unwrap_or_default();
        assert!(text.contains(&format!("why: {why}")), "{code}\n{text}");
        let id = request["id"].as_str().expect("id").to_owned();
        assert_eq!(setup.callgate(&["approvals", "deny", &id]).code, Some(0));
        let _ = script.await;
    }
    let _ = watch.start_kill();
    let _ = watch.wait().await;
    stop(child, client).await;
}

/// The next request `approvals watch --json` prints.
async fn next_request<R: tokio::io::AsyncBufRead + Unpin>(
    lines: &mut tokio::io::Lines<R>,
) -> Value {
    let line = tokio::time::timeout(Duration::from_secs(30), lines.next_line())
        .await
        .expect("a request in time")
        .expect("read")
        .expect("watch printed a line");
    serde_json::from_str(&line).expect("a JSON request")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_plans_items_name_what_the_script_may_read() {
    // The plan path (APP-001, criterion 4): before the script runs, every
    // source site counts as read before every sink site, so the refund's
    // item names the labels `svc.ping` (the pessimistic default's `private`
    // and `untrusted`) adds, as content the script may read: the site that
    // first adds each. Nothing has run.
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup.serve_with((), Revision::V2026_07_28).await;
    let mut watch = setup.watch(&["--json"]);
    let mut lines = tokio::io::BufReader::new(watch.stdout.take().expect("stdout")).lines();
    let script = script_in_background(&client, "x = svc.ping()\nsvc.refund(order='o-1')\n");
    let plan = next_request(&mut lines).await;
    let id = plan["id"].as_str().expect("id").to_owned();
    assert_eq!(setup.callgate(&["approvals", "deny", &id]).code, Some(0));
    let _ = script.await;
    let _ = watch.start_kill();
    let _ = watch.wait().await;
    stop(child, client).await;
    assert_eq!(plan["kind"], "plan", "{plan}");
    let refund = plan["items"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|item| item["tool"] == "svc.refund")
        .unwrap_or_else(|| panic!("no refund item: {plan}"));
    let why = "the script may read private content (svc.ping) and untrusted content (svc.ping)";
    assert_eq!(refund["why"], why, "{plan}");
    let text = plan["text"].as_str().unwrap_or_default();
    assert!(text.contains(&format!("why: {why}")), "{text}");
    assert_eq!(setup.received("ping") + setup.received("refund"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_004_a_request_names_the_labels_in_the_order_the_run_read_them() {
    // Ruling 5 on #215 keeps each label's first `(seq, tool)`, and the
    // request text in gate.md ("Approvals") and interface.md reads
    // "this run read untrusted content (github.get_issue) and private
    // content (github.get_file)": the order the calls added the labels, not
    // the labels' sorted order. `svc.ping` is labeled by its argument: an
    // `issue` ping adds `untrusted`, a `file` ping adds `private`, so a run
    // that pings for an issue and then for a file reads them in the
    // opposite of their sorted order.
    let labels = r#"
[[label]]
tools = ["svc.ping"]
add   = []

[[label]]
tools = ["svc.ping"]
when  = 'has(args.kind) && args.kind == "issue"'
add   = ["untrusted"]

[[label]]
tools = ["svc.ping"]
when  = 'has(args.kind) && args.kind == "file"'
add   = ["private"]
"#;
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"60s\"", labels);
    let (child, client) = setup.serve_with((), Revision::V2026_07_28).await;
    let mut watch = setup.watch(&["--json"]);
    let mut lines = tokio::io::BufReader::new(watch.stdout.take().expect("stdout")).lines();
    let script = script_in_background(
        &client,
        // `svc.ping` declares no `kind`, so EXE-005's type check refuses
        // `svc.ping(kind=...)` as an unknown argument before the run. The
        // labels read `args.kind`, which the server takes, so it is passed
        // unpacked, where the check does not look.
        "svc.ping(**{'kind': 'issue'})\nsvc.ping(**{'kind': 'file'})\ntry:\n    svc.refund(order='o-' + '1')\n\
         except PermissionError:\n    print('denied')\n",
    );
    // The plan's request comes first (APP-001, ruling on #288): approved,
    // it does not approve the refund, whose argument is dynamic, and the
    // refund asks when it runs, with the run's taint.
    let plan = next_request(&mut lines).await;
    assert_eq!(plan["kind"], "plan", "{plan}");
    let plan_id = plan["id"].as_str().expect("id").to_owned();
    assert_eq!(
        setup.callgate(&["approvals", "approve", &plan_id]).code,
        Some(0)
    );
    let request = next_request(&mut lines).await;
    assert_eq!(
        request["items"][0]["why"],
        "this run read untrusted content (svc.ping) and private content (svc.ping)",
        "{request}"
    );
    let id = request["id"].as_str().expect("id").to_owned();
    assert_eq!(setup.callgate(&["approvals", "deny", &id]).code, Some(0));
    let _ = script.await;
    let _ = watch.start_kill();
    let _ = watch.wait().await;
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_006_a_batched_ask_names_the_read_that_tainted_the_run() {
    // EXE-006 with GAT-004 (builder 2's point on #285): a gather of two
    // refunds after an untrusted read asks a request for each refund (K4 of
    // the review of #285), and each says why it asks, naming the read
    // (ruling 5 on #215), as a single ask does.
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup.serve_with((), Revision::V2026_07_28).await;
    let mut watch = setup.watch(&["--json"]);
    let mut lines = tokio::io::BufReader::new(watch.stdout.take().expect("stdout")).lines();
    let script = script_in_background(
        &client,
        "import asyncio\nsvc.ping()\ntry:\n\
         \x20   print(await asyncio.gather(svc.refund(order='o-' + '1'), svc.refund(order='o-' + '2')))\n\
         except PermissionError:\n    print('denied')\n",
    );
    // The plan's request comes first (APP-001, ruling on #288): approved,
    // it approves neither refund, whose argument is dynamic, and each asks
    // when it runs.
    let plan = next_request(&mut lines).await;
    assert_eq!(plan["kind"], "plan", "{plan}");
    let plan_id = plan["id"].as_str().expect("id").to_owned();
    assert_eq!(
        setup.callgate(&["approvals", "approve", &plan_id]).code,
        Some(0)
    );
    let mut ids = Vec::new();
    for _ in 0..2 {
        let line = tokio::time::timeout(Duration::from_secs(30), lines.next_line())
            .await
            .expect("a request in time")
            .expect("read")
            .expect("watch printed a line");
        let request: Value = serde_json::from_str(&line).expect("a JSON request");
        let items = request["items"].as_array().cloned().unwrap_or_default();
        assert_eq!(items.len(), 1, "a request for each refund: {request}");
        assert_eq!(
            items[0]["why"],
            "this run read private content (svc.ping) and untrusted content (svc.ping)",
            "{request}"
        );
        ids.push(request["id"].as_str().expect("id").to_owned());
    }
    for id in &ids {
        assert_eq!(setup.callgate(&["approvals", "deny", id]).code, Some(0));
    }
    let _ = script.await;
    let _ = watch.start_kill();
    let _ = watch.wait().await;
    stop(child, client).await;
}
