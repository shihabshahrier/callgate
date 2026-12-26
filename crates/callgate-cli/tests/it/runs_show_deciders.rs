//! JRN-002 (#528): `callgate runs show --json` drops nothing a decision
//! entry records about who or what decided a call (the architect's ruling on
//! #528, 8082030586). `docs/reference/cli.md` ("`runs show`", "Phase 2
//! adds") documents:
//!
//! - "`decision` is the call's last decision. When the call asked first, it
//!   also has `"asked": {"decision_id", "rules", "code"}`, from the ask's own
//!   decision record (#238 item 2)."
//! - "A decision has `approval_id` or `grant_id` when an approval or a grant
//!   allowed it." The page's example decision ends with `"allowed_by":
//!   "rule"`. The ruling widens it: a decision has `approval_id` when an
//!   approval request decided it (allowed, denied or expired) or the run's
//!   plan allowed it.
//! - data.md, "Phase 2 records": a decision's `allowed_by` is `rule`, `plan`,
//!   `approval` or `grant` on an allow, and absent on an ask or a deny. An
//!   ask in a run whose approved plan did not answer it has `plan:
//!   {"approval_id", "state"}`; the view shows it where it shows the ask
//!   (criterion 5 of the ruling).
//!
//! The journal records each of these on the call's decision entries
//! (`decision_data` in callgate-journal). Each test checks named values,
//! then [`assert_decisions_as_journaled`] checks every shown call against its
//! decision entries in the journal. The server and the policy are
//! `approval_flows`': `svc.ping` is allowed by rule `ping`, and `svc.refund`
//! is asked about by rule `refunds`. The grant case is in
//! `scoped_grants.rs`.
//!
//! The text view shows the ask too, on a line of the call's own (the
//! architect on #447, 8081748108); its wording is the builder's, so the
//! tests ask only for a line that says `asked` and names the ask's rule
//! (and its plan's state, when it has one).

use std::path::Path;

use callgate_journal::EntryKind;
use serde_json::{Value, json};

use crate::approval_flows::{
    Setup, call_in_background, call_in_background_with, id_of, script_in_background, stop, text,
};
use crate::support::{Run, journal_entries};

/// The terminal channel, a request answered within a minute.
const TERMINAL: &str = "channels = [\"terminal\"]\ntimeout = \"60s\"";

/// Every call `runs show --json` gives, with its run's id, for every run
/// that `runs list --json` lists. `callgate` runs one `callgate` command.
pub(crate) fn shown_calls(callgate: impl Fn(&[&str]) -> Run) -> Vec<(String, Value)> {
    let listed = callgate(&["runs", "list", "--json"]);
    assert_eq!(listed.code, Some(0), "runs list: {}", listed.stderr);
    let listed: Value = serde_json::from_str(&listed.stdout).expect("runs list --json");
    let mut calls = Vec::new();
    for run in listed["runs"].as_array().expect("a runs array") {
        let id = run["id"].as_str().expect("a run id").to_owned();
        let shown = callgate(&["runs", "show", &id, "--json"]);
        assert_eq!(shown.code, Some(0), "runs show {id}: {}", shown.stderr);
        let shown: Value = serde_json::from_str(&shown.stdout).expect("runs show --json");
        for call in shown["calls"].as_array().expect("a calls array") {
            calls.push((id.clone(), call.clone()));
        }
    }
    calls
}

/// The decision of the one shown call of `tool`.
#[track_caller]
pub(crate) fn decision_of<'a>(calls: &'a [(String, Value)], tool: &str) -> &'a Value {
    let of_tool: Vec<&Value> = calls
        .iter()
        .filter(|(_, call)| call["tool"] == tool)
        .map(|(_, call)| call)
        .collect();
    assert_eq!(of_tool.len(), 1, "one call of {tool}: {calls:?}");
    &of_tool[0]["decision"]
}

/// The lines `runs show <run_id>` (the text view) gives for its one call of
/// `tool`: from the call's own line to the next call's.
#[track_caller]
pub(crate) fn text_of_call(
    callgate: impl Fn(&[&str]) -> Run,
    run_id: &str,
    tool: &str,
) -> Vec<String> {
    let shown = callgate(&["runs", "show", run_id]);
    assert_eq!(shown.code, Some(0), "runs show {run_id}: {}", shown.stderr);
    let mut block: Vec<String> = Vec::new();
    let mut found = 0;
    let mut inside = false;
    for line in shown.stdout.lines() {
        if line.starts_with("  #") {
            inside = line.split_whitespace().nth(1) == Some(tool);
            found += usize::from(inside);
        } else if !line.starts_with("     ") {
            inside = false;
        }
        if inside {
            block.push(line.to_owned());
        }
    }
    assert_eq!(found, 1, "one call of {tool} in:\n{}", shown.stdout);
    block
}

/// Checks that the text view's lines for a call say it asked, naming `rule`.
#[track_caller]
fn assert_text_shows_the_ask(block: &[String], rule: &str) {
    assert!(
        block
            .iter()
            .skip(1)
            .any(|line| line.contains("asked") && line.contains(rule)),
        "no line says the call asked, by {rule}:\n{}",
        block.join("\n")
    );
}

/// The run of the one shown call of `tool`.
#[track_caller]
fn run_of<'a>(calls: &'a [(String, Value)], tool: &str) -> &'a str {
    let runs: Vec<&str> = calls
        .iter()
        .filter(|(_, call)| call["tool"] == tool)
        .map(|(run, _)| run.as_str())
        .collect();
    assert_eq!(runs.len(), 1, "one call of {tool}: {calls:?}");
    runs[0]
}

/// Checks each shown call's decision against its decision entries in the
/// journal at `dir`:
/// - the verdict is the last entry's;
/// - `allowed_by`, `approval_id`, `grant_id` and `plan` are the last
///   entry's, whatever its verdict, and absent where it has none;
/// - `asked` is `{decision_id, rules, code}` of the last `ask` entry before
///   the last entry, with that entry's `plan` when it has one, and absent
///   when the call never asked (or its last entry is the ask).
pub(crate) async fn assert_decisions_as_journaled(dir: &Path, calls: &[(String, Value)]) {
    let entries = journal_entries(dir).await;
    let mut checked = 0;
    for (run_id, call) in calls {
        let decided: Vec<&Value> = entries
            .iter()
            .filter(|e| {
                e.kind == EntryKind::Decision
                    && e.run_id == *run_id
                    && e.data["sequence"] == call["seq"]
            })
            .map(|e| &e.data)
            .collect();
        let Some((last, before)) = decided.split_last() else {
            continue;
        };
        let shown = &call["decision"];
        assert_eq!(
            shown["verdict"], last["verdict"],
            "{call}\njournaled: {last}"
        );
        for key in ["allowed_by", "approval_id", "grant_id", "plan"] {
            assert_eq!(
                shown.get(key),
                last.get(key),
                "{key} of {call}\njournaled: {last}"
            );
        }
        match before.iter().rev().find(|d| d["verdict"] == "ask") {
            Some(ask) => {
                let mut asked = json!({
                    "decision_id": ask["decision_id"],
                    "rules": ask["rules"],
                    "code": ask["code"],
                });
                if let Some(plan) = ask.get("plan") {
                    asked["plan"] = plan.clone();
                }
                assert_eq!(
                    shown.get("asked"),
                    Some(&asked),
                    "{call}\nthe ask journaled: {ask}"
                );
            }
            None => assert!(shown.get("asked").is_none(), "asked on {call}"),
        }
        checked += 1;
    }
    assert!(checked > 0, "no shown call has a decision: {calls:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_002_runs_show_names_the_approval_that_allowed_an_asked_call() {
    let setup = Setup::new(TERMINAL, "");
    let (child, client) = setup.serve().await;
    let call = call_in_background(&client, "refund");
    let id = id_of(&setup.one_pending().await);
    let approved = setup.callgate(&["approvals", "approve", &id]);
    assert_eq!(approved.code, Some(0), "approve: {}", approved.stderr);
    let answer = call.await.expect("task");
    assert_eq!(text(&answer), "refunded");
    stop(child, client).await;

    let calls = shown_calls(|args| setup.callgate(args));
    let refund = decision_of(&calls, "svc.refund");
    assert_eq!(refund["verdict"], "allow", "{refund}");
    assert_eq!(refund["allowed_by"], "approval", "{refund}");
    assert_eq!(refund["approval_id"], json!(id), "{refund}");
    assert!(refund.get("grant_id").is_none(), "{refund}");
    assert_eq!(refund["asked"]["rules"], json!(["refunds"]), "{refund}");
    assert!(
        refund["asked"]["decision_id"]
            .as_str()
            .is_some_and(|d| !d.is_empty()),
        "{refund}"
    );
    let block = text_of_call(
        |args| setup.callgate(args),
        run_of(&calls, "svc.refund"),
        "svc.refund",
    );
    assert_text_shows_the_ask(&block, "refunds");
    assert_decisions_as_journaled(setup.path(), &calls).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_002_runs_show_keeps_the_ask_of_a_denied_call() {
    let setup = Setup::new(TERMINAL, "");
    let (child, client) = setup.serve().await;
    let call = call_in_background(&client, "refund");
    let id = id_of(&setup.one_pending().await);
    let denied = setup.callgate(&["approvals", "deny", &id]);
    assert_eq!(denied.code, Some(0), "deny: {}", denied.stderr);
    let answer = call.await.expect("task");
    assert_eq!(
        answer.error_code().as_deref(),
        Some("approval_denied"),
        "{}",
        text(&answer)
    );
    stop(child, client).await;

    let calls = shown_calls(|args| setup.callgate(args));
    let refund = decision_of(&calls, "svc.refund");
    assert_eq!(refund["verdict"], "deny", "{refund}");
    assert_eq!(refund["code"], "approval_denied", "{refund}");
    assert!(refund.get("allowed_by").is_none(), "{refund}");
    // The ruling on #528: the request that refused it is named too.
    assert_eq!(refund["approval_id"], json!(id), "{refund}");
    assert_eq!(refund["asked"]["rules"], json!(["refunds"]), "{refund}");
    let block = text_of_call(
        |args| setup.callgate(args),
        run_of(&calls, "svc.refund"),
        "svc.refund",
    );
    assert_text_shows_the_ask(&block, "refunds");
    assert_decisions_as_journaled(setup.path(), &calls).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_002_runs_show_says_the_rules_allowed_a_call_nobody_asked_about() {
    let setup = Setup::new(TERMINAL, "");
    let (child, client) = setup.serve().await;
    let answer = call_in_background_with(&client, "ping", json!({}))
        .await
        .expect("task");
    assert_eq!(text(&answer), "pong");
    stop(child, client).await;

    let calls = shown_calls(|args| setup.callgate(args));
    let ping = decision_of(&calls, "svc.ping");
    assert_eq!(ping["verdict"], "allow", "{ping}");
    assert_eq!(ping["rules"], json!(["ping"]), "{ping}");
    assert_eq!(ping["allowed_by"], "rule", "{ping}");
    for key in ["approval_id", "grant_id", "asked"] {
        assert!(ping.get(key).is_none(), "{key} on {ping}");
    }
    let block = text_of_call(
        |args| setup.callgate(args),
        run_of(&calls, "svc.ping"),
        "svc.ping",
    );
    assert!(
        !block.iter().any(|line| line.contains("asked")),
        "a call nobody asked about says asked:\n{}",
        block.join("\n")
    );
    assert_decisions_as_journaled(setup.path(), &calls).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_002_runs_show_names_the_plan_that_allowed_a_call() {
    // APP-001: the approved plan approves the literal refund, so the script
    // runs to its end with no second request.
    let setup = Setup::new(TERMINAL, "");
    let (child, client) = setup.serve().await;
    let script = script_in_background(
        &client,
        "print(svc.ping())\nprint(svc.refund(order='o-1'))\n",
    );
    let pending = setup.one_pending().await;
    assert_eq!(pending["kind"], "plan", "{pending}");
    let plan = id_of(&pending);
    let approved = setup.callgate(&["approvals", "approve", &plan]);
    assert_eq!(approved.code, Some(0), "approve: {}", approved.stderr);
    let answer = script.await.expect("task");
    let output = answer
        .value()
        .and_then(|v| v["output"].as_str().map(str::to_owned));
    assert_eq!(
        output.as_deref(),
        Some("pong\nrefunded\n"),
        "{}",
        text(&answer)
    );
    stop(child, client).await;

    let calls = shown_calls(|args| setup.callgate(args));
    let refund = decision_of(&calls, "svc.refund");
    assert_eq!(refund["verdict"], "allow", "{refund}");
    assert_eq!(refund["allowed_by"], "plan", "{refund}");
    assert_eq!(refund["approval_id"], json!(plan), "{refund}");
    assert!(refund.get("grant_id").is_none(), "{refund}");
    let ping = decision_of(&calls, "svc.ping");
    assert_eq!(ping["verdict"], "allow", "{ping}");
    assert!(ping.get("allowed_by").is_some(), "{ping}");
    assert_decisions_as_journaled(setup.path(), &calls).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_002_runs_show_gives_the_plan_that_did_not_answer_an_ask() {
    // Criterion 5 of the ruling on #528. The refund's argument is dynamic,
    // so the approved plan cannot bind it (APP-001): the refund asks, and
    // its ask records the plan's request and `unbound` (data.md, "Phase 2
    // records"). Once approved, the call shows that ask, plan included, in
    // `asked`, and the text view's ask line gives the plan's state.
    let setup = Setup::new(TERMINAL, "");
    let (child, client) = setup.serve().await;
    let script = script_in_background(
        &client,
        "print(svc.ping())\nprint(svc.refund(order='o-' + '1'))\n",
    );
    let (plan, _) = setup.approve_plan().await;
    let pending = setup.one_pending().await;
    assert_eq!(pending["kind"], "call", "{pending}");
    let id = id_of(&pending);
    let approved = setup.callgate(&["approvals", "approve", &id]);
    assert_eq!(approved.code, Some(0), "approve: {}", approved.stderr);
    let answer = script.await.expect("task");
    let output = answer
        .value()
        .and_then(|v| v["output"].as_str().map(str::to_owned));
    assert_eq!(
        output.as_deref(),
        Some("pong\nrefunded\n"),
        "{}",
        text(&answer)
    );
    stop(child, client).await;

    let calls = shown_calls(|args| setup.callgate(args));
    let refund = decision_of(&calls, "svc.refund");
    assert_eq!(refund["verdict"], "allow", "{refund}");
    assert_eq!(refund["allowed_by"], "approval", "{refund}");
    assert_eq!(refund["approval_id"], json!(id), "{refund}");
    assert!(refund.get("plan").is_none(), "{refund}");
    assert_eq!(refund["asked"]["rules"], json!(["refunds"]), "{refund}");
    assert_eq!(
        refund["asked"]["plan"],
        json!({"approval_id": plan, "state": "unbound"}),
        "{refund}"
    );
    let block = text_of_call(
        |args| setup.callgate(args),
        run_of(&calls, "svc.refund"),
        "svc.refund",
    );
    assert!(
        block.iter().skip(1).any(|line| line.contains("asked")
            && line.contains("refunds")
            && line.contains("unbound")),
        "no ask line gives the plan's state:\n{}",
        block.join("\n")
    );
    assert_decisions_as_journaled(setup.path(), &calls).await;
}

/// #528, criterion 3: the text view says who decided each call, in words
/// pinned by a snapshot. One `serve`: a refund approved, a refund denied,
/// a ping the rules allowed, each its own run. For each, the call's lines
/// that say how it was decided: the decision (its labels left out, which
/// `jrn_002_runs_show_text` pins), who allowed or decided it, and the ask
/// it answered. Ids are replaced by what they name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_002_runs_show_text_says_who_decided_each_call() {
    let setup = Setup::new(TERMINAL, "");
    let (child, client) = setup.serve().await;
    let mut ids = Vec::new();
    for (verb, case) in [("approve", "approved"), ("deny", "denied")] {
        let call = call_in_background(&client, "refund");
        let id = id_of(&setup.one_pending().await);
        let answered = setup.callgate(&["approvals", verb, &id]);
        assert_eq!(answered.code, Some(0), "{verb}: {}", answered.stderr);
        let _ = call.await.expect("task");
        ids.push((id, case));
    }
    let answer = call_in_background_with(&client, "ping", json!({}))
        .await
        .expect("task");
    assert_eq!(text(&answer), "pong");
    stop(child, client).await;

    let calls = shown_calls(|args| setup.callgate(args));
    let mut shown = String::new();
    for (id, case) in &ids {
        let (run, call) = calls
            .iter()
            .find(|(_, call)| call["decision"].get("approval_id") == Some(&json!(id)))
            .unwrap_or_else(|| panic!("no call decided by {id}: {calls:?}"));
        let ask = call["decision"]["asked"]["decision_id"]
            .as_str()
            .unwrap_or_else(|| panic!("no ask on {call}"));
        shown.push_str(case);
        shown.push('\n');
        for line in decided_lines(&setup, run, "svc.refund") {
            shown.push_str(
                &line
                    .replace(id.as_str(), "[APPROVAL]")
                    .replace(ask, "[ASK]"),
            );
            shown.push('\n');
        }
    }
    shown.push_str("rule\n");
    for line in decided_lines(&setup, run_of(&calls, "svc.ping"), "svc.ping") {
        shown.push_str(&line);
        shown.push('\n');
    }
    insta::assert_snapshot!("jrn_002_runs_show_text_says_who_decided_each_call", shown);
}

/// The text view's lines for the one call of `tool` in `run` that say how
/// it was decided, the decision's labels cut off.
fn decided_lines(setup: &Setup, run: &str, tool: &str) -> Vec<String> {
    text_of_call(|args| setup.callgate(args), run, tool)
        .into_iter()
        .skip(1)
        .filter(|line| !line.starts_with("     arguments") && !line.starts_with("     result"))
        .map(|line| match line.find(", labels ") {
            Some(at) if line.starts_with("     decision") => line[..at].to_owned(),
            _ => line,
        })
        .collect()
}
