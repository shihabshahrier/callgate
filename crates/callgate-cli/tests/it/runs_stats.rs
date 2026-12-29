//! APP-009 (#698): `callgate runs stats` counts what the journal says about
//! approvals. The rows write journals entry by entry, chained as callgate
//! chains them, so each number has a known answer; one row reads the journal
//! of a real `serve`. The definitions are the design note's (8168552723) as
//! ruled in 8168656909.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use callgate_gate::{args_hash, canonical_json};
use callgate_journal::SqliteStore;
use serde_json::{Value, json};

use crate::approval_flows;
use crate::support::{Run, callgate_within};

/// 2026-12-28T00:00:00Z.
const T0: u64 = 1_798_416_000_000;
const LIMIT: Duration = Duration::from_secs(60);

type Row = (String, i64, &'static str, String, Option<String>, String);

/// A journal written entry by entry, in the order given.
#[derive(Default)]
struct Written {
    rows: Vec<Row>,
    /// Each run's next index and last hash.
    heads: HashMap<String, (i64, Option<String>)>,
}

impl Written {
    fn entry(&mut self, run: &str, kind: &'static str, data: &Value) -> &mut Self {
        let (index, prev) = self.heads.entry(run.to_owned()).or_default();
        let covered = json!({"run_id": run, "index": *index, "kind": kind,
                             "data": data, "prev_hash": prev});
        let hash = args_hash(&covered).to_string();
        let before = prev.replace(hash.clone());
        self.rows.push((
            run.to_owned(),
            *index,
            kind,
            canonical_json(data),
            before,
            hash,
        ));
        *index += 1;
        self
    }

    fn start(&mut self, run: &str, at_ms: u64) -> &mut Self {
        self.entry(
            run,
            "run_started",
            &json!({"at_ms": at_ms, "mode": "code", "client": "c", "wall_ms": 30_000}),
        )
    }

    fn end(&mut self, run: &str) -> &mut Self {
        self.entry(run, "run_finished", &json!({"at_ms": T0, "state": "done"}))
    }

    fn decision(&mut self, run: &str, sequence: u64, more: &Value) -> &mut Self {
        let mut data = json!({"at_ms": T0, "sequence": sequence, "tool": "crm.refund",
                              "rules": ["ask-refunds"]});
        for (key, value) in more.as_object().expect("an object") {
            data[key] = value.clone();
        }
        self.entry(run, "decision", &data)
    }

    fn ask(&mut self, run: &str, sequence: u64) -> &mut Self {
        self.decision(run, sequence, &json!({"verdict": "ask"}))
    }

    /// The `approval` record of a call's request `id`, answered by
    /// `approver`.
    fn answered(
        &mut self,
        run: &str,
        sequence: u64,
        (id, response, latency_ms, approver): (&str, &str, u64, &str),
    ) -> &mut Self {
        self.entry(
            run,
            "approval",
            &json!({"at_ms": T0, "approval_id": id, "kind": "call", "response": response,
                    "latency_ms": latency_ms, "approver": approver, "channel": "terminal",
                    "items": [{"item": 1, "tool": "crm.refund", "rules": ["ask-refunds"],
                               "verdict": "ask", "sequence": sequence}]}),
        )
    }

    /// An ask, its answer, and the decision that follows, in a run of its
    /// own that then ends.
    fn asked_run(&mut self, run: &str, at_ms: u64, answer: (&str, &str, u64, &str)) -> &mut Self {
        let after = match answer.1 {
            "approved" => {
                json!({"verdict": "allow", "allowed_by": "approval", "approval_id": answer.0})
            }
            other => json!({"verdict": "deny", "approval_id": answer.0,
                            "code": format!("approval_{other}")}),
        };
        self.start(run, at_ms)
            .ask(run, 1)
            .answered(run, 1, answer)
            .decision(run, 1, &after)
            .end(run)
    }

    async fn store(&self) -> Journal {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        // The store's own tables, triggers and file modes.
        drop(SqliteStore::open(&path).await.expect("a store"));
        let pool = pool(&path).await;
        let mut transaction = pool.begin().await.expect("a transaction");
        for rows in self.rows.chunks(1_000) {
            let mut insert = sqlx::QueryBuilder::new(
                "INSERT INTO journal_entries (run_id, idx, kind, data, prev_hash, hash) ",
            );
            insert.push_values(rows, |mut line, row| {
                line.push_bind(&row.0)
                    .push_bind(row.1)
                    .push_bind(row.2)
                    .push_bind(&row.3)
                    .push_bind(&row.4)
                    .push_bind(&row.5);
            });
            insert
                .build()
                .execute(&mut *transaction)
                .await
                .expect("the entries");
        }
        transaction.commit().await.expect("commit");
        pool.close().await;
        Journal { dir, path }
    }
}

async fn pool(path: &std::path::Path) -> sqlx::SqlitePool {
    sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(path))
        .await
        .expect("open the journal")
}

struct Journal {
    dir: tempfile::TempDir,
    path: PathBuf,
}

impl Journal {
    fn stats(&self, more: &[&str]) -> Run {
        let store = format!("sqlite:{}", self.path.display());
        let mut args = vec!["runs", "stats", "--store", &store];
        args.extend(more);
        callgate_within(self.dir.path(), &args, LIMIT)
    }

    /// `runs stats --json`, which must succeed.
    fn json(&self, more: &[&str]) -> Value {
        let mut args = vec!["--json"];
        args.extend(more);
        let run = self.stats(&args);
        assert_eq!(run.code, Some(0), "{}\n{}", run.stdout, run.stderr);
        assert_eq!(run.stderr, "");
        document(&run)
    }

    /// Changes the stored journal as anyone who can write the file can.
    async fn tamper(&self, sql: &'static str) {
        let pool = pool(&self.path).await;
        for trigger in [
            "DROP TRIGGER journal_entries_no_update",
            "DROP TRIGGER journal_entries_no_delete",
        ] {
            sqlx::query(trigger).execute(&pool).await.expect(trigger);
        }
        let changed = sqlx::query(sql).execute(&pool).await.expect(sql);
        assert!(changed.rows_affected() > 0, "{sql}");
        pool.close().await;
    }
}

fn document(run: &Run) -> Value {
    serde_json::from_str(&run.stdout)
        .unwrap_or_else(|e| panic!("not one JSON document ({e}): {}", run.stdout))
}

/// `value` within 0.1% of `want`.
fn near(value: &Value, want: u64) {
    let got = value
        .as_u64()
        .unwrap_or_else(|| panic!("no count: {value}"));
    assert!(
        got.abs_diff(want) * 1_000 <= want,
        "{got} is not near {want}"
    );
}

/// Nine runs that use every number, whose answers are in
/// [`app_009_stats_counts_every_number`].
fn nine_runs() -> Written {
    let mut j = Written::default();
    // Two approvals, one of them with a grant that covers a later call.
    j.start("run_01", T0)
        .ask("run_01", 1)
        .answered("run_01", 1, ("apr_1", "approved", 900, "ann"))
        .decision(
            "run_01",
            1,
            &json!({"verdict": "allow", "allowed_by": "approval", "approval_id": "apr_1"}),
        )
        .entry("run_01", "grant", &grant("grt_apr_1_1"))
        .decision(
            "run_01",
            2,
            &json!({"verdict": "allow", "allowed_by": "grant", "grant_id": "grt_apr_1_1"}),
        )
        .ask("run_01", 3)
        .answered("run_01", 3, ("apr_2", "approved", 1_999, "ann"))
        .decision(
            "run_01",
            3,
            &json!({"verdict": "allow", "allowed_by": "approval", "approval_id": "apr_2"}),
        )
        .end("run_01");
    j.asked_run("run_02", T0 + 1, ("apr_3", "denied", 8_200, "ann"));
    // A plan: its request has a site that no rule asks about.
    j.start("run_03", T0 + 2)
        .entry(
            "run_03",
            "run_state",
            &json!({"at_ms": T0, "state": "awaiting_plan_approval"}),
        )
        .entry(
            "run_03",
            "approval",
            &json!({"at_ms": T0, "approval_id": "apr_4", "kind": "plan", "response": "approved",
                    "latency_ms": 41_337, "approver": "ann", "channel": "mcp",
                    "items": [
                        {"item": 1, "tool": "crm.refund", "rules": ["allow-crm", "ask-refunds"], "verdict": "ask"},
                        {"item": 2, "tool": "crm.refund", "rules": ["ask-refunds"], "verdict": "ask"},
                        {"item": 3, "tool": "mail.send", "rules": ["ask-mail"], "verdict": "ask"},
                        {"item": 4, "tool": "crm.read", "rules": ["read"], "verdict": "allow"}]}),
        )
        .entry("run_03", "grant", &grant("grt_apr_4_1"))
        .entry("run_03", "run_state", &json!({"at_ms": T0, "state": "running"}))
        .end("run_03");
    j.asked_run("run_04", T0 + 3, ("apr_5", "expired", 60_000, "ann"));
    let mail = json!({"verdict": "ask", "tool": "mail.send", "rules": ["ask-mail"]});
    j.start("run_05", T0 + 4)
        .decision("run_05", 1, &mail)
        .end("run_05");
    j.start("run_06", T0 + 5)
        .decision("run_06", 1, &mail)
        .entry(
            "run_06",
            "run_state",
            &json!({"at_ms": T0, "state": "suspended"}),
        );
    j.start("run_07", T0 + 6);
    for sequence in 1..=3 {
        j.decision(
            "run_07",
            sequence,
            &json!({"verdict": "deny", "code": "denied_by_rule"}),
        );
    }
    j.entry(
        "run_07",
        "run_finished",
        &json!({"at_ms": T0, "state": "denied", "code": "too_many_denials"}),
    );
    for line in 1..=2 {
        if line == 1 {
            j.start("run_08", T0 + 7);
        }
        j.entry(
            "run_08",
            "site_refused",
            &json!({"at_ms": T0, "tool": "crm.drop", "verdict": "deny", "code": "denied",
                    "rules": ["no-drop"], "site": {"line": line, "column": 1}}),
        );
    }
    j.entry(
        "run_08",
        "run_finished",
        &json!({"at_ms": T0, "state": "denied"}),
    );
    j.start("run_09", T0 + 8).end("run_09");
    j
}

fn grant(id: &str) -> Value {
    json!({"at_ms": T0, "grant_id": id, "tool": "crm.refund", "scope": "conversation",
           "constraints": {}, "approver": "ann", "channel": "terminal", "rules": ["ask-refunds"],
           "expires_at_ms": T0 + 60_000})
}

/// Criteria 2, 3 and 7: every number of the report, in its documented
/// shape, over nine runs whose answers are known.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_009_stats_counts_every_number() {
    let mut said = nine_runs().store().await.json(&[]);
    let times = said["time_to_decide_ms"].take();
    near(&times["median"], 1_999);
    near(&times["p90"], 41_337);
    assert_eq!(
        (&times["count"], &times["max"]),
        (&json!(4), &json!(41_337))
    );
    assert_eq!(times.as_object().map(serde_json::Map::len), Some(4));
    let want = json!({
        "since_ms": null, "until_ms": null,
        "runs": {"total": 9, "with_requests": 6, "chain_broken": 0, "too_many_denials": 1,
                 "refused_at_preview": 1},
        "requests": {
            "total": 7, "call": 6, "plan": 1,
            "approved": 3, "denied": 1, "expired": 1, "unanswered": 1, "open": 1,
            "approve_rate": 0.75,
            "per_run": {"mean": 0.778, "median": 1, "max": 2},
            "per_asking_run": {"mean": 1.167, "median": 1, "max": 2}},
        "time_to_decide_ms": null,
        "by_tool": [
            {"tool": "crm.refund", "requests": 5, "approved": 3, "denied": 1, "approve_rate": 0.75},
            {"tool": "mail.send", "requests": 3, "approved": 1, "denied": 0, "approve_rate": 1.0}],
        "by_rule": [
            {"rule": "ask-refunds", "requests": 5, "approved": 3, "denied": 1, "approve_rate": 0.75},
            {"rule": "ask-mail", "requests": 3, "approved": 1, "denied": 0, "approve_rate": 1.0},
            {"rule": "allow-crm", "requests": 1, "approved": 1, "denied": 0, "approve_rate": 1.0}],
        "grants": {"given": 2, "covered_none": 1,
                   "calls_covered": {"total": 1, "mean": 0.5, "median": 0, "max": 1}},
        "denials": {"total": 5, "per_run": {"mean": 0.556, "median": 0, "max": 3}},
        "fatigue": {"approved_under_2s": 2, "longest_approval_row": 2}
    });
    assert_eq!(said, want, "{said:#}");
}

/// The same report for people.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_009_stats_prints_the_same_numbers_as_text() {
    let run = nine_runs().store().await.stats(&[]);
    assert_eq!((run.code, run.stderr.as_str()), (Some(0), ""));
    let want = "\
runs                    9
  with a request        6
  too many denials      1
  refused at preview    1
requests                7 (6 call, 1 plan)
  per run               mean 0.778, median 1, largest 2
  per run that asked    mean 1.167, median 1, largest 2
  approved              3
  denied                1
  expired               1
  unanswered            1
  open                  1
  approve rate          75.0%
time to decide          median 2.0 s, 90th percentile 41.3 s, longest 41.3 s
approved under 2 s      2
longest approval row    2
grants                  2 (1 covered no call)
  calls covered         1: mean 0.5, median 0, largest 1
denials                 5
  per run               mean 0.556, median 0, largest 3

TOOL        REQUESTS  APPROVED  DENIED  APPROVE RATE
crm.refund  5         3         1       75.0%
mail.send   3         1         0       100.0%

RULE         REQUESTS  APPROVED  DENIED  APPROVE RATE
ask-refunds  5         3         1       75.0%
ask-mail     3         1         0       100.0%
allow-crm    1         1         0       100.0%
";
    assert_eq!(run.stdout, want, "{}", run.stdout);
}

/// Over nothing: counts are 0, and what is taken over nothing is null. A
/// journal that is not there is an error, as for `runs list`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_009_stats_of_no_runs_are_zeros_and_nulls() {
    let empty = Written::default().store().await;
    let said = empty.json(&[]);
    let none = json!({"mean": null, "median": null, "max": null});
    assert_eq!(said["runs"]["total"], 0);
    assert_eq!(said["requests"]["total"], 0);
    assert_eq!(said["requests"]["approve_rate"], Value::Null);
    assert_eq!(said["requests"]["per_run"], none);
    assert_eq!(said["requests"]["per_asking_run"], none);
    assert_eq!(
        said["time_to_decide_ms"],
        json!({"count": 0, "median": null, "p90": null, "max": null})
    );
    assert_eq!(
        (&said["by_tool"], &said["by_rule"]),
        (&json!([]), &json!([]))
    );
    assert_eq!(said["denials"]["per_run"], none);
    assert_eq!(said["fatigue"]["longest_approval_row"], 0);
    let text = empty.stats(&[]);
    assert_eq!((text.code, text.stdout.as_str()), (Some(0), "no runs\n"));

    std::fs::remove_file(&empty.path).expect("remove the journal");
    let missing = empty.stats(&["--json"]);
    assert_eq!(missing.code, Some(1));
    assert_eq!(document(&missing)["error"]["code"], "journal_missing");
}

/// The window picks runs by their start, from `--since` and before
/// `--until`, whenever their answers came. Both take a time or a duration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_009_the_window_picks_runs_by_their_start() {
    let mut j = Written::default();
    for (run, at) in [("run_1", T0), ("run_2", T0 + 1_000), ("run_3", T0 + 2_000)] {
        j.asked_run(run, at, (&format!("apr_{run}"), "approved", 5_000, "ann"));
    }
    let journal = j.store().await;
    let total = |args: &[&str]| {
        let said = journal.json(args);
        assert_eq!(said["requests"]["total"], said["runs"]["total"], "{said}");
        assert_eq!(
            said["fatigue"]["longest_approval_row"], said["runs"]["total"],
            "{said}"
        );
        said["runs"]["total"].as_u64().expect("a count")
    };
    let (first, second) = ("2026-12-28T00:00:01Z", "2026-12-28T00:00:02Z");
    assert_eq!(total(&["--since", first]), 2);
    assert_eq!(total(&["--until", first]), 1);
    assert_eq!(total(&["--since", first, "--until", second]), 1);
    assert_eq!(total(&["--since", second, "--until", first]), 0);
    let said = journal.json(&["--since", first, "--until", second]);
    assert_eq!(said["since_ms"], T0 + 1_000);
    assert_eq!(said["until_ms"], T0 + 2_000);
    // A duration counts back from now, on the host's clock.
    let mut now = Written::default();
    let host = callgate::clock::now_ms(&callgate::clock::SystemClock);
    now.start("run_old", host - 7_200_000).end("run_old");
    now.start("run_new", host - 60_000).end("run_new");
    let now = now.store().await;
    assert_eq!(now.json(&["--since", "1h"])["runs"]["total"], 1);
    assert_eq!(now.json(&["--until", "1h"])["runs"]["total"], 1);
    for flag in ["--since", "--until"] {
        assert_eq!(journal.stats(&[flag, "yesterday"]).code, Some(2), "{flag}");
    }
}

/// Which asks are requests, and how one with no answer is counted: `open`
/// while its run has no end, `unanswered` after it, and neither when no
/// request was made. (2.1 of the note, ruling 2.)
#[rstest::rstest]
#[case::open(&[], false, (1, 0, 1))]
#[case::unanswered(&[], true, (1, 1, 0))]
// The call was never asked about: no channel, or its run had ended.
#[case::unavailable(&[("decision", json!({"at_ms": T0, "sequence": 1, "verdict": "deny",
    "tool": "crm.refund", "rules": ["ask-refunds"], "code": "approval_unavailable"}))], true, (0, 0, 0))]
#[case::not_sent(&[("result", json!({"at_ms": T0, "sequence": 1, "status": "abandoned",
    "reason": "not_sent"}))], true, (0, 0, 0))]
// Two processes may each write a request's record.
#[case::recorded_twice(&[("approval", approved("apr_1")), ("approval", approved("apr_1"))], true, (1, 0, 0))]
// A stored run that ends at its refusal has no second decision.
#[case::ended_at_its_answer(&[("approval", approved("apr_1"))], true, (1, 0, 0))]
// A resume decides the call again, and it asks again.
#[case::asked_again(&[("approval", approved("apr_1")), ("decision", json!({"at_ms": T0,
    "sequence": 1, "verdict": "ask", "tool": "crm.refund", "rules": ["ask-refunds"]}))], false, (2, 0, 1))]
// Its row could not be read, so nobody's answer is known.
#[case::unreadable(&[("approval_invalid", json!({"at_ms": T0, "approval_id": "apr_1",
    "reason": "undecodable"}))], true, (1, 1, 0))]
#[case::unreadable_and_decided(&[("approval_invalid", json!({"at_ms": T0, "approval_id": "apr_1",
    "reason": "wrong_type"})), ("decision", json!({"at_ms": T0, "sequence": 1, "verdict": "deny",
    "tool": "crm.refund", "rules": ["ask-refunds"], "code": "approval_expired",
    "approval_id": "apr_1"}))], true, (1, 1, 0))]
// An answer whose token authorized nothing leaves its request pending; the
// request then expires, and is that one request.
#[case::a_refused_answer_then_expired(&[("approval_invalid", json!({"at_ms": T0,
    "approval_id": "apr_1", "reason": "wrong_binding"})), ("approval", json!({"at_ms": T0,
    "approval_id": "apr_1", "kind": "call", "response": "expired", "latency_ms": 60_000,
    "approver": "ann", "channel": "terminal", "items": [{"item": 1, "tool": "crm.refund",
    "rules": ["ask-refunds"], "verdict": "ask", "sequence": 1}]})), ("decision", json!({
    "at_ms": T0, "sequence": 1, "verdict": "deny", "tool": "crm.refund",
    "rules": ["ask-refunds"], "code": "approval_expired", "approval_id": "apr_1"}))],
    true, (1, 0, 0))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_009_an_ask_with_no_answer_is_open_or_unanswered(
    #[case] after: &[(&'static str, Value)],
    #[case] ended: bool,
    #[case] (total, unanswered, open): (u64, u64, u64),
) {
    let mut j = Written::default();
    j.start("run_1", T0).ask("run_1", 1);
    for (kind, data) in after {
        j.entry("run_1", kind, data);
    }
    if ended {
        j.end("run_1");
    }
    let said = j.store().await.json(&[]);
    let requests = &said["requests"];
    assert_eq!(
        (
            &requests["total"],
            &requests["unanswered"],
            &requests["open"]
        ),
        (&json!(total), &json!(unanswered), &json!(open)),
        "{said:#}"
    );
    assert_eq!(said["runs"]["with_requests"], u64::from(total > 0));
}

fn approved(id: &str) -> Value {
    json!({"at_ms": T0, "approval_id": id, "kind": "call", "response": "approved",
           "latency_ms": 5_000, "approver": "ann", "channel": "terminal",
           "items": [{"item": 1, "tool": "crm.refund", "rules": ["ask-refunds"],
                      "verdict": "ask", "sequence": 1}]})
}

/// A plan's request with no answer: `open`, then `unanswered`; and none
/// when it could not be asked.
#[rstest::rstest]
#[case::open(None, (1, 0, 1))]
#[case::unanswered(Some(json!({"at_ms": T0, "state": "failed"})), (1, 1, 0))]
#[case::unavailable(Some(json!({"at_ms": T0, "state": "denied", "code": "approval_unavailable"})), (0, 0, 0))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_009_a_plan_with_no_answer_is_open_or_unanswered(
    #[case] end: Option<Value>,
    #[case] (plan, unanswered, open): (u64, u64, u64),
) {
    let mut j = Written::default();
    j.start("run_1", T0).entry(
        "run_1",
        "run_state",
        &json!({"at_ms": T0, "state": "awaiting_plan_approval"}),
    );
    if let Some(end) = end {
        j.entry("run_1", "run_finished", &end);
    }
    let requests = j.store().await.json(&[])["requests"].clone();
    assert_eq!(
        (
            &requests["plan"],
            &requests["call"],
            &requests["unanswered"],
            &requests["open"]
        ),
        (&json!(plan), &json!(0), &json!(unanswered), &json!(open)),
        "{requests:#}"
    );
}

/// Percentiles (ruling 5): exact up to 1,023, within 0.1% above, the lower
/// of the middle two for an even count; the longest is exact.
#[rstest::rstest]
#[case::one(&[700], (700, 700, 700))]
#[case::two(&[10, 1_023], (10, 1_023, 1_023))]
#[case::ten(&[9, 1, 8, 2, 7, 3, 6, 4, 5, 10], (5, 9, 10))]
#[case::large(&[2_591_999_999, 1_234_567, 55_555], (1_234_567, 2_591_999_999, 2_591_999_999))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_009_percentiles_are_as_documented(
    #[case] times: &[u64],
    #[case] (median, p90, max): (u64, u64, u64),
) {
    let mut j = Written::default();
    for (n, ms) in times.iter().enumerate() {
        let id = format!("apr_{n}");
        j.asked_run(&format!("run_{n}"), T0, (&id, "denied", *ms, "ann"));
    }
    let said = j.store().await.json(&[])["time_to_decide_ms"].clone();
    for (key, want) in [("median", median), ("p90", p90)] {
        if want < 1_024 {
            assert_eq!(said[key], want, "{key}: {said}");
        }
        near(&said[key], want);
    }
    assert_eq!(said["max"], max);
}

/// The two signs of fatigue: approvals in under 2 seconds, and the longest
/// row of them by one approver in journal order, which that approver's
/// denial ends and an expiry or another approver does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_009_the_signs_of_fatigue_are_counted() {
    let mut j = Written::default();
    // The runs' ids are in another order than the journal's entries.
    for (n, (response, ms, approver)) in [
        ("approved", 1_999, "ann"),
        ("approved", 2_000, "bob"),
        ("approved", 0, "ann"),
        ("expired", 100, "ann"),
        ("denied", 100, "bob"),
        ("approved", 9_000, "ann"),
        ("approved", 9_000, "ann"),
        ("denied", 100, "ann"),
        ("approved", 9_000, "ann"),
        ("approved", 9_000, "ann"),
    ]
    .into_iter()
    .enumerate()
    {
        let (run, id) = (format!("run_{}", (n * 3 + 1) % 10), format!("apr_{n}"));
        let answer = (id.as_str(), response, ms, approver);
        j.asked_run(&run, T0, answer);
        if n == 5 {
            // Recorded by a second process too: still one approval.
            j.answered(&run, 1, answer);
        }
    }
    let said = j.store().await.json(&[]);
    assert_eq!(
        said["fatigue"],
        json!({"approved_under_2s": 2, "longest_approval_row": 4}),
        "{said:#}"
    );
}

/// A grant covers calls of other runs of its conversation too; one record
/// written twice is one grant. A call decided again, as a resumed run does,
/// counts by its last decision: once, or not at all when that is another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_009_a_grants_calls_are_counted_across_runs() {
    let covered = json!({"verdict": "allow", "allowed_by": "grant", "grant_id": "grt_1"});
    let mut j = Written::default();
    j.start("run_1", T0)
        .entry("run_1", "grant", &grant("grt_1"))
        .entry("run_1", "grant", &grant("grt_1"))
        .end("run_1");
    for run in ["run_2", "run_3"] {
        j.start(run, T0 + 1_000)
            .decision(run, 1, &covered)
            .decision(run, 2, &covered)
            .decision(run, 1, &covered)
            .decision(run, 3, &covered)
            .decision(run, 3, &json!({"verdict": "deny"}))
            .decision(run, 4, &covered)
            .ask(run, 4)
            .end(run);
    }
    // A revocation has a chain of its own, which is no run's.
    j.entry(
        "grt_1",
        "grant_revoked",
        &json!({"at_ms": T0, "grant_id": "grt_1", "revoker": "ann"}),
    );
    let journal = j.store().await;
    let runs = journal.json(&[])["runs"].clone();
    assert_eq!(
        (&runs["total"], &runs["chain_broken"]),
        (&json!(3), &json!(0))
    );
    assert_eq!(
        journal.json(&[])["grants"],
        json!({"given": 1, "covered_none": 0,
               "calls_covered": {"total": 4, "mean": 4.0, "median": 4, "max": 4}})
    );
    // Given before the window: its calls are counted, and it is not given.
    let later = journal.json(&["--since", "2026-12-28T00:00:01Z"])["grants"].clone();
    assert_eq!(
        (&later["given"], &later["covered_none"]),
        (&json!(0), &json!(0))
    );
    assert_eq!(later["calls_covered"]["total"], 4);
}

/// A call counts as denied by its last decision. `serve` can stop between a
/// denial and the record of its outcome; the resumed run then decides the
/// call again, and may allow it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_009_a_denial_decided_again_counts_by_its_last_decision() {
    let deny = json!({"verdict": "deny", "code": "denied_by_rule"});
    let allow = json!({"verdict": "allow", "allowed_by": "rule"});
    let mut j = Written::default();
    j.start("run_1", T0)
        .decision("run_1", 1, &deny)
        .decision("run_1", 2, &deny)
        .decision("run_1", 1, &allow)
        .end("run_1");
    let said = j.store().await.json(&[]);
    assert_eq!(said["denials"]["total"], 1, "{said:#}");
}

/// Criterion 5, ruling 1: a run whose chain does not verify is counted like
/// any other, `chain_broken` says how many there are, and the exit status is
/// 1 with one line on stderr that names them. An entry that is no JSON is
/// left out, and hides nothing else.
#[rstest::rstest]
#[case::a_changed_field(
    "UPDATE journal_entries SET data = json_set(data, '$.latency_ms', 700) \
     WHERE run_id = 'run_2' AND kind = 'approval'",
    2
)]
#[case::a_removed_entry("DELETE FROM journal_entries WHERE run_id = 'run_2' AND idx = 1", 2)]
#[case::no_json(
    "UPDATE journal_entries SET data = '{FORGED' WHERE run_id = 'run_2' AND kind = 'approval'",
    1
)]
#[case::no_json_at_the_start(
    "UPDATE journal_entries SET data = '{FORGED' WHERE run_id = 'run_2' AND idx = 0",
    2
)]
#[case::a_removed_start("DELETE FROM journal_entries WHERE run_id = 'run_2' AND idx = 0", 2)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_009_a_chain_that_does_not_verify_is_counted_and_said(
    #[case] change: &'static str,
    #[case] approved: u64,
) {
    let mut j = Written::default();
    j.asked_run("run_1", T0, ("apr_1", "approved", 5_000, "ann"));
    j.asked_run("run_2", T0, ("apr_2", "approved", 5_000, "ann"));
    j.start("run_3", T0).end("run_3");
    let journal = j.store().await;
    journal.tamper(change).await;

    let run = journal.stats(&["--json"]);
    assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
    let said = document(&run);
    assert_eq!(said["runs"]["total"], 3, "{said:#}");
    assert_eq!(said["runs"]["chain_broken"], 1);
    assert_eq!(said["requests"]["approved"], approved, "{said:#}");
    let text = journal.stats(&[]);
    assert_eq!(text.code, Some(1));
    let first = text.stdout.lines().next().unwrap_or_default();
    assert!(
        first.contains("1 run") && first.contains("does not verify"),
        "the first line: {first}"
    );
    for run in [&run, &text] {
        assert_eq!(run.stderr.lines().count(), 1, "{}", run.stderr);
        for part in ["results_unreadable", "1 run", "run_2"] {
            assert!(run.stderr.contains(part), "no {part}: {}", run.stderr);
        }
        for said in [&run.stdout, &run.stderr] {
            assert!(!said.contains("FORGED"), "{said}");
        }
    }
}

/// Stderr names the first ten such runs, and says how many there are.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_009_ten_broken_runs_are_named() {
    let mut j = Written::default();
    for n in 10..22 {
        let run = format!("run_{n}");
        j.start(&run, T0).end(&run);
    }
    let journal = j.store().await;
    journal
        .tamper("UPDATE journal_entries SET hash = 'x' WHERE idx = 1")
        .await;
    let run = journal.stats(&["--json"]);
    assert_eq!(run.code, Some(1));
    assert_eq!(document(&run)["runs"]["chain_broken"], 12);
    assert!(run.stderr.contains("12 runs"), "{}", run.stderr);
    assert!(run.stderr.contains("run_19"), "{}", run.stderr);
    assert!(!run.stderr.contains("run_20"), "{}", run.stderr);
}

/// Criterion 4: nothing of an entry is printed but tool names and rule ids.
/// Every other field holds a marker of its own. The list is this row's: a
/// field added to a record later is caught only once it is added here too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_009_only_tool_names_and_rule_ids_are_printed() {
    let run = "run_MARKrun";
    let mut j = Written::default();
    j.entry(
        run,
        "run_started",
        &json!({"at_ms": T0, "mode": "MARKmode", "client": "MARKclient", "user": "MARKuser",
                "conversation_id": "MARKconversation", "script": "MARKscript",
                "script_hash": "MARKscripthash"}),
    )
    .entry(
        run,
        "call",
        &json!({"at_ms": T0, "sequence": 1, "tool": "crm.refund", "caller": "MARKcaller",
                "arguments": {"MARKargname": "MARKarg"}, "args_hash": "MARKargshash",
                "idempotency_key": "MARKkey"}),
    )
    .decision(
        run,
        1,
        &json!({"verdict": "ask", "decision_id": "MARKdecision", "reason": "MARKreason",
                "caller": "MARKcaller", "policy_hash": "MARKpolicy", "run_taint": ["MARKtaint"],
                "labels": [{"label": "MARKlabel", "from": "MARKfrom"}]}),
    )
    .entry(
        run,
        "approval",
        &json!({"at_ms": T0, "approval_id": "MARKapproval", "kind": "call", "text": "MARKtext",
                "response": "approved", "latency_ms": 5_000, "approver": "MARKapprover",
                "channel": "MARKchannel", "expires_at_ms": T0,
                "items": [{"item": 1, "tool": "crm.refund", "rules": ["ask-refunds"],
                           "verdict": "ask", "sequence": 1, "arguments": {"a": "MARKitemarg"},
                           "args_hash": "MARKitemhash",
                           "why": [{"label": "MARKwhy", "tool": "MARKwhytool"}]}]}),
    )
    .decision(
        run,
        1,
        &json!({"verdict": "allow", "allowed_by": "approval", "approval_id": "MARKapproval"}),
    )
    .entry(
        run,
        "result",
        &json!({"at_ms": T0, "sequence": 1, "status": "MARKstatus", "result": "MARKresult",
                "error_code": "MARKerror", "result_hash": "MARKresulthash"}),
    )
    .entry(
        run,
        "grant",
        &json!({"at_ms": T0, "grant_id": "grt_MARKgrant", "tool": "MARKgranttool",
                "scope": "MARKscope", "constraints": {"MARKconstraint": "MARKvalue"},
                "approver": "MARKapprover", "channel": "MARKchannel", "rules": ["MARKgrantrule"]}),
    )
    .entry(
        run,
        "run_finished",
        &json!({"at_ms": T0, "state": "MARKstate", "code": "MARKcode", "output": "MARKoutput"}),
    );
    let journal = j.store().await;
    for args in [&["--json"][..], &[][..]] {
        let run = journal.stats(args);
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        for said in [&run.stdout, &run.stderr] {
            assert!(!said.contains("MARK"), "{said}");
        }
        for shown in ["crm.refund", "ask-refunds"] {
            assert!(run.stdout.contains(shown), "no {shown}: {}", run.stdout);
        }
    }
}

/// A tool's or a rule's name is a journal's text: it is escaped, and forges
/// no line.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_009_a_name_in_the_report_is_escaped() {
    let mut j = Written::default();
    j.start("run_1", T0).decision(
        "run_1",
        1,
        &json!({"verdict": "ask", "tool": "crm.\u{1b}[2J\nforged", "rules": ["r\u{202e}\nforged"]}),
    );
    let journal = j.store().await;
    for args in [&["--json"][..], &[][..]] {
        let run = journal.stats(args);
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        assert!(
            !run.stdout.contains(['\u{1b}', '\u{202e}']),
            "{:?}",
            run.stdout
        );
        assert!(
            !run.stdout.lines().any(|line| line.starts_with("forged")),
            "{}",
            run.stdout
        );
    }
}

/// Criterion 1: it works while `serve` runs and holds a run suspended on an
/// approval, `serve` still answers afterwards, and the journal's files are
/// as they were: what `serve` itself wrote is read before and after a pause
/// in which nothing is asked of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_009_stats_reads_beside_a_serve_that_waits_and_changes_nothing() {
    let setup = approval_flows::Setup::new(
        "channels = [\"terminal\"]\ntimeout = \"1h\"\nshort_wait = \"0s\"",
        "",
    );
    let (child, client) = setup.serve().await;
    let waiting = approval_flows::call_in_background(&client, "refund")
        .await
        .expect("the call's task");
    assert!(
        approval_flows::text(&waiting).contains("approval_pending"),
        "{}",
        approval_flows::text(&waiting)
    );
    setup.one_pending().await;

    let files =
        || ["journal.db", "journal.db-wal"].map(|name| std::fs::read(setup.path().join(name)).ok());
    // `serve` checkpoints a quiet journal by itself: wait until it is done.
    let mut before = files();
    let settled = async {
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let now = files();
            if now == before {
                return;
            }
            before = now;
        }
    };
    tokio::time::timeout(LIMIT, settled)
        .await
        .expect("a quiet journal");
    let before = files();
    let run = setup.callgate(&["runs", "stats", "--json"]);
    assert_eq!(
        (run.code, run.stderr.as_str()),
        (Some(0), ""),
        "{}",
        run.stdout
    );
    assert!(files() == before, "the journal's files changed");
    let said = document(&run);
    assert_eq!(said["runs"]["total"], 1, "{said:#}");
    assert_eq!(said["requests"]["open"], 1, "{said:#}");
    assert_eq!(said["requests"]["approve_rate"], Value::Null);
    assert_eq!(said["time_to_decide_ms"]["count"], 0);

    let answer = approval_flows::call_in_background(&client, "ping")
        .await
        .expect("the call's task");
    assert_eq!(approval_flows::text(&answer), "pong");
    let after = document(&setup.callgate(&["runs", "stats", "--json"]));
    assert_eq!(after["runs"]["total"], 2, "{after:#}");
    approval_flows::stop(child, client).await;
}

/// Criterion 6: 100,000 runs, read within 30 seconds, in memory that does
/// not grow with them. Every fourth run asks, and of each hundred runs
/// one is denied, one is refused at its preview, one uses a grant and one
/// ends at its denials, so every number is exercised.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_009_a_hundred_thousand_runs_are_read_in_bounded_time_and_memory() {
    const RUNS: usize = 100_000;
    let threads = 4;
    // Each thread chains its own runs: chaining is most of the making.
    let parts: Vec<_> = (0..threads)
        .map(|part| {
            tokio::task::spawn_blocking(move || {
                let mut j = Written::default();
                for n in (RUNS / threads * part)..(RUNS / threads * (part + 1)) {
                    let run = format!("run_{n:06}");
                    let at = T0 + n as u64;
                    match (n % 100, n % 4) {
                        // The last denial is left out, so the longest row
                        // is the journal's last 49 approvals.
                        (0, _) if n != RUNS - 100 => {
                            let id = format!("apr_{n}");
                            j.asked_run(&run, at, (&id, "denied", 3_000, "ann"));
                        }
                        (_, 0) => {
                            let id = format!("apr_{n}");
                            j.asked_run(&run, at, (&id, "approved", n as u64, "ann"));
                        }
                        (1, _) => {
                            j.start(&run, at)
                                .entry(&run, "site_refused", &json!({"at_ms": T0}))
                                .end(&run);
                        }
                        (2, _) => {
                            let id = format!("grt_{n}");
                            j.start(&run, at)
                                .entry(&run, "grant", &grant(&id))
                                .decision(
                                    &run,
                                    1,
                                    &json!({"verdict": "allow",
                                    "allowed_by": "grant", "grant_id": id}),
                                )
                                .end(&run);
                        }
                        (3, _) => {
                            j.start(&run, at)
                                .decision(&run, 1, &json!({"verdict": "deny"}))
                                .entry(
                                    &run,
                                    "run_finished",
                                    &json!({"at_ms": T0,
                                    "state": "denied", "code": "too_many_denials"}),
                                );
                        }
                        _ => {
                            j.start(&run, at).end(&run);
                        }
                    }
                    // The chain's head is not needed again.
                    j.heads.clear();
                }
                j.rows
            })
        })
        .collect();
    let mut all = Written::default();
    for part in parts {
        all.rows.extend(part.await.expect("a part"));
    }
    let journal = all.store().await;
    drop(all);

    let store = format!("sqlite:{}", journal.path.display());
    let started = std::time::Instant::now();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["runs", "stats", "--json", "--store", &store])
        .current_dir(journal.dir.path())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("start callgate");
    // Its own peak, in KiB, read while it runs. `getrusage` would give this
    // process's: a child keeps what it had before `exec`.
    let own = format!("/proc/{}/status", child.id());
    let mut peak = 0u64;
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break status;
        }
        let text = std::fs::read_to_string(&own).unwrap_or_default();
        let read = text.lines().find_map(|line| line.strip_prefix("VmHWM:"));
        let kib = read.and_then(|value| value.trim().trim_end_matches(" kB").parse().ok());
        peak = peak.max(kib.unwrap_or(0));
        if started.elapsed() > Duration::from_secs(30) {
            child.kill().expect("stop callgate");
            child.wait().expect("wait");
            panic!(
                "it had not read the journal after 30 s, at {} MiB",
                peak / 1024
            );
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    let took = started.elapsed();
    let mut said = String::new();
    std::io::Read::read_to_string(&mut child.stdout.take().expect("stdout"), &mut said)
        .expect("stdout");
    assert!(status.success(), "{status} after {took:?}");
    let said: Value = serde_json::from_str(&said).expect("JSON");
    assert_eq!(said["runs"]["total"], RUNS);
    assert_eq!(said["requests"]["total"], RUNS / 4);
    assert_eq!(said["requests"]["denied"], RUNS / 100 - 1);
    assert_eq!(said["fatigue"]["longest_approval_row"], 49);
    assert_eq!(said["runs"]["refused_at_preview"], RUNS / 100);
    assert_eq!(said["runs"]["too_many_denials"], RUNS / 100);
    assert_eq!(said["grants"]["calls_covered"]["total"], RUNS / 100);
    assert!(peak > 0, "its memory was never read");
    assert!(peak < 96 * 1024, "it peaked at {} MiB", peak / 1024);
    println!("read in {took:?}, at most {} MiB", peak / 1024);
}
