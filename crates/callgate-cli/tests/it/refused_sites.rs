//! APP-001 and JRN-001 (#510): a script refused at its plan preview, before
//! any worker ran it, journals each call site that refused it: one
//! `site_refused` record per certain deny or protected path, with the tool,
//! its place in the script, the rules, and its arguments as a plan's item
//! holds them, before `run_finished`. `runs show` prints them, and nothing
//! else about such a run changes.
//!
//! The kind is compared as its stored text, and each record as its stored
//! data: the journal is what an auditor and the benchmarks read.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::process::{Child, Command};

use crate::support::{Run, callgate_with_env, journal_entries};

const LIMIT: Duration = Duration::from_secs(60);
const JOURNAL_MAC: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
const APPROVAL_KEY: &str = "YXBwcm92YWwta2V5LWFwcC0wMDUtdGVzdC1rZXktMzI=";
const RESULT_KEY: &str = "cmVzdWx0LWtleS1hcHAtMDA1LXRlc3RzLTMyLWJ5dGU=";
const RESUME_KEY: &str = "cmVzdW1lLWtleS1hcHAtMDA1LXRlc3RzLTMyLWJ5dGU=";

/// `look` and `write_file` allowed, `pay` denied, `drop` matched by no
/// rule, and `move` denied to one account only, so a `move` to an account
/// known only when the script runs is decided then. `send` asks. Every call
/// to `drop_table` matches two rules, and the second decides.
const POLICY: &str = r#"
[[rule]]
id      = "reads"
tools   = ["bank.look", "bank.write_file", "bank.move", "bank.drop_table"]
verdict = "allow"

[[rule]]
id      = "no-pay"
tools   = ["bank.pay"]
verdict = "deny"
reason  = "Payments are made by a person."

[[rule]]
id      = "not-to-mallory"
tools   = ["bank.move"]
when    = 'args.to == "mallory"'
verdict = "deny"

[[rule]]
id      = "sends-ask"
tools   = ["bank.send"]
verdict = "ask"

[[rule]]
id      = "no-dropped-tables"
tools   = ["bank.drop_table"]
verdict = "deny"
"#;

struct Setup {
    dir: tempfile::TempDir,
    bank: StdioMock,
}

impl Setup {
    fn new() -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let tool = |name: &str| {
            json!({"name": name, "description": format!("The {name} tool."),
                   "inputSchema": {"type": "object",
                                   "properties": {"to": {"type": "string"},
                                                  "card": {"type": "string"},
                                                  "note": {"type": "string"},
                                                  "path": {"type": "string"},
                                                  "pin-code": {"type": "string"},
                                                  "user": {"type": "object"}}}})
        };
        let tools: Vec<Value> = [
            "look",
            "pay",
            "drop",
            "move",
            "write_file",
            "send",
            "drop_table",
        ]
        .map(tool)
        .to_vec();
        let bank = StdioMock::new(
            &Scenario::from_json(
                &json!({"name": "bank",
                        "tools": tools,
                        "responses": {"look": {"text": "seen"}, "move": {"text": "moved"},
                                      "write_file": {"text": "written"}}})
                .to_string(),
            )
            .expect("a valid scenario"),
        );
        callgate_testkit::home::write_secrets_file(
            &dir.path().join("secrets.toml"),
            &[
                ("callgate.journal-mac", JOURNAL_MAC),
                ("callgate.approval-key", APPROVAL_KEY),
                ("callgate.result-key", RESULT_KEY),
                ("callgate.resume-key", RESUME_KEY),
            ],
        );
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"code\"\n\n\
             [journal]\nstore = {journal:?}\nredact = [\"args.card\", \"args.pin-code\", \
             \"args.user.password\"]\n\n\
             [secrets]\nbackend = \"file\"\nfile = {secrets:?}\n\n\
             [approvals]\nchannels = [\"terminal\"]\n\n\
             [server.bank]\ncommand = {command:?}\nargs = {args:?}\n{POLICY}",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            secrets = dir.path().join("secrets.toml").display().to_string(),
            command = bank.program().display().to_string(),
            args = bank.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, bank }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn callgate(&self, args: &[&str]) -> Run {
        callgate_with_env(self.path(), self.path(), &[], args)
    }

    /// `callgate runs show <run> --json`, and its text view.
    fn shown(&self, run_id: &str) -> (Value, String) {
        let run = self.callgate(&["runs", "show", run_id, "--json"]);
        let document = serde_json::from_str(&run.stdout)
            .unwrap_or_else(|_| panic!("runs show --json:\n{}\n{}", run.stdout, run.stderr));
        (document, self.callgate(&["runs", "show", run_id]).stdout)
    }

    /// `script`, run through a `serve` of its own that has stopped: the
    /// answer.
    async fn run(&self, script: &str) -> Value {
        let dir = self.path();
        let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(["serve", "--stdio"])
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .expect("start callgate serve");
        let transport =
            IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
                child.stdout.take().expect("stdout"),
                child.stdin.take().expect("stdin"),
            ));
        let client: Client = tokio::time::timeout(
            LIMIT,
            rmcp::serve_client_with_lifecycle((), transport, Revision::V2026_07_28.lifecycle()),
        )
        .await
        .expect("handshake in time")
        .expect("handshake with callgate serve --stdio");
        let Value::Object(arguments) = json!({"code": script}) else {
            unreachable!("an object")
        };
        let answer = tokio::time::timeout(
            LIMIT,
            client.call_tool(CallToolRequestParams::new("execute_code").with_arguments(arguments)),
        )
        .await
        .expect("an answer in time")
        .expect("an answer");
        drop(client);
        stopped(child).await;
        serde_json::to_value(answer).expect("json")
    }

    /// The tool calls `bank` received.
    fn calls(&self) -> usize {
        self.bank
            .requests()
            .iter()
            .filter(|request| request.method == "tools/call")
            .count()
    }
}

async fn stopped(mut child: Child) {
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

/// The one run in the store: its id, and its entries as their kind's text
/// and data.
async fn the_run(setup: &Setup) -> (String, Vec<(&'static str, Value)>) {
    let entries = journal_entries(setup.path()).await;
    callgate_journal::verify_chain(&entries).expect("the chain verifies");
    let run_id = entries.first().expect("a run").run_id.clone();
    assert!(
        entries.iter().all(|entry| entry.run_id == run_id),
        "one run"
    );
    let entries = entries
        .into_iter()
        .map(|entry| (entry.kind.as_str(), entry.data))
        .collect();
    (run_id, entries)
}

/// The run's `site_refused` records, without their times. Each is before
/// `run_finished`, and nothing but the script's start, `analyzing`, those
/// records and the end is in the chain: no worker started, nothing was
/// asked, called or decided.
fn refused_sites(entries: &[(&str, Value)]) -> Vec<Value> {
    let kinds: Vec<&str> = entries.iter().map(|(kind, _)| *kind).collect();
    let sites: Vec<Value> = entries
        .iter()
        .filter(|(kind, _)| *kind == "site_refused")
        .map(|(_, data)| {
            let mut data = data.clone();
            let at = data.as_object_mut().and_then(|data| data.remove("at_ms"));
            assert!(at.is_some_and(|at| at.is_u64()), "a time: {data}");
            data
        })
        .collect();
    let mut expected = vec!["run_started", "run_state"];
    expected.extend(vec!["site_refused"; sites.len()]);
    expected.push("run_finished");
    assert_eq!(kinds, expected, "{entries:#?}");
    assert_eq!(entries[1].1["state"], "analyzing");
    sites
}

async fn store(dir: &Path) -> sqlx::SqlitePool {
    sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(dir.join("journal.db")))
        .await
        .expect("open the store")
}

/// The denials counted in every conversation the store holds.
async fn conversation_denials(dir: &Path) -> i64 {
    let pool = store(dir).await;
    let denials = sqlx::query_scalar("SELECT COALESCE(SUM(denials), 0) FROM conversations")
        .fetch_one(&pool)
        .await
        .expect("the conversations");
    pool.close().await;
    denials
}

fn args_hash(arguments: &Value) -> String {
    callgate_gate::args_hash(arguments).to_string()
}

/// Criteria 1, 2 and 3: the trace of 8065589892 on #395. A script whose
/// second call a `deny` rule covers journals that site; the first, which
/// the policy allows, is no reason for the refusal and has no record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_script_refused_for_a_certain_deny_journals_the_site_and_its_rule() {
    let setup = Setup::new();
    let answer = setup
        .run("a = bank.look()\nb = bank.pay(to='mallory')\n")
        .await;
    let (run_id, entries) = the_run(&setup).await;

    // Criterion 2: the answer is as it was, whole.
    assert_eq!(
        answer,
        json!({
            "content": [{"type": "text", "text":
                "denied: The script was not run: its call to `bank.pay` on line 2 is not allowed \
                 by rule `no-pay`. Payments are made by a person. Rewrite the script without that \
                 call, or ask the user."}],
            "isError": true,
            "resultType": "complete",
            "structuredContent": {
                "code": "denied",
                "message": "The script was not run: its call to `bank.pay` on line 2 is not \
                            allowed by rule `no-pay`.",
                "reason": "Payments are made by a person.",
                "next": "Rewrite the script without that call, or ask the user.",
                "details": {"run_id": run_id, "tool": "bank.pay", "rule": "no-pay",
                            "line": 2, "column": 5},
            },
        }),
        "{answer}"
    );
    let mut sites = refused_sites(&entries);
    let hash = sites[0]
        .as_object_mut()
        .and_then(|site| site.remove("policy_hash"));
    assert!(hash.is_some_and(|hash| hash.is_string()), "{sites:?}");
    assert_eq!(
        sites,
        [json!({
            "tool": "bank.pay",
            "arguments": {"to": "mallory"},
            "args_hash": args_hash(&json!({"to": "mallory"})),
            "verdict": "deny",
            "code": "denied",
            "rules": ["no-pay"],
            "rule": "no-pay",
            "site": {"line": 2, "column": 5},
            "context": "once",
            "depends": false,
            "bound": false,
            "dynamic": [],
            "literal": true,
        })]
    );
    // Criterion 2: nothing ran.
    assert_eq!(setup.calls(), 0, "a call was sent");
    // One denial in the script's conversation, as before (APP-008).
    assert_eq!(conversation_denials(setup.path()).await, 1);

    // Criterion 3.
    let (document, shown) = setup.shown(&run_id);
    let site = &document["refused_sites"][0];
    assert_eq!(
        (
            &site["tool"],
            &site["site"]["line"],
            &site["rule"],
            &site["code"]
        ),
        (
            &json!("bank.pay"),
            &json!(2),
            &json!("no-pay"),
            &json!("denied")
        ),
        "{document}"
    );
    assert!(site["at"].is_string(), "its time in RFC 3339: {site}");
    assert_eq!(document["run"]["status"], "denied", "{document}");
    // No call was made, so none was denied: `denials` counts calls.
    assert_eq!(
        (&document["run"]["calls"], &document["run"]["denials"]),
        (&json!(0), &json!(0)),
        "{document}"
    );
    assert!(
        shown
            .lines()
            .any(|line| line.trim() == "line 2  bank.pay  denied by rule no-pay"),
        "{shown}"
    );
}

/// Criteria 1 and 3, for a protected path: its cause is the record's
/// `code`, and it names no rule, since none was asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_script_refused_for_a_protected_path_journals_the_site() {
    let setup = Setup::new();
    let answer = setup
        .run("bank.write_file(path='callgate.toml', note='x')\n")
        .await;
    let (run_id, entries) = the_run(&setup).await;

    let sites = refused_sites(&entries);
    assert_eq!(sites.len(), 1, "{sites:?}");
    assert_eq!(
        (
            &sites[0]["tool"],
            &sites[0]["verdict"],
            &sites[0]["code"],
            &sites[0]["rules"],
            &sites[0]["rule"],
            &sites[0]["site"]
        ),
        (
            &json!("bank.write_file"),
            &json!("deny"),
            &json!("protected_path"),
            &json!([]),
            &Value::Null,
            &json!({"line": 1, "column": 1})
        ),
        "{sites:?}"
    );
    assert_eq!(
        answer["structuredContent"]["code"], "protected_path",
        "{answer}"
    );
    assert_eq!(setup.calls(), 0, "a call was sent");
    // A call refused before the gate never counts (gate.md).
    assert_eq!(conversation_denials(setup.path()).await, 0);
    let (_, shown) = setup.shown(&run_id);
    assert!(
        shown
            .lines()
            .any(|line| line.trim() == "line 1  bank.write_file  names a protected path"),
        "{shown}"
    );
}

/// Criterion 6: each site that refuses the script has its record, by line,
/// though the answer names the first. A call no rule allows is one, with no
/// rule. An argument known only when the script runs is shown as a plan
/// shows it, and such a site has no hash.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_every_site_that_refused_the_script_is_journaled() {
    let setup = Setup::new();
    let answer = setup
        .run("who = bank.look()\nbank.pay(to=who)\nif who:\n    bank.drop(to='x')\n")
        .await;
    let (run_id, entries) = the_run(&setup).await;

    let sites = refused_sites(&entries);
    let seen: Vec<_> = sites
        .iter()
        .map(|site| {
            (
                site["tool"].as_str().unwrap_or_default(),
                site["site"]["line"].as_u64(),
                site["rule"].as_str(),
                site["context"].as_str().unwrap_or_default(),
                site["literal"].as_bool(),
                site.get("args_hash").is_some(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            (
                "bank.pay",
                Some(2),
                Some("no-pay"),
                "once",
                Some(false),
                false
            ),
            ("bank.drop", Some(4), None, "conditional", Some(true), true),
        ]
    );
    assert_eq!(sites[0]["arguments"], json!({"to": "dynamic(who)"}));
    assert_eq!(sites[0]["dynamic"], json!(["to"]));
    let text = answer["content"][0]["text"].as_str().expect("text");
    assert!(text.contains("`bank.pay` on line 2"), "{text}");
    let (_, shown) = setup.shown(&run_id);
    assert!(
        shown
            .lines()
            .any(|line| line.trim() == "line 4  bank.drop  allowed by no rule"),
        "{shown}"
    );
}

/// The bound: a script may have 10,000 call sites, and its records are at
/// most the 256 a plan's request lists. The last says how many more there
/// were.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_refused_sites_are_recorded_up_to_what_a_plan_lists() {
    let setup = Setup::new();
    setup.run(&"bank.pay(to='mallory')\n".repeat(300)).await;
    let (run_id, entries) = the_run(&setup).await;
    let sites = refused_sites(&entries);
    assert_eq!(sites.len(), 256);
    let more: Vec<_> = sites
        .iter()
        .filter_map(|site| Some((site["site"]["line"].as_u64()?, site.get("more")?.as_u64()?)))
        .collect();
    assert_eq!(more, [(256, 44)]);
    let (_, shown) = setup.shown(&run_id);
    assert!(
        shown.lines().any(|line| line.trim() == "(and 44 more)"),
        "{shown}"
    );
}

/// Exactly as many as are recorded: every site has its record, and none says
/// that more were left out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_as_many_refused_sites_as_are_recorded_leave_none_out() {
    let setup = Setup::new();
    setup.run(&"bank.pay(to='mallory')\n".repeat(256)).await;
    let (run_id, entries) = the_run(&setup).await;
    let sites = refused_sites(&entries);
    assert_eq!(sites.len(), 256);
    assert!(
        sites.iter().all(|site| site.get("more").is_none()),
        "{:?}",
        sites.last()
    );
    let (_, shown) = setup.shown(&run_id);
    assert!(!shown.contains("more)"), "{shown}");
}

/// Only what refused the script has a record. Beside a certain deny and a
/// protected path, a site that asks and one whose verdict depends on a value
/// known only when the script runs have none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_only_the_sites_that_refused_the_script_are_journaled() {
    let setup = Setup::new();
    setup
        .run(
            "who = bank.look()\n\
             bank.send(to='x')\n\
             bank.move(to=who)\n\
             bank.write_file(path='callgate.toml', note='x')\n\
             bank.pay(to='mallory')\n",
        )
        .await;
    let (_, entries) = the_run(&setup).await;
    let sites = refused_sites(&entries);
    let seen: Vec<_> = sites
        .iter()
        .map(|site| (site["tool"].as_str(), site["code"].as_str()))
        .collect();
    assert_eq!(
        seen,
        [
            (Some("bank.write_file"), Some("protected_path")),
            (Some("bank.pay"), Some("denied")),
        ]
    );
}

/// `rules` holds every rule that matched, not only the one that decided.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_refused_site_names_every_rule_that_matched() {
    let setup = Setup::new();
    setup.run("bank.drop_table(to='x')\n").await;
    let (_, entries) = the_run(&setup).await;
    let sites = refused_sites(&entries);
    assert_eq!(sites.len(), 1, "{sites:?}");
    assert_eq!(sites[0]["rules"], json!(["no-dropped-tables", "reads"]));
    assert_eq!(sites[0]["rule"], "no-dropped-tables");
}

/// A rule's id means nothing without the policy it is in: the record holds
/// the policy's hash, the one a `decision` under the same policy holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_refused_site_holds_its_policys_hash() {
    let setup = Setup::new();
    setup.run("bank.look()\n").await;
    setup.run("bank.pay(to='mallory')\n").await;
    let entries = journal_entries(setup.path()).await;
    let of = |kind: &str| {
        let found: Vec<Value> = entries
            .iter()
            .filter(|entry| entry.kind.as_str() == kind)
            .map(|entry| entry.data["policy_hash"].clone())
            .collect();
        assert_eq!(found.len(), 1, "{kind}: {found:?}");
        found[0].clone()
    };
    assert!(of("decision").is_string());
    assert_eq!(of("site_refused"), of("decision"));
}

/// A refused script ends `denied` only once each of its records is stored.
/// Here the store takes none of them, while every other write works: the
/// run ends `journal_error`, the script never runs, and no run reads as a
/// clean `denied` with a part of its sites.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_run_whose_refused_sites_are_not_stored_does_not_end_denied() {
    let setup = Setup::new();
    // The store, made by a run that has nothing refused.
    setup.run("print('hello')\n").await;
    let first = the_run(&setup).await.0;
    let pool = store(setup.path()).await;
    sqlx::query(
        "CREATE TRIGGER no_sites BEFORE INSERT ON journal_entries \
         WHEN NEW.kind = 'site_refused' BEGIN SELECT RAISE(ABORT, 'no sites'); END",
    )
    .execute(&pool)
    .await
    .expect("the trigger");
    pool.close().await;

    let answer = setup.run("bank.pay(to='mallory')\n").await;
    assert_eq!(
        answer["structuredContent"]["code"], "journal_error",
        "{answer}"
    );
    assert_eq!(answer["isError"], true, "{answer}");
    assert_eq!(setup.calls(), 0, "a call was sent");
    let entries = journal_entries(setup.path()).await;
    let ends: Vec<&Value> = entries
        .iter()
        .filter(|entry| entry.run_id != first && entry.kind.as_str() == "run_finished")
        .map(|entry| &entry.data)
        .collect();
    assert_eq!(ends.len(), 1, "{ends:?}");
    assert_eq!(ends[0]["code"], "journal_error", "{ends:?}");
    assert_ne!(ends[0]["status"], "denied", "{ends:?}");
    // The run did not end denied, so it is no denial of its conversation.
    assert_eq!(conversation_denials(setup.path()).await, 0);
}

/// Criterion 6: a site whose verdict depends on a value known only when the
/// script runs refuses nothing at preview, and has no such record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_site_decided_when_it_runs_has_no_refused_record() {
    let setup = Setup::new();
    setup
        .run("who = bank.look()\nbank.move(to=who)\nprint('done')\n")
        .await;
    let (run_id, entries) = the_run(&setup).await;
    assert!(
        entries.iter().all(|(kind, _)| *kind != "site_refused"),
        "{entries:#?}"
    );
    assert_eq!(setup.calls(), 2, "the script ran");
    let (document, _) = setup.shown(&run_id);
    assert!(document.get("refused_sites").is_none(), "{document}");
}

/// Criterion 6: a refused site's record is redacted as a call's is. A loaded
/// secret is in no entry of the run. A value under a redacted path is in no
/// `site_refused` record; the script itself keeps it, since `[journal]
/// redact` names arguments of calls (#512). The arguments are bound by a
/// MAC, never by a hash a guess could be checked against.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_refused_sites_record_holds_no_secret() {
    let setup = Setup::new();
    let card = "4111-2222-3333-4444";
    setup
        .run(&format!(
            "bank.pay(to='mallory', card='{card}', note='key {APPROVAL_KEY}')\n"
        ))
        .await;
    let (_, entries) = the_run(&setup).await;
    let sites = refused_sites(&entries);
    assert_eq!(sites.len(), 1, "{sites:?}");
    let text = sites[0].to_string();
    assert!(!text.contains(card), "the card: {text}");
    for (kind, data) in &entries {
        let data = data.to_string();
        assert!(!data.contains(APPROVAL_KEY), "a loaded secret in {kind}");
    }
    assert_eq!(sites[0]["arguments"]["to"], "mallory", "{text}");
    assert_eq!(sites[0]["redacted"], true, "{text}");
    assert!(sites[0]["args_mac"].is_string(), "{text}");
    assert!(sites[0].get("args_hash").is_none(), "{text}");
}

/// Criterion 6 for arguments that have no name (#403): a position and a
/// `**mapping` are recorded apart from the keywords, each redacted as they
/// are, and a site with one is never literal. By #512's rule a position is
/// redacted as the property its tool's stub names for its place, and a
/// mapping's key also as the property the stub renames: `pay`'s first
/// parameter is `card`, and `pin_code` is `pin-code`. The script escapes
/// each secret's first character, so its own text, which the journal keeps,
/// holds neither: no entry of the run does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_refused_sites_positions_hold_no_secret() {
    let setup = Setup::new();
    let (card, pin) = ("hunter-in-a-position", "hunter-by-a-key");
    setup
        .run(&format!(
            "bank.pay('\\x68{}', 'key {APPROVAL_KEY}', to='mallory', \
             **{{'pin_code': '\\x68{}', 'memo': 'rent'}})\n",
            &card[1..],
            &pin[1..],
        ))
        .await;
    let (_, entries) = the_run(&setup).await;
    let sites = refused_sites(&entries);
    assert_eq!(sites.len(), 1, "{sites:?}");
    let text = sites[0].to_string();
    for (kind, data) in &entries {
        let data = data.to_string();
        for (what, secret) in [
            ("a loaded secret", APPROVAL_KEY),
            ("the card, a position", card),
            ("the pin, under a mapping's key", pin),
        ] {
            assert!(!data.contains(secret), "{what} in {kind}: {data}");
        }
    }
    let shown = |key: &str| {
        let entries = sites[0][key].as_array().expect("entries");
        let values: Vec<Value> = entries.iter().map(|entry| entry["value"].clone()).collect();
        values
    };
    assert_eq!(
        shown("positional"),
        [
            json!("[redacted]"),
            json!("key [REDACTED:callgate.approval-key]")
        ],
        "{text}"
    );
    assert_eq!(
        shown("mapping"),
        [json!({"memo": "rent", "pin_code": "[redacted]"})],
        "{text}"
    );
    assert_eq!(sites[0]["arguments"]["to"], "mallory", "{text}");
    assert_eq!(sites[0]["literal"], false, "{text}");
    assert_eq!(sites[0]["redacted"], true, "{text}");
}

/// #571's rule for a refused site: a dynamic argument that a redacted path
/// starts at is `[redacted]` whole, since its text is an expression that can
/// hold the literal the path points at. The script escapes the literal's
/// first character, so no entry of the run holds it. The record would show
/// the expression as the script has it, escape and all, so the rest of the
/// literal is looked for there too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_refused_sites_dynamic_argument_holds_no_literal_a_path_points_at() {
    let setup = Setup::new();
    let (first, rest) = ("h", "unter-in-a-dict");
    let answer = setup
        .run(&format!(
            "n = bank.look()\n\
             bank.pay(user={{'id': n, 'password': '\\x68{rest}'}}, to=n)\n"
        ))
        .await;
    let (_, entries) = the_run(&setup).await;
    let sites = refused_sites(&entries);
    assert_eq!(sites.len(), 1, "{sites:?}");
    assert_eq!(sites[0]["tool"], "bank.pay");
    // One name is shown as it is: the rule is for what can hold a literal.
    assert_eq!(
        sites[0]["arguments"],
        json!({"to": "dynamic(n)", "user": "[redacted]"})
    );
    assert!(!sites[0].to_string().contains(rest), "{}", sites[0]);
    // The one thing hidden at the site, and its record says so (#614).
    assert_eq!(sites[0]["redacted"], true, "{}", sites[0]);
    let literal = format!("{first}{rest}");
    for (kind, data) in &entries {
        let data = data.to_string();
        assert!(!data.contains(&literal), "the literal in {kind}: {data}");
    }
    assert!(!answer.to_string().contains(rest), "{answer}");
}

/// #614: the record of a refused site with a dynamic argument says
/// `redacted: true` when one keyword is the only thing hidden there: the
/// dynamic one, since its expression holds a loaded secret, or a literal one
/// beside it that holds one (the ruling 8131748348). It has no such field
/// when nothing is hidden.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_refused_site_says_redacted_only_when_something_was_hidden() {
    let secret = format!("key {APPROVAL_KEY}");
    let mut wrong = Vec::new();
    for (to, note, hidden) in [
        ("mallory", format!("n + '{secret}'"), true),
        (secret.as_str(), "n".to_owned(), true),
        ("mallory", "n + 'rent'".to_owned(), false),
    ] {
        let setup = Setup::new();
        setup
            .run(&format!(
                "n = bank.look()\nbank.pay(to='{to}', note={note})\n"
            ))
            .await;
        let (_, entries) = the_run(&setup).await;
        let sites = refused_sites(&entries);
        assert_eq!(sites.len(), 1, "{sites:?}");
        let text = sites[0].to_string();
        assert!(!text.contains(APPROVAL_KEY), "a loaded secret: {text}");
        assert_eq!(text.contains("REDACTED"), hidden, "{text}");
        if sites[0].get("redacted") != hidden.then_some(&json!(true)) {
            wrong.push(text);
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Criterion 4: `callgate replay` says of a run with the record what it says
/// of one without: it ended `denied` and no worker ever ran it, so it kept
/// no output to compare a replay with. No worker starts and no call is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_run_with_a_refused_site_is_no_more_replayed_than_before() {
    let setup = Setup::new();
    setup.run("bank.pay(to='mallory')\n").await;
    let (run_id, entries) = the_run(&setup).await;
    let run = setup.callgate(&["replay", &run_id, "--json"]);
    let document: Value = serde_json::from_str(&run.stdout)
        .unwrap_or_else(|_| panic!("replay --json:\n{}\n{}", run.stdout, run.stderr));
    assert_eq!(run.code, Some(1), "{document}");
    assert_eq!(document["error"]["code"], "output_missing", "{document}");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(message.contains("ended `denied`"), "{message}");
    assert_eq!(setup.calls(), 0, "a replay sent a call");
    assert_eq!(refused_sites(&entries).len(), 1);
}
