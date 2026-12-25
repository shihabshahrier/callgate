//! GAT-006 (#210): the built-in presets through the CLI and `serve`.
//!
//! - Criteria 2, 3 and 5: each preset's fixture suite
//!   (`tests/fixtures/presets/<preset>.toml`, with the policy it names) and
//!   the BikroyBuddy-shaped `no-trifecta-replies.toml` pass under
//!   `callgate policy test` (GAT-008's format). The suites were written from
//!   gate.md's "Preset rules (normative)", not from callgate.
//! - Criterion 5: the reply's ask carries `no-trifecta/exfiltration`'s
//!   reason word for word (`policy explain`).
//! - Criteria 6 and 7: preset rule ids reach decision records, denials and
//!   `policy explain`; `strict` denies a destructive call.
//! - Criterion 8 and rulings 3 and 4: `check` takes presets without a
//!   warning, refuses a preset named twice, and refuses `/` in an
//!   operator's rule id, whether or not a preset is loaded.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use callgate_journal::EntryKind;
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::process::Command;
use toml::de::{DeTable, DeValue};

use crate::support::{Run, callgate, journal_entries};

const LIMIT: Duration = Duration::from_secs(60);

/// Each preset and the rule ids gate.md gives it.
const PRESETS: [(&str, &[&str]); 4] = [
    ("read-only", &["read-only/reads", "read-only/sinks"]),
    (
        "ask-on-write",
        &["ask-on-write/reads", "ask-on-write/sinks"],
    ),
    (
        "no-trifecta",
        &[
            "no-trifecta/base",
            "no-trifecta/exfiltration",
            "no-trifecta/destructive",
        ],
    ),
    (
        "strict",
        &[
            "strict/reads",
            "strict/sinks",
            "strict/destructive",
            "strict/exfiltration",
        ],
    ),
];

const EXFILTRATION_REASON: &str =
    "This conversation has read untrusted content and private data, and this call sends data out.";

fn suites() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/presets")
}

fn json_of(run: &Run) -> Value {
    serde_json::from_str(&run.stdout)
        .unwrap_or_else(|e| panic!("--json printed no one document ({e}): {}", run.stdout))
}

fn toml_json(value: &DeValue<'_>) -> Value {
    match value {
        DeValue::String(s) => json!(s),
        DeValue::Boolean(b) => json!(b),
        DeValue::Array(items) => {
            Value::Array(items.iter().map(|i| toml_json(i.get_ref())).collect())
        }
        DeValue::Table(table) => Value::Object(
            table
                .iter()
                .map(|(k, v)| (k.get_ref().to_string(), toml_json(v.get_ref())))
                .collect(),
        ),
        other => json!(format!("{other:?}")),
    }
}

/// A suite's `[[fixture]]` entries, as JSON.
fn fixtures(name: &str) -> Vec<Value> {
    let text = std::fs::read_to_string(suites().join(format!("{name}.toml"))).expect("a suite");
    let table = DeTable::parse(&text).expect("TOML").into_inner();
    toml_json(&DeValue::Table(table))["fixture"]
        .as_array()
        .cloned()
        .expect("[[fixture]] entries")
}

// --- criteria 2, 3 and 5: the suites -----------------------------------------------------

#[test]
fn gat_006_policy_test_passes_every_preset_suite() {
    // Run from an empty directory: each suite names its own policy.
    let dir = tempfile::tempdir().expect("dir");
    let mut wrong = Vec::new();
    for suite in [
        "read-only",
        "ask-on-write",
        "no-trifecta",
        "strict",
        "no-trifecta-replies",
    ] {
        let path = suites().join(format!("{suite}.toml"));
        let path = path.display().to_string();
        let run = callgate(dir.path(), &["policy", "test", &path, "--json"]);
        if run.code != Some(0) {
            wrong.push(format!(
                "{suite}: exit {:?}\n{}\n{}",
                run.code, run.stdout, run.stderr
            ));
            continue;
        }
        let document = json_of(&run);
        let results = document["fixtures"].as_array().cloned().unwrap_or_default();
        let failed: Vec<&Value> = results
            .iter()
            .filter(|f| f["passed"] != json!(true))
            .collect();
        if results.len() != fixtures(suite).len() || !failed.is_empty() {
            wrong.push(format!(
                "{suite}: {} results, failed {failed:?}",
                results.len()
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

#[test]
fn gat_006_each_suite_covers_what_criterion_2_lists() {
    // At least 30 calls; every rule of the preset; taint through run taint
    // and through conversation taint alone; a `when` label (a fixture whose
    // labels the policy resolves); a custom source; a call with no sink.
    for (preset, ids) in PRESETS {
        let fixtures = fixtures(preset);
        assert!(
            fixtures.len() >= 30,
            "{preset}: {} fixtures",
            fixtures.len()
        );
        let mut covered: Vec<String> = fixtures
            .iter()
            .flat_map(|f| f["expect"]["rules"].as_array().cloned().unwrap_or_default())
            .filter_map(|r| r.as_str().map(str::to_owned))
            .collect();
        covered.sort_unstable();
        covered.dedup();
        for id in ids {
            assert!(
                covered.iter().any(|c| c == id),
                "{preset}: no fixture matches {id}"
            );
        }
        let has = |what: &str, test: &dyn Fn(&Value) -> bool| {
            assert!(
                fixtures.iter().any(test),
                "{preset}: no fixture with {what}"
            );
        };
        has("run taint alone", &|f| {
            f.get("run_taint").is_some() && f.get("conversation_taint").is_none()
        });
        has("conversation taint alone", &|f| {
            f.get("conversation_taint").is_some() && f.get("run_taint").is_none()
        });
        has("labels the policy resolves (a `when` label)", &|f| {
            f.get("labels").is_none() && f["tool"] == "mail.send"
        });
        has("a custom source", &|f| {
            f["labels"]
                .as_array()
                .is_some_and(|l| l.contains(&json!("finance")))
        });
        has("no sink", &|f| {
            f["labels"].as_array().is_some_and(|l| {
                l.iter().all(|label| {
                    matches!(label.as_str(), Some("untrusted" | "private" | "finance"))
                })
            })
        });
    }
}

// --- criterion 5: the reply's reason -----------------------------------------------------

/// `policy explain --json` of `call` under the policy at `policy` (a suite's
/// `.policy.toml`), from a project whose `callgate.toml` it is.
fn explain(policy: &str, call: &Value) -> Value {
    let dir = tempfile::tempdir().expect("dir");
    std::fs::copy(suites().join(policy), dir.path().join("callgate.toml")).expect("policy");
    std::fs::write(dir.path().join("call.json"), call.to_string()).expect("call");
    let run = callgate(dir.path(), &["policy", "explain", "call.json", "--json"]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    json_of(&run)
}

#[test]
fn gat_006_no_trifecta_asks_for_the_reply_with_its_reason_word_for_word() {
    let reply = json!({"conversation": "c-1", "text": "Order 77: 3 items."});
    let message_only = explain(
        "no-trifecta-replies.policy.toml",
        &json!({"tool": "chat.reply", "arguments": reply, "run_taint": ["untrusted"]}),
    );
    assert_eq!(message_only["verdict"], "allow", "{message_only}");
    for (case, run, conv) in [
        ("in the run", json!(["private", "untrusted"]), json!([])),
        (
            "the order earlier in the conversation",
            json!(["untrusted"]),
            json!(["private"]),
        ),
    ] {
        let both = explain(
            "no-trifecta-replies.policy.toml",
            &json!({"tool": "chat.reply", "arguments": reply,
                    "run_taint": run, "conversation_taint": conv}),
        );
        assert_eq!(both["verdict"], "ask", "{case}: {both}");
        assert_eq!(both["rule"], "no-trifecta/exfiltration", "{case}: {both}");
        assert_eq!(both["reason"], EXFILTRATION_REASON, "{case}: {both}");
    }
}

// --- criteria 6 and 7: rule ids in decisions, denials and explain -------------------------

fn db() -> Scenario {
    Scenario::from_json(
        &json!({
            "name": "db",
            "tools": [
                {"name": "drop_table", "description": "Drops a table.",
                 "inputSchema": {"type": "object"}},
                {"name": "list_tables", "description": "Lists the tables.",
                 "inputSchema": {"type": "object"}}
            ],
            "responses": {"drop_table": {"text": "dropped"}, "list_tables": {"text": "t1"}}
        })
        .to_string(),
    )
    .expect("db")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_006_preset_rule_ids_reach_decisions_denials_and_explain() {
    // `strict` alone: `db.drop_table` is destructive, `db.list_tables` has
    // no labels. The drop is denied by `strict/destructive`, and no grant
    // or approval is asked for; the listing is allowed by `strict/reads`.
    let dir = tempfile::tempdir().expect("dir");
    let mock = StdioMock::new(&db());
    let policy = "[policy]\npresets = [\"strict\"]\n\n\
                  [[label]]\ntools = [\"db.drop_table\"]\nadd   = [\"write\", \"destructive\"]\n\n\
                  [[label]]\ntools = [\"db.list_tables\"]\nadd   = []\n";
    let config = format!(
        "version = 1\n\n[expose]\nmode = \"passthrough\"\n\n[journal]\nstore = {journal:?}\n\n\
         [server.db]\ncommand = {command:?}\nargs = {args:?}\n\n{policy}",
        journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
        command = mock.program().display().to_string(),
        args = mock.args(),
    );
    callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
    let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio"])
        .current_dir(dir.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir.path())
        .env("TMPDIR", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join(".config"))
        .env("XDG_DATA_HOME", dir.path().join(".local/share"))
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
    .expect("handshake");
    let call = |name: &'static str| {
        let peer = client.peer().clone();
        async move {
            let answer =
                tokio::time::timeout(LIMIT, peer.call_tool(CallToolRequestParams::new(name)))
                    .await
                    .expect("in time")
                    .expect("a tool result");
            serde_json::to_value(answer).expect("json")
        }
    };
    let dropped = call("db__drop_table").await;
    let listed = call("db__list_tables").await;
    drop(client);
    let _ = tokio::time::timeout(LIMIT, child.wait()).await;

    assert_eq!(dropped["isError"], json!(true), "{dropped}");
    assert_eq!(dropped["structuredContent"]["code"], "denied", "{dropped}");
    assert!(
        dropped.to_string().contains("strict/destructive"),
        "{dropped}"
    );
    assert_ne!(listed["isError"], json!(true), "{listed}");
    assert!(
        !mock
            .requests()
            .iter()
            .any(|r| r.tool.as_deref() == Some("drop_table")),
        "the drop reached the server"
    );
    let entries = journal_entries(dir.path()).await;
    let rules_of = |tool: &str| -> Value {
        entries
            .iter()
            .find(|e| e.kind == EntryKind::Decision && e.data["tool"] == tool)
            .map(|e| e.data["rules"].clone())
            .unwrap_or_else(|| panic!("no decision on {tool}"))
    };
    assert_eq!(
        rules_of("db.drop_table"),
        json!(["strict/destructive", "strict/sinks"])
    );
    assert_eq!(rules_of("db.list_tables"), json!(["strict/reads"]));

    let explained = {
        std::fs::write(
            dir.path().join("call.json"),
            json!({"tool": "db.drop_table", "arguments": {}}).to_string(),
        )
        .expect("call");
        let run = callgate(dir.path(), &["policy", "explain", "call.json", "--json"]);
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        json_of(&run)
    };
    assert_eq!(explained["verdict"], "deny", "{explained}");
    assert_eq!(explained["rule"], "strict/destructive", "{explained}");
}

// --- criterion 8, rulings 3 and 4: check ---------------------------------------------------

/// `callgate check --json` of `config` (a whole `callgate.toml`).
fn check(config: &str) -> (Run, Value) {
    let dir = tempfile::tempdir().expect("dir");
    std::fs::write(dir.path().join("callgate.toml"), config).expect("config");
    let run = callgate(dir.path(), &["check", "callgate.toml", "--json"]);
    let document = serde_json::from_str(&run.stdout).unwrap_or(Value::Null);
    (run, document)
}

#[test]
fn gat_006_check_takes_presets_without_a_warning() {
    // With a channel listed: a preset that asks with no channel warns, as an
    // operator's `ask` rule does (ruling on #213), which
    // `gat_006_check_warns_of_a_preset_that_asks_with_no_channel` pins.
    let (run, document) = check(
        "version = 1\n\n[policy]\npresets = [\"read-only\", \"ask-on-write\", \"no-trifecta\", \"strict\"]\n\n\
         [approvals]\nchannels = [\"terminal\"]\n",
    );
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert_eq!(document["valid"], json!(true), "{document}");
    let warnings = document["warnings"].as_array().cloned().unwrap_or_default();
    let about_presets: Vec<&Value> = warnings
        .iter()
        .filter(|w| {
            let message = w["message"].as_str().unwrap_or_default();
            message.contains("GAT-006")
                || ["read-only", "ask-on-write", "no-trifecta", "strict"]
                    .iter()
                    .any(|p| message.contains(&format!("`{p}`")) || message.contains("preset"))
        })
        .collect();
    assert!(about_presets.is_empty(), "{about_presets:?}");
    assert!(!run.stderr.contains("GAT-006"), "{}", run.stderr);
}

#[test]
fn gat_006_check_refuses_a_preset_named_twice() {
    // Ruling 4: the second occurrence is the error.
    let (run, _) =
        check("version = 1\n\n[policy]\npresets = [\"strict\", \"read-only\", \"strict\"]\n");
    assert_eq!(run.code, Some(1), "{}", run.stderr);
    assert!(run.stderr.contains("callgate.toml:4:"), "{}", run.stderr);
    assert!(run.stderr.contains("strict"), "{}", run.stderr);
    // The column of the second "strict".
    let column = "presets = [\"strict\", \"read-only\", ".len() + 1;
    assert!(
        run.stderr.contains(&format!("callgate.toml:4:{column}")),
        "the second occurrence, column {column}:\n{}",
        run.stderr
    );
}

#[test]
fn gat_006_check_refuses_a_slash_in_an_operator_rule_id() {
    // Ruling 3: `/` is reserved for preset rule ids, whether or not a
    // preset is loaded, so a preset added later never collides with an
    // operator's rule. The error is at the rule's id and says why.
    for (case, policy, line) in [
        ("no preset", "", 4),
        (
            "a preset's own id",
            "[policy]\npresets = [\"strict\"]\n\n",
            7,
        ),
        (
            "another preset's prefix",
            "[policy]\npresets = [\"read-only\"]\n\n",
            7,
        ),
    ] {
        let id = if case == "a preset's own id" {
            "strict/destructive"
        } else {
            "mine/reads"
        };
        let config = format!(
            "version = 1\n\n{policy}[[rule]]\nid      = {id:?}\ntools   = [\"svc.*\"]\nverdict = \"allow\"\n"
        );
        let (run, _) = check(&config);
        assert_eq!(run.code, Some(1), "{case}: {}", run.stderr);
        assert!(
            run.stderr.contains(&format!("callgate.toml:{line}:")),
            "{case}: at the rule's id, line {line}:\n{config}\n{}",
            run.stderr
        );
        assert!(
            run.stderr.contains('/') && run.stderr.contains("reserved"),
            "{case}: the error says `/` is reserved:\n{}",
            run.stderr
        );
    }
    // An id without `/` is fine, presets or not.
    let (run, _) = check(
        "version = 1\n\n[policy]\npresets = [\"strict\"]\n\n[[rule]]\nid      = \"mine-reads\"\ntools   = [\"svc.*\"]\nverdict = \"allow\"\n",
    );
    assert_eq!(run.code, Some(0), "{}", run.stderr);
}

#[test]
fn gat_006_check_warns_of_a_preset_that_asks_with_no_channel() {
    // The ruling on #213: a preset that can ask warns as an operator's `ask`
    // rule does when `[approvals] channels` names no channel, at the
    // preset's name, once. `read-only` never asks, so it never warns.
    for preset in ["ask-on-write", "no-trifecta", "strict"] {
        let (run, document) = check(&format!(
            "version = 1\n\n[policy]\npresets = [\"read-only\", {preset:?}]\n"
        ));
        assert_eq!(run.code, Some(0), "{preset}: {}", run.stderr);
        let warnings: Vec<Value> = document["warnings"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|w| {
                w["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("names no channel"))
            })
            .collect();
        assert_eq!(warnings.len(), 1, "{preset}: {document}");
        let message = warnings[0]["message"].as_str().unwrap_or_default();
        assert!(
            message.contains(&format!("preset `{preset}`")),
            "{preset}: {message}"
        );
        let column = "presets = [\"read-only\", ".len() + 1;
        assert!(
            run.stderr.contains(&format!("callgate.toml:4:{column}")),
            "{preset}: not at the preset's name: {}",
            run.stderr
        );
    }
    let (_, document) = check("version = 1\n\n[policy]\npresets = [\"read-only\"]\n");
    assert!(
        !document.to_string().contains("names no channel"),
        "read-only asks nothing: {document}"
    );
}

// --- the architect's review of #286 (F1): criterion 4 through the config ---------------
//
// Appended to crates/callgate-cli/tests/it/presets.rs. Nothing else decides a
// call with two presets loaded, or names which rules matched when a preset
// and the operator's rules both do: with `Checker::policy` loading only the
// first named preset, every gat_006 test still passes.

#[test]
fn gat_006_presets_merge_with_each_other_and_with_rules_through_the_config() {
    let decide = |presets: &str, call: Value| -> Value {
        let dir = tempfile::tempdir().expect("dir");
        let config = format!(
            "version = 1\n\n[policy]\npresets = {presets}\n\n[approvals]\nchannels = [\"terminal\"]\n\n\
             [[label]]\ntools = [\"mail.send\"]\nadd   = [\"egress\"]\n\n\
             [[label]]\ntools = [\"db.list\"]\nadd   = []\n\n\
             [[label]]\ntools = [\"db.drop\"]\nadd   = [\"write\", \"destructive\"]\n\n\
             [[rule]]\nid      = \"no-lists\"\ntools   = [\"db.list\"]\nverdict = \"deny\"\n\n\
             [[rule]]\nid      = \"mail-ok\"\ntools   = [\"mail.*\"]\nverdict = \"allow\"\n"
        );
        std::fs::write(dir.path().join("callgate.toml"), config).expect("config");
        std::fs::write(dir.path().join("call.json"), call.to_string()).expect("call");
        let run = callgate(dir.path(), &["policy", "explain", "call.json", "--json"]);
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        json_of(&run)
    };
    let send = json!({"tool": "mail.send", "arguments": {}});
    let list = json!({"tool": "db.list", "arguments": {}});
    let drop = json!({"tool": "db.drop", "arguments": {}});
    for presets in [
        r#"["no-trifecta", "read-only"]"#,
        r#"["read-only", "no-trifecta"]"#,
    ] {
        // The second preset decides, whatever the order, and the operator's
        // allow loosens nothing.
        let sent = decide(presets, send.clone());
        assert_eq!(sent["verdict"], "deny", "{presets}: {sent}");
        assert_eq!(sent["rule"], "read-only/sinks", "{presets}: {sent}");
        assert_eq!(
            sent["rules"],
            json!(["mail-ok", "no-trifecta/base", "read-only/sinks"]),
            "{presets}: {sent}"
        );
        // The operator's deny holds over both presets' allows.
        let listed = decide(presets, list.clone());
        assert_eq!(listed["verdict"], "deny", "{presets}: {listed}");
        assert_eq!(listed["rule"], "no-lists", "{presets}: {listed}");
        assert_eq!(
            listed["rules"],
            json!(["no-lists", "no-trifecta/base", "read-only/reads"]),
            "{presets}: {listed}"
        );
    }
    // `no-trifecta` asks for a destructive call alone; with `ask-on-write` it
    // still asks, and `strict` anywhere in the list denies it.
    let asked = decide(r#"["ask-on-write", "no-trifecta"]"#, drop.clone());
    assert_eq!(asked["verdict"], "ask", "{asked}");
    assert_eq!(
        asked["rules"],
        json!([
            "ask-on-write/sinks",
            "no-trifecta/base",
            "no-trifecta/destructive"
        ]),
        "{asked}"
    );
    let all = decide(
        r#"["ask-on-write", "no-trifecta", "read-only", "strict"]"#,
        drop,
    );
    assert_eq!(all["verdict"], "deny", "{all}");
    assert_eq!(
        all["rules"],
        json!([
            "ask-on-write/sinks",
            "no-trifecta/base",
            "no-trifecta/destructive",
            "read-only/sinks",
            "strict/destructive",
            "strict/sinks"
        ]),
        "{all}"
    );
}
