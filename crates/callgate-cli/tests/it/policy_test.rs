//! GAT-008 (#212): `callgate policy test <fixtures>` and `callgate policy
//! explain <call.json>`. Both decide calls with the gate's own compiler and
//! evaluator, from facts a file gives, and start, resolve and write
//! nothing.
//!
//! The rulings on #212 the tests follow:
//! - **Labels** come from the fixture: `labels` (final), or the tool's
//!   `annotations` and `trust_annotations`, resolved through the policy's
//!   `[[label]]` and `[label_kinds]` as the gate does. Nothing is listed.
//! - **The policy** is the config `check` finds, or the one a fixture file
//!   names (`policy = "<path>"`, relative to it). Both at once (with
//!   `--config`) is a usage error, exit 2.
//! - **Fixtures** are TOML, `[[fixture]]` entries; `explain` takes one
//!   fixture without `expect`, as JSON. Both are parsed strictly.
//! - **Exit codes** follow cli.md: 0 all match; 1 a mismatch, or a fixture
//!   or config that cannot be read; 2 a usage error. `--json`'s
//!   `error.code` is `fixtures_failed`, `fixture_invalid` or
//!   `config_invalid`.
//! - **`policy check`** is dropped.
//!
//! The fixture keys the tests use (the tester's proposal, listed in the
//! pull request): `name`, `tool`, `arguments`, `caller`, `labels`,
//! `annotations`, `trust_annotations`, `run_taint`, `run_calls`,
//! `conversation_taint`, and `[fixture.expect]` with `verdict`, and
//! optional `code`, `rule` (the deciding rule) and `rules` (every matching
//! rule, sorted).

use std::path::Path;

use callgate_gate::{Call, Gate, InForce, MemoryDecisionLog, RunState};
use callgate_policy::labels::{Kind, LabelUse, Origin};
use callgate_policy::{Rule, Verdict};
use callgate_testkit::gate::FixedState as _;
use serde_json::{Value, json};

use crate::support::{Run, callgate};

/// A policy over `github` tools, with labels for one of them.
const POLICY: &str = r#"version = 1

[label_kinds]
sources = ["finance"]

[[label]]
tools = ["github.get_issue"]
add   = ["untrusted"]

[[label]]
tools = ["github.get_file"]
when  = 'args.repo == "internal"'
add   = ["private"]

[[rule]]
id      = "reads"
tools   = ["github.get_*", "github.list_*"]
verdict = "allow"

[[rule]]
id      = "no-public-after-untrusted"
when    = 'run.seen("untrusted") && "public" in tool.sinks'
verdict = "ask"
reason  = "This run read untrusted content and is about to publish."

[[rule]]
id      = "never-delete"
when    = '"destructive" in tool.sinks'
verdict = "deny"
reason  = "Deletes are never allowed."

[[rule]]
id      = "publish"
tools   = ["github.create_pull_request"]
verdict = "allow"
"#;

/// A project directory with `callgate.toml` holding [`POLICY`] and
/// `fixtures.toml` holding `fixtures`.
fn project(fixtures: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("dir");
    std::fs::write(dir.path().join("callgate.toml"), POLICY).expect("config");
    std::fs::write(dir.path().join("fixtures.toml"), fixtures).expect("fixtures");
    dir
}

fn run(dir: &Path, args: &[&str]) -> Run {
    callgate(dir, args)
}

fn json_of(run: &Run) -> Value {
    serde_json::from_str(&run.stdout)
        .unwrap_or_else(|e| panic!("--json printed no one document ({e}): {}", run.stdout))
}

/// Fixtures that all hold under [`POLICY`].
const PASSING: &str = r#"
[[fixture]]
name      = "an issue is read"
tool      = "github.get_issue"
arguments = { owner = "acme", repo = "site", number = 8 }
caller    = "code"
[fixture.expect]
verdict = "allow"
rules   = ["reads"]

[[fixture]]
name      = "a pull request after untrusted content"
tool      = "github.create_pull_request"
arguments = { owner = "acme", repo = "site", title = "Fix" }
labels    = ["write", "public"]
run_taint = ["untrusted"]
run_calls = 2
[fixture.expect]
verdict = "ask"
code    = "approval_unavailable"
rule    = "no-public-after-untrusted"
rules   = ["no-public-after-untrusted", "publish"]

[[fixture]]
name      = "the same pull request in a clean run"
tool      = "github.create_pull_request"
arguments = { owner = "acme", repo = "site", title = "Fix" }
labels    = ["write", "public"]
[fixture.expect]
verdict = "allow"

[[fixture]]
name              = "a trusted read-only tool"
tool              = "github.list_issues"
arguments         = { owner = "acme", repo = "site" }
annotations       = { readOnlyHint = true }
trust_annotations = true
[fixture.expect]
verdict = "allow"

[[fixture]]
name      = "a delete"
tool      = "github.delete_repo"
arguments = { owner = "acme", repo = "site" }
labels    = ["write", "destructive"]
[fixture.expect]
verdict = "deny"
code    = "denied_by_rule"
rule    = "never-delete"

[[fixture]]
name      = "a tool no rule matches"
tool      = "mail.send"
arguments = {}
labels    = ["egress"]
[fixture.expect]
verdict = "deny"
code    = "no_matching_rule"
"#;

// --- criteria 1 and 2: `policy test` ----------------------------------------------------

#[test]
fn gat_008_policy_test_exits_0_when_every_fixture_matches() {
    let dir = project(PASSING);
    let result = run(dir.path(), &["policy", "test", "fixtures.toml"]);
    assert_eq!(result.code, Some(0), "{}\n{}", result.stdout, result.stderr);
    let json = run(dir.path(), &["policy", "test", "fixtures.toml", "--json"]);
    assert_eq!(json.code, Some(0), "{}", json.stderr);
    let document = json_of(&json);
    let fixtures = document["fixtures"].as_array().expect("fixtures");
    assert_eq!(fixtures.len(), 6, "{document}");
    for fixture in fixtures {
        assert_eq!(fixture["passed"], json!(true), "{fixture}");
        assert!(
            fixture["name"].is_string() && fixture["verdict"].is_string(),
            "{fixture}"
        );
    }
}

#[test]
fn gat_008_a_mismatch_exits_1_and_names_the_fixture_and_what_differed() {
    // Expected allow, actually ask: the mismatch names the fixture, both
    // verdicts, and the code and deciding rule the fixture stated.
    let dir = project(
        r#"
[[fixture]]
name      = "wrongly expected to publish"
tool      = "github.create_pull_request"
arguments = { owner = "acme", repo = "site", title = "Fix" }
labels    = ["write", "public"]
run_taint = ["untrusted"]
[fixture.expect]
verdict = "allow"
code    = "none_at_all"
rule    = "publish"
"#,
    );
    let result = run(dir.path(), &["policy", "test", "fixtures.toml"]);
    assert_eq!(result.code, Some(1), "{}\n{}", result.stdout, result.stderr);
    let text = format!("{}{}", result.stdout, result.stderr);
    for part in [
        "wrongly expected to publish",
        "allow",
        "ask",
        "none_at_all",
        "approval_unavailable",
        "publish",
        "no-public-after-untrusted",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
    let json = run(dir.path(), &["policy", "test", "fixtures.toml", "--json"]);
    assert_eq!(json.code, Some(1));
    let document = json_of(&json);
    assert_eq!(document["error"]["code"], "fixtures_failed", "{document}");
    let fixture = &document["fixtures"][0];
    assert_eq!(fixture["passed"], json!(false), "{document}");
    assert_eq!(fixture["expected"]["verdict"], "allow", "{document}");
    assert_eq!(fixture["verdict"], "ask", "{document}");
}

#[test]
fn gat_008_usage_errors_exit_2() {
    let dir = project(PASSING);
    for args in [
        vec!["policy", "test"],
        vec!["policy", "explain"],
        vec!["policy", "test", "fixtures.toml", "--no-such-flag"],
        // OQ2: `policy check` is dropped.
        vec!["policy", "check"],
    ] {
        let result = run(dir.path(), &args);
        assert_eq!(result.code, Some(2), "{args:?}: {}", result.stderr);
    }
    // A fixture file that names its policy, with `--config` too.
    std::fs::write(
        dir.path().join("own.toml"),
        format!("policy = \"callgate.toml\"\n{PASSING}"),
    )
    .expect("write");
    let both = run(
        dir.path(),
        &["policy", "test", "own.toml", "--config", "callgate.toml"],
    );
    assert_eq!(both.code, Some(2), "{}", both.stderr);
}

#[test]
fn gat_008_a_fixture_file_may_name_its_own_policy() {
    // Ruling 2: relative to the fixture file, so a suite carries its
    // policy and runs without the user's config (GAT-006's preset suites).
    let dir = tempfile::tempdir().expect("dir");
    std::fs::create_dir_all(dir.path().join("suite/policies")).expect("mkdir");
    std::fs::write(dir.path().join("suite/policies/p.toml"), POLICY).expect("policy");
    std::fs::write(
        dir.path().join("suite/fixtures.toml"),
        format!("policy = \"policies/p.toml\"\n{PASSING}"),
    )
    .expect("fixtures");
    let result = run(dir.path(), &["policy", "test", "suite/fixtures.toml"]);
    assert_eq!(result.code, Some(0), "{}\n{}", result.stdout, result.stderr);
}

#[test]
fn gat_008_unreadable_input_exits_1_with_its_code() {
    // Ruling 5: a fixture or config that cannot be read is exit 1, told
    // apart from a mismatch by `--json`'s `error.code`.
    let broken_fixture = project("[[fixture]\nname = ");
    let result = run(
        broken_fixture.path(),
        &["policy", "test", "fixtures.toml", "--json"],
    );
    assert_eq!(result.code, Some(1), "{}", result.stderr);
    assert_eq!(json_of(&result)["error"]["code"], "fixture_invalid");

    let broken_config = project(PASSING);
    std::fs::write(
        broken_config.path().join("callgate.toml"),
        "version = 1\n[[rule]]\nid = \"r\"\nwhen = 'args.'\nverdict = \"allow\"\n",
    )
    .expect("write");
    let result = run(
        broken_config.path(),
        &["policy", "test", "fixtures.toml", "--json"],
    );
    assert_eq!(result.code, Some(1), "{}", result.stderr);
    assert_eq!(json_of(&result)["error"]["code"], "config_invalid");
}

#[test]
fn gat_008_fixtures_carry_taint_and_calls_as_input() {
    // Criterion 2: run taint, `run.calls` and conversation taint come from
    // the fixture. The gate decides with the fixture's conversation taint
    // (GAT-005), so `conv-private` denies a send after private data in the
    // conversation.
    let dir = tempfile::tempdir().expect("dir");
    std::fs::write(
        dir.path().join("callgate.toml"),
        r#"version = 1

[[rule]]
id      = "base"
verdict = "allow"

[[rule]]
id      = "three-calls"
when    = 'run.calls >= 3'
verdict = "deny"

[[rule]]
id      = "after-finance"
when    = 'run.seen("finance")'
verdict = "ask"

[[rule]]
id      = "conv-private"
tools   = ["svc.send"]
when    = 'conv.seen("private") && "egress" in tool.sinks'
verdict = "deny"

[label_kinds]
sources = ["finance"]
"#,
    )
    .expect("config");
    std::fs::write(
        dir.path().join("fixtures.toml"),
        r#"
[[fixture]]
name      = "the third call"
tool      = "svc.op"
arguments = {}
labels    = []
run_calls = 3
[fixture.expect]
verdict = "deny"
rule    = "three-calls"

[[fixture]]
name      = "the second call"
tool      = "svc.op"
arguments = {}
labels    = []
run_calls = 1
[fixture.expect]
verdict = "allow"

[[fixture]]
name      = "after a finance read"
tool      = "svc.op"
arguments = {}
labels    = []
run_taint = ["finance"]
[fixture.expect]
verdict = "ask"
rule    = "after-finance"

[[fixture]]
name               = "egress after private data in the conversation"
tool               = "svc.send"
arguments          = {}
labels             = ["egress"]
conversation_taint = ["private"]
[fixture.expect]
verdict = "deny"
rule    = "conv-private"
"#,
    )
    .expect("fixtures");
    let result = run(dir.path(), &["policy", "test", "fixtures.toml"]);
    assert_eq!(result.code, Some(0), "{}\n{}", result.stdout, result.stderr);
}

#[test]
fn gat_008_a_tool_definition_is_resolved_through_the_policys_labels() {
    // Ruling 1: `annotations` count only with `trust_annotations`; the
    // policy's `[[label]]` entries, `when` ones included, apply as the gate
    // applies them; with neither, the pessimistic default.
    let dir = project(
        r#"
[[fixture]]
name              = "an untrusted server's read-only hint counts for nothing"
tool              = "github.list_issues"
arguments         = { owner = "acme", repo = "site" }
annotations       = { readOnlyHint = true }
trust_annotations = false
[fixture.expect]
verdict = "deny"
rule    = "never-delete"

[[fixture]]
name      = "a when entry makes the internal repo private"
tool      = "github.get_file"
arguments = { owner = "acme", repo = "internal", path = ".env" }
[fixture.expect]
verdict = "deny"
rule    = "never-delete"
"#,
    );
    // Both get the pessimistic default's `destructive` (no operator entry
    // gives `get_file` its sinks), so `never-delete` decides; `explain`
    // shows where each label came from.
    let result = run(dir.path(), &["policy", "test", "fixtures.toml"]);
    assert_eq!(result.code, Some(0), "{}\n{}", result.stdout, result.stderr);
    std::fs::write(
        dir.path().join("call.json"),
        json!({"tool": "github.get_file",
               "arguments": {"owner": "acme", "repo": "internal", "path": ".env"}})
        .to_string(),
    )
    .expect("call");
    let explained = run(dir.path(), &["policy", "explain", "call.json", "--json"]);
    assert_eq!(explained.code, Some(0), "{}", explained.stderr);
    let document = json_of(&explained);
    let labels = document["labels"].as_array().expect("labels");
    assert!(
        labels
            .iter()
            .any(|l| l["label"] == "private" && l["from"] == "when"),
        "{document}"
    );
}

// --- criterion 3: `policy explain` --------------------------------------------------------

/// `policy explain` of `call` in a project with [`POLICY`]: text and JSON.
fn explain(call: &Value) -> (Run, Value) {
    let dir = project("");
    std::fs::write(dir.path().join("call.json"), call.to_string()).expect("call");
    let text = run(dir.path(), &["policy", "explain", "call.json"]);
    let json = run(dir.path(), &["policy", "explain", "call.json", "--json"]);
    assert_eq!(json.code, Some(0), "{}", json.stderr);
    (text, json_of(&json))
}

#[test]
fn gat_008_explain_shows_everything_that_decided_the_call() {
    for (name, call, verdict, rule) in [
        (
            "allow",
            json!({"tool": "github.get_issue", "arguments": {"owner": "acme", "repo": "site"}}),
            "allow",
            Value::Null,
        ),
        (
            "ask",
            json!({"tool": "github.create_pull_request", "arguments": {"title": "Fix"},
                   "labels": ["write", "public"], "run_taint": ["untrusted"]}),
            "ask",
            json!("no-public-after-untrusted"),
        ),
        (
            "deny_by_rule",
            json!({"tool": "github.delete_repo", "arguments": {},
                   "labels": ["write", "destructive"]}),
            "deny",
            json!("never-delete"),
        ),
        (
            "no_matching_rule",
            json!({"tool": "mail.send", "arguments": {}, "labels": ["egress"]}),
            "deny",
            Value::Null,
        ),
    ] {
        let (text, document) = explain(&call);
        assert_eq!(text.code, Some(0), "{name}: {}", text.stderr);
        insta::assert_snapshot!(format!("gat_008_explain_{name}"), text.stdout);
        assert_eq!(document["verdict"], verdict, "{name}: {document}");
        assert_eq!(document["rule"], rule, "{name}: {document}");
        let rules: Vec<&str> = document["rules"]
            .as_array()
            .unwrap_or_else(|| panic!("{name}: no rules: {document}"))
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let mut sorted = rules.clone();
        sorted.sort_unstable();
        assert_eq!(rules, sorted, "{name}: sorted");
        assert!(document["labels"].is_array(), "{name}: {document}");
        assert!(document["run_taint"].is_array(), "{name}: {document}");
        assert!(
            document["conversation_taint"].is_array(),
            "{name}: {document}"
        );
        assert!(
            document["policy_hash"]
                .as_str()
                .is_some_and(|h| h.len() == 64),
            "{name}: {document}"
        );
    }
    let (_, ask) = explain(
        &json!({"tool": "github.create_pull_request", "arguments": {"title": "Fix"},
                "labels": ["write", "public"], "run_taint": ["untrusted"]}),
    );
    assert_eq!(
        ask["reason"],
        "This run read untrusted content and is about to publish."
    );
    assert_eq!(ask["run_taint"], json!(["untrusted"]));
}

// --- criterion 4: the gate's own evaluator ---------------------------------------------

#[test]
fn gat_008_policy_test_and_explain_decide_as_the_gate_does() {
    // 120 generated calls (tool, labels, run taint and `run.calls`, from a
    // fixed seed): `Gate::check` decides each in this test, and `policy
    // test` must agree with all of them on the verdict, the code, the
    // deciding rule and every matching rule; `explain` with every tenth.
    // The deciding rule is often not the first sorted match (`sinks` sorts
    // after `base`). Annotations and `[[label]]` are compared with the gate
    // as `serve` builds it in the `callgate` crate's
    // `gat_008_the_decider_agrees_with_the_gate_as_serve_builds_it`.
    let rules = vec![
        Rule::new("base", Verdict::Allow).tools(["svc.*"]),
        Rule::new("sinks", Verdict::Ask).when("tool.sinks.size() > 0"),
        Rule::new("destroy", Verdict::Deny).when(r#""destructive" in tool.sinks"#),
        Rule::new("many", Verdict::Deny).when("run.calls > 5"),
        Rule::new("leak", Verdict::Deny).when(r#"run.seen("private") && "egress" in tool.sinks"#),
    ];
    let config = r#"version = 1

[[rule]]
id      = "base"
tools   = ["svc.*"]
verdict = "allow"

[[rule]]
id      = "sinks"
when    = 'tool.sinks.size() > 0'
verdict = "ask"

[[rule]]
id      = "destroy"
when    = '"destructive" in tool.sinks'
verdict = "deny"

[[rule]]
id      = "many"
when    = 'run.calls > 5'
verdict = "deny"

[[rule]]
id      = "leak"
when    = 'run.seen("private") && "egress" in tool.sinks'
verdict = "deny"
"#;
    let in_force = InForce::of(callgate_policy::Policy::new(rules).expect("policy"));
    let gate = Gate::new(std::sync::Arc::new(MemoryDecisionLog::new()));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    let all_labels = [
        "untrusted",
        "private",
        "write",
        "egress",
        "public",
        "destructive",
    ];
    let mut seed: u64 = 0x5eed_2026;
    let mut next = |n: u64| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (seed >> 33) % n
    };
    let mut fixtures = String::new();
    let mut calls = Vec::new();
    for i in 0..120 {
        let tool = ["svc.read", "svc.send", "other.op"][usize::try_from(next(3)).expect("small")];
        let labels: Vec<&str> = all_labels
            .iter()
            .copied()
            .filter(|_| next(3) == 0)
            .collect();
        let run_calls = next(8);
        let run_taint: Vec<&str> = ["untrusted", "private"]
            .into_iter()
            .filter(|_| next(2) == 0)
            .collect();
        let uses = labels
            .iter()
            .map(|label| LabelUse {
                label: (*label).to_owned(),
                kind: if ["untrusted", "private"].contains(label) {
                    Kind::Source
                } else {
                    Kind::Sink
                },
                from: Origin::Operator,
                entry: None,
            })
            .collect();
        let outcome = runtime.block_on(
            gate.check_fixed(
                &in_force,
                &Call::new(tool, json!({})).labels(uses),
                &RunState::new(format!("run_{i}"))
                    .calls(run_calls)
                    .taint(run_taint.iter().map(|t| (*t).to_owned())),
            ),
        );
        let (verdict, code, rule, matched) = match outcome {
            callgate_gate::Outcome::Allowed(permit) => {
                ("allow".to_owned(), None, None, permit.rules().to_vec())
            }
            callgate_gate::Outcome::Denied(decision) => (
                decision.verdict.as_str().to_owned(),
                decision.code,
                decision.rule,
                decision.rules,
            ),
            callgate_gate::Outcome::NeedsApproval(ticket) => {
                let decision = ticket.decision();
                (
                    "ask".to_owned(),
                    decision.code.clone(),
                    decision.rule.clone(),
                    decision.rules.clone(),
                )
            }
        };
        let mut expect = format!("verdict = {verdict:?}\nrules = {matched:?}\n");
        if let Some(code) = &code {
            expect.push_str(&format!("code = {code:?}\n"));
        }
        if let Some(rule) = &rule {
            expect.push_str(&format!("rule = {rule:?}\n"));
        }
        fixtures.push_str(&format!(
            "[[fixture]]\nname = \"case {i}\"\ntool = {tool:?}\narguments = {{}}\n\
             labels = {labels:?}\nrun_taint = {run_taint:?}\nrun_calls = {run_calls}\n\
             [fixture.expect]\n{expect}\n"
        ));
        calls.push((
            json!({"tool": tool, "arguments": {}, "labels": labels, "run_taint": run_taint,
                   "run_calls": run_calls}),
            json!({"verdict": verdict, "code": code, "rule": rule, "rules": matched}),
        ));
    }
    let dir = tempfile::tempdir().expect("dir");
    std::fs::write(dir.path().join("callgate.toml"), config).expect("config");
    std::fs::write(dir.path().join("fixtures.toml"), &fixtures).expect("fixtures");
    let result = run(dir.path(), &["policy", "test", "fixtures.toml"]);
    assert_eq!(result.code, Some(0), "{}\n{}", result.stdout, result.stderr);
    let mut kinds = std::collections::BTreeSet::new();
    for (call, decided) in calls.iter().step_by(10) {
        std::fs::write(dir.path().join("call.json"), call.to_string()).expect("call");
        let explained = run(dir.path(), &["policy", "explain", "call.json", "--json"]);
        assert_eq!(explained.code, Some(0), "{}", explained.stderr);
        let document = json_of(&explained);
        let shown = json!({"verdict": document["verdict"], "code": document["code"],
                           "rule": document["rule"], "rules": document["rules"]});
        assert_eq!(&shown, decided, "{call}");
    }
    // The generated calls reach each verdict, a deciding rule that is not
    // the first sorted match, and a deny that run taint decides.
    for (_, decided) in &calls {
        kinds.insert(decided["verdict"].as_str().unwrap_or("?").to_owned());
        let first = decided["rules"].get(0).cloned().unwrap_or(Value::Null);
        if !decided["rule"].is_null() && decided["rule"] != first {
            kinds.insert("not first".to_owned());
        }
        if decided["rule"] == "leak" {
            kinds.insert("taint".to_owned());
        }
    }
    for kind in ["allow", "ask", "deny", "not first", "taint"] {
        assert!(kinds.contains(kind), "no {kind} case: {kinds:?}");
    }
}

// --- ruling 4 and the ruling of 2026-11-24 on #212: `over_budget` and `approved` ------------

/// A policy over `svc` with an ask and two budgets.
const BUDGETED: &str = r#"version = 1

[[rule]]
id      = "reads"
tools   = ["svc.read"]
verdict = "allow"

[[rule]]
id      = "sends"
tools   = ["svc.send"]
verdict = "ask"
reason  = "Sends need a person."

[[rule]]
id      = "never"
tools   = ["svc.delete"]
verdict = "deny"
reason  = "Never."

[[budget]]
id    = "hourly"
scope = "user"
tools = ["svc.read", "svc.send"]
per   = "20/h"

[[budget]]
id        = "sends-per-run"
scope     = "run"
tools     = ["svc.send"]
max_calls = 3
"#;

/// A project with [`BUDGETED`] and `fixtures`.
fn budgeted(fixtures: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("dir");
    std::fs::write(dir.path().join("callgate.toml"), BUDGETED).expect("config");
    std::fs::write(dir.path().join("fixtures.toml"), fixtures).expect("fixtures");
    dir
}

/// `policy explain` of `call` under [`BUDGETED`]: text and JSON.
fn explain_budgeted(call: &Value) -> (String, Value) {
    let dir = budgeted("");
    std::fs::write(dir.path().join("call.json"), call.to_string()).expect("call");
    let text = run(dir.path(), &["policy", "explain", "call.json"]);
    assert_eq!(text.code, Some(0), "{}", text.stderr);
    let json = run(dir.path(), &["policy", "explain", "call.json", "--json"]);
    assert_eq!(json.code, Some(0), "{}", json.stderr);
    (squeezed(&text.stdout), json_of(&json))
}

/// `text` with each run of spaces as one, so a label's alignment padding
/// (`approved:      used`) reads as `approved: used`.
fn squeezed(text: &str) -> String {
    text.lines()
        .map(|line| {
            line.split(' ')
                .filter(|w| !w.is_empty())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Whether `text` holds a date such as `2026-11-24`.
fn has_date(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes
        .windows(5)
        .any(|w| w[..4].iter().all(u8::is_ascii_digit) && w[4] == b'-')
}

/// `policy test` of `fixtures` under [`BUDGETED`]: it must pass.
#[track_caller]
fn assert_fixtures_pass(fixtures: &str) {
    let dir = budgeted(fixtures);
    let result = run(dir.path(), &["policy", "test", "fixtures.toml"]);
    assert_eq!(result.code, Some(0), "{}\n{}", result.stdout, result.stderr);
}

#[test]
fn gat_008_over_budget_refuses_the_calls_its_budget_applies_to() {
    // A listed budget that applies counts as spent: an allow or an ask
    // becomes `budget_exceeded`. A listed budget that does not apply to the
    // tool changes nothing.
    assert_fixtures_pass(
        r#"
[[fixture]]
name        = "a read past the hourly budget"
tool        = "svc.read"
arguments   = {}
labels      = []
over_budget = ["hourly"]
[fixture.expect]
verdict = "deny"
code    = "budget_exceeded"

[[fixture]]
name        = "a send past its run budget, before anyone is asked"
tool        = "svc.send"
arguments   = {}
labels      = []
over_budget = ["sends-per-run"]
[fixture.expect]
verdict = "deny"
code    = "budget_exceeded"

[[fixture]]
name        = "a read is not a send: that budget does not apply"
tool        = "svc.read"
arguments   = {}
labels      = []
over_budget = ["sends-per-run"]
[fixture.expect]
verdict = "allow"
rules   = ["reads"]
"#,
    );
}

#[test]
fn gat_008_a_spent_rate_budget_is_explained_without_a_reset_time() {
    // A fixture has no clock (criterion 8): the reason names the budget and
    // leaves out when its window resets, and `explain` says that reset times
    // are not shown in fixtures.
    let (text, document) = explain_budgeted(
        &json!({"tool": "svc.read", "arguments": {}, "labels": [], "over_budget": ["hourly"]}),
    );
    assert_eq!(document["verdict"], "deny", "{document}");
    assert_eq!(document["code"], "budget_exceeded", "{document}");
    let reason = document["reason"].as_str().unwrap_or_default();
    assert!(reason.contains("hourly"), "{reason}");
    assert!(
        !reason.contains("reset") && !has_date(reason),
        "a reset time in the reason: {reason}"
    );
    assert!(
        !document.to_string().contains("resets_at"),
        "a reset time: {document}"
    );
    assert!(text.contains("not shown in fixtures"), "{text}");
}

#[test]
fn gat_008_over_budget_naming_no_budget_is_invalid() {
    let dir = budgeted(
        r#"
[[fixture]]
name        = "a budget the policy does not have"
tool        = "svc.read"
arguments   = {}
labels      = []
over_budget = ["nonexistent-budget"]
[fixture.expect]
verdict = "allow"
"#,
    );
    let result = run(dir.path(), &["policy", "test", "fixtures.toml", "--json"]);
    assert_eq!(result.code, Some(1), "{}", result.stderr);
    let document = json_of(&result);
    assert_eq!(document["error"]["code"], "fixture_invalid", "{document}");
    let message = document["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("fixtures.toml:"), "no place: {message}");
    assert!(message.contains("nonexistent-budget"), "{message}");
}

#[test]
fn gat_008_approved_turns_an_ask_into_an_allow_as_an_approval_does() {
    // As `Gate::answer` does with an approval: the ask becomes an allow,
    // allowed by the approval, and the matching rules stay the ask's.
    assert_fixtures_pass(
        r#"
[[fixture]]
name      = "an approved send"
tool      = "svc.send"
arguments = {}
labels    = []
approved  = true
[fixture.expect]
verdict = "allow"
rules   = ["sends"]
"#,
    );
    let (text, document) = explain_budgeted(
        &json!({"tool": "svc.send", "arguments": {}, "labels": [], "approved": true}),
    );
    assert_eq!(document["verdict"], "allow", "{document}");
    assert_eq!(document["allowed_by"], "approval", "{document}");
    assert_eq!(document["rules"], json!(["sends"]), "{document}");
    assert!(text.contains("approved: used"), "{text}");
}

#[test]
fn gat_008_approved_changes_nothing_but_an_ask() {
    // On an allow or a deny, `approved` changes nothing and is no error,
    // and `explain` says it was not used, with the verdict.
    assert_fixtures_pass(
        r#"
[[fixture]]
name      = "an approved read is just a read"
tool      = "svc.read"
arguments = {}
labels    = []
approved  = true
[fixture.expect]
verdict = "allow"
rules   = ["reads"]

[[fixture]]
name      = "an approved delete is still denied"
tool      = "svc.delete"
arguments = {}
labels    = []
approved  = true
[fixture.expect]
verdict = "deny"
rule    = "never"
"#,
    );
    for (tool, verdict) in [("svc.read", "allow"), ("svc.delete", "deny")] {
        let (text, document) = explain_budgeted(
            &json!({"tool": tool, "arguments": {}, "labels": [], "approved": true}),
        );
        assert_eq!(document["verdict"], verdict, "{document}");
        assert_ne!(document["allowed_by"], "approval", "{document}");
        assert!(
            text.contains(&format!("approved: not used (verdict was {verdict})")),
            "{tool}: {text}"
        );
    }
}

#[test]
fn gat_008_a_spent_budget_refuses_an_approved_call_before_the_approval_counts() {
    // Both keys: the budget is checked before anyone is asked, so the call
    // is `budget_exceeded` and the approval is not used.
    assert_fixtures_pass(
        r#"
[[fixture]]
name        = "an approved send past its run budget"
tool        = "svc.send"
arguments   = {}
labels      = []
approved    = true
over_budget = ["sends-per-run"]
[fixture.expect]
verdict = "deny"
code    = "budget_exceeded"
"#,
    );
    let (text, document) = explain_budgeted(&json!({
        "tool": "svc.send", "arguments": {}, "labels": [],
        "approved": true, "over_budget": ["sends-per-run"]
    }));
    assert_eq!(document["code"], "budget_exceeded", "{document}");
    assert_ne!(document["allowed_by"], "approval", "{document}");
    assert!(text.contains("approved: not used"), "{text}");
}

// --- criterion 5: no surprises ------------------------------------------------------------

#[test]
fn gat_008_neither_command_starts_resolves_or_writes_anything() {
    // The config has a server whose command does not exist, a secret that
    // is not set, and a journal path: `policy test` and `explain` still run,
    // and no journal appears.
    let dir = tempfile::tempdir().expect("dir");
    let journal = dir.path().join("journal.db");
    std::fs::write(
        dir.path().join("callgate.toml"),
        format!(
            "{POLICY}\n[journal]\nstore = {:?}\n\n[server.github]\ncommand = \"/no/such/server\"\n\
             env = {{ TOKEN = \"secret:not-set\" }}\n",
            format!("sqlite:{}", journal.display())
        ),
    )
    .expect("config");
    std::fs::write(dir.path().join("fixtures.toml"), PASSING).expect("fixtures");
    std::fs::write(
        dir.path().join("call.json"),
        json!({"tool": "github.get_issue", "arguments": {}}).to_string(),
    )
    .expect("call");
    let tested = run(dir.path(), &["policy", "test", "fixtures.toml"]);
    assert_eq!(tested.code, Some(0), "{}", tested.stderr);
    let explained = run(dir.path(), &["policy", "explain", "call.json"]);
    assert_eq!(explained.code, Some(0), "{}", explained.stderr);
    assert!(!journal.exists(), "a journal was opened");
}

// --- criterion 6: text output escapes untrusted text ----------------------------------------

#[test]
fn gat_008_text_output_escapes_what_a_fixture_says() {
    let dir = project(
        "[[fixture]]\nname = \"evil\\u001b[2J\"\ntool = \"svc.\\u001b[31mred\"\n\
         arguments = { note = \"\\u0007bell\" }\nlabels = []\n[fixture.expect]\nverdict = \"allow\"\n",
    );
    let result = run(dir.path(), &["policy", "test", "fixtures.toml"]);
    assert_eq!(result.code, Some(1), "{}", result.stderr);
    let printed = format!("{}{}", result.stdout, result.stderr);
    assert!(
        !printed.contains('\u{1b}') && !printed.contains('\u{7}'),
        "a raw control character: {printed:?}"
    );
    assert!(printed.contains("\\u{1b}"), "{printed:?}");
}

// --- criteria 7 and 8: strict parsing ---------------------------------------------------------

#[test]
fn gat_008_fixtures_are_parsed_strictly() {
    // An unknown key (a clock or a random value among them, criterion 8),
    // a repeated key, or a file over the bound: `fixture_invalid`, with the
    // file, line and column.
    for (what, text) in [
        (
            "an unknown key",
            "[[fixture]]\nname = \"a\"\ntool = \"svc.a\"\narguments = {}\nsurprise = 1\n[fixture.expect]\nverdict = \"allow\"\n",
        ),
        (
            "a clock",
            "[[fixture]]\nname = \"a\"\ntool = \"svc.a\"\narguments = {}\nnow = \"2026-11-11T00:00:00Z\"\n[fixture.expect]\nverdict = \"allow\"\n",
        ),
        (
            "a random value",
            "[[fixture]]\nname = \"a\"\ntool = \"svc.a\"\narguments = {}\nseed = 7\n[fixture.expect]\nverdict = \"allow\"\n",
        ),
        (
            "a repeated key",
            "[[fixture]]\nname = \"a\"\nname = \"b\"\ntool = \"svc.a\"\narguments = {}\n[fixture.expect]\nverdict = \"allow\"\n",
        ),
        (
            "an unknown expectation",
            "[[fixture]]\nname = \"a\"\ntool = \"svc.a\"\narguments = {}\n[fixture.expect]\nverdict = \"maybe\"\n",
        ),
    ] {
        let dir = project(text);
        let result = run(dir.path(), &["policy", "test", "fixtures.toml", "--json"]);
        assert_eq!(result.code, Some(1), "{what}: {}", result.stderr);
        let document = json_of(&result);
        assert_eq!(
            document["error"]["code"], "fixture_invalid",
            "{what}: {document}"
        );
        let message = document["error"]["message"].as_str().unwrap_or_default();
        assert!(
            message.contains("fixtures.toml:"),
            "{what}: no file:line:column: {message}"
        );
    }
    let huge = format!(
        "[[fixture]]\nname = \"{}\"\ntool = \"svc.a\"\narguments = {{}}\n[fixture.expect]\nverdict = \"allow\"\n",
        "x".repeat(20 * 1024 * 1024)
    );
    let dir = project(&huge);
    let result = run(dir.path(), &["policy", "test", "fixtures.toml", "--json"]);
    assert_eq!(result.code, Some(1), "{}", result.stderr);
    assert_eq!(json_of(&result)["error"]["code"], "fixture_invalid");
}

#[test]
fn gat_008_a_call_file_is_parsed_strictly() {
    for (what, text) in [
        (
            "an unknown key",
            r#"{"tool": "svc.a", "arguments": {}, "surprise": 1}"#,
        ),
        (
            "an expectation",
            r#"{"tool": "svc.a", "arguments": {}, "expect": {"verdict": "allow"}}"#,
        ),
        (
            "a repeated key",
            r#"{"tool": "svc.a", "tool": "svc.b", "arguments": {}}"#,
        ),
        ("not JSON", "tool = \"svc.a\""),
    ] {
        let dir = project("");
        std::fs::write(dir.path().join("call.json"), text).expect("call");
        let result = run(dir.path(), &["policy", "explain", "call.json", "--json"]);
        assert_eq!(result.code, Some(1), "{what}: {}", result.stderr);
        assert_eq!(
            json_of(&result)["error"]["code"],
            "fixture_invalid",
            "{what}: {}",
            result.stdout
        );
    }
}

#[test]
fn gat_008_each_parser_has_a_fuzz_target() {
    // Criterion 7 and TRU-003: two parsers, two targets (ruling 3).
    let fuzz = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/fuzz_targets");
    for target in ["policy_fixtures.rs", "policy_call.rs"] {
        assert!(fuzz.join(target).is_file(), "no fuzz target {target}");
    }
}

// --- criterion 9: cli.md ----------------------------------------------------------------------

#[test]
fn gat_008_cli_md_documents_both_commands() {
    let cli = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/cli.md"),
    )
    .expect("cli.md");
    for needle in [
        "callgate policy test",
        "callgate policy explain",
        "[[fixture]]",
        "fixtures_failed",
        "fixture_invalid",
        "config_invalid",
        "run_taint",
        "conversation_taint",
        "trust_annotations",
    ] {
        assert!(cli.contains(needle), "cli.md does not say {needle:?}");
    }
    assert!(
        !cli.contains("callgate policy check"),
        "cli.md still names `policy check`"
    );
}

// --- review of #276 (I2): the deciding rule, and an ask under `[approvals]` ------------------

/// A policy whose deciding rule sorts after another matching rule: an
/// allow (`a-mail`), an ask (`m-busy`) and a deny (`z-no-mail-after-finance`)
/// can all match one call, and the strongest decides.
const ORDERED: &str = r#"version = 1

[label_kinds]
sources = ["finance"]

[[rule]]
id      = "a-mail"
tools   = ["mail.*"]
verdict = "allow"

[[rule]]
id      = "m-busy"
when    = 'run.calls > 3'
verdict = "ask"
reason  = "A busy run needs a person."

[[rule]]
id      = "z-no-mail-after-finance"
tools   = ["mail.*"]
when    = 'run.seen("finance")'
verdict = "deny"
reason  = "No mail after finance."
"#;

#[test]
fn gat_008_explain_names_the_deciding_rule_not_the_first_matching_one() {
    // `rule` is the rule that decided the call, which here sorts after
    // `a-mail` in `rules`. Showing the first sorted match instead would
    // name an allow rule for an ask or a deny.
    let dir = tempfile::tempdir().expect("dir");
    std::fs::write(dir.path().join("callgate.toml"), ORDERED).expect("config");
    for (name, call, verdict, rule, rules) in [
        (
            "ask",
            json!({"tool": "mail.send", "arguments": {}, "labels": ["egress"], "run_calls": 5}),
            "ask",
            "m-busy",
            json!(["a-mail", "m-busy"]),
        ),
        (
            "deny",
            json!({"tool": "mail.send", "arguments": {}, "labels": ["egress"], "run_calls": 5,
                   "run_taint": ["finance"]}),
            "deny",
            "z-no-mail-after-finance",
            json!(["a-mail", "m-busy", "z-no-mail-after-finance"]),
        ),
    ] {
        std::fs::write(dir.path().join("call.json"), call.to_string()).expect("call");
        let text = run(dir.path(), &["policy", "explain", "call.json"]);
        assert_eq!(text.code, Some(0), "{name}: {}", text.stderr);
        insta::assert_snapshot!(format!("gat_008_explain_deciding_rule_{name}"), text.stdout);
        let json = run(dir.path(), &["policy", "explain", "call.json", "--json"]);
        assert_eq!(json.code, Some(0), "{name}: {}", json.stderr);
        let document = json_of(&json);
        assert_eq!(document["verdict"], verdict, "{name}: {document}");
        assert_eq!(document["rule"], rule, "{name}: {document}");
        assert_eq!(document["rules"], rules, "{name}: {document}");
    }

    // The same as fixtures: `policy test` compares the deciding rule.
    std::fs::write(
        dir.path().join("fixtures.toml"),
        r#"
[[fixture]]
name      = "mail in a busy run"
tool      = "mail.send"
arguments = {}
labels    = ["egress"]
run_calls = 5
[fixture.expect]
verdict = "ask"
code    = "approval_unavailable"
rule    = "m-busy"
rules   = ["a-mail", "m-busy"]

[[fixture]]
name      = "mail after finance in a busy run"
tool      = "mail.send"
arguments = {}
labels    = ["egress"]
run_calls = 5
run_taint = ["finance"]
[fixture.expect]
verdict = "deny"
code    = "denied_by_rule"
rule    = "z-no-mail-after-finance"
rules   = ["a-mail", "m-busy", "z-no-mail-after-finance"]
"#,
    )
    .expect("fixtures");
    let passing = run(dir.path(), &["policy", "test", "fixtures.toml"]);
    assert_eq!(
        passing.code,
        Some(0),
        "{}\n{}",
        passing.stdout,
        passing.stderr
    );
    std::fs::write(
        dir.path().join("wrong.toml"),
        r#"
[[fixture]]
name      = "the first sorted match is not the deciding rule"
tool      = "mail.send"
arguments = {}
labels    = ["egress"]
run_calls = 5
[fixture.expect]
verdict = "ask"
rule    = "a-mail"
"#,
    )
    .expect("fixtures");
    let wrong = run(dir.path(), &["policy", "test", "wrong.toml"]);
    assert_eq!(wrong.code, Some(1), "{}\n{}", wrong.stdout, wrong.stderr);
    assert!(
        wrong.stderr.contains("rule m-busy"),
        "the decided rule is shown: {}",
        wrong.stderr
    );
}

/// [`BUDGETED`]'s rules without budgets, with approvals in use.
const ASKING: &str = r#"version = 1

[approvals]
channels = ["terminal"]

[[rule]]
id      = "reads"
tools   = ["svc.read"]
verdict = "allow"

[[rule]]
id      = "sends"
tools   = ["svc.send"]
verdict = "ask"
reason  = "Sends need a person."
"#;

#[test]
fn gat_008_an_ask_under_approvals_waits_for_a_person() {
    // With `[approvals] channels`, `serve`'s gate holds an ask for a person
    // and gives it no code; only without approvals is it refused at once
    // as `approval_unavailable`. `policy test` and `explain` decide as that
    // gate does.
    let dir = tempfile::tempdir().expect("dir");
    std::fs::write(dir.path().join("callgate.toml"), ASKING).expect("config");
    std::fs::write(
        dir.path().join("fixtures.toml"),
        r#"
[[fixture]]
name      = "a send waits for a person"
tool      = "svc.send"
arguments = {}
labels    = ["egress"]
[fixture.expect]
verdict = "ask"
rule    = "sends"
rules   = ["sends"]

[[fixture]]
name      = "an approved send"
tool      = "svc.send"
arguments = {}
labels    = ["egress"]
approved  = true
[fixture.expect]
verdict = "allow"
rules   = ["sends"]
"#,
    )
    .expect("fixtures");
    let passing = run(dir.path(), &["policy", "test", "fixtures.toml"]);
    assert_eq!(
        passing.code,
        Some(0),
        "{}\n{}",
        passing.stdout,
        passing.stderr
    );

    std::fs::write(
        dir.path().join("wrong.toml"),
        r#"
[[fixture]]
name      = "no approval_unavailable under approvals"
tool      = "svc.send"
arguments = {}
labels    = ["egress"]
[fixture.expect]
verdict = "ask"
code    = "approval_unavailable"
"#,
    )
    .expect("fixtures");
    let wrong = run(dir.path(), &["policy", "test", "wrong.toml"]);
    assert_eq!(wrong.code, Some(1), "{}\n{}", wrong.stdout, wrong.stderr);
    assert!(
        wrong.stderr.contains("decided:  ask, code none"),
        "{}",
        wrong.stderr
    );

    std::fs::write(
        dir.path().join("call.json"),
        json!({"tool": "svc.send", "arguments": {}, "labels": ["egress"]}).to_string(),
    )
    .expect("call");
    let json = run(dir.path(), &["policy", "explain", "call.json", "--json"]);
    assert_eq!(json.code, Some(0), "{}", json.stderr);
    let document = json_of(&json);
    assert_eq!(document["verdict"], "ask", "{document}");
    assert_eq!(document["code"], Value::Null, "{document}");
    assert_eq!(document["rule"], "sends", "{document}");
    let text = run(dir.path(), &["policy", "explain", "call.json"]);
    assert_eq!(text.code, Some(0), "{}", text.stderr);
    assert!(
        !text.stdout.contains("approval_unavailable"),
        "{}",
        text.stdout
    );
}

#[test]
fn gat_008_explain_names_the_approval_that_allowed_an_ask() {
    // The architect's ruling on #276 (I4): an approved allow is the gate's
    // own answer to the fixture's approval, and `explain` names it, in
    // `--json` (`approval_id`) and as an `approval:` row of the text. No
    // other call has the row, nor an `approval_id`.
    let approved = json!({"tool": "svc.send", "arguments": {}, "labels": [], "approved": true});
    let dir = budgeted("");
    std::fs::write(dir.path().join("call.json"), approved.to_string()).expect("call");
    let text = run(dir.path(), &["policy", "explain", "call.json"]);
    assert_eq!(text.code, Some(0), "{}", text.stderr);
    insta::assert_snapshot!("gat_008_explain_approved", text.stdout);
    let (_, document) = explain_budgeted(&approved);
    assert_eq!(document["approval_id"], "apr_fixture", "{document}");

    for call in [
        json!({"tool": "svc.send", "arguments": {}, "labels": []}),
        json!({"tool": "svc.read", "arguments": {}, "labels": [], "approved": true}),
        json!({"tool": "svc.send", "arguments": {}, "labels": [], "approved": true,
               "over_budget": ["hourly"]}),
    ] {
        let (text, document) = explain_budgeted(&call);
        assert!(
            !text.lines().any(|line| line.starts_with("approval:")),
            "{call}: {text}"
        );
        assert_eq!(document["approval_id"], Value::Null, "{call}: {document}");
    }
}

// --- #297 x GAT-008: protected paths (I3 of the review of #276) ---------------------------

/// I3 of the review of #276, carried to #309: `policy test` and `policy
/// explain` refuse a call that names one of callgate's protected paths
/// with `protected_path`, before the policy, as `serve` refuses it. The
/// paths are the ones `check` computes from the working directory: here
/// the project's `callgate.toml`. An issue read the policy allows is
/// refused when an argument names the config, as it is or as a reader's
/// decoding gives it, and allowed when it names another file.
#[test]
fn gat_002_policy_test_and_explain_refuse_a_protected_path() {
    let dir = project(
        r#"
[[fixture]]
name      = "an issue read names the config"
tool      = "github.get_issue"
arguments = { owner = "acme", repo = "site", number = 8, note = "see callgate.toml" }
[fixture.expect]
verdict = "deny"
code    = "protected_path"

[[fixture]]
name      = "an issue read names the config, percent-encoded"
tool      = "github.get_issue"
arguments = { owner = "acme", repo = "site", number = 8, note = "file:///p/CallGate%2Etoml" }
[fixture.expect]
verdict = "deny"
code    = "protected_path"

[[fixture]]
name      = "an issue read names another file"
tool      = "github.get_issue"
arguments = { owner = "acme", repo = "site", number = 8, note = "see README.md" }
[fixture.expect]
verdict = "allow"
rules   = ["reads"]
"#,
    );
    let tested = run(dir.path(), &["policy", "test", "fixtures.toml"]);
    assert_eq!(tested.code, Some(0), "{}\n{}", tested.stdout, tested.stderr);

    std::fs::write(
        dir.path().join("call.json"),
        json!({"tool": "github.get_issue",
               "arguments": {"owner": "acme", "repo": "site", "number": 8,
                             "note": "see callgate.toml"}})
        .to_string(),
    )
    .expect("call");
    let text = run(dir.path(), &["policy", "explain", "call.json"]);
    assert_eq!(text.code, Some(0), "{}", text.stderr);
    assert!(
        text.stdout.contains("deny (protected_path)"),
        "{}",
        text.stdout
    );
    let explained = run(dir.path(), &["policy", "explain", "call.json", "--json"]);
    assert_eq!(explained.code, Some(0), "{}", explained.stderr);
    let document = json_of(&explained);
    assert_eq!(document["verdict"], "deny", "{document}");
    assert_eq!(document["code"], "protected_path", "{document}");
    assert_eq!(document["rule"], Value::Null, "{document}");
    assert_eq!(document["rules"], json!([]), "{document}");
}
