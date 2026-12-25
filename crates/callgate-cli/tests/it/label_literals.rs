//! #261 ruling 1, a GAT-003 follow-up: a label test that can never be true
//! is refused. `callgate check`, and loading at start, refuse a string
//! literal in a label test (`x in tool.sources`, `x in tool.sinks`, the
//! `tool["…"]` forms, and their negations) when it is neither a built-in nor
//! a declared label, or when it is a label of the other kind. The error
//! names the rule, the literal, and the nearest declared or built-in label
//! of the right kind, if there is one.
//!
//! Before, such a rule loaded with `ok`, and a deny on a typo silently never
//! applied. The built-in labels are the sources `untrusted` and `private`,
//! and the sinks `write`, `egress`, `public` and `destructive` (gate.md).

use std::process::Stdio;
use std::time::Duration;

use tokio::process::Command;

use crate::support::{Run, assert_invalid, assert_mentions, callgate};

/// `[[rule]]` `id` with `verdict` and `when` from line 6, after one server.
fn config(rule: &str, verdict: &str, when: &str, extra: &str) -> String {
    format!(
        "version = 1\n\n[server.github]\ncommand = \"g\"\n\n\
         [[rule]]\nid = {rule:?}\ntools = [\"github.*\"]\nverdict = {verdict:?}\nwhen = '{when}'\n\n{extra}"
    )
}

fn check(contents: &str) -> Run {
    let dir = tempfile::tempdir().expect("dir");
    std::fs::write(dir.path().join("callgate.toml"), contents).expect("write");
    callgate(dir.path(), &["check", "callgate.toml"])
}

/// The impossible literals: a typo, a source tested as a sink, and a
/// Cyrillic `і` in `write`, each with the label the error should suggest.
const IMPOSSIBLE: &[(&str, &str, Option<&str>)] = &[
    ("destructve", "sinks", Some("destructive")),
    ("private", "sinks", None),
    ("wr\u{456}te", "sinks", Some("write")),
    ("untrsted", "sources", Some("untrusted")),
    ("egress", "sources", None),
];

#[test]
fn gat_003_check_refuses_a_label_test_that_can_never_be_true() {
    let mut wrong = Vec::new();
    for (literal, kind, nearest) in IMPOSSIBLE {
        for verdict in ["deny", "allow", "ask"] {
            for when in [
                format!("\"{literal}\" in tool.{kind}"),
                format!("\"{literal}\" in tool[\"{kind}\"]"),
                format!("!(\"{literal}\" in tool.{kind})"),
                format!("args.n > 1 && \"{literal}\" in tool.{kind}"),
            ] {
                let rule = format!("r-{verdict}");
                let result = check(&config(&rule, verdict, &when, ""));
                let case = format!("{verdict} when {when}");
                if result.code != Some(1) {
                    wrong.push(format!("{case}: exit {:?}\n{}", result.code, result.stderr));
                    continue;
                }
                for word in [rule.as_str(), *literal]
                    .into_iter()
                    .chain(nearest.iter().copied())
                {
                    if !result.stderr.contains(word) {
                        wrong.push(format!("{case}: `{word}` not named\n{}", result.stderr));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

#[test]
fn gat_003_a_negated_unknown_label_in_an_allow_rule_is_an_error_not_a_warning() {
    // Before: a warning that it reads a "custom label" negated. `pubIic`
    // (a capital I) is declared nowhere, so the rule is refused.
    let result = check(&config("open", "allow", "!(\"pubIic\" in tool.sinks)", ""));
    assert_invalid(&result, "callgate.toml", Some(10));
    assert_mentions(&result.stderr, &["open", "pubIic", "public"]);
}

#[test]
fn gat_003_a_declared_label_of_its_own_kind_still_loads() {
    let declared = "[label_kinds]\nsources = [\"crm\"]\nsinks = [\"webhook\"]\n";
    for (verdict, when) in [
        ("deny", "\"webhook\" in tool.sinks"),
        ("allow", "!(\"crm\" in tool.sources)"),
        ("ask", "\"destructive\" in tool[\"sinks\"]"),
        (
            "deny",
            "\"private\" in tool.sources && \"public\" in tool.sinks",
        ),
    ] {
        // It loads. R2's warning on an allow rule that reads a custom label
        // negated still applies, so warnings are allowed here.
        let result = check(&config("r", verdict, when, declared));
        assert_eq!(
            result.code,
            Some(0),
            "{verdict} when {when}:\n{}",
            result.stderr
        );
        assert!(
            !result.stderr.contains("error"),
            "{verdict} when {when}:\n{}",
            result.stderr
        );
    }
}

#[test]
fn gat_003_a_declared_label_of_the_other_kind_is_refused() {
    let declared = "[label_kinds]\nsources = [\"crm\"]\nsinks = [\"webhook\"]\n";
    for when in ["\"crm\" in tool.sinks", "\"webhook\" in tool.sources"] {
        let result = check(&config("r", "deny", when, declared));
        assert_invalid(&result, "callgate.toml", Some(10));
        assert_mentions(&result.stderr, &["r"]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn gat_003_serve_refuses_to_start_with_an_impossible_label_test() {
    let dir = tempfile::tempdir().expect("dir");
    std::fs::write(
        dir.path().join("callgate.toml"),
        config("no-deletes", "deny", "\"destructve\" in tool.sinks", ""),
    )
    .expect("write");
    let output = tokio::time::timeout(
        Duration::from_secs(60),
        Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(["serve", "--stdio"])
            .current_dir(dir.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir.path())
            .env("TMPDIR", dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output(),
    )
    .await
    .expect("serve exits in time")
    .expect("run serve");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "serve started:\n{stderr}");
    for word in ["no-deletes", "destructve"] {
        assert!(stderr.contains(word), "`{word}` not named:\n{stderr}");
    }
}
