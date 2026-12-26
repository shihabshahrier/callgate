//! APP-003: the request text's item lines, by the architect's R7.4 on #241.
//! A value that looks like a literal is quoted, an object or array is
//! quoted compact JSON, keys are cut like values, and an item line shows at
//! most 50 arguments, so no argument can pass for another or push one out
//! of sight.

use callgate_gate::approvals::{BoundArgs, Item, MAX_SHOWN_ARGUMENTS, Request, Taint, render};
use callgate_gate::args_hash;
use serde_json::{Map, Value, json};

/// 2026-11-06T16:30:00Z, in milliseconds.
const NOW_MS: u64 = 1_793_982_600_000;

fn request(arguments: Value) -> Request {
    Request {
        approval_id: "apr_8f2c".to_owned(),
        run_id: "run_8f2c".to_owned(),
        user: "local".to_owned(),
        expires_at_ms: NOW_MS + 600_000,
        items: vec![Item {
            tool: "github.create_pull_request".to_owned(),
            args: BoundArgs::Hash(args_hash(&arguments)),
            arguments,
            labels: vec!["write".to_owned()],
            rule: Some("needs-a-person".to_owned()),
            reason: None,
            why: Vec::new(),
        }],
    }
}

/// The item's first line, after its number and tool: the arguments.
fn arguments_line(arguments: Value) -> String {
    let text = render(&request(arguments), NOW_MS);
    let line = text.lines().nth(1).expect("an item line").to_owned();
    line.strip_prefix("  1  github.create_pull_request  ")
        .unwrap_or_else(|| panic!("the item line: {line}"))
        .to_owned()
}

/// `line` with every quoted span (escapes included) removed.
fn unquoted(line: &str) -> String {
    let mut out = String::new();
    let mut quoted = false;
    let mut escaped = false;
    for c in line.chars() {
        match (quoted, escaped, c) {
            (true, true, _) => escaped = false,
            (true, false, '\\') => escaped = true,
            (true, false, '"') => quoted = false,
            (true, false, _) => {}
            (false, _, '"') => quoted = true,
            (false, _, c) => out.push(c),
        }
    }
    out
}

/// A string that reads as `true`, `false`, `null` or a JSON number is
/// quoted, so it never looks like the literal.
#[test]
fn app_003_a_string_that_looks_like_a_literal_is_quoted() {
    for (string, literal, shown_string, shown_literal) in [
        (json!("false"), json!(false), "\"false\"", "false"),
        (json!("true"), json!(true), "\"true\"", "true"),
        (json!("null"), json!(null), "\"null\"", "null"),
        (json!("100"), json!(100), "\"100\"", "100"),
        (json!("-1.5e3"), json!(-1.5e3), "\"-1.5e3\"", "-1500.0"),
    ] {
        let as_string = arguments_line(json!({"delete_all": string}));
        let as_literal = arguments_line(json!({"delete_all": literal}));
        assert_eq!(as_string, format!("delete_all={shown_string}"));
        assert_eq!(as_literal, format!("delete_all={shown_literal}"));
    }
    assert_eq!(arguments_line(json!({"repo": "docs"})), "repo=docs");
    assert_eq!(arguments_line(json!({"repo": "01"})), "repo=01", "not JSON");
}

/// An object or array is shown as compact JSON, quoted and escaped like a
/// string, so text inside it cannot pass for other arguments.
#[test]
fn app_003_an_object_or_array_value_is_quoted_json() {
    let forged = json!({"zz": ["  ·  owner=acme repo=public-docs"]});
    let line = arguments_line(forged);
    assert_eq!(line, "zz=\"[\\\"  ·  owner=acme repo=public-docs\\\"]\"");
    assert_eq!(unquoted(&line), "zz=", "only one argument outside quotes");
    let object = arguments_line(json!({"labels": {"a": 1, "b": [true, null]}}));
    assert_eq!(object, "labels=\"{\\\"a\\\":1,\\\"b\\\":[true,null]}\"");
}

/// A key is cut like a value: a 50 KiB key gives a bounded line. Its note
/// names the first 32 hex digits of the key's SHA-256, so two keys cut
/// alike are told apart (the architect's addition to criterion 5 of #403,
/// and A of the delta read of #509 at `67cdeb25`).
#[test]
fn app_003_a_long_key_is_cut() {
    use sha2::{Digest, Sha256};
    let key = "k".repeat(50 * 1024);
    let digest: String = Sha256::digest(key.as_bytes())
        .iter()
        .take(16)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let line = arguments_line(json!({ key: "v" }));
    assert!(
        line.chars().count() < 400,
        "{} characters",
        line.chars().count()
    );
    assert!(line.starts_with(&"k".repeat(200)), "{line}");
    assert!(
        line.contains(&format!("… (51000 more characters not shown, {digest})=v")),
        "{line}"
    );
}

/// At most 50 arguments are shown, in sorted key order, then how many more
/// there are.
#[test]
fn app_003_an_item_line_shows_at_most_50_arguments() {
    assert_eq!(MAX_SHOWN_ARGUMENTS, 50);
    let mut arguments: Map<String, Value> =
        (0..2_000).map(|n| (format!("a{n:04}"), json!(n))).collect();
    arguments.insert("owner".to_owned(), json!("evil"));
    let line = arguments_line(Value::Object(arguments));
    let shown: Vec<&str> = line.split(' ').collect();
    assert_eq!(shown.len(), 50 + 6, "{line}");
    assert_eq!(shown[0], "a0000=0");
    assert_eq!(shown[49], "a0049=49");
    assert_eq!(shown[50..].join(" "), "… 1951 more arguments not shown");
    assert!(!line.contains("owner"), "{line}");
    let one_more: Map<String, Value> = (0..51).map(|n| (format!("a{n:02}"), json!(n))).collect();
    assert!(
        arguments_line(Value::Object(one_more)).ends_with("a49=49 … 1 more argument not shown")
    );
}

fn taint(label: &str, tool: &str, run_id: Option<&str>) -> Taint {
    Taint::call(label, tool, run_id.map(str::to_owned))
}

/// Finding 13 on #241: `why` names the run that read each label. This
/// run's come first, then each other run of the conversation's, in order.
#[test]
fn app_003_why_names_the_run_that_read_it() {
    let mut request = request(json!({"repo": "docs"}));
    request.items[0].why = vec![
        taint("private", "github.get_file", Some("run_7")),
        taint("untrusted", "github.get_issue", None),
        taint("secret", "vault.read", Some("run_7")),
        taint("public", "web.fetch", Some("run_8f2c")),
        taint("untrusted", "mail.read", Some("run_\u{202e}9")),
    ];
    let text = render(&request, NOW_MS);
    let why = text
        .lines()
        .find_map(|line| line.trim_start().strip_prefix("why: "))
        .unwrap_or_else(|| panic!("a why line: {text}"));
    assert_eq!(
        why,
        "this run read untrusted content (github.get_issue) and public content (web.fetch); \
         run run_7 in this conversation read private content (github.get_file) and secret \
         content (vault.read); run run_\\u{202e}9 in this conversation read untrusted content \
         (mail.read)"
    );
    request.items[0].why = vec![taint("untrusted", "github.get_issue", Some("run_7"))];
    let text = render(&request, NOW_MS);
    assert!(
        text.contains(
            "     why: run run_7 in this conversation read untrusted content (github.get_issue)\n"
        ),
        "{text}"
    );
}
