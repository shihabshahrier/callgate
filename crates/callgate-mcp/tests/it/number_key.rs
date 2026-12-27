//! #588, criterion 3: the scan every protocol message passes before rmcp
//! reads it refuses an object that holds serde_json's own key for a number,
//! at any place and depth and however it is escaped. serde_json would read
//! such an object as a number when the key comes first, and could not read
//! back what callgate stores of it when it does not.

use callgate_mcp::{refusal, refuse_lines};
use serde_json::{Value, json};

const KEY: &str = "$serde_json::private::Number";
/// What every key serde_json keeps for itself starts with (the architect's
/// ruling 8128717952): the rule is this prefix.
const PREFIX: &str = "$serde_json::private::";
/// How a key under the prefix that serde_json does not have is named: by the
/// prefix, never by the rest, which is text of whoever wrote the key.
const UNKNOWN: &str = "$serde_json::private::…";
const RAW_VALUE: &str = "$serde_json::private::RawValue";

/// `object` in a client's call, in a server's answer, and deep inside one.
fn messages(object: &str) -> [String; 4] {
    let mut deep = object.to_owned();
    for _ in 0..50 {
        deep = format!(r#"{{"a":[{deep}]}}"#);
    }
    [
        format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"t","arguments":{object}}}}}"#
        ),
        format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"t","arguments":{{"x":{object}}}}}}}"#
        ),
        format!(
            r#"{{"jsonrpc":"2.0","id":7,"result":{{"content":[],"structuredContent":{object}}}}}"#
        ),
        format!(
            r#"{{"jsonrpc":"2.0","id":7,"result":{{"content":[],"structuredContent":{deep}}}}}"#
        ),
    ]
}

#[test]
fn tru_003_a_message_with_serde_jsons_number_key_is_refused() {
    let mut wrong = Vec::new();
    let escaped = KEY
        .bytes()
        .map(|b| format!("\\u{b:04X}"))
        .collect::<String>();
    for (what, object, named) in [
        ("alone, with a number", format!(r#"{{"{KEY}":"12"}}"#), KEY),
        ("alone, with text", format!(r#"{{"{KEY}":"x"}}"#), KEY),
        ("first", format!(r#"{{"{KEY}":"12","a":1}}"#), KEY),
        ("not first", format!(r#"{{"a":1,"{KEY}":"x"}}"#), KEY),
        (
            "its first character escaped",
            r#"{"\u0024serde_json::private::Number":"12"}"#.to_owned(),
            KEY,
        ),
        (
            "every character escaped",
            format!(r#"{{"a":1,"{escaped}":"12"}}"#),
            KEY,
        ),
        (
            "the raw value's key",
            format!(r#"{{"{RAW_VALUE}":"[1]"}}"#),
            RAW_VALUE,
        ),
        (
            "the raw value's key, not first",
            format!(r#"{{"a":1,"{RAW_VALUE}":"[1]"}}"#),
            RAW_VALUE,
        ),
        (
            "a name serde_json may add",
            format!(r#"{{"a":1,"{PREFIX}Next":0}}"#),
            UNKNOWN,
        ),
        ("a longer name", format!(r#"{{"{KEY}s":"12"}}"#), UNKNOWN),
        ("the prefix alone", format!(r#"{{"{PREFIX}":0}}"#), UNKNOWN),
    ] {
        for message in messages(&object) {
            match refusal(message.as_bytes()) {
                None => wrong.push(format!("{what}: passed: {message}")),
                Some(refused) => {
                    let reason = refused.reason(None);
                    // Its own reason, not a repeated key's or the nesting's.
                    if reason.contains("repeats")
                        || reason.contains("nests")
                        || !reason.contains(named)
                    {
                        wrong.push(format!("{what}: {reason}"));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn tru_003_text_like_the_number_key_and_numbers_pass() {
    for object in [
        format!(r#"{{"a":"{KEY}"}}"#),
        format!(r#"{{"a":["{KEY}",{{"b":"{KEY}"}}]}}"#),
        format!(r#"{{"a":"{{\"{KEY}\":\"12\"}}"}}"#),
        r#"{"serde_json::private::Number":1,"$serde_json::privat":2,"$":3}"#.to_owned(),
        r#"{"a":[0,-1,1.5,1e400,123456789012345678901234567890]}"#.to_owned(),
    ] {
        for message in messages(&object) {
            assert_eq!(refusal(message.as_bytes()), None, "{message}");
        }
    }
}

/// A client's refused line on stdio becomes what any refused line does: its
/// request is answered as invalid, under its own id, with the reason.
#[test]
fn tru_003_a_clients_request_with_the_number_key_keeps_its_id() {
    let line = messages(&format!(r#"{{"{KEY}":"12"}}"#))[0].clone();
    let passed = refuse_lines(format!("{line}\n").as_bytes());
    let passed: Value = serde_json::from_slice(&passed).expect("one JSON line");
    assert_eq!(passed["id"], json!(7), "{passed}");
    assert_ne!(passed["method"], "tools/call", "{passed}");
    assert!(passed["params"]["reason"].is_string(), "{passed}");
}
