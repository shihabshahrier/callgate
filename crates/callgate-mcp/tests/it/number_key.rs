//! #588, criterion 3: the scan every protocol message passes before rmcp
//! reads it refuses an object that holds serde_json's own key for a number,
//! at any place and depth and however it is escaped. serde_json would read
//! such an object as a number when the key comes first, and could not read
//! back what callgate stores of it when it does not.

use callgate_mcp::{refusal, refuse_lines};
use serde_json::{Value, json};

const KEY: &str = "$serde_json::private::Number";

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
    for (what, object) in [
        ("alone, with a number", format!(r#"{{"{KEY}":"12"}}"#)),
        ("alone, with text", format!(r#"{{"{KEY}":"x"}}"#)),
        ("first", format!(r#"{{"{KEY}":"12","a":1}}"#)),
        ("not first", format!(r#"{{"a":1,"{KEY}":"x"}}"#)),
        (
            "its first character escaped",
            r#"{"\u0024serde_json::private::Number":"12"}"#.to_owned(),
        ),
        (
            "every character escaped",
            format!(
                r#"{{"a":1,"{}":"12"}}"#,
                KEY.bytes()
                    .map(|b| format!("\\u{b:04X}"))
                    .collect::<String>()
            ),
        ),
    ] {
        for message in messages(&object) {
            match refusal(message.as_bytes()) {
                None => wrong.push(format!("{what}: passed: {message}")),
                Some(refused) => {
                    let reason = refused.reason(None);
                    // Its own reason, not a repeated key's or the nesting's.
                    if reason.contains("repeats") || reason.contains("nests") {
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
        format!(r#"{{"{KEY}s":1,"{}":2,"$":3}}"#, &KEY[..KEY.len() - 1]),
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
