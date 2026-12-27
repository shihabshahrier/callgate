//! #588, criterion 3 and amendment 6: with `arbitrary_precision`,
//! serde_json's own key for a number, as the first key of an object, turns
//! that object into a number while it is parsed. The host's decoder of a
//! worker's messages refuses the key at any place of any object, whatever
//! the worker checked: a worker is not trusted to have.

use callgate_proto::{ProtocolError, decode_host_message, decode_worker_message};

const KEY: &str = "$serde_json::private::Number";

fn frame(payload: &str) -> Vec<u8> {
    let mut bytes = u32::try_from(payload.len())
        .expect("fits")
        .to_be_bytes()
        .to_vec();
    bytes.extend_from_slice(payload.as_bytes());
    bytes
}

/// What every key serde_json keeps for itself starts with (the architect's
/// ruling 8128717952): the rule is this prefix.
const PREFIX: &str = "$serde_json::private::";
/// How a key under the prefix that serde_json does not have is named: by the
/// prefix, never by the rest, which is text of whoever wrote the key.
const UNKNOWN: &str = "$serde_json::private::…";
const RAW_VALUE: &str = "$serde_json::private::RawValue";

/// Each object that holds such a key, as JSON text, and what the refusal
/// names.
fn objects() -> Vec<(&'static str, String, &'static str)> {
    vec![
        ("alone, with a number", format!(r#"{{"{KEY}":"12"}}"#), KEY),
        ("alone, with text", format!(r#"{{"{KEY}":"x"}}"#), KEY),
        ("first", format!(r#"{{"{KEY}":"12","a":1}}"#), KEY),
        ("not first", format!(r#"{{"a":1,"{KEY}":"x"}}"#), KEY),
        (
            "last of many",
            format!(r#"{{"a":[{{}}],"b":{{}},"{KEY}":1}}"#),
            KEY,
        ),
        (
            "escaped",
            r#"{"\u0024serde_json::private::Number":"12"}"#.to_owned(),
            KEY,
        ),
        (
            "escaped in the middle, not first",
            r#"{"a":1,"$serde_json::private::\u004eumber":"12"}"#.to_owned(),
            KEY,
        ),
        (
            "a space before the colon",
            format!("{{\"{KEY}\" \n:\"12\"}}"),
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
    ]
}

fn call(arguments: &str) -> Vec<u8> {
    frame(&format!(
        r#"{{"type":"call","seq":1,"tool":"a.b","arguments":{arguments},"position":{{"line":1,"column":1}}}}"#
    ))
}

#[test]
fn exe_001_a_worker_message_with_serde_jsons_number_key_is_refused() {
    let mut wrong = Vec::new();
    for (what, object, named) in objects() {
        for (place, bytes) in [
            ("the arguments themselves", call(&object)),
            ("an argument", call(&format!(r#"{{"x":{object}}}"#))),
            ("inside a list", call(&format!(r#"{{"x":[1,[{object}]]}}"#))),
            (
                "the final value",
                frame(&format!(
                    r#"{{"type":"done","output":"","value":{object},"stats":{{"duration_ms":1,"calls":0,"peak_memory_bytes":1}}}}"#
                )),
            ),
        ] {
            match decode_worker_message(&bytes) {
                Err(ProtocolError::Malformed { reason }) if reason.contains(named) => {}
                other => wrong.push(format!("{what}, {place}: {other:?}")),
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn exe_001_the_worker_refuses_the_number_key_in_a_result_too() {
    let result = |value: &str| {
        frame(&format!(
            r#"{{"type":"result","seq":1,"outcome":{{"value":{value}}}}}"#
        ))
    };
    let read = decode_host_message(&result(r#"{"a":1}"#));
    assert!(matches!(read, Ok(Some(_))), "{read:?}");
    for (what, object, named) in objects() {
        let read = decode_host_message(&result(&object));
        assert!(
            matches!(&read, Err(ProtocolError::Malformed { reason }) if reason.contains(named)),
            "{what}: {read:?}"
        );
    }
}

/// Text that only looks like it: the key as a value, inside a string, and
/// keys that differ. And numbers, which serde_json itself hands on under
/// this key: none of them is refused.
#[test]
fn exe_001_text_like_the_number_key_and_every_number_are_read() {
    for arguments in [
        format!(r#"{{"x":"{KEY}"}}"#),
        format!(r#"{{"x":["{KEY}","{KEY}"]}}"#),
        format!(r#"{{"x":"{{\"{KEY}\":\"12\"}}"}}"#),
        r#"{"serde_json::private::Number":"12","$serde_json::privat":1,"$SERDE_JSON::private::Number":2}"#
            .to_owned(),
        r#"{"x":[0,-1,1.5,1e400,123456789012345678901234567890]}"#.to_owned(),
    ] {
        let read = decode_worker_message(&call(&arguments));
        assert!(matches!(read, Ok(Some(_))), "{arguments}: {read:?}");
    }
}
