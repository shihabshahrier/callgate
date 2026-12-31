//! EXE-006 (#229), ruling 1 on the testability review: one `calls` message
//! carries every call of a gather, so the host can decide all of them
//! before it dispatches any; the protocol version goes up with it.
//!
//! The API these tests expect: `WorkerMessage::Calls { calls }`, where each
//! item is a `ToolCall { seq, tool, arguments, position }` with the fields
//! of a single `call`, and `PROTOCOL_VERSION` 2.

use callgate_proto::{PROTOCOL_VERSION, Position, ToolCall, WorkerMessage, decode_worker_message};
use serde_json::{Map, Value, json};

/// The JSON payload of an encoded frame (after the 4-byte length).
fn payload(frame: &[u8]) -> Value {
    serde_json::from_slice(&frame[4..]).expect("the payload is JSON")
}

/// `payload` as one frame: a 4-byte big-endian length, then the bytes.
fn frame(payload: &Value) -> Vec<u8> {
    let bytes = serde_json::to_vec(payload).expect("json");
    let mut frame = u32::try_from(bytes.len())
        .expect("a small payload")
        .to_be_bytes()
        .to_vec();
    frame.extend_from_slice(&bytes);
    frame
}

fn call(seq: u64, tool: &str, arguments: Value, line: u32) -> ToolCall {
    let Value::Object(arguments) = arguments else {
        panic!("arguments are an object")
    };
    ToolCall {
        seq,
        tool: tool.into(),
        arguments,
        position: Position { line, column: 5 },
    }
}

#[test]
fn exe_006_the_protocol_version_goes_up() {
    // 2 added `calls` (EXE-006); 3 the `type_error` call error kind (#399);
    // 4 the `too_deep` failure kind (#495); 5 the `past_bound` failure kind
    // (#518).
    assert_eq!(PROTOCOL_VERSION, 5);
}

#[test]
fn exe_006_wire_calls() {
    let message = WorkerMessage::Calls {
        calls: vec![
            call(1, "slow.wait", json!({"n": 1}), 2),
            call(2, "slow.wait", json!({"n": 2}), 2),
            call(3, "github.get_issue", json!({"owner": "acme"}), 3),
        ],
    };
    assert_eq!(
        payload(&message.encode().expect("encode")),
        json!({
            "type": "calls",
            "calls": [
                {"seq": 1, "tool": "slow.wait", "arguments": {"n": 1},
                 "position": {"line": 2, "column": 5}},
                {"seq": 2, "tool": "slow.wait", "arguments": {"n": 2},
                 "position": {"line": 2, "column": 5}},
                {"seq": 3, "tool": "github.get_issue", "arguments": {"owner": "acme"},
                 "position": {"line": 3, "column": 5}}
            ]
        })
    );
    assert_eq!(message.kind(), "calls");
}

#[test]
fn exe_006_a_batch_round_trips() {
    let message = WorkerMessage::Calls {
        calls: vec![
            call(4, "a.b", json!({}), 1),
            call(5, "a.c", json!({"x": [1, 2]}), 1),
        ],
    };
    let frame = message.encode().expect("encode");
    let (decoded, used) = decode_worker_message(&frame)
        .expect("a valid frame")
        .expect("a whole frame");
    assert_eq!(used, frame.len());
    assert_eq!(decoded, message);
}

#[test]
fn exe_006_a_batch_is_parsed_strictly() {
    // Each item has exactly a single call's fields: no batch is empty, an
    // item with an unknown or a missing field is malformed, and its
    // arguments are an object.
    let item = json!({"seq": 1, "tool": "a.b", "arguments": {},
                      "position": {"line": 1, "column": 1}});
    let with = |change: &dyn Fn(&mut Map<String, Value>)| {
        let mut item = item.as_object().cloned().expect("an object");
        change(&mut item);
        json!({"type": "calls", "calls": [Value::Object(item)]})
    };
    let mut wrong = Vec::new();
    for (case, message) in [
        ("empty", json!({"type": "calls", "calls": []})),
        (
            "not a list",
            json!({"type": "calls", "calls": item.clone()}),
        ),
        ("no calls", json!({"type": "calls"})),
        (
            "an unknown field",
            with(&|item| {
                item.insert("parallel".into(), json!(true));
            }),
        ),
        (
            "no seq",
            with(&|item| {
                item.remove("seq");
            }),
        ),
        (
            "arguments not an object",
            with(&|item| {
                item.insert("arguments".into(), json!([1]));
            }),
        ),
        (
            "an unknown field on the message",
            json!({"type": "calls", "calls": [item.clone()], "more": 1}),
        ),
    ] {
        if let Ok(decoded) = decode_worker_message(&frame(&message)) {
            wrong.push(format!("{case}: accepted as {decoded:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // The well-formed one is accepted.
    let ok = json!({"type": "calls", "calls": [item]});
    assert!(
        matches!(decode_worker_message(&frame(&ok)), Ok(Some(_))),
        "{ok}"
    );
}
