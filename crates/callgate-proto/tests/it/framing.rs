//! EXE-001: framing (u32 big-endian length, then JSON) and the strict,
//! bounded decoders. The host-side decoder reads what a sandboxed script can
//! control, so every malformed input must be an error, never a panic, a hang
//! or an allocation sized by the attacker.

use callgate_proto::{
    HostMessage, Language, MAX_MESSAGE_BYTES, MAX_NESTING_DEPTH, ProtocolError, Stream,
    WorkerMessage, decode_host_message, decode_worker_message,
};
use serde_json::json;

fn ready() -> WorkerMessage {
    WorkerMessage::Ready {
        protocol: callgate_proto::PROTOCOL_VERSION,
        engines: vec![Language::Python],
    }
}

/// A frame around arbitrary payload bytes.
fn frame(payload: &[u8]) -> Vec<u8> {
    let mut bytes = u32::try_from(payload.len())
        .expect("payload fits in u32")
        .to_be_bytes()
        .to_vec();
    bytes.extend_from_slice(payload);
    bytes
}

/// A frame around a JSON value.
fn json_frame(value: &serde_json::Value) -> Vec<u8> {
    frame(&serde_json::to_vec(value).expect("serialize"))
}

#[test]
fn exe_001_frame_is_big_endian_length_then_json() {
    let bytes = ready().encode().expect("encode");

    let length = u32::from_be_bytes(bytes[..4].try_into().expect("4 bytes")) as usize;
    assert_eq!(length, bytes.len() - 4);
    let value: serde_json::Value = serde_json::from_slice(&bytes[4..]).expect("JSON payload");
    assert_eq!(value["type"], "ready");
}

#[test]
fn exe_001_decoder_waits_for_a_complete_frame() {
    let bytes = ready().encode().expect("encode");

    for cut in 0..bytes.len() {
        assert!(
            matches!(decode_worker_message(&bytes[..cut]), Ok(None)),
            "a frame cut at {cut} of {} bytes is incomplete, not an error",
            bytes.len()
        );
    }
    let (message, used) = decode_worker_message(&bytes)
        .expect("decode")
        .expect("complete");
    assert_eq!(message, ready());
    assert_eq!(used, bytes.len());
}

#[test]
fn exe_001_decoder_reads_frames_one_after_another() {
    let log = WorkerMessage::Log {
        stream: Stream::Stdout,
        chunk: "hi\n".into(),
    };
    let mut bytes = ready().encode().expect("encode");
    bytes.extend(log.encode().expect("encode"));
    bytes.extend_from_slice(&[0, 0]); // the start of a third frame

    let (first, used) = decode_worker_message(&bytes).expect("ok").expect("frame");
    let rest = &bytes[used..];
    let (second, used2) = decode_worker_message(rest).expect("ok").expect("frame");

    assert_eq!(first, ready());
    assert_eq!(second, log);
    assert!(matches!(decode_worker_message(&rest[used2..]), Ok(None)));
}

#[test]
fn exe_001_oversized_length_is_rejected_from_the_header_alone() {
    // Only the 4-byte header: the decoder must not wait for (or allocate)
    // gigabytes of body before saying no.
    for length in [MAX_MESSAGE_BYTES as u32 + 1, u32::MAX] {
        let header = length.to_be_bytes();
        assert!(
            matches!(
                decode_worker_message(&header),
                Err(ProtocolError::TooLarge { .. })
            ),
            "length {length}"
        );
    }
}

#[test]
fn exe_001_message_of_exactly_the_maximum_size_is_accepted() {
    let template = json!({"type": "log", "stream": "stdout", "chunk": ""});
    let overhead = serde_json::to_vec(&template).expect("serialize").len();
    let chunk = "x".repeat(MAX_MESSAGE_BYTES - overhead);
    let bytes = json_frame(&json!({"type": "log", "stream": "stdout", "chunk": chunk}));
    assert_eq!(bytes.len() - 4, MAX_MESSAGE_BYTES);

    let decoded = decode_worker_message(&bytes).expect("at the limit is allowed");

    assert!(matches!(decoded, Some((WorkerMessage::Log { .. }, _))));
}

#[test]
fn exe_001_encoding_refuses_a_message_over_the_maximum_size() {
    let message = HostMessage::Restore {
        data: vec![0; MAX_MESSAGE_BYTES],
    };

    assert!(matches!(
        message.encode(),
        Err(ProtocolError::TooLarge { .. })
    ));
}

#[test]
fn exe_001_strict_parser_rejects_malformed_payloads() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty frame", frame(b"")),
        ("not UTF-8", frame(b"{\"type\":\"log\",\"stream\":\"stdout\",\"chunk\":\"\xff\"}")),
        ("not JSON", frame(b"hello")),
        ("JSON array", json_frame(&json!([1, 2]))),
        ("JSON string", json_frame(&json!("ready"))),
        ("no type", json_frame(&json!({"protocol": 1, "engines": []}))),
        ("unknown type", json_frame(&json!({"type": "exec", "cmd": "sh"}))),
        (
            "host message from a worker",
            json_frame(&json!({"type": "snapshot_request"})),
        ),
        ("missing field", json_frame(&json!({"type": "ready", "protocol": 1}))),
        (
            "unknown field",
            json_frame(&json!({"type": "ready", "protocol": 1, "engines": [], "debug": true})),
        ),
        (
            "wrong type",
            json_frame(&json!({"type": "ready", "protocol": "1", "engines": []})),
        ),
        (
            "negative sequence number",
            json_frame(&json!({"type": "call", "seq": -1, "tool": "a.b", "arguments": {}, "position": {"line": 1, "column": 1}})),
        ),
        (
            "arguments not an object",
            json_frame(&json!({"type": "call", "seq": 1, "tool": "a.b", "arguments": [1], "position": {"line": 1, "column": 1}})),
        ),
        (
            "unknown engine",
            json_frame(&json!({"type": "ready", "protocol": 1, "engines": ["cobol"]})),
        ),
        (
            "snapshot data not base64",
            json_frame(&json!({"type": "snapshot", "data": "not base64!"})),
        ),
        (
            "duplicate key",
            frame(br#"{"type":"log","stream":"stdout","chunk":"a","chunk":"b"}"#),
        ),
        (
            "trailing bytes after the JSON value",
            frame(br#"{"type":"log","stream":"stdout","chunk":"a"} x"#),
        ),
        (
            "two JSON values in one frame",
            frame(br#"{"type":"log","stream":"stdout","chunk":"a"}{"type":"log","stream":"stdout","chunk":"b"}"#),
        ),
    ];
    let mut wrong = Vec::new();
    for (name, bytes) in &cases {
        match decode_worker_message(bytes) {
            Err(_) => {}
            other => wrong.push(format!("{name}: {other:?}")),
        }
    }
    assert!(
        wrong.is_empty(),
        "accepted malformed input:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn exe_001_worker_side_parser_rejects_worker_messages() {
    let bytes = ready().encode().expect("encode");

    assert!(decode_host_message(&bytes).is_err());
}

/// `depth` arrays nested inside a call's arguments.
fn nested_call(depth: usize) -> Vec<u8> {
    let nested = format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    let payload = format!(
        r#"{{"type":"call","seq":1,"tool":"a.b","arguments":{{"x":{nested}}},"position":{{"line":1,"column":1}}}}"#
    );
    frame(payload.as_bytes())
}

#[test]
fn exe_001_nesting_is_bounded() {
    // The message object and `arguments` are 2 levels; the arrays add the rest.
    let allowed = nested_call(MAX_NESTING_DEPTH - 3);
    let too_deep = nested_call(MAX_NESTING_DEPTH + 1);

    assert!(
        decode_worker_message(&allowed)
            .expect("within the limit")
            .is_some(),
        "nesting within MAX_NESTING_DEPTH is accepted"
    );
    assert!(
        matches!(
            decode_worker_message(&too_deep),
            Err(ProtocolError::TooDeep { .. })
        ),
        "nesting beyond MAX_NESTING_DEPTH is rejected"
    );
}

#[test]
fn exe_001_very_deep_nesting_is_an_error_not_a_stack_overflow() {
    // 1,000,000 levels fit in the size limit and would overflow a recursive parser.
    let bytes = nested_call(1_000_000);
    assert!(bytes.len() - 4 <= MAX_MESSAGE_BYTES);

    assert!(decode_worker_message(&bytes).is_err());
}
