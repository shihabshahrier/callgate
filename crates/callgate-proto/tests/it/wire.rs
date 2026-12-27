//! EXE-001: the wire format of every message, pinned as JSON. A worker written
//! in another language (or a later version of ours) must produce exactly this.

use callgate_proto::{
    CallErrorKind, CallOutcome, FailureKind, HostMessage, Language, LimitKind, Limits, Position,
    Stats, Stream, WorkerMessage,
};
use serde_json::{Value, json};

/// The JSON payload of an encoded frame (after the 4-byte length).
fn payload(frame: &[u8]) -> Value {
    serde_json::from_slice(&frame[4..]).expect("the payload is JSON")
}

fn worker(message: &WorkerMessage) -> Value {
    payload(&message.encode().expect("encode"))
}

fn host(message: &HostMessage) -> Value {
    payload(&message.encode().expect("encode"))
}

#[test]
fn exe_001_wire_ready() {
    let message = WorkerMessage::Ready {
        protocol: 1,
        engines: vec![Language::Python],
    };
    assert_eq!(
        worker(&message),
        json!({"type": "ready", "protocol": 1, "engines": ["python"]})
    );
}

#[test]
fn exe_001_wire_call() {
    let mut arguments = serde_json::Map::new();
    arguments.insert("owner".into(), json!("acme"));
    arguments.insert("issue_number".into(), json!(7));
    let message = WorkerMessage::Call {
        seq: 3,
        tool: "github.get_issue".into(),
        arguments,
        position: Position { line: 4, column: 9 },
    };
    assert_eq!(
        worker(&message),
        json!({
            "type": "call",
            "seq": 3,
            "tool": "github.get_issue",
            "arguments": {"owner": "acme", "issue_number": 7},
            "position": {"line": 4, "column": 9}
        })
    );
}

#[test]
fn exe_001_wire_log() {
    let message = WorkerMessage::Log {
        stream: Stream::Stderr,
        chunk: "warning\n".into(),
    };
    assert_eq!(
        worker(&message),
        json!({"type": "log", "stream": "stderr", "chunk": "warning\n"})
    );
}

#[test]
fn exe_001_wire_snapshot_bytes_are_base64() {
    let message = WorkerMessage::Snapshot {
        data: vec![0, 1, 2, 250, 255],
    };
    assert_eq!(
        worker(&message),
        json!({"type": "snapshot", "data": "AAEC+v8="})
    );
}

#[test]
fn exe_001_wire_done() {
    let message = WorkerMessage::Done {
        output: "3 open issues\n".into(),
        value: json!({"open": 3}),
        stats: Stats {
            duration_ms: 12,
            calls: 2,
            peak_memory_bytes: 1_048_576,
        },
    };
    assert_eq!(
        worker(&message),
        json!({
            "type": "done",
            "output": "3 open issues\n",
            "value": {"open": 3},
            "stats": {"duration_ms": 12, "calls": 2, "peak_memory_bytes": 1_048_576}
        })
    );
}

#[test]
fn exe_001_wire_failed() {
    let message = WorkerMessage::Failed {
        kind: FailureKind::UnsupportedFeature,
        message: "class inheritance is not supported".into(),
        line: Some(12),
        partial_output: "started\n".into(),
        limit: None,
    };
    assert_eq!(
        worker(&message),
        json!({
            "type": "failed",
            "kind": "unsupported_feature",
            "message": "class inheritance is not supported",
            "line": 12,
            "partial_output": "started\n",
            "limit": null
        })
    );
    let without_line = WorkerMessage::Failed {
        kind: FailureKind::Limit,
        message: "memory limit".into(),
        line: None,
        partial_output: String::new(),
        limit: Some(LimitKind::Memory),
    };
    assert_eq!(worker(&without_line)["line"], Value::Null);
    assert_eq!(worker(&without_line)["limit"], json!("memory"));
}

#[test]
fn exe_001_wire_failure_kinds() {
    let kinds = [
        (FailureKind::Syntax, "syntax"),
        (FailureKind::UnsupportedFeature, "unsupported_feature"),
        (FailureKind::Runtime, "runtime"),
        (FailureKind::Limit, "limit"),
        (FailureKind::Internal, "internal"),
        (FailureKind::TooDeep, "too_deep"),
        (FailureKind::PastBound, "past_bound"),
    ];
    for (kind, name) in kinds {
        let message = WorkerMessage::Failed {
            kind,
            // `too_deep`'s message is the depth (#495); `past_bound`'s the
            // bound and the count past it (#518).
            message: match kind {
                FailureKind::TooDeep => "22001".into(),
                FailureKind::PastBound => "nesting 201".into(),
                _ => String::new(),
            },
            line: None,
            partial_output: String::new(),
            limit: None,
        };
        assert_eq!(worker(&message)["kind"], json!(name));
    }
}

#[test]
fn exe_001_wire_start() {
    let message = HostMessage::Start {
        protocol: 1,
        run_id: "run_01JC9".into(),
        language: Language::Python,
        code: "print(1)".into(),
        stubs: "def get_issue(*, n: int) -> dict: ...".into(),
        limits: Limits {
            memory_bytes: 268_435_456,
            recursion_depth: 1000,
            duration_ms: 30_000,
            suspensions: 1000,
        },
        seed: 42,
        clock_ms: 1_793_606_400_000,
    };
    assert_eq!(
        host(&message),
        json!({
            "type": "start",
            "protocol": 1,
            "run_id": "run_01JC9",
            "language": "python",
            "code": "print(1)",
            "stubs": "def get_issue(*, n: int) -> dict: ...",
            "limits": {
                "memory_bytes": 268_435_456,
                "recursion_depth": 1000,
                "duration_ms": 30_000,
                "suspensions": 1000
            },
            "seed": 42,
            "clock_ms": 1_793_606_400_000_u64
        })
    );
}

#[test]
fn exe_001_wire_result_value_and_errors() {
    let value = HostMessage::Result {
        seq: 3,
        outcome: CallOutcome::Value(json!({"number": 7})),
    };
    assert_eq!(
        host(&value),
        json!({"type": "result", "seq": 3, "outcome": {"value": {"number": 7}}})
    );

    let kinds = [
        (CallErrorKind::Denied, "denied"),
        (CallErrorKind::ToolError, "tool_error"),
        (CallErrorKind::Timeout, "timeout"),
        (CallErrorKind::ApprovalExpired, "approval_expired"),
    ];
    for (kind, name) in kinds {
        let error = HostMessage::Result {
            seq: 4,
            outcome: CallOutcome::Error {
                kind,
                message: "no".into(),
            },
        };
        assert_eq!(
            host(&error),
            json!({"type": "result", "seq": 4, "outcome": {"error": {"kind": name, "message": "no"}}})
        );
    }
}

#[test]
fn exe_001_wire_snapshot_request_and_restore() {
    assert_eq!(
        host(&HostMessage::SnapshotRequest),
        json!({"type": "snapshot_request"})
    );
    assert_eq!(
        host(&HostMessage::Restore {
            data: vec![1, 2, 3]
        }),
        json!({"type": "restore", "data": "AQID"})
    );
}

#[test]
fn exe_001_wire_languages_and_streams() {
    let ready = WorkerMessage::Ready {
        protocol: 1,
        engines: vec![Language::Python, Language::Javascript],
    };
    assert_eq!(worker(&ready)["engines"], json!(["python", "javascript"]));
    let stdout = WorkerMessage::Log {
        stream: Stream::Stdout,
        chunk: String::new(),
    };
    assert_eq!(worker(&stdout)["stream"], json!("stdout"));
}

/// A frame around a payload given as text, so numbers stay as written.
fn raw(payload: &str) -> Vec<u8> {
    let mut frame = u32::try_from(payload.len())
        .expect("fits")
        .to_be_bytes()
        .to_vec();
    frame.extend_from_slice(payload.as_bytes());
    frame
}

/// The payload of a frame as text.
fn text(frame: &[u8]) -> &str {
    std::str::from_utf8(&frame[4..]).expect("UTF-8")
}

/// Integers of any size travel exactly (data.md, "Canonical arguments": an
/// integer is written as its exact digits, so two ids beyond 64 bits never
/// collide). A script's id must reach the gate, the journal and the tool
/// unchanged, and a tool's id must reach the script unchanged: no rounding
/// through a double on the way.
#[test]
fn exe_001_wire_integers_of_any_size_are_exact() {
    let integers = [
        "18446744073709551616",           // u64::MAX + 1
        "-9223372036854775809",           // i64::MIN - 1
        "123456789012345678901234567890", // 30 digits
    ];
    for n in integers {
        let call = format!(
            r#"{{"type":"call","seq":1,"tool":"crm.get","arguments":{{"id":{n}}},"position":{{"line":1,"column":1}}}}"#
        );
        let (message, _) = callgate_proto::decode_worker_message(&raw(&call))
            .expect("a valid call")
            .expect("a complete frame");
        let WorkerMessage::Call { arguments, .. } = &message else {
            panic!("decoded as {message:?}");
        };
        assert_eq!(arguments["id"].to_string(), n, "call arguments");
        assert_eq!(
            text(&message.encode().expect("encode")),
            call,
            "call re-encoded"
        );

        let done = format!(
            r#"{{"type":"done","output":"","value":[{n}],"stats":{{"duration_ms":1,"calls":0,"peak_memory_bytes":1}}}}"#
        );
        let (message, _) = callgate_proto::decode_worker_message(&raw(&done))
            .expect("a valid done")
            .expect("a complete frame");
        assert_eq!(text(&message.encode().expect("encode")), done, "done value");

        let result = format!(r#"{{"type":"result","seq":1,"outcome":{{"value":{{"id":{n}}}}}}}"#);
        let (message, _) = callgate_proto::decode_host_message(&raw(&result))
            .expect("a valid result")
            .expect("a complete frame");
        assert_eq!(
            text(&message.encode().expect("encode")),
            result,
            "result value"
        );
    }
}

/// The suspension limit (`calls_per_run` + 1000 suspensions: tool calls,
/// reads and lookups) is a limit of its own on the wire and in the journal,
/// `suspensions` (decision on #109).
#[test]
fn exe_003_wire_suspensions_is_a_limit_of_its_own() {
    let text = r#"{"type":"failed","kind":"limit","message":"m","line":null,"partial_output":"","limit":"suspensions"}"#;
    let decoded = callgate_proto::decode_worker_message(&raw(text));
    let Ok(Some((
        WorkerMessage::Failed {
            limit: Some(limit), ..
        },
        _,
    ))) = decoded
    else {
        panic!("a `failed` with limit `suspensions` does not decode: {decoded:?}");
    };
    assert_eq!(limit.as_str(), "suspensions");
    assert_ne!(limit, LimitKind::ToolCalls);
    assert!(
        LimitKind::ALL.contains(&limit),
        "LimitKind::ALL lacks it: {:?}",
        LimitKind::ALL
    );
}

/// `failed.limit` names the limit exactly when `kind` is `limit`. The worker
/// is untrusted (threat model A3): a `failed` that says `limit` without
/// naming one, or names a limit for another kind, is a protocol error, so a
/// compromised worker cannot make the journal record a limit that was never
/// hit, or hide which one was.
#[test]
fn exe_003_wire_failed_limit_goes_with_kind_limit_only() {
    let failed = |kind: &str, limit: &str| {
        format!(
            r#"{{"type":"failed","kind":"{kind}","message":"m","line":null,"partial_output":"","limit":{limit}}}"#
        )
    };
    for (kind, limit) in [
        ("limit", "null"),
        ("runtime", "\"memory\""),
        ("syntax", "\"wall_time\""),
        ("internal", "\"output\""),
    ] {
        let text = failed(kind, limit);
        assert!(
            callgate_proto::decode_worker_message(&raw(&text)).is_err(),
            "accepted kind {kind} with limit {limit}"
        );
    }
    for (kind, limit) in [("limit", "\"memory\""), ("runtime", "null")] {
        let text = failed(kind, limit);
        assert!(
            matches!(
                callgate_proto::decode_worker_message(&raw(&text)),
                Ok(Some(_))
            ),
            "refused kind {kind} with limit {limit}"
        );
    }
}

/// Condition 5 of the ruling on #495 (8072097425): `too_deep` is decoded
/// strictly. The worker is untrusted, and the host words the answer itself
/// from the depth, so a `too_deep` failure carries exactly a depth past
/// `tree::MAX_DEPTH`, in canonical decimal, and nothing a run would have
/// left: no line, no output, no limit. Since #567 the deepest it takes is
/// `tree::DEEPEST`, the deepest tree a script within the token bound can
/// have.
#[test]
fn exe_001_a_too_deep_failure_is_decoded_strictly() {
    let bound = callgate_proto::tree::MAX_DEPTH;
    let failed = |message: &str, line: Option<u32>, partial_output: &str| {
        WorkerMessage::Failed {
            kind: FailureKind::TooDeep,
            message: message.into(),
            line,
            partial_output: partial_output.into(),
            limit: None,
        }
        .encode()
        .expect("encode")
    };
    for depth in [bound + 1, 30_003, callgate_proto::tree::DEEPEST] {
        let frame = failed(&depth.to_string(), None, "");
        let (decoded, used) = callgate_proto::decode_worker_message(&frame)
            .expect("decode")
            .expect("a whole frame");
        assert_eq!(used, frame.len());
        assert_eq!(
            decoded,
            WorkerMessage::Failed {
                kind: FailureKind::TooDeep,
                message: depth.to_string(),
                line: None,
                partial_output: String::new(),
                limit: None,
            }
        );
    }
    let at_bound = bound.to_string();
    let zero_led = format!("0{}", bound + 1);
    let signed = format!("+{}", bound + 1);
    let spaced = format!("{} ", bound + 1);
    let worded = format!("its syntax tree is {} levels deep", bound + 1);
    let past_usize = format!("{}0", usize::MAX);
    let refused = [
        ("no depth", failed("", None, "")),
        ("not a number", failed("deep", None, "")),
        ("the bound itself", failed(&at_bound, None, "")),
        ("a small depth", failed("1", None, "")),
        ("a leading zero", failed(&zero_led, None, "")),
        ("a sign", failed(&signed, None, "")),
        ("a space", failed(&spaced, None, "")),
        ("words", failed(&worded, None, "")),
        ("past usize", failed(&past_usize, None, "")),
        ("a line", failed("22001", Some(1), "")),
        ("output", failed("22001", None, "printed\n")),
        (
            "a limit",
            WorkerMessage::Failed {
                kind: FailureKind::TooDeep,
                message: "22001".into(),
                line: None,
                partial_output: String::new(),
                limit: Some(LimitKind::Memory),
            }
            .encode()
            .expect("encode"),
        ),
    ];
    for (case, frame) in refused {
        let decoded = callgate_proto::decode_worker_message(&frame);
        assert!(
            matches!(
                decoded,
                Err(callgate_proto::ProtocolError::Malformed { .. })
            ),
            "{case}: {decoded:?}"
        );
    }
}

/// #518, criterion 4: `past_bound` is decoded strictly. A worker refuses a
/// script past one of the pre-scan's bounds (the plan's) before it parses
/// it, and the host answers it in the plan's words from the bound alone.
/// So a `past_bound` failure names one bound the worker counts and a count
/// past it, in canonical decimal, no higher than a script of the size limit
/// can reach, and has nothing a run would have left: no line, no output,
/// no limit.
#[test]
fn exe_003_a_past_bound_failure_is_decoded_strictly() {
    use callgate_proto::prescan::{Bounds, Exceeded};

    let most = callgate_proto::MAX_SCRIPT_BYTES + 1;
    let failed = |message: &str, line: Option<u32>, output: &str, limit: Option<LimitKind>| {
        WorkerMessage::Failed {
            kind: FailureKind::PastBound,
            message: message.into(),
            line,
            partial_output: output.into(),
            limit,
        }
        .encode()
        .expect("encode")
    };
    for (exceeded, name) in [
        (Exceeded::Nesting, "nesting"),
        (Exceeded::Operators, "operators"),
        (Exceeded::Postfix, "postfix"),
        (Exceeded::Depth, "depth"),
        (Exceeded::Bytes, "bytes"),
    ] {
        let bound = Bounds::PLAN.of(exceeded);
        for count in [bound + 1, most] {
            let message = format!("{name} {count}");
            let frame = failed(&message, None, "", None);
            let (decoded, used) = callgate_proto::decode_worker_message(&frame)
                .expect("decode")
                .expect("a whole frame");
            assert_eq!(used, frame.len());
            assert_eq!(
                decoded,
                WorkerMessage::Failed {
                    kind: FailureKind::PastBound,
                    message,
                    line: None,
                    partial_output: String::new(),
                    limit: None,
                }
            );
        }
    }
    let past_most = format!("nesting {}", most + 1);
    let tokens = format!("tokens {}", Bounds::PLAN.of(Exceeded::Tokens));
    // No script within the byte bound reaches the token bound (#580: at
    // most `B + B/3 + 4` tokens), so an honest worker never names it.
    let past_tokens = format!("tokens {}", Bounds::PLAN.of(Exceeded::Tokens) + 1);
    let bytes = format!("bytes {}", callgate_proto::MAX_SCRIPT_BYTES);
    let past_usize = format!("nesting {}0", usize::MAX);
    let refused = [
        ("nothing", failed("", None, "", None)),
        ("no bound", failed("201", None, "", None)),
        ("no count", failed("nesting", None, "", None)),
        (
            "a bound it does not know",
            failed("brackets 201", None, "", None),
        ),
        ("the token bound itself", failed(&tokens, None, "", None)),
        (
            "past the token bound, which no script reaches",
            failed(&past_tokens, None, "", None),
        ),
        ("the byte bound itself", failed(&bytes, None, "", None)),
        ("the bound itself", failed("nesting 200", None, "", None)),
        ("under the bound", failed("operators 1", None, "", None)),
        ("a leading zero", failed("nesting 0201", None, "", None)),
        ("a sign", failed("nesting +201", None, "", None)),
        ("two spaces", failed("nesting  201", None, "", None)),
        ("a tab", failed("nesting\t201", None, "", None)),
        ("a space before", failed(" nesting 201", None, "", None)),
        ("a space after", failed("nesting 201 ", None, "", None)),
        ("capitals", failed("Nesting 201", None, "", None)),
        ("words", failed("nesting 201 levels", None, "", None)),
        (
            "more than a script can reach",
            failed(&past_most, None, "", None),
        ),
        ("past usize", failed(&past_usize, None, "", None)),
        ("a line", failed("nesting 201", Some(1), "", None)),
        ("output", failed("nesting 201", None, "printed\n", None)),
        (
            "a limit",
            failed("nesting 201", None, "", Some(LimitKind::Memory)),
        ),
    ];
    for (case, frame) in refused {
        let decoded = callgate_proto::decode_worker_message(&frame);
        assert!(
            matches!(
                decoded,
                Err(callgate_proto::ProtocolError::Malformed { .. })
            ),
            "{case}: {decoded:?}"
        );
    }
}

/// Item 1 of the architect's read of #517 (8076147235), with #518's
/// criterion 4 and #567's criterion 7: a `too_deep` names no depth a script
/// within the limits cannot have. Every path refuses a script past the
/// token bound before it parses, and a tree is about as deep as its script
/// has tokens, so a depth past `tree::DEEPEST`, twice the token bound, is
/// refused.
#[test]
fn exe_003_a_too_deep_failure_names_no_depth_a_script_cannot_have() {
    let failed = |depth: usize| {
        WorkerMessage::Failed {
            kind: FailureKind::TooDeep,
            message: depth.to_string(),
            line: None,
            partial_output: String::new(),
            limit: None,
        }
        .encode()
        .expect("encode")
    };
    let most = callgate_proto::tree::DEEPEST;
    assert!(
        callgate_proto::decode_worker_message(&failed(most)).is_ok(),
        "the deepest a script can be"
    );
    for depth in [most + 1, usize::MAX] {
        let decoded = callgate_proto::decode_worker_message(&failed(depth));
        assert!(
            matches!(
                decoded,
                Err(callgate_proto::ProtocolError::Malformed { .. })
            ),
            "{depth}: {decoded:?}"
        );
    }
}

/// #567, criterion 7: the reason for `tree::DEEPEST`. The deepest trees
/// #567's probe found a token builds, `-` and `[` repeated (one level a
/// token, and the module and the statement around them), filling the byte
/// bound (#580; the token bound before it, which no script within the byte
/// bound reaches), are past the depth bound, so a worker names their depth,
/// and within what the wire takes, with room for a shape that builds two
/// levels a token. Measured on the stack every parsing thread has.
#[test]
fn exe_003_the_deepest_trees_at_the_byte_bound_are_within_what_the_wire_takes() {
    use callgate_proto::{MAX_SCRIPT_BYTES, STACK_BYTES, tree};

    for code in [
        format!("{}a\n", "-".repeat(MAX_SCRIPT_BYTES - 2)),
        format!("{}\n", "[".repeat(MAX_SCRIPT_BYTES - 1)),
    ] {
        assert_eq!(code.len(), MAX_SCRIPT_BYTES);
        let depth = std::thread::scope(|scope| {
            std::thread::Builder::new()
                .stack_size(STACK_BYTES)
                .spawn_scoped(scope, || {
                    tree::depth_of(&code).expect("within the byte bound")
                })
                .expect("a thread")
                .join()
                .expect("measured")
        });
        assert!(
            depth > tree::MAX_DEPTH && depth <= MAX_SCRIPT_BYTES + 2 && depth <= tree::DEEPEST,
            "{}: {depth}",
            &code[..1]
        );
    }
}
