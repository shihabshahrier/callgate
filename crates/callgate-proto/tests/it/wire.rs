//! EXE-001: the wire format of every message, pinned as JSON. A worker written
//! in another language (or a later version of ours) must produce exactly this.

use callgate_proto::{
    CallErrorKind, CallOutcome, FailureKind, HostMessage, Language, Limits, Position, Stats,
    Stream, WorkerMessage,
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
    };
    assert_eq!(
        worker(&message),
        json!({
            "type": "failed",
            "kind": "unsupported_feature",
            "message": "class inheritance is not supported",
            "line": 12,
            "partial_output": "started\n"
        })
    );
    let without_line = WorkerMessage::Failed {
        kind: FailureKind::Limit,
        message: "memory limit".into(),
        line: None,
        partial_output: String::new(),
    };
    assert_eq!(worker(&without_line)["line"], Value::Null);
}

#[test]
fn exe_001_wire_failure_kinds() {
    let kinds = [
        (FailureKind::Syntax, "syntax"),
        (FailureKind::UnsupportedFeature, "unsupported_feature"),
        (FailureKind::Runtime, "runtime"),
        (FailureKind::Limit, "limit"),
        (FailureKind::Internal, "internal"),
    ];
    for (kind, name) in kinds {
        let message = WorkerMessage::Failed {
            kind,
            message: String::new(),
            line: None,
            partial_output: String::new(),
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
            "seed": 42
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
