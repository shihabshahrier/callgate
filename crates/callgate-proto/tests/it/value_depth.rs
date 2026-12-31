//! EXE-001, #788 criterion 1: the deepest value either side sends,
//! [`MAX_VALUE_DEPTH`], is the message's limit less the deepest wrapping
//! any message puts around a value it carries, [`DEEPEST_WRAPPING`].
//!
//! The wrapping of each kind is measured on the wire: the depth of the
//! encoded message with a value nested `PROBE` levels, less `PROBE`.
//! `PROBE` is deeper than any of a message's own fields, so the depth is
//! the value's path. Every kind of both directions is placed by a match
//! with no catch-all arm, so a new kind does not compile until it is
//! placed, and the test fails when the deepest wrapping is not the one the
//! constant uses.

use callgate_proto::{
    CallOutcome, DEEPEST_WRAPPING, FailureKind, HostMessage, Language, Limits, MAX_NESTING_DEPTH,
    MAX_VALUE_DEPTH, Position, ProtocolError, Stats, Stream, ToolCall, WorkerMessage,
    decode_host_message, decode_worker_message,
};
use serde_json::{Map, Value, json};

/// Deeper than any field a message has of its own.
const PROBE: usize = 16;

/// `0` inside `levels` arrays.
fn nested(levels: usize) -> Value {
    let mut value = json!(0);
    for _ in 0..levels {
        value = json!([value]);
    }
    value
}

/// How deep `value` nests: arrays and objects, one inside the other.
fn depth(value: &Value) -> usize {
    match value {
        Value::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
        Value::Object(map) => 1 + map.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

fn arguments(value: &Value) -> Map<String, Value> {
    Map::from_iter([("v".to_owned(), value.clone())])
}

const POSITION: Position = Position { line: 1, column: 1 };

/// One message of each worker kind.
fn worker_kinds() -> Vec<WorkerMessage> {
    vec![
        WorkerMessage::Ready {
            protocol: callgate_proto::PROTOCOL_VERSION,
            engines: vec![Language::Python],
        },
        WorkerMessage::Call {
            seq: 1,
            tool: "svc.take".into(),
            arguments: Map::new(),
            position: POSITION,
        },
        WorkerMessage::Calls {
            calls: vec![ToolCall {
                seq: 1,
                tool: "svc.take".into(),
                arguments: Map::new(),
                position: POSITION,
            }],
        },
        WorkerMessage::Log {
            stream: Stream::Stdout,
            chunk: String::new(),
        },
        WorkerMessage::Snapshot { data: vec![1] },
        WorkerMessage::Done {
            output: String::new(),
            value: Value::Null,
            stats: Stats {
                duration_ms: 1,
                calls: 1,
                peak_memory_bytes: 1,
            },
        },
        WorkerMessage::Failed {
            kind: FailureKind::Runtime,
            message: String::new(),
            line: None,
            partial_output: String::new(),
            limit: None,
        },
    ]
}

/// One message of each host kind.
fn host_kinds() -> Vec<HostMessage> {
    vec![
        HostMessage::Start {
            protocol: callgate_proto::PROTOCOL_VERSION,
            run_id: "run_1".into(),
            language: Language::Python,
            code: String::new(),
            stubs: String::new(),
            limits: Limits {
                memory_bytes: 1,
                recursion_depth: 1,
                duration_ms: 1,
                suspensions: 1,
            },
            seed: 1,
            clock_ms: 1,
        },
        HostMessage::Result {
            seq: 1,
            outcome: CallOutcome::Value(Value::Null),
        },
        HostMessage::SnapshotRequest,
        HostMessage::Restore { data: vec![1] },
    ]
}

/// `kind` carrying `value` where it carries one, or `None` for a kind that
/// carries no value. No catch-all arm: a new kind is placed here, and in
/// [`worker_kinds`], before this compiles.
fn worker_carrying(kind: &WorkerMessage, value: &Value) -> Option<WorkerMessage> {
    match kind {
        WorkerMessage::Ready { .. }
        | WorkerMessage::Log { .. }
        | WorkerMessage::Snapshot { .. }
        | WorkerMessage::Failed { .. } => None,
        WorkerMessage::Call {
            seq,
            tool,
            position,
            ..
        } => Some(WorkerMessage::Call {
            seq: *seq,
            tool: tool.clone(),
            arguments: arguments(value),
            position: *position,
        }),
        WorkerMessage::Calls { calls } => Some(WorkerMessage::Calls {
            calls: calls
                .iter()
                .map(|call| ToolCall {
                    arguments: arguments(value),
                    ..call.clone()
                })
                .collect(),
        }),
        WorkerMessage::Done { output, stats, .. } => Some(WorkerMessage::Done {
            output: output.clone(),
            value: value.clone(),
            stats: *stats,
        }),
    }
}

/// [`worker_carrying`], for a host kind.
fn host_carrying(kind: &HostMessage, value: &Value) -> Option<HostMessage> {
    match kind {
        HostMessage::Start { .. } | HostMessage::SnapshotRequest | HostMessage::Restore { .. } => {
            None
        }
        HostMessage::Result { seq, outcome } => match outcome {
            CallOutcome::Value(_) => Some(HostMessage::Result {
                seq: *seq,
                outcome: CallOutcome::Value(value.clone()),
            }),
            CallOutcome::Error { .. } => None,
        },
    }
}

/// A message of each kind that carries a value, carrying `value`, encoded:
/// its kind, its frame, and whether a worker wrote it.
fn frames(value: &Value) -> Vec<(&'static str, Vec<u8>, bool)> {
    let mut frames = Vec::new();
    for kind in worker_kinds() {
        if let Some(message) = worker_carrying(&kind, value) {
            let frame = message.encode().expect("encodes");
            frames.push((message.kind(), frame, true));
        }
    }
    for kind in host_kinds() {
        if let Some(message) = host_carrying(&kind, value) {
            let frame = message.encode().expect("encodes");
            frames.push((message.kind(), frame, false));
        }
    }
    frames
}

/// The levels `frame`'s message puts around a value nested [`PROBE`].
fn wrapping(frame: &[u8]) -> usize {
    let message: Value = serde_json::from_slice(&frame[4..]).expect("JSON");
    depth(&message) - PROBE
}

/// `frame` read back by the side it goes to.
fn read(frame: &[u8], from_worker: bool) -> Result<(), ProtocolError> {
    if from_worker {
        decode_worker_message(frame).map(|read| assert!(read.is_some(), "a whole frame"))
    } else {
        decode_host_message(frame).map(|read| assert!(read.is_some(), "a whole frame"))
    }
}

#[test]
fn exe_001_the_deepest_wrapping_of_a_value_is_the_one_the_limit_uses() {
    let measured: Vec<(&str, usize)> = frames(&nested(PROBE))
        .iter()
        .map(|(kind, frame, _)| (*kind, wrapping(frame)))
        .collect();
    let kinds: Vec<&str> = measured.iter().map(|(kind, _)| *kind).collect();
    assert_eq!(
        kinds,
        ["call", "calls", "done", "result"],
        "the kinds that carry a value"
    );
    let deepest = measured.iter().map(|(_, levels)| *levels).max();
    assert_eq!(
        deepest,
        Some(DEEPEST_WRAPPING),
        "each kind's wrapping: {measured:?}"
    );
    assert_eq!(MAX_VALUE_DEPTH, MAX_NESTING_DEPTH - DEEPEST_WRAPPING);
}

#[test]
fn exe_001_a_value_at_the_limit_is_read_in_every_kind_and_one_level_more_is_refused_in_the_deepest()
{
    for (kind, frame, from_worker) in frames(&nested(MAX_VALUE_DEPTH)) {
        assert_eq!(read(&frame, from_worker), Ok(()), "{kind} at the limit");
    }
    let deepest: Vec<&str> = frames(&nested(PROBE))
        .iter()
        .filter(|(_, frame, _)| wrapping(frame) == DEEPEST_WRAPPING)
        .map(|(kind, ..)| *kind)
        .collect();
    assert!(
        !deepest.is_empty(),
        "no kind wraps {DEEPEST_WRAPPING} levels"
    );
    for (kind, frame, from_worker) in frames(&nested(MAX_VALUE_DEPTH + 1)) {
        if deepest.contains(&kind) {
            assert!(
                matches!(
                    read(&frame, from_worker),
                    Err(ProtocolError::TooDeep { .. })
                ),
                "{kind} one level past the limit was read"
            );
        }
    }
}
