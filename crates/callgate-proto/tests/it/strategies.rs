//! proptest strategies for every protocol message.

use callgate_proto::{
    CallErrorKind, CallOutcome, FailureKind, HostMessage, Language, LimitKind, Limits, Position,
    Stats, Stream, WorkerMessage,
};
use proptest::prelude::*;
use serde_json::{Map, Number, Value};

/// JSON values a few levels deep, with numbers that survive a JSON round trip.
pub fn json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| Value::Number(n.into())),
        any::<u64>().prop_map(|n| Value::Number(n.into())),
        any::<f64>()
            .prop_filter("finite", |f| f.is_finite())
            .prop_map(|f| Number::from_f64(f).map_or(Value::Null, Value::Number)),
        any::<String>().prop_map(Value::String),
    ];
    leaf.prop_recursive(4, 64, 8, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..8).prop_map(Value::Array),
            prop::collection::btree_map(any::<String>(), inner, 0..8)
                .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

pub fn json_object() -> impl Strategy<Value = Map<String, Value>> {
    prop::collection::btree_map(any::<String>(), json_value(), 0..8)
        .prop_map(|m| m.into_iter().collect())
}

fn language() -> impl Strategy<Value = Language> {
    prop_oneof![Just(Language::Python), Just(Language::Javascript)]
}

fn stream() -> impl Strategy<Value = Stream> {
    prop_oneof![Just(Stream::Stdout), Just(Stream::Stderr)]
}

/// Every kind but `too_deep` and `past_bound`, whose fields have rules of
/// their own ([`worker_message`]'s last two arms).
fn failure_kind() -> impl Strategy<Value = FailureKind> {
    prop_oneof![
        Just(FailureKind::Syntax),
        Just(FailureKind::UnsupportedFeature),
        Just(FailureKind::Runtime),
        Just(FailureKind::Limit),
        Just(FailureKind::Internal),
    ]
}

/// Every limit, from `LimitKind::ALL`, so a new one is covered as it lands.
fn limit_kind() -> impl Strategy<Value = LimitKind> {
    proptest::sample::select(LimitKind::ALL.to_vec())
}

fn call_error_kind() -> impl Strategy<Value = CallErrorKind> {
    prop_oneof![
        Just(CallErrorKind::Denied),
        Just(CallErrorKind::ToolError),
        Just(CallErrorKind::Timeout),
        Just(CallErrorKind::ApprovalExpired),
    ]
}

pub fn worker_message() -> impl Strategy<Value = WorkerMessage> {
    prop_oneof![
        (any::<u32>(), prop::collection::vec(language(), 0..3))
            .prop_map(|(protocol, engines)| WorkerMessage::Ready { protocol, engines }),
        (
            any::<u64>(),
            any::<String>(),
            json_object(),
            any::<u32>(),
            any::<u32>()
        )
            .prop_map(|(seq, tool, arguments, line, column)| WorkerMessage::Call {
                seq,
                tool,
                arguments,
                position: Position { line, column },
            }),
        (stream(), any::<String>())
            .prop_map(|(stream, chunk)| WorkerMessage::Log { stream, chunk }),
        prop::collection::vec(any::<u8>(), 0..512)
            .prop_map(|data| WorkerMessage::Snapshot { data }),
        (
            any::<String>(),
            json_value(),
            any::<u64>(),
            any::<u32>(),
            any::<u64>()
        )
            .prop_map(|(output, value, duration_ms, calls, peak_memory_bytes)| {
                WorkerMessage::Done {
                    output,
                    value,
                    stats: Stats {
                        duration_ms,
                        calls,
                        peak_memory_bytes,
                    },
                }
            }),
        (
            failure_kind(),
            any::<String>(),
            any::<Option<u32>>(),
            any::<String>(),
            limit_kind()
        )
            .prop_map(|(kind, message, line, partial_output, limit)| {
                // `limit` goes with `kind: limit` only (the wire rule).
                let limit = (kind == FailureKind::Limit).then_some(limit);
                WorkerMessage::Failed {
                    kind,
                    message,
                    line,
                    partial_output,
                    limit,
                }
            }),
        // `too_deep` (#495): its message is a depth past the bound, in
        // decimal, no deeper than a script within the limits can be (item 1
        // of the architect's read of #517; #567, criterion 7), and it has no
        // line, no output and no limit (the wire rule).
        ((callgate_proto::tree::MAX_DEPTH + 1)..=callgate_proto::tree::DEEPEST).prop_map(|depth| {
            WorkerMessage::Failed {
                kind: FailureKind::TooDeep,
                message: depth.to_string(),
                line: None,
                partial_output: String::new(),
                limit: None,
            }
        }),
        // `past_bound` (#518): a bound the worker counts and a count past
        // it, no higher than a script of the size limit reaches, and no
        // line, no output and no limit (the wire rule).
        (
            proptest::sample::select(vec![
                callgate_proto::prescan::Exceeded::Nesting,
                callgate_proto::prescan::Exceeded::Operators,
                callgate_proto::prescan::Exceeded::Postfix,
                callgate_proto::prescan::Exceeded::Depth,
            ]),
            0..=callgate_proto::MAX_SCRIPT_BYTES,
        )
            .prop_map(|(exceeded, above)| {
                let bound = callgate_proto::prescan::Bounds::PLAN.of(exceeded);
                let count = (bound + 1 + above).min(callgate_proto::MAX_SCRIPT_BYTES + 1);
                WorkerMessage::Failed {
                    kind: FailureKind::PastBound,
                    message: format!("{} {count}", exceeded.name()),
                    line: None,
                    partial_output: String::new(),
                    limit: None,
                }
            }),
    ]
}

pub fn host_message() -> impl Strategy<Value = HostMessage> {
    let limits = (any::<u64>(), any::<u32>(), any::<u64>(), any::<u32>()).prop_map(
        |(memory_bytes, recursion_depth, duration_ms, suspensions)| Limits {
            memory_bytes,
            recursion_depth,
            duration_ms,
            suspensions,
        },
    );
    let outcome = prop_oneof![
        json_value().prop_map(CallOutcome::Value),
        (call_error_kind(), any::<String>())
            .prop_map(|(kind, message)| CallOutcome::Error { kind, message }),
    ];
    prop_oneof![
        (
            any::<u32>(),
            any::<String>(),
            language(),
            any::<String>(),
            any::<String>(),
            limits,
            any::<u64>(),
            any::<u64>()
        )
            .prop_map(
                |(protocol, run_id, language, code, stubs, limits, seed, clock_ms)| {
                    HostMessage::Start {
                        protocol,
                        run_id,
                        language,
                        code,
                        stubs,
                        limits,
                        seed,
                        clock_ms,
                    }
                }
            ),
        (any::<u64>(), outcome).prop_map(|(seq, outcome)| HostMessage::Result { seq, outcome }),
        Just(HostMessage::SnapshotRequest),
        prop::collection::vec(any::<u8>(), 0..512).prop_map(|data| HostMessage::Restore { data }),
    ]
}
