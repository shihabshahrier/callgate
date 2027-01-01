//! Shared types and the sandbox protocol between the host and a worker
//! (docs/architecture/runtime.md, "Sandbox protocol"; EXE-001).
//!
//! Each message is a frame: a 4-byte big-endian length, then that many bytes
//! of one JSON object. The object is tagged by `"type"` (snake_case), its
//! fields are snake_case, and bytes travel as standard base64. The first
//! message from each side carries [`PROTOCOL_VERSION`].
//!
//! The host-side decoder ([`decode_worker_message`]) reads what a sandboxed
//! script can influence, so it is strict and bounded:
//! - a length over [`MAX_MESSAGE_BYTES`] is refused from the header alone;
//! - nesting over [`MAX_NESTING_DEPTH`] is refused before parsing, so deep
//!   input cannot overflow the stack;
//! - unknown, missing or duplicate fields (also inside tool arguments and
//!   values), wrong types, bad base64 and trailing bytes are errors.

pub mod clock;
pub mod errors;
pub mod prescan;
pub mod private_key;
pub mod python;
pub mod schema;
pub mod slots;
#[cfg(feature = "test-hooks")]
pub mod test_exit;
pub mod text;
pub mod trace;
pub mod tree;
pub mod typecheck;

use std::fmt;

use base64::engine::general_purpose::STANDARD as BASE64;
use schemars::JsonSchema;
use schemars::generate::SchemaSettings;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// The protocol version both sides must agree on. Version 2 added the
/// `calls` message (EXE-006); version 3 the `type_error` call error kind
/// (#399); version 4 the `too_deep` failure kind (#495); version 5 the
/// `past_bound` failure kind (#518).
pub const PROTOCOL_VERSION: u32 = 5;

/// Most tool calls a run may have out at once (EXE-006, ruling 5 on #229):
/// the worker refuses a gather of more before it sends anything, and the
/// host treats more in flight as `bad_seq`.
pub const MAX_CALLS_IN_FLIGHT: u64 = 64;

/// Largest payload of one frame, in bytes (after the 4-byte length).
pub const MAX_MESSAGE_BYTES: usize = 8 * 1024 * 1024;

/// Largest script `execute_code` takes, in bytes of its `code` as UTF-8
/// (#486; the architect's ruling 8045617870 on #251, and 8110750378 on
/// #580 as amended by 8110955972): a longer one is refused with
/// `limit_exceeded` before its plan, its check or any worker, and exactly
/// this many is accepted. Not a setting: what the parser's stack and its
/// memory are proven at.
///
/// The proof rests on these bytes and on nothing the pre-scan counts: the
/// parser lexes some of a script again (inside an f-string's code, and
/// when it recovers from an error), so the scan and the parser can read
/// one text as different tokens. However a text of `B` bytes is lexed,
/// every token but a `Dedent` and those at the end covers at least one
/// byte of its own, there is at most one `Dedent` for each `Indent`, whose
/// line has at least three bytes (two on the last line), and the end adds
/// at most an `Unknown`, a `Newline` and the end of the file. So the tokens
/// under the parser's frames open at one time are at most `B + B/3 + 4`,
/// within [`MAX_TOKENS`]. Every function that parses a script refuses a
/// longer one itself, before any lexer runs (the plan's extractor,
/// `tree`'s, the worker's and the type checker's), so the proof does not
/// depend on its caller. The journal stores a script of up to this many
/// bytes whole.
pub const MAX_SCRIPT_BYTES: usize = 64 * 1024;

/// The most tokens the parser holds frames for at one time, for a script
/// within [`MAX_SCRIPT_BYTES`]: `T` of #567, what [`STACK_BYTES`] is sized
/// for. The parser consumes a token in each of its recursions, so this
/// bounds how deep it recurses, whatever construct nests. A script cannot
/// reach it (the `const` assertion below, from the byte bound's
/// derivation), so no script is refused for its tokens. The pre-scan
/// still counts tokens for a server's stub section, which is no script
/// and has no byte bound of its own (`prescan::Bounds::TYPE_CHECK`): a
/// section's text has valid syntax, and for such a text the scan and the
/// parser read the same tokens.
pub const MAX_TOKENS: usize = 100_000;

// A script within the byte bound holds at most `B + B/3 + 4` tokens under
// the parser's open frames (ruling 8110750378 as amended by 8110955972):
// within `MAX_TOKENS`, so the stacks sized for it hold any script.
const _: () = assert!(MAX_SCRIPT_BYTES + MAX_SCRIPT_BYTES / 3 + 4 <= MAX_TOKENS);

/// The most stack one token can cost the parser, in bytes, the drops it
/// makes while it parses included: the worst of #567's shapes, measured in
/// each profile on a thread far larger than any need (the table on #567's
/// pull request; `callgate-catalog`'s `stack_per_token` example). It is
/// chosen by `cfg!(debug_assertions)`, so a build with optimisation and
/// debug assertions gets the debug figure, the larger one, which is the
/// safe side.
pub const STACK_A_TOKEN: usize = if cfg!(debug_assertions) { 4224 } else { 1888 };

/// The stack every thread that parses a script runs on: the plan's
/// extractor in `serve`, the script worker and the type checker (#495,
/// #251, #567). It holds [`MAX_TOKENS`] tokens at [`STACK_A_TOKEN`] twice
/// over, in whole MiB, and at least the 64 MiB the walks were proven on
/// (#495), so the parser never leaves it for segments of its own, and what
/// it drops while it parses is dropped on it too.
///
/// The worker and the checker each grow it on their main thread with
/// `stacker::grow` before they confine themselves, since a confined
/// process can start no thread, so what a script needs of the stack never
/// depends on the `ulimit -s` of whoever started `serve`. It counts in
/// each one's address space; only the pages a script touches are memory.
pub const STACK_BYTES: usize = {
    let sized = (2 * MAX_TOKENS * STACK_A_TOKEN).div_ceil(1 << 20) << 20;
    if sized > 64 << 20 { sized } else { 64 << 20 }
};

// The stack holds T tokens at the most a token costs, twice over (#567).
const _: () = assert!(STACK_BYTES >= 2 * MAX_TOKENS * STACK_A_TOKEN);
// And no parsing thread needs more than 1 GiB (the ruling on #567's design
// note): past it, T is ruled again.
const _: () = assert!(STACK_BYTES <= 1 << 30);

/// The largest memory limit a script run may have, in MiB: `[execute.limits]
/// memory_mb` is from 1 to this. The host passes a pool's limit to each of
/// its script workers as it starts them (`callgate-worker --memory-mb
/// <M>`), and the worker sets its address space from it (#584), so both
/// read the bound from here.
pub const MAX_MEMORY_MB: u64 = 4096;

/// Deepest nesting of arrays and objects in one message, the message object
/// itself included.
pub const MAX_NESTING_DEPTH: usize = 64;

/// The most levels a message puts around a value it carries, the message
/// object counted: a batch's argument, inside `calls`, the call and its
/// `arguments` (#788). The protocol's test measures each message's wrapping
/// and fails when the deepest is not this one.
pub const DEEPEST_WRAPPING: usize = 4;

/// Deepest nesting of a value either side sends (EXE-001, #788): a tool
/// call's argument, in a `call` or a `calls`, a `result`'s value, and
/// `done`'s final value. It is [`MAX_NESTING_DEPTH`] less
/// [`DEEPEST_WRAPPING`], so no message that carries a value nested this deep
/// is past [`MAX_NESTING_DEPTH`]. A value nested `n` levels is `n` arrays and
/// objects, one inside the other: `[[0]]` and `[[]]` nest 2 levels, `0` none
/// ([`value_depth`]).
///
/// The worker refuses a tool argument nested deeper with a `TypeError`, and
/// writes a final value's parts past it as their `repr()`. The host gives a
/// result nested deeper to the script as an error of its call. A reader
/// checks only [`MAX_NESTING_DEPTH`]: only an altered worker sends a value
/// between the two, and the host takes it as it takes any message within
/// [`MAX_NESTING_DEPTH`].
pub const MAX_VALUE_DEPTH: usize = MAX_NESTING_DEPTH - DEEPEST_WRAPPING;

/// How deep `value` nests, as [`MAX_VALUE_DEPTH`] counts: the most arrays
/// and objects one inside the other, `0` for a scalar. Walked without
/// recursion, since a value can come from a server.
pub fn value_depth(value: &Value) -> usize {
    let mut deepest = 0;
    let mut pending = vec![(value, 0)];
    while let Some((value, above)) = pending.pop() {
        let children: Box<dyn Iterator<Item = &Value>> = match value {
            Value::Array(items) => Box::new(items.iter()),
            Value::Object(map) => Box::new(map.values()),
            _ => continue,
        };
        let level = above + 1;
        deepest = deepest.max(level);
        pending.extend(children.map(|child| (child, level)));
    }
    deepest
}

/// Longest failure message a worker sends, in characters (a message can
/// quote values); a longer one is cut there and ends with `…`. The worker
/// holds no secret, so it cannot redact before this cut: the host drops
/// the start of a secret the cut leaves (#146).
pub const MAX_FAILURE_MESSAGE_CHARS: usize = 4000;

const HEADER_BYTES: usize = 4;

/// Marks a type that parses untrusted input (TRU-003, invariant I6;
/// testing.md, "Fuzzing"; rulings on #232): what a model, a script, a
/// downstream server or a client controls. It has no methods.
///
/// Every implementor must have a fuzz target: a file in `fuzz/fuzz_targets/`
/// that starts with `//! fuzzes: <crate>::<Type>`, where `<crate>` is the
/// crate the `impl` is in and `<Type>` the last segment of the type's path.
/// `cargo xtask check-fuzz` reads the `impl`s with `syn` and fails for a
/// marked type no target names, and for a target that names no marked type.
///
/// `Site` lets a crate mark a type of another crate, such as rmcp's
/// messages, which the orphan rule forbids with no local type in the `impl`:
/// the crate passes a local type there, as `callgate_mcp::Peer`. A crate's
/// own types take the default, `()`.
pub trait UntrustedParser<Site: ?Sized = ()> {}

/// Longest piece of a parser error kept in [`ProtocolError::Malformed`]: the
/// error can quote input, and the input comes from a sandboxed script.
const MAX_REASON_CHARS: usize = 200;

/// A message from a worker to the host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum WorkerMessage {
    /// The worker's first message: its protocol version and the script
    /// languages it can run.
    Ready {
        /// Must equal [`PROTOCOL_VERSION`].
        protocol: u32,
        /// Engines available in this worker.
        engines: Vec<Language>,
    },
    /// The script calls a tool; the worker blocks until the matching `result`.
    Call {
        /// Sequence number, echoed by the host's `result`.
        seq: u64,
        /// The tool, as `server.tool`.
        tool: String,
        /// The call's arguments (a JSON object).
        arguments: Map<String, Value>,
        /// Where in the script the call is.
        position: Position,
    },
    /// Every call of one `asyncio.gather` (EXE-006; ruling 1 on the
    /// testability review of #229): the host decides all of them before it
    /// dispatches any, and answers each with a `result`, in `seq` order. The
    /// worker blocks until the last of them is answered. Never empty.
    Calls {
        /// The calls, in the order the script made them: each with the
        /// fields of one `call`, and the next sequence numbers.
        #[schemars(length(min = 1))]
        calls: Vec<ToolCall>,
    },
    /// A chunk the script printed (bounded by the worker).
    Log {
        /// Which stream the chunk was printed to.
        stream: Stream,
        /// The printed text.
        chunk: String,
    },
    /// The interpreter state, answering `snapshot_request`. Opaque; the host
    /// seals it before storing it.
    Snapshot {
        /// Snapshot bytes (base64 on the wire).
        #[serde(with = "base64_bytes")]
        #[schemars(with = "String", extend("contentEncoding" = "base64"))]
        data: Vec<u8>,
    },
    /// The script finished.
    Done {
        /// What the script printed after its last `log` chunk: the host's
        /// copy of the output is the `log` chunks, then this. (A worker that
        /// sends everything as `log` chunks leaves it empty.)
        output: String,
        /// The script's final value.
        value: Value,
        /// Interpreter statistics.
        stats: Stats,
    },
    /// The script failed.
    Failed {
        /// What kind of failure.
        kind: FailureKind,
        /// What went wrong.
        message: String,
        /// The script line, when known (`null` otherwise; never omitted).
        #[serde(deserialize_with = "strict::required")]
        #[schemars(required, schema_with = "nullable_line")]
        line: Option<u32>,
        /// What the script printed before it failed, after its last `log`
        /// chunk (as `output` in `done`).
        partial_output: String,
        /// The limit it hit, for `kind: "limit"` (`null` otherwise; never
        /// omitted).
        #[serde(deserialize_with = "strict::required")]
        #[schemars(required, schema_with = "nullable_limit")]
        limit: Option<LimitKind>,
    },
}

/// What a sandboxed script controls: [`decode_worker_message`] reads it.
impl UntrustedParser for WorkerMessage {}

/// A limit a run can hit (runtime.md, "Limits"; EXE-003).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LimitKind {
    /// Wall time, tool calls included.
    WallTime,
    /// CPU time.
    CpuTime,
    /// Interpreter memory.
    Memory,
    /// Tool calls per run.
    ToolCalls,
    /// Printed output, past the hard cap.
    Output,
    /// Call-stack depth.
    Recursion,
    /// A message larger than the protocol allows (a tool call's arguments,
    /// or the final value).
    MessageSize,
    /// Suspensions per run: tool calls, `callgate.read_output` and name
    /// lookups together, a bound above `calls_per_run`.
    Suspensions,
}

impl LimitKind {
    /// Every limit.
    pub const ALL: [LimitKind; 8] = [
        Self::WallTime,
        Self::CpuTime,
        Self::Memory,
        Self::ToolCalls,
        Self::Output,
        Self::Recursion,
        Self::MessageSize,
        Self::Suspensions,
    ];

    /// The limit's name, as the journal records it: `wall_time`,
    /// `cpu_time`, `memory`, `tool_calls`, `output`, `recursion`,
    /// `message_size` or `suspensions`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WallTime => "wall_time",
            Self::CpuTime => "cpu_time",
            Self::Memory => "memory",
            Self::ToolCalls => "tool_calls",
            Self::Output => "output",
            Self::Recursion => "recursion",
            Self::MessageSize => "message_size",
            Self::Suspensions => "suspensions",
        }
    }
}

/// A message from the host to a worker.
// Deserialize is implemented through `wire::HostMessage`: serde lets an
// internally tagged unit variant (`snapshot_request`) carry unknown fields,
// and the mirror does not.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostMessage {
    /// The host's first message: run one script.
    Start {
        /// Must equal [`PROTOCOL_VERSION`].
        protocol: u32,
        /// The run this script belongs to.
        run_id: String,
        /// The script's language.
        language: Language,
        /// The script.
        code: String,
        /// Generated stubs for the tools the script may call.
        stubs: String,
        /// Resource limits for this run.
        limits: Limits,
        /// Seed for any randomness the interpreter needs, so runs replay.
        seed: u64,
        /// The run's clock, frozen for the whole run: Unix milliseconds of
        /// the run's start (ADR-008), so runs replay.
        clock_ms: u64,
    },
    /// The outcome of the tool call with this sequence number.
    Result {
        /// The `seq` of the worker's `call`.
        seq: u64,
        /// The tool's value, or why there is none.
        outcome: CallOutcome,
    },
    /// Ask the worker for its interpreter state.
    SnapshotRequest,
    /// Continue from a snapshot the host has verified.
    Restore {
        /// Snapshot bytes (base64 on the wire).
        #[serde(with = "base64_bytes")]
        #[schemars(with = "String", extend("contentEncoding" = "base64"))]
        data: Vec<u8>,
    },
}

/// A script language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    /// Python (Tier 0: Monty).
    Python,
    /// JavaScript (Tier 0: QuickJS).
    Javascript,
}

/// An output stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Stream {
    /// Standard output.
    Stdout,
    /// Standard error.
    Stderr,
}

/// One call of a `calls` batch: the fields of a single `call`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ToolCall {
    /// Sequence number, echoed by the host's `result`.
    pub seq: u64,
    /// The tool, as `server.tool`.
    pub tool: String,
    /// The call's arguments (a JSON object).
    pub arguments: Map<String, Value>,
    /// Where in the script the call is.
    pub position: Position,
}

/// A place in a script.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Position {
    /// Line, from 1.
    pub line: u32,
    /// Column, from 1.
    pub column: u32,
}

/// Resource limits for one run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Interpreter memory.
    pub memory_bytes: u64,
    /// Deepest call stack.
    pub recursion_depth: u32,
    /// Wall-clock time for the run.
    pub duration_ms: u64,
    /// Most suspensions (tool calls waiting on the host).
    pub suspensions: u32,
}

/// Interpreter statistics for a finished run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Stats {
    /// Time the run took.
    pub duration_ms: u64,
    /// Tool calls the script made.
    pub calls: u32,
    /// Peak interpreter memory.
    pub peak_memory_bytes: u64,
}

/// Why a script failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    /// The script does not parse.
    Syntax,
    /// The script uses a feature the interpreter does not support.
    UnsupportedFeature,
    /// The script raised an error while running.
    Runtime,
    /// The script hit a resource limit.
    Limit,
    /// The worker itself failed.
    Internal,
    /// The script's syntax tree is deeper than callgate reads, so it was not
    /// run (#495): `message` is the depth, in decimal.
    TooDeep,
    /// The script is past one of the pre-scan's bounds, the plan's
    /// ([`prescan::Bounds::PLAN`]), so it was neither parsed nor run (#518):
    /// `message` is the bound's name and one more than the bound it
    /// passed, `<bound> <count>` ([`prescan::refusal_text`]).
    PastBound,
}

/// The outcome of one tool call: `{"value": ...}` or
/// `{"error": {"kind": ..., "message": ...}}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CallOutcome {
    /// The tool's result.
    Value(Value),
    /// No result; the script sees an exception.
    Error {
        /// Why there is no result.
        kind: CallErrorKind,
        /// A message for the script.
        message: String,
    },
}

/// Why a tool call has no result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CallErrorKind {
    /// The gate denied the call.
    Denied,
    /// The tool returned an error.
    ToolError,
    /// The tool did not answer in time.
    Timeout,
    /// The approval the call needed expired.
    ApprovalExpired,
    /// The call's arguments are not a call Python would make: two keywords
    /// name one argument once the host maps them back to the tool's
    /// property names (#399). The script sees a `TypeError`, and the call is
    /// not made.
    TypeError,
}

/// A frame or message the protocol does not allow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    /// The frame's length is over its bound: [`MAX_MESSAGE_BYTES`], or
    /// [`schema::MAX_SCHEMA_ANSWER_BYTES`] for a schema worker's answer.
    TooLarge {
        /// The length the frame claims (or the encoded size).
        length: usize,
        /// The bound.
        max: usize,
    },
    /// Arrays and objects nest deeper than [`MAX_NESTING_DEPTH`].
    TooDeep {
        /// [`MAX_NESTING_DEPTH`].
        max: usize,
    },
    /// The peer speaks another protocol version.
    VersionMismatch {
        /// [`PROTOCOL_VERSION`].
        expected: u32,
        /// The version the peer sent.
        found: u32,
    },
    /// The first message is not the handshake message.
    UnexpectedMessage {
        /// The message type that was required.
        expected: &'static str,
        /// The message type that arrived.
        found: &'static str,
    },
    /// The frame's length is 0.
    EmptyFrame,
    /// The payload is not one valid message (not UTF-8, not JSON, wrong
    /// shape, unknown or duplicate field, trailing bytes, and so on).
    Malformed {
        /// What the parser said, shortened.
        reason: String,
    },
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { length, max } => {
                write!(f, "frame of {length} bytes is over the {max}-byte limit")
            }
            Self::TooDeep { max } => write!(f, "message nests deeper than {max} levels"),
            Self::VersionMismatch { expected, found } => {
                write!(f, "protocol version {found}, expected {expected}")
            }
            Self::UnexpectedMessage { expected, found } => {
                write!(f, "first message is `{found}`, expected `{expected}`")
            }
            Self::EmptyFrame => f.write_str("empty frame"),
            Self::Malformed { reason } => write!(f, "malformed message: {reason}"),
        }
    }
}

impl std::error::Error for ProtocolError {}

impl WorkerMessage {
    /// This message as one frame.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        encode(self)
    }

    /// What the schema cannot say, checked on what the host receives: a
    /// `failed` has a `limit` exactly when its `kind` is `limit` (EXE-003),
    /// and a `calls` holds at least one call (EXE-006). The worker is
    /// untrusted, so a mismatch would let it record a limit that was never
    /// hit, or hide which one was. A `too_deep` failure carries a depth past
    /// [`tree::MAX_DEPTH`] in canonical decimal, no deeper than a script
    /// within the byte bound can be ([`tree::DEEPEST`], #567, #580), and no line
    /// or output: the script was not run, and the host words the answer
    /// from the depth alone (#495). A `past_bound` failure names one of the
    /// plan's pre-scan bounds and a count past it, read by
    /// [`prescan::read_refusal`], and no line or output either: the script
    /// was not parsed, and the host answers it in the plan's words (#518).
    fn check(&self) -> Result<(), ProtocolError> {
        match self {
            Self::Calls { calls } if calls.is_empty() => Err(ProtocolError::Malformed {
                reason: "a `calls` holds no call".into(),
            }),
            Self::Failed { kind, limit, .. }
                if (*kind == FailureKind::Limit) != limit.is_some() =>
            {
                Err(ProtocolError::Malformed {
                    reason: if limit.is_some() {
                        "a `failed` names a `limit`, but its kind is not `limit`".into()
                    } else {
                        "a `failed` of kind `limit` names no `limit`".into()
                    },
                })
            }
            Self::Failed {
                kind: FailureKind::TooDeep,
                message,
                line,
                partial_output,
                ..
            } => {
                let depth = message
                    .parse::<usize>()
                    .ok()
                    .filter(|depth| depth.to_string() == *message);
                if !depth.is_some_and(|depth| depth > tree::MAX_DEPTH && depth <= tree::DEEPEST) {
                    return Err(ProtocolError::Malformed {
                        reason: format!(
                            "a `failed` of kind `too_deep` names no depth past {} that a script \
                             can have",
                            tree::MAX_DEPTH
                        ),
                    });
                }
                if line.is_some() || !partial_output.is_empty() {
                    return Err(ProtocolError::Malformed {
                        reason: "a `failed` of kind `too_deep` has a line or output, but its \
                                 script was not run"
                            .into(),
                    });
                }
                Ok(())
            }
            Self::Failed {
                kind: FailureKind::PastBound,
                message,
                line,
                partial_output,
                ..
            } => {
                let read =
                    prescan::read_refusal(message, &prescan::Bounds::PLAN, MAX_SCRIPT_BYTES + 1);
                if read.is_none() {
                    return Err(ProtocolError::Malformed {
                        reason: "a `failed` of kind `past_bound` names no bound of the plan's \
                                 pre-scan and a count past it"
                            .into(),
                    });
                }
                if line.is_some() || !partial_output.is_empty() {
                    return Err(ProtocolError::Malformed {
                        reason: "a `failed` of kind `past_bound` has a line or output, but its \
                                 script was not parsed"
                            .into(),
                    });
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// The message's `"type"`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Ready { .. } => "ready",
            Self::Call { .. } => "call",
            Self::Calls { .. } => "calls",
            Self::Log { .. } => "log",
            Self::Snapshot { .. } => "snapshot",
            Self::Done { .. } => "done",
            Self::Failed { .. } => "failed",
        }
    }
}

impl HostMessage {
    /// This message as one frame.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        encode(self)
    }

    /// The message's `"type"`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Start { .. } => "start",
            Self::Result { .. } => "result",
            Self::SnapshotRequest => "snapshot_request",
            Self::Restore { .. } => "restore",
        }
    }
}

/// Decodes one worker message from the start of `buf` (the host side).
///
/// `Ok(None)` while the frame is incomplete; `Ok(Some((message, bytes
/// used)))` for a complete one.
pub fn decode_worker_message(buf: &[u8]) -> Result<Option<(WorkerMessage, usize)>, ProtocolError> {
    let decoded: Option<(WorkerMessage, usize)> = decode(buf)?;
    if let Some((message, _)) = &decoded {
        message.check()?;
    }
    Ok(decoded)
}

/// Decodes one host message from the start of `buf` (the worker side).
pub fn decode_host_message(buf: &[u8]) -> Result<Option<(HostMessage, usize)>, ProtocolError> {
    decode(buf)
}

/// Checks the worker's first message: a `ready` of this protocol version.
pub fn check_ready(first: &WorkerMessage) -> Result<(), ProtocolError> {
    match first {
        WorkerMessage::Ready { protocol, .. } => check_version(*protocol),
        other => Err(ProtocolError::UnexpectedMessage {
            expected: "ready",
            found: other.kind(),
        }),
    }
}

/// Checks the host's first message: a `start` of this protocol version.
pub fn check_start(first: &HostMessage) -> Result<(), ProtocolError> {
    match first {
        HostMessage::Start { protocol, .. } => check_version(*protocol),
        other => Err(ProtocolError::UnexpectedMessage {
            expected: "start",
            found: other.kind(),
        }),
    }
}

fn check_version(found: u32) -> Result<(), ProtocolError> {
    if found == PROTOCOL_VERSION {
        Ok(())
    } else {
        Err(ProtocolError::VersionMismatch {
            expected: PROTOCOL_VERSION,
            found,
        })
    }
}

/// The protocol's JSON Schema (draft 2020-12), generated from the message
/// types, with the version as `x-protocol-version`.
pub fn protocol_schema() -> Value {
    let mut generator = SchemaSettings::draft2020_12().into_generator();
    let worker = generator.subschema_for::<WorkerMessage>();
    let host = generator.subschema_for::<HostMessage>();
    let definitions = generator.take_definitions(true);
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "callgate sandbox protocol",
        "description": "One message per frame: a 4-byte big-endian length, then that many bytes \
                        of JSON. Worker to host: WorkerMessage; host to worker: HostMessage. \
                        Bytes are standard base64.",
        "x-protocol-version": PROTOCOL_VERSION,
        "x-max-message-bytes": MAX_MESSAGE_BYTES,
        "x-max-nesting-depth": MAX_NESTING_DEPTH,
        "oneOf": [worker, host],
        "$defs": definitions,
    })
}

/// `failed.line`: an integer or `null`, and always present.
fn nullable_line(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "description": "The script line, when known (`null` otherwise; never omitted).",
        "type": ["integer", "null"],
        "format": "uint32",
        "minimum": 0
    })
}

fn nullable_limit(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "description": "The limit it hit, for `kind: \"limit\"` (`null` otherwise; never omitted).",
        "enum": [
            "wall_time", "cpu_time", "memory", "tool_calls", "output", "recursion",
            "message_size", "suspensions", null
        ]
    })
}

pub(crate) fn encode<T: Serialize>(message: &T) -> Result<Vec<u8>, ProtocolError> {
    encode_bounded(message, MAX_MESSAGE_BYTES)
}

/// [`encode`], with frames of at most `max` bytes (the schema worker's
/// answers have a bound of their own).
fn encode_bounded<T: Serialize>(message: &T, max: usize) -> Result<Vec<u8>, ProtocolError> {
    let payload = serde_json::to_vec(message).map_err(malformed)?;
    if payload.len() > max {
        return Err(ProtocolError::TooLarge {
            length: payload.len(),
            max,
        });
    }
    let length = u32::try_from(payload.len()).expect("MAX_MESSAGE_BYTES fits in a u32");
    let mut frame = Vec::with_capacity(HEADER_BYTES + payload.len());
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

pub(crate) fn decode<T: DeserializeOwned>(buf: &[u8]) -> Result<Option<(T, usize)>, ProtocolError> {
    decode_bounded(buf, MAX_MESSAGE_BYTES)
}

/// [`decode`], with frames of at most `max` bytes.
fn decode_bounded<T: DeserializeOwned>(
    buf: &[u8],
    max: usize,
) -> Result<Option<(T, usize)>, ProtocolError> {
    let Some(header) = buf.first_chunk::<HEADER_BYTES>() else {
        return Ok(None);
    };
    // Decided from the header alone: nothing is read or allocated for the body first.
    let length = usize::try_from(u32::from_be_bytes(*header)).unwrap_or(usize::MAX);
    if length > max {
        return Err(ProtocolError::TooLarge { length, max });
    }
    if length == 0 {
        return Err(ProtocolError::EmptyFrame);
    }
    let Some(payload) = buf.get(HEADER_BYTES..HEADER_BYTES + length) else {
        return Ok(None);
    };
    let message = parse(payload)?;
    Ok(Some((message, HEADER_BYTES + length)))
}

fn parse<T: DeserializeOwned>(payload: &[u8]) -> Result<T, ProtocolError> {
    std::str::from_utf8(payload).map_err(|_| ProtocolError::Malformed {
        reason: "the payload is not UTF-8".into(),
    })?;
    check_nesting(payload)?;
    check_private_key(payload)?;
    check_duplicate_keys(payload)?;
    let mut values = serde_json::Deserializer::from_slice(payload).into_iter::<T>();
    let message = match values.next() {
        Some(message) => message.map_err(malformed)?,
        None => {
            return Err(ProtocolError::Malformed {
                reason: "no JSON value".into(),
            });
        }
    };
    // One JSON value and nothing after it, not even whitespace.
    if values.byte_offset() != payload.len() {
        return Err(ProtocolError::Malformed {
            reason: "bytes after the JSON value".into(),
        });
    }
    Ok(message)
}

/// Refuses an object with a key serde_json keeps for itself, which it can
/// read as another value or not at all (#588). The worker refuses a script's own
/// such dict before it sends anything, with a message for the script: this
/// is for a worker that did not.
fn check_private_key(payload: &[u8]) -> Result<(), ProtocolError> {
    match private_key::private_key(payload) {
        None => Ok(()),
        Some(name) => Err(ProtocolError::Malformed {
            reason: format!("an object has the key `{name}`, which serde_json keeps for itself"),
        }),
    }
}

/// Counts open arrays and objects outside strings, without recursion, so
/// a million nested brackets cost a loop rather than a stack overflow.
fn check_nesting(payload: &[u8]) -> Result<(), ProtocolError> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &byte in payload {
        if in_string {
            match byte {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > MAX_NESTING_DEPTH {
                    return Err(ProtocolError::TooDeep {
                        max: MAX_NESTING_DEPTH,
                    });
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

fn malformed(error: serde_json::Error) -> ProtocolError {
    let full = error.to_string();
    let mut reason: String = full.chars().take(MAX_REASON_CHARS).collect();
    if reason.len() < full.len() {
        reason.push('…');
    }
    ProtocolError::Malformed { reason }
}

/// What a host message looks like on the wire, for decoding only.
mod wire {
    use serde::Deserialize;

    use super::{CallOutcome, Language, Limits};

    #[derive(Deserialize)]
    #[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
    pub enum HostMessage {
        Start {
            protocol: u32,
            run_id: String,
            language: Language,
            code: String,
            stubs: String,
            limits: Limits,
            seed: u64,
            clock_ms: u64,
        },
        Result {
            seq: u64,
            outcome: CallOutcome,
        },
        SnapshotRequest {},
        Restore {
            #[serde(with = "super::base64_bytes")]
            data: Vec<u8>,
        },
    }

    impl<'de> Deserialize<'de> for super::HostMessage {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            HostMessage::deserialize(deserializer).map(Into::into)
        }
    }

    impl From<HostMessage> for super::HostMessage {
        fn from(message: HostMessage) -> Self {
            match message {
                HostMessage::Start {
                    protocol,
                    run_id,
                    language,
                    code,
                    stubs,
                    limits,
                    seed,
                    clock_ms,
                } => Self::Start {
                    protocol,
                    run_id,
                    language,
                    code,
                    stubs,
                    limits,
                    seed,
                    clock_ms,
                },
                HostMessage::Result { seq, outcome } => Self::Result { seq, outcome },
                HostMessage::SnapshotRequest {} => Self::SnapshotRequest,
                HostMessage::Restore { data } => Self::Restore { data },
            }
        }
    }
}

/// `Vec<u8>` as standard base64 (with padding), strictly decoded.
mod base64_bytes {
    use super::BASE64;
    use base64::Engine as _;
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&BASE64.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        BASE64
            .decode(text.as_bytes())
            .map_err(|e| D::Error::custom(format_args!("invalid base64: {e}")))
    }
}

/// Refuses an object with the same key twice, anywhere in the payload:
/// `serde_json::Value` would keep the last one silently. A pass of its own
/// that looks only at keys, so the values themselves are decoded by serde_json
/// (which keeps working whether or not its `arbitrary_precision` is enabled).
fn check_duplicate_keys(payload: &[u8]) -> Result<(), ProtocolError> {
    use serde::de::DeserializeSeed as _;
    let mut deserializer = serde_json::Deserializer::from_slice(payload);
    strict::NoDuplicateKeys
        .deserialize(&mut deserializer)
        .map_err(malformed)
}

mod strict {
    use std::collections::HashSet;
    use std::fmt;

    use serde::de::{
        self, Deserialize, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor,
    };

    /// An `Option` that must be present (as `null` or a value), not omitted.
    pub fn required<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
        deserializer: D,
    ) -> Result<Option<T>, D::Error> {
        Option::<T>::deserialize(deserializer)
    }

    /// Walks a JSON value and fails on the first object with a repeated key.
    /// Nesting is already bounded by `check_nesting`, so the recursion is too.
    pub struct NoDuplicateKeys;

    impl<'de> DeserializeSeed<'de> for NoDuplicateKeys {
        type Value = ();

        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
            deserializer.deserialize_any(self)
        }
    }

    impl<'de> Visitor<'de> for NoDuplicateKeys {
        type Value = ();

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON value")
        }

        fn visit_bool<E>(self, _: bool) -> Result<(), E> {
            Ok(())
        }

        fn visit_i64<E>(self, _: i64) -> Result<(), E> {
            Ok(())
        }

        fn visit_u64<E>(self, _: u64) -> Result<(), E> {
            Ok(())
        }

        fn visit_f64<E>(self, _: f64) -> Result<(), E> {
            Ok(())
        }

        fn visit_str<E>(self, _: &str) -> Result<(), E> {
            Ok(())
        }

        fn visit_unit<E>(self) -> Result<(), E> {
            Ok(())
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
            while seq.next_element_seed(NoDuplicateKeys)?.is_some() {}
            Ok(())
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            let mut keys = HashSet::new();
            while let Some(key) = map.next_key::<String>()? {
                if !keys.insert(key.clone()) {
                    return Err(de::Error::custom(format_args!(
                        "duplicate key `{}`",
                        key.chars().take(64).collect::<String>()
                    )));
                }
                map.next_value_seed(NoDuplicateKeys)?;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scalar nests no level; each array or object around it, empty or
    /// not, one; the deepest branch counts.
    #[test]
    fn exe_001_value_depth_counts_arrays_and_objects_on_the_deepest_branch() {
        assert_eq!(value_depth(&json!(0)), 0);
        assert_eq!(value_depth(&json!("[[0]]")), 0);
        assert_eq!(value_depth(&json!([])), 1);
        assert_eq!(value_depth(&json!({})), 1);
        assert_eq!(value_depth(&json!([[0]])), 2);
        assert_eq!(value_depth(&json!([[]])), 2);
        assert_eq!(value_depth(&json!({"a": [1, {"b": [[]]}], "c": 2})), 5);
        let mut deep = json!(0);
        for _ in 0..200 {
            deep = json!([deep]);
        }
        assert_eq!(value_depth(&deep), 200);
    }

    /// The schema lists exactly the limits, as they serialize, and `null`.
    #[test]
    fn exe_003_the_limit_schema_lists_every_limit() {
        let schema = nullable_limit(&mut schemars::SchemaGenerator::default());
        let listed = schema.as_value()["enum"].clone();
        let mut expected: Vec<Value> = LimitKind::ALL
            .iter()
            .map(|kind| {
                let value = serde_json::to_value(kind).expect("serializes");
                assert_eq!(value, json!(kind.as_str()));
                value
            })
            .collect();
        expected.push(Value::Null);
        assert_eq!(listed, Value::Array(expected));
    }

    fn frame(payload: &str) -> Vec<u8> {
        let mut bytes = u32::try_from(payload.len())
            .expect("fits")
            .to_be_bytes()
            .to_vec();
        bytes.extend_from_slice(payload.as_bytes());
        bytes
    }

    fn host(payload: &str) -> Result<Option<(HostMessage, usize)>, ProtocolError> {
        decode_host_message(&frame(payload))
    }

    fn worker(payload: &str) -> Result<Option<(WorkerMessage, usize)>, ProtocolError> {
        decode_worker_message(&frame(payload))
    }

    #[test]
    fn exe_001_strictness_beyond_the_struct_fields() {
        let rejected = [
            // An extra field on a message without fields.
            host(r#"{"type":"snapshot_request","debug":true}"#).map(|_| ()),
            // The tag twice.
            worker(r#"{"type":"log","type":"log","stream":"stdout","chunk":""}"#).map(|_| ()),
            // A duplicate key inside tool arguments (the last would win silently).
            worker(
                r#"{"type":"call","seq":1,"tool":"a.b","arguments":{"to":"a","to":"b"},"position":{"line":1,"column":1}}"#,
            )
            .map(|_| ()),
            // ... and inside a nested value.
            host(r#"{"type":"result","seq":1,"outcome":{"value":{"x":{"k":1,"k":2}}}}"#).map(|_| ()),
            // `line` omitted rather than null.
            worker(r#"{"type":"failed","kind":"runtime","message":"m","partial_output":"","limit":null}"#)
                .map(|_| ()),
            // `limit` omitted rather than null.
            worker(r#"{"type":"failed","kind":"runtime","message":"m","line":null,"partial_output":""}"#)
                .map(|_| ()),
            // A limit no one defined.
            worker(r#"{"type":"failed","kind":"limit","message":"m","line":null,"partial_output":"","limit":"patience"}"#)
                .map(|_| ()),
            // Trailing whitespace after the value.
            worker("{\"type\":\"log\",\"stream\":\"stdout\",\"chunk\":\"\"}\n").map(|_| ()),
            // An outcome that is both a value and an error.
            host(
                r#"{"type":"result","seq":1,"outcome":{"value":1,"error":{"kind":"denied","message":""}}}"#,
            )
            .map(|_| ()),
            // Base64 with non-zero padding bits ("AAE=" is canonical for [0, 1]).
            worker(r#"{"type":"snapshot","data":"AAF="}"#).map(|_| ()),
            // Base64 without padding.
            worker(r#"{"type":"snapshot","data":"AAE"}"#).map(|_| ()),
        ];
        for (index, result) in rejected.iter().enumerate() {
            assert!(result.is_err(), "case {index} was accepted: {result:?}");
        }
        assert!(worker(r#"{"type":"failed","kind":"runtime","message":"m","line":null,"partial_output":"","limit":null}"#).is_ok());
        assert!(worker(r#"{"type":"failed","kind":"limit","message":"m","line":null,"partial_output":"","limit":"tool_calls"}"#).is_ok());
    }

    #[test]
    fn exe_001_errors_quote_the_input_only_briefly() {
        let long = "x".repeat(100_000);
        let Err(ProtocolError::Malformed { reason }) =
            worker(&format!(r#"{{"type":"log","stream":"{long}","chunk":""}}"#))
        else {
            panic!("an unknown stream is malformed");
        };
        assert!(
            reason.chars().count() <= MAX_REASON_CHARS + 1,
            "{} chars",
            reason.len()
        );
    }

    #[test]
    fn exe_001_nesting_counts_brackets_outside_strings_only() {
        let brackets = "[".repeat(1000);
        let quoted =
            format!(r#"{{"type":"log","stream":"stdout","chunk":"{brackets} \"{brackets}"}}"#);
        assert!(
            worker(&quoted)
                .expect("brackets inside a string are text")
                .is_some()
        );
    }
}
