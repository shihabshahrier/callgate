//! The schema worker's protocol (#347, ADR-019): `serve` asks a sandboxed
//! child to compile a server's JSON Schema and to check a value against
//! it, so the schema library never runs on a server's schema in `serve`'s
//! own process.
//!
//! Frames are the sandbox protocol's: a 4-byte big-endian length, then one
//! JSON object tagged by `"type"` (snake_case), parsed strictly (unknown,
//! missing or repeated fields, trailing bytes and bad UTF-8 are errors).
//! The child's first message is [`SchemaAnswer::Ready`].
//!
//! A schema and a value travel as JSON **text**, not as nested JSON: the
//! child parses them as callgate parsed them from the server, with
//! serde_json's limit of 128 levels, and the frame itself stays shallow.
//!
//! Every request carries an `id`, echoed by its answer, so the host can
//! tell an answer for another request (criterion 6). What the child sends
//! is untrusted: it read a hostile schema. Answers are bounded at
//! [`MAX_SCHEMA_ANSWER_BYTES`] from the header alone, and the host treats
//! every string in them as untrusted text.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{ProtocolError, UntrustedParser};

/// The schema worker protocol's version; both sides must agree. Version 2:
/// a compile's answer says whether the worker is spent (item 1 of the
/// architect's re-check on #372).
pub const SCHEMA_PROTOCOL_VERSION: u32 = 2;

/// Largest answer frame from a schema worker, in bytes: room for a
/// message and a pointer each cut by the child, and no more. A longer
/// frame is refused from its header, and the child killed.
pub const MAX_SCHEMA_ANSWER_BYTES: usize = 64 * 1024;

/// Longest `reason`, `message` or `pointer` a schema worker sends, in
/// characters; a longer one is cut there and ends with `…`.
pub const MAX_SCHEMA_TEXT_CHARS: usize = 4000;

/// Longest crate version a schema worker's `ready` may give.
pub const MAX_WORKER_VERSION_CHARS: usize = 64;

/// The CPU time a schema worker may use over its life, in seconds: the hard
/// `RLIMIT_CPU` it sets as it confines itself, a backstop. The host retires
/// a worker before any request could meet it (F5 of the review of #372).
pub const SCHEMA_WORKER_CPU_SECONDS: u64 = 3600;

/// The exit status of a schema worker that ended because it would hold
/// more than its memory limit (F2 of the review of #372): the host names
/// that limit by this status, never by what the worker wrote.
pub const SCHEMA_EXIT_MEMORY: u8 = 7;

/// Which path a value is checked for: they read the schema the same way
/// and answer differently.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CheckPath {
    /// A call's arguments: the first problem, with where it is, is wanted
    /// (`iter_errors`).
    Arguments,
    /// A result's `structuredContent`: only whether it is valid
    /// (`is_valid`).
    Result,
}

/// A request from the host to a schema worker.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SchemaRequest {
    /// Compile `schema` and keep it under `hash`.
    Compile {
        /// Echoed by the answer.
        id: u64,
        /// The schema's key: its SHA-256, lowercase hex.
        hash: String,
        /// The schema, as compact JSON text.
        schema: String,
        /// Whether `format` is validated (output schemas) or not (input).
        formats: bool,
    },
    /// Check `value` against the schema kept under `hash` and `formats`.
    Check {
        /// Echoed by the answer.
        id: u64,
        /// The schema's key, as in `compile`.
        hash: String,
        /// As in `compile`: the worker keeps a schema by its hash and
        /// whether `format` asserts, since one schema can be a tool's input
        /// schema and another's output schema (F1 of the review of #372).
        formats: bool,
        /// The value, as compact JSON text.
        value: String,
        /// Which path asks.
        path: CheckPath,
    },
}

/// Where a value fails its schema, and why: for the arguments path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Problem {
    /// The failing instance's JSON pointer in the value. The host reads
    /// the instance from its own copy at this pointer, never from the
    /// child.
    pub pointer: String,
    /// The library's message, with the instance masked.
    pub message: String,
}

/// An answer from a schema worker to the host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SchemaAnswer {
    /// The child's first message.
    Ready {
        /// Must equal [`SCHEMA_PROTOCOL_VERSION`].
        protocol: u32,
        /// The worker's crate version (`callgate-schema`), which the host
        /// compares with its own: a worker one release apart can speak the
        /// same protocol and give another verdict (#347). At most
        /// [`MAX_WORKER_VERSION_CHARS`] of `0-9 A-Z a-z . + -`.
        version: String,
    },
    /// `compile` succeeded; the schema is kept.
    Compiled {
        /// The request's `id`.
        id: u64,
        /// The worker is spent: still past its cache's bound once it had
        /// emptied its cache (A2 of the architect's note on #372). The host
        /// retires it, sends it nothing more, and checks the schema in a
        /// fresh worker.
        spent: bool,
    },
    /// `compile` failed: the schema's own fault.
    Refused {
        /// The request's `id`.
        id: u64,
        /// The library's reason.
        reason: String,
        /// The worker is spent, as for `compiled`: the host retires it.
        spent: bool,
    },
    /// `check`: the value is valid.
    Valid {
        /// The request's `id`.
        id: u64,
    },
    /// `check`: the value is not valid.
    Invalid {
        /// The request's `id`.
        id: u64,
        /// The first problem, for the arguments path; `null` for the
        /// result path (never omitted).
        #[serde(deserialize_with = "super::strict::required")]
        #[schemars(required)]
        problem: Option<Problem>,
    },
    /// `check`: the child holds no schema under `hash`. The host sends
    /// `compile` and repeats the check once (the architect's change A).
    Unknown {
        /// The request's `id`.
        id: u64,
        /// The hash asked for.
        hash: String,
    },
}

/// What a schema worker sends, which read a server's schema: the host
/// decodes it with [`decode_schema_answer`].
impl UntrustedParser for SchemaAnswer {}

/// Why a schema worker did not answer a request: it passed a limit, or
/// failed otherwise. The request fails closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// Whether it passed one of the limits ruled on #347; else it crashed,
    /// was killed from outside, or broke the protocol.
    pub limit: bool,
    /// The limit (`1 s of CPU time`, `10 s`, `512 MiB`), or what happened,
    /// in callgate's own words.
    pub what: String,
}

/// What a [`SchemaCheck`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaOutcome {
    /// The value is valid against the schema.
    Valid,
    /// It is not: the first problem on the arguments path, `None` on the
    /// result path.
    Invalid(Option<Problem>),
    /// The schema does not compile, its own fault: the library's reason.
    Refused(String),
    /// Compiling the schema passed a limit or failed.
    CompileFailed(Failure),
    /// Checking the value passed a limit or failed.
    CheckFailed(Failure),
}

/// What [`SchemaCheck::check`] returns.
pub type CheckFuture<'a> = Pin<Box<dyn Future<Output = SchemaOutcome> + Send + 'a>>;

/// Compiles a schema and checks a value against it, away from the host's
/// process. The host waits without blocking a thread.
pub trait SchemaCheck: Send + Sync + fmt::Debug {
    /// Checks `value` (JSON text) against `schema` (JSON text, keyed by
    /// `hash`, its SHA-256 in lowercase hex), for `path`, with `format` asserting when
    /// `formats`.
    fn check<'a>(
        &'a self,
        hash: &'a str,
        schema: &'a str,
        formats: bool,
        value: &'a str,
        path: CheckPath,
    ) -> CheckFuture<'a>;

    /// [`check`](Self::check), for a call to a tool of `server`: a pool
    /// shares its workers fairly among servers (F7 of the review of #372).
    /// By default, the same as `check`.
    fn check_for<'a>(
        &'a self,
        server: &'a str,
        hash: &'a str,
        schema: &'a str,
        formats: bool,
        value: &'a str,
        path: CheckPath,
    ) -> CheckFuture<'a> {
        let _ = server;
        self.check(hash, schema, formats, value, path)
    }
}

impl SchemaRequest {
    /// This request as one frame.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        super::encode_bounded(self, super::MAX_MESSAGE_BYTES)
    }

    /// The request's `id`.
    pub fn id(&self) -> u64 {
        match self {
            Self::Compile { id, .. } | Self::Check { id, .. } => *id,
        }
    }

    /// The request's `"type"`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Compile { .. } => "compile",
            Self::Check { .. } => "check",
        }
    }
}

impl SchemaAnswer {
    /// This answer as one frame: refused when it is over
    /// [`MAX_SCHEMA_ANSWER_BYTES`], as the host would refuse it.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        self.check()?;
        super::encode_bounded(self, MAX_SCHEMA_ANSWER_BYTES)
    }

    /// The `id` of the request it answers; `None` for `ready`.
    pub fn id(&self) -> Option<u64> {
        match self {
            Self::Ready { .. } => None,
            Self::Compiled { id, .. }
            | Self::Refused { id, .. }
            | Self::Valid { id }
            | Self::Invalid { id, .. }
            | Self::Unknown { id, .. } => Some(*id),
        }
    }

    /// The answer's `"type"`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Ready { .. } => "ready",
            Self::Compiled { .. } => "compiled",
            Self::Refused { .. } => "refused",
            Self::Valid { .. } => "valid",
            Self::Invalid { .. } => "invalid",
            Self::Unknown { .. } => "unknown",
        }
    }

    /// What the schema cannot say, checked on what the host receives: each
    /// text is at most [`MAX_SCHEMA_TEXT_CHARS`], a pointer is a JSON
    /// pointer (empty, or starting with `/`), and a hash is 64 lowercase
    /// hex digits. Whether the `id` and `hash` are the ones asked for is
    /// the host's to check.
    fn check(&self) -> Result<(), ProtocolError> {
        let malformed = |reason: &str| {
            Err(ProtocolError::Malformed {
                reason: reason.to_owned(),
            })
        };
        let long = |text: &str| text.chars().count() > MAX_SCHEMA_TEXT_CHARS;
        match self {
            Self::Ready { version, .. }
                if version.is_empty()
                    || version.len() > MAX_WORKER_VERSION_CHARS
                    || !version
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-')) =>
            {
                malformed("a `ready` version is not a crate version")
            }
            Self::Refused { reason, .. } if long(reason) => {
                malformed("a `refused` reason is over the text bound")
            }
            Self::Invalid {
                problem: Some(problem),
                ..
            } => {
                if long(&problem.message) || long(&problem.pointer) {
                    malformed("an `invalid` problem is over the text bound")
                } else if !(problem.pointer.is_empty() || problem.pointer.starts_with('/')) {
                    malformed("an `invalid` pointer is not a JSON pointer")
                } else {
                    Ok(())
                }
            }
            Self::Unknown { hash, .. } if !is_hash(hash) => {
                malformed("an `unknown` hash is not 64 lowercase hex digits")
            }
            _ => Ok(()),
        }
    }
}

/// Whether `text` is a SHA-256 as the protocol writes one.
fn is_hash(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Decodes one schema worker answer from the start of `buf` (the host
/// side): bounded at [`MAX_SCHEMA_ANSWER_BYTES`] from the header alone,
/// parsed strictly, then checked. `Ok(None)` while the frame is
/// incomplete.
pub fn decode_schema_answer(buf: &[u8]) -> Result<Option<(SchemaAnswer, usize)>, ProtocolError> {
    let decoded: Option<(SchemaAnswer, usize)> =
        super::decode_bounded(buf, MAX_SCHEMA_ANSWER_BYTES)?;
    if let Some((answer, _)) = &decoded {
        answer.check()?;
    }
    Ok(decoded)
}

/// Decodes one request from the start of `buf` (the schema worker's side).
pub fn decode_schema_request(buf: &[u8]) -> Result<Option<(SchemaRequest, usize)>, ProtocolError> {
    super::decode_bounded(buf, super::MAX_MESSAGE_BYTES)
}

/// Checks the schema worker's first message: a `ready` of this protocol
/// version. Gives the worker's crate version, which the host compares with
/// its own.
pub fn check_schema_ready(first: &SchemaAnswer) -> Result<&str, ProtocolError> {
    match first {
        SchemaAnswer::Ready { protocol, version } if *protocol == SCHEMA_PROTOCOL_VERSION => {
            Ok(version)
        }
        SchemaAnswer::Ready { protocol, .. } => Err(ProtocolError::VersionMismatch {
            expected: SCHEMA_PROTOCOL_VERSION,
            found: *protocol,
        }),
        other => Err(ProtocolError::UnexpectedMessage {
            expected: "ready",
            found: other.kind(),
        }),
    }
}

/// `text` cut to [`MAX_SCHEMA_TEXT_CHARS`], ending with `…` when cut: what
/// a schema worker sends of the library's text.
pub fn cut_schema_text(text: &str) -> String {
    if text.chars().count() <= MAX_SCHEMA_TEXT_CHARS {
        return text.to_owned();
    }
    let mut cut: String = text.chars().take(MAX_SCHEMA_TEXT_CHARS - 1).collect();
    cut.push('…');
    cut
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn frame(json: &str) -> Vec<u8> {
        let mut frame = u32::try_from(json.len())
            .expect("small")
            .to_be_bytes()
            .to_vec();
        frame.extend_from_slice(json.as_bytes());
        frame
    }

    #[test]
    fn gat_002_every_request_and_answer_round_trips() {
        let requests = [
            SchemaRequest::Compile {
                id: 1,
                hash: HASH.into(),
                schema: r#"{"type":"object"}"#.into(),
                formats: false,
            },
            SchemaRequest::Check {
                id: 2,
                hash: HASH.into(),
                formats: false,
                value: r#"{"a":1}"#.into(),
                path: CheckPath::Arguments,
            },
        ];
        for request in requests {
            let bytes = request.encode().expect("encodes");
            let (decoded, used) = decode_schema_request(&bytes)
                .expect("decodes")
                .expect("whole");
            assert_eq!((decoded, used), (request, bytes.len()));
        }
        let answers = [
            SchemaAnswer::Ready {
                protocol: SCHEMA_PROTOCOL_VERSION,
                version: "0.0.1".into(),
            },
            SchemaAnswer::Compiled {
                id: 1,
                spent: false,
            },
            SchemaAnswer::Compiled { id: 1, spent: true },
            SchemaAnswer::Refused {
                id: 1,
                reason: "not a schema".into(),
                spent: false,
            },
            SchemaAnswer::Refused {
                id: 1,
                reason: "not a schema".into(),
                spent: true,
            },
            SchemaAnswer::Valid { id: 2 },
            SchemaAnswer::Invalid {
                id: 2,
                problem: Some(Problem {
                    pointer: "/a".into(),
                    message: "the value is not a string".into(),
                }),
            },
            SchemaAnswer::Invalid {
                id: 3,
                problem: None,
            },
            SchemaAnswer::Unknown {
                id: 4,
                hash: HASH.into(),
            },
        ];
        for answer in answers {
            let bytes = answer.encode().expect("encodes");
            let (decoded, used) = decode_schema_answer(&bytes)
                .expect("decodes")
                .expect("whole");
            assert_eq!((decoded, used), (answer, bytes.len()));
        }
    }

    /// Criterion 6's shapes: too much, cut JSON, nonsense; and what the
    /// schema cannot say.
    #[test]
    fn gat_002_a_schema_workers_answer_is_read_strictly_and_bounded() {
        // Over the bound, refused from the header alone.
        let mut over = u32::try_from(MAX_SCHEMA_ANSWER_BYTES + 1)
            .expect("small")
            .to_be_bytes()
            .to_vec();
        over.push(b'{');
        assert!(matches!(
            decode_schema_answer(&over),
            Err(ProtocolError::TooLarge {
                max: MAX_SCHEMA_ANSWER_BYTES,
                ..
            })
        ));
        // Cut: incomplete until the rest comes; a frame whose JSON is cut.
        let whole = frame(r#"{"type":"valid","id":1}"#);
        assert_eq!(decode_schema_answer(&whole[..whole.len() - 3]), Ok(None));
        for bad in [
            r#"{"type":"valid","id":1"#,
            r#"{"type":"valid","id":1,"id":2}"#,
            r#"{"type":"valid","id":1,"extra":0}"#,
            r#"{"type":"valid"}"#,
            r#"{"type":"invalid","id":1}"#,
            r#"{"type":"invalid","id":1,"problem":{"pointer":"a","message":"m"}}"#,
            r#"{"type":"unknown","id":1,"hash":"ABC"}"#,
            r#"{"type":"compiled","id":-1,"spent":false}"#,
            r#"{"type":"compiled","id":1}"#,
            r#"{"type":"compiled","id":1,"spent":1}"#,
            r#"{"type":"refused","id":1,"reason":"r"}"#,
            r#"{"type":"call","id":1}"#,
            r#"{"type":"valid","id":1} "#,
        ] {
            assert!(
                matches!(
                    decode_schema_answer(&frame(bad)),
                    Err(ProtocolError::Malformed { .. })
                ),
                "{bad} was read"
            );
        }
        let long = "x".repeat(MAX_SCHEMA_TEXT_CHARS + 1);
        let refused = format!(r#"{{"type":"refused","id":1,"reason":"{long}","spent":false}}"#);
        assert!(decode_schema_answer(&frame(&refused)).is_err());
        assert!(
            SchemaAnswer::Refused {
                id: 1,
                reason: long.clone(),
                spent: false,
            }
            .encode()
            .is_err()
        );
        assert_eq!(
            cut_schema_text(&long).chars().count(),
            MAX_SCHEMA_TEXT_CHARS
        );
        assert!(cut_schema_text(&long).ends_with('…'));
    }

    #[test]
    fn gat_002_the_first_answer_is_ready_of_this_version() {
        assert_eq!(
            check_schema_ready(&SchemaAnswer::Ready {
                protocol: SCHEMA_PROTOCOL_VERSION,
                version: "0.0.1".into(),
            }),
            Ok("0.0.1")
        );
        assert!(matches!(
            check_schema_ready(&SchemaAnswer::Ready {
                protocol: 99,
                version: "0.0.1".into()
            }),
            Err(ProtocolError::VersionMismatch { found: 99, .. })
        ));
        // #347: the version is a crate version, bounded, or the answer is
        // refused.
        for bad in ["", "0.0.1 ", "0.0.1\n", "../../x", &"1".repeat(65)] {
            let frame = SchemaAnswer::Ready {
                protocol: SCHEMA_PROTOCOL_VERSION,
                version: bad.into(),
            };
            assert!(frame.encode().is_err(), "{bad:?}");
            let json =
                serde_json::json!({"type": "ready", "protocol": 1, "version": bad}).to_string();
            let mut raw = u32::try_from(json.len())
                .expect("small")
                .to_be_bytes()
                .to_vec();
            raw.extend_from_slice(json.as_bytes());
            assert!(decode_schema_answer(&raw).is_err(), "{bad:?}");
        }
        for good in ["0.0.1", "1.2.3-rc.1+build.5"] {
            assert!(
                SchemaAnswer::Ready {
                    protocol: SCHEMA_PROTOCOL_VERSION,
                    version: good.into()
                }
                .encode()
                .is_ok(),
                "{good}"
            );
        }
        assert!(matches!(
            check_schema_ready(&SchemaAnswer::Valid { id: 1 }),
            Err(ProtocolError::UnexpectedMessage {
                expected: "ready",
                found: "valid"
            })
        ));
    }

    /// A schema and a value travel as text, so one nested as deep as
    /// callgate parses (128) leaves the frame shallow.
    #[test]
    fn gat_002_a_deep_schema_travels_as_text() {
        let deep = format!("{}{}", "[".repeat(128), "]".repeat(128));
        let request = SchemaRequest::Compile {
            id: 1,
            hash: HASH.into(),
            schema: deep.clone(),
            formats: true,
        };
        let bytes = request.encode().expect("encodes");
        let (decoded, _) = decode_schema_request(&bytes)
            .expect("decodes")
            .expect("whole");
        assert_eq!(decoded, request);
    }
}
