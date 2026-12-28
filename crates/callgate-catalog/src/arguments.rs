//! A call's arguments against its tool's `inputSchema` (#113, GAT-002):
//! checked on the host before the gate, on every path, so `{}`, wrong types
//! and extra keys never reach a server.
//!
//! - Schemas compile as `jsonschema` reads them: draft 2020-12 unless their
//!   `$schema` names another, with no reference fetched, linear-time
//!   patterns and format assertions off. That happens in a schema worker,
//!   never in callgate's process ([`SchemaCheck`]; #347, ADR-019), which
//!   keeps each schema it compiled.
//! - A schema past the bounds ([`check_bounds`]), one that does not compile,
//!   and one whose compile passes the worker's limits fail every call to
//!   their tool, remembered by the SHA-256 of their JSON so they are not
//!   sent again: the check fails closed and is never skipped. A check that
//!   passes the worker's limits, or fails inside it, refuses that call.
//! - Arguments nested so deep that checking them is past
//!   [`MAX_VALIDATION_COST`](crate::MAX_VALIDATION_COST) are refused before
//!   they are sent.
//! - An error names the JSON pointer of the first problem and what was
//!   expected, with the value itself masked, and quotes at most
//!   [`MAX_VALUE_CHARS`] characters of it, escaped.

use std::sync::Arc;

use serde_json::{Map, Value};

use callgate_proto::text::{Redact, redact_and_cut_chars};

use crate::bounds::{MAX_SCHEMA_CONTAINERS, check_bounds, count_containers};
use crate::checks::{
    CheckPath, Failure, Refusals, SchemaCheck, SchemaOutcome, schema_hash, within_cost,
};

/// Most characters of a value an error quotes.
pub const MAX_VALUE_CHARS: usize = 100;

/// Longest error message, in characters; an unexpected key's name is the
/// caller's and could be long.
const MAX_MESSAGE_CHARS: usize = 400;

/// Why a call's arguments were refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgumentsError {
    /// The arguments do not match the schema.
    Invalid {
        /// The JSON pointer of the first problem (`""` for the arguments as
        /// a whole).
        pointer: String,
        /// What was wrong and what was expected, the value masked.
        message: String,
        /// The start of the value, as JSON, at most [`MAX_VALUE_CHARS`].
        /// Empty when no value is quoted: the schema worker cut the pointer
        /// (F12 of the review of #372), so the host cannot read the value
        /// at it. A JSON text is never empty.
        value: String,
    },
    /// The tool's schema does not compile, is past a bound, or its compile
    /// passed the schema worker's limits: no call to it is made.
    SchemaInvalid {
        /// Why, as `jsonschema` says it or in callgate's words, bounded.
        reason: String,
    },
    /// This call's arguments could not be checked: the check passed the
    /// schema worker's limits, or the worker failed (#347). The call is
    /// not made; another may be.
    CheckFailed {
        /// Why, in callgate's words, naming the limit.
        reason: String,
    },
    /// The arguments nest so deep that checking them against this schema
    /// is past [`MAX_VALIDATION_COST`](crate::MAX_VALIDATION_COST) (R3 of the review of #338): their
    /// depth times the schema's containers.
    TooDeep {
        /// How deep the arguments nest.
        depth: usize,
        /// The schema's objects and arrays.
        containers: usize,
    },
}

/// A call's arguments checked against its tool's input schema, in a
/// schema worker ([`SchemaCheck`]).
pub struct InputSchemas {
    checker: Arc<dyn SchemaCheck>,
    refused: Refusals,
}

impl std::fmt::Debug for InputSchemas {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InputSchemas")
            .field("checker", &self.checker)
            .finish_non_exhaustive()
    }
}

impl InputSchemas {
    /// Checks made by `checker`.
    pub fn new(checker: Arc<dyn SchemaCheck>) -> Self {
        Self {
            checker,
            refused: Refusals::default(),
        }
    }

    /// Checks `arguments` against `schema`.
    pub async fn check(
        &self,
        schema: &Map<String, Value>,
        arguments: &Value,
    ) -> Result<(), ArgumentsError> {
        self.check_redacted(schema, arguments, None).await
    }

    /// [`check`](Self::check), with what the error quotes (the server's
    /// schema, the caller's value) redacted with `redact` before it is cut
    /// (CRD-003, #146).
    pub async fn check_redacted(
        &self,
        schema: &Map<String, Value>,
        arguments: &Value,
        redact: Option<&dyn Redact>,
    ) -> Result<(), ArgumentsError> {
        self.check_redacted_for("", schema, arguments, redact).await
    }

    /// [`check_redacted`](Self::check_redacted), for a call to a tool of
    /// `server`: the checker shares its workers among servers (F7 of the
    /// review of #372).
    pub async fn check_redacted_for(
        &self,
        server: &str,
        schema: &Map<String, Value>,
        arguments: &Value,
        redact: Option<&dyn Redact>,
    ) -> Result<(), ArgumentsError> {
        let refuse = |reason: &str| ArgumentsError::SchemaInvalid {
            reason: bounded(reason, MAX_MESSAGE_CHARS, redact),
        };
        let unchecked = |reason: &str| ArgumentsError::CheckFailed {
            reason: bounded(reason, MAX_MESSAGE_CHARS, redact),
        };
        let schema = Value::Object(schema.clone());
        check_bounds(&schema).map_err(|over| refuse(&over.to_string()))?;
        let hash = schema_hash(&schema);
        if let Some(reason) = self.refused.get(&hash) {
            return Err(refuse(&reason));
        }
        let containers = count_containers(&schema, MAX_SCHEMA_CONTAINERS);
        within_cost(arguments, containers)
            .map_err(|depth| ArgumentsError::TooDeep { depth, containers })?;
        let outcome = self
            .checker
            .check_for(
                server,
                &hash,
                &schema.to_string(),
                false,
                &arguments.to_string(),
                CheckPath::Arguments,
            )
            .await;
        match outcome {
            SchemaOutcome::Valid => Ok(()),
            SchemaOutcome::Invalid(Some(problem)) => {
                // The value shown is read from the caller's own arguments,
                // at the pointer: never the worker's text (#347).
                let value = match arguments.pointer(&problem.pointer) {
                    Some(at) => bounded(&at.to_string(), MAX_VALUE_CHARS, redact),
                    // A pointer the worker cut starts a place in the
                    // arguments: invalid, with no value quoted (F12).
                    None if starts_a_place(arguments, &problem.pointer) => String::new(),
                    None => return Err(unchecked(CHECK_PROBLEM_ELSEWHERE)),
                };
                Err(ArgumentsError::Invalid {
                    pointer: problem.pointer.clone(),
                    message: bounded(&problem.message, MAX_MESSAGE_CHARS, redact),
                    value,
                })
            }
            SchemaOutcome::Invalid(None) => Err(unchecked(CHECK_NO_PROBLEM)),
            SchemaOutcome::Refused(reason) => {
                self.refused.insert(hash, reason.clone());
                Err(refuse(&reason))
            }
            SchemaOutcome::CompileFailed(failure) => {
                let reason = compile_failed(&failure);
                if failure.limit {
                    self.refused.insert(hash, reason.clone());
                }
                Err(refuse(&reason))
            }
            SchemaOutcome::CheckFailed(failure) => Err(unchecked(&check_failed(&failure))),
        }
    }
}

/// Whether `pointer` is a pointer the schema worker cut
/// ([`cut_schema_text`](callgate_proto::schema::cut_schema_text): the most
/// characters it sends, the last one `…`) whose text before the `…` starts
/// a place in `arguments` (F12 of the review of #372). The segments before
/// its last `/` must resolve whole, and the rest must start the escaped
/// key, or the index, of a member there. So the pointer shown is made of
/// the caller's own keys, as a whole one that resolves is.
fn starts_a_place(arguments: &Value, pointer: &str) -> bool {
    use callgate_proto::schema::MAX_SCHEMA_TEXT_CHARS;
    let Some(stem) = pointer.strip_suffix('…') else {
        return false;
    };
    if pointer.chars().count() != MAX_SCHEMA_TEXT_CHARS {
        return false;
    }
    let Some((whole, part)) = stem.rsplit_once('/') else {
        return false;
    };
    match arguments.pointer(whole) {
        Some(Value::Object(members)) => members
            .keys()
            .any(|key| key.replace('~', "~0").replace('/', "~1").starts_with(part)),
        Some(Value::Array(items)) => {
            (0..items.len()).any(|index| index.to_string().starts_with(part))
        }
        _ => false,
    }
}

/// What a worker that named a problem outside the arguments makes the
/// check say: it fails closed.
const CHECK_PROBLEM_ELSEWHERE: &str = "checking the arguments against this tool's schema \
                                       failed: the schema worker named a place that is not in \
                                       them";

/// What a worker that found the arguments invalid without saying where
/// makes the check say.
const CHECK_NO_PROBLEM: &str = "checking the arguments against this tool's schema failed: the \
                                schema worker named no problem";

/// Why a compile that passed a limit or failed refuses the schema.
pub(crate) fn compile_failed(failure: &Failure) -> String {
    if failure.limit {
        format!("compiling it passed the limit of {}", failure.what)
    } else {
        format!("compiling it failed: {}", failure.what)
    }
}

/// Why a check that passed a limit or failed refuses the call.
fn check_failed(failure: &Failure) -> String {
    if failure.limit {
        format!(
            "checking the arguments against this tool's schema passed the limit of {}",
            failure.what
        )
    } else {
        format!(
            "checking the arguments against this tool's schema failed: {}",
            failure.what
        )
    }
}

/// `reason`, a schema worker's words or the library's, escaped as
/// untrusted text is and cut, as the arguments path's are (F11; item 5 of
/// the architect's re-check on #372): the result path logs it.
pub(crate) fn untrusted_reason(reason: &str) -> String {
    bounded(reason, MAX_MESSAGE_CHARS, None)
}

/// `text` redacted with `redact`, escaped as untrusted text is (F11 of the
/// review of #372: the library's message carries the server's schema, so
/// bidirectional controls, invisible characters and the like are escaped,
/// not only control characters), then cut at `max` characters with `…`,
/// the start of a secret at the cut dropped.
fn bounded(text: &str, max: usize, redact: Option<&dyn Redact>) -> String {
    let text = match redact {
        Some(redact) => redact.redact(text),
        None => text.to_owned(),
    };
    let escaped = callgate_proto::text::escape_untrusted(&text, false);
    redact_and_cut_chars(&escaped, max, "…", redact)
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Waker};

    use callgate_proto::schema::{CheckFuture, Problem};
    use serde_json::json;

    use super::*;

    /// `future`'s output, which the in-process checks give at once.
    fn now<F: Future>(future: F) -> F::Output {
        let mut future = std::pin::pin!(future);
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("not ready at once"),
        }
    }

    /// Checks made in this process (#347: in `serve`, in a schema worker).
    fn schemas() -> InputSchemas {
        InputSchemas::new(Arc::new(callgate_schema::InProcess::new()))
    }

    /// A checker that always gives `outcome`, and counts its calls.
    #[derive(Debug)]
    struct Fixed {
        outcome: SchemaOutcome,
        calls: AtomicUsize,
    }

    impl SchemaCheck for Fixed {
        fn check<'a>(
            &'a self,
            _hash: &'a str,
            _schema: &'a str,
            _formats: bool,
            _value: &'a str,
            _path: CheckPath,
        ) -> CheckFuture<'a> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::ready(self.outcome.clone()))
        }
    }

    fn fixed(outcome: SchemaOutcome) -> Arc<Fixed> {
        Arc::new(Fixed {
            outcome,
            calls: AtomicUsize::new(0),
        })
    }

    fn find() -> Map<String, Value> {
        let Value::Object(schema) = json!({
            "type": "object",
            "properties": {
                "name": {"type": "string", "maxLength": 10},
                "count": {"type": "integer"},
                "when": {"type": "string", "format": "date"},
                "tags": {"type": "array", "items": {"type": "string"}}
            },
            "required": ["name"],
            "additionalProperties": false
        }) else {
            unreachable!()
        };
        schema
    }

    fn invalid(arguments: Value) -> (String, String, String) {
        match now(schemas().check(&find(), &arguments)) {
            Err(ArgumentsError::Invalid {
                pointer,
                message,
                value,
            }) => (pointer, message, value),
            other => panic!("{arguments}: {other:?}"),
        }
    }

    #[test]
    fn gat_002_arguments_are_checked_against_the_input_schema() {
        let schemas = schemas();
        assert_eq!(
            now(schemas.check(&find(), &json!({"name": "x", "count": 3}))),
            Ok(())
        );
        // Formats are not asserted.
        assert_eq!(
            now(schemas.check(&find(), &json!({"name": "x", "when": "soon"}))),
            Ok(())
        );

        let (pointer, message, _) = invalid(json!({}));
        assert_eq!(pointer, "");
        assert!(message.contains("\"name\""), "{message}");
        let (pointer, _, value) = invalid(json!({"name": 5}));
        assert_eq!((pointer.as_str(), value.as_str()), ("/name", "5"));
        let (_, message, _) = invalid(json!({"name": "x", "extra": 1}));
        assert!(message.contains("extra"), "{message}");
        assert_eq!(invalid(json!({"name": "x", "count": 3.5})).0, "/count");
        assert_eq!(invalid(json!({"name": "x", "tags": ["a", 2]})).0, "/tags/1");
    }

    #[test]
    fn gat_002_an_error_quotes_at_most_100_characters_of_the_value() {
        let (pointer, message, value) = invalid(json!({"name": "Q".repeat(500)}));
        assert_eq!(pointer, "/name");
        assert!(
            !message.contains("QQ"),
            "the message holds the value: {message}"
        );
        assert_eq!(value.chars().count(), MAX_VALUE_CHARS);
        assert!(value.ends_with('…'), "{value}");
        let (_, _, value) = invalid(json!({"name": "a\u{1b}[31m\nbcdefghijk"}));
        assert!(!value.chars().any(char::is_control), "{value}");
    }

    #[test]
    fn gat_002_a_schema_that_does_not_compile_fails_every_check() {
        let Value::Object(broken) =
            json!({"type": "object", "properties": {"x": {"type": "not-a-type"}}})
        else {
            unreachable!()
        };
        let schemas = schemas();
        for arguments in [json!({}), json!({"x": 1})] {
            assert!(
                matches!(
                    now(schemas.check(&broken, &arguments)),
                    Err(ArgumentsError::SchemaInvalid { .. })
                ),
                "{arguments}"
            );
        }
        // A reference elsewhere is never fetched: it does not compile.
        let Value::Object(remote) = json!({"$ref": "https://example.com/schema.json"}) else {
            unreachable!()
        };
        assert!(matches!(
            now(schemas.check(&remote, &json!({}))),
            Err(ArgumentsError::SchemaInvalid { .. })
        ));
    }

    /// #347: a schema refused for its own fault, or for a limit its
    /// compile passed, is remembered by its hash and never sent to a worker
    /// again; a check that passed a limit refuses only its call.
    #[test]
    fn gat_002_a_refused_schema_is_not_sent_again() {
        for (outcome, kept) in [
            (SchemaOutcome::Refused("not a schema".into()), true),
            (
                SchemaOutcome::CompileFailed(Failure {
                    limit: true,
                    what: "5 s of CPU time".into(),
                }),
                true,
            ),
            (
                SchemaOutcome::CompileFailed(Failure {
                    limit: false,
                    what: "the schema worker ended".into(),
                }),
                false,
            ),
            (
                SchemaOutcome::CheckFailed(Failure {
                    limit: true,
                    what: "1 s of CPU time".into(),
                }),
                false,
            ),
        ] {
            let checker = fixed(outcome.clone());
            let schemas = InputSchemas::new(checker.clone());
            for _ in 0..3 {
                assert!(
                    matches!(
                        now(schemas.check(&find(), &json!({"name": "x"}))),
                        Err(ArgumentsError::SchemaInvalid { .. }
                            | ArgumentsError::CheckFailed { .. })
                    ),
                    "{outcome:?}"
                );
            }
            let sent = checker.calls.load(Ordering::SeqCst);
            assert_eq!(sent, if kept { 1 } else { 3 }, "{outcome:?}");
        }
    }

    /// #347: what a refusal for a limit says, naming the limit.
    #[test]
    fn gat_002_a_limit_passed_is_named() {
        let reason = |outcome| match now(
            InputSchemas::new(fixed(outcome)).check(&find(), &json!({"name": "x"}))
        ) {
            Err(
                ArgumentsError::SchemaInvalid { reason } | ArgumentsError::CheckFailed { reason },
            ) => reason,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            reason(SchemaOutcome::CheckFailed(Failure {
                limit: true,
                what: "1 s of CPU time".into()
            })),
            "checking the arguments against this tool's schema passed the limit of 1 s of CPU \
             time"
        );
        assert_eq!(
            reason(SchemaOutcome::CompileFailed(Failure {
                limit: true,
                what: "512 MiB".into()
            })),
            "compiling it passed the limit of 512 MiB"
        );
    }

    /// #347: the value an error quotes is read from the caller's own
    /// arguments at the worker's pointer, never the worker's text; a
    /// pointer outside them, or no problem at all, fails closed.
    #[test]
    fn gat_002_the_value_quoted_is_the_callers_own() {
        let invalid = |pointer: &str| {
            SchemaOutcome::Invalid(Some(Problem {
                pointer: pointer.into(),
                message: "the value is wrong".into(),
            }))
        };
        let arguments = json!({"name": "x", "tags": ["a", "b"]});
        let checked = now(InputSchemas::new(fixed(invalid("/tags/1"))).check(&find(), &arguments));
        assert_eq!(
            checked,
            Err(ArgumentsError::Invalid {
                pointer: "/tags/1".into(),
                message: "the value is wrong".into(),
                value: "\"b\"".into(),
            })
        );
        for outcome in [invalid("/elsewhere"), SchemaOutcome::Invalid(None)] {
            assert!(
                matches!(
                    now(InputSchemas::new(fixed(outcome.clone())).check(&find(), &arguments)),
                    Err(ArgumentsError::CheckFailed { .. })
                ),
                "{outcome:?}"
            );
        }
    }

    /// #601: a schema worker's text can hold what a worker that was taken
    /// over read elsewhere. A loaded secret in a refusal's reason or in a
    /// problem's message is redacted before a caller gets it, the first time
    /// and when the refusal is remembered.
    #[test]
    fn gat_002_a_schema_workers_text_is_redacted() {
        struct Secrets;
        impl Redact for Secrets {
            fn redact(&self, text: &str) -> String {
                text.replace("hunter2-601", "[REDACTED:test]")
            }
        }
        let text = "read hunter2-601 here".to_owned();
        let refused = InputSchemas::new(fixed(SchemaOutcome::Refused(text.clone())));
        let invalid = InputSchemas::new(fixed(SchemaOutcome::Invalid(Some(Problem {
            pointer: "/name".to_owned(),
            message: text,
        }))));
        let arguments = json!({"name": "x"});
        for schemas in [&refused, &refused, &invalid] {
            let error = now(schemas.check_redacted(&find(), &arguments, Some(&Secrets)))
                .expect_err("refused");
            let said = format!("{error:?}");
            assert!(!said.contains("hunter2-601"), "{said}");
            assert!(said.contains("read [REDACTED:test] here"), "{said}");
        }
    }

    /// F11 of the review of #372: the library's message carries the
    /// server's schema text, so it is escaped as untrusted text is: a
    /// bidirectional control and an invisible character are written as
    /// escapes, not only control characters.
    #[test]
    fn gat_002_a_schema_workers_message_is_escaped_as_untrusted_text() {
        let checker = fixed(SchemaOutcome::Invalid(Some(Problem {
            pointer: "/name".to_owned(),
            message: "expected \u{202e}gnirts\u{200b} here".to_owned(),
        })));
        let schemas = InputSchemas::new(checker);
        let Err(ArgumentsError::Invalid { message, .. }) =
            now(schemas.check(&find(), &json!({"name": 5})))
        else {
            panic!("not invalid");
        };
        assert!(
            !message.contains('\u{202e}') && !message.contains('\u{200b}'),
            "{message:?}"
        );
        assert!(
            message.contains("\\u{202e}") && message.contains("\\u{200b}"),
            "{message:?}"
        );
    }

    /// Item 5 of the architect's re-check on #372 (N3), beside F11: on the
    /// result path, why a check could not be made is logged, and it can
    /// quote text the schema worker chose (a protocol error keeps part of
    /// the decode error). It is escaped as untrusted text is, as the
    /// arguments path's is: a bidirectional control and an invisible
    /// character are written as escapes.
    #[test]
    fn gat_002_why_a_result_could_not_be_checked_is_escaped_as_untrusted_text() {
        let chosen = "the schema worker broke the protocol: \u{202e}dilav\u{200b}";
        for outcome in [
            SchemaOutcome::CheckFailed(Failure {
                limit: false,
                what: chosen.to_owned(),
            }),
            SchemaOutcome::CompileFailed(Failure {
                limit: false,
                what: chosen.to_owned(),
            }),
        ] {
            let outputs = crate::normalize::OutputSchemas::new(fixed(outcome.clone()));
            let vouch = now(outputs.vouch_for("svc", &json!({"type": "object"}), &json!({})));
            let crate::normalize::Vouch::Unchecked(reason) = vouch else {
                panic!("{outcome:?}: not unchecked: {vouch:?}");
            };
            assert!(
                !reason.contains('\u{202e}') && !reason.contains('\u{200b}'),
                "{outcome:?}: {reason:?}"
            );
            assert!(
                reason.contains("\\u{202e}") && reason.contains("\\u{200b}"),
                "{outcome:?}: {reason:?}"
            );
        }
    }

    /// A pointer of 4,000 characters, as a schema worker cuts one.
    fn cut(pointer: &str) -> String {
        callgate_proto::schema::cut_schema_text(pointer)
    }

    /// F12 of the review of #372: arguments with one key so long that the
    /// worker cuts its pointer are reported as invalid, with no value
    /// quoted, from the worker's real answer.
    #[test]
    fn gat_002_arguments_past_a_cut_pointer_are_invalid_with_no_value() {
        let Value::Object(strings) = json!({
            "type": "object",
            "additionalProperties": {"type": "string"},
        }) else {
            unreachable!()
        };
        let key = "k".repeat(5000);
        let checked = now(schemas().check(&strings, &json!({ key.clone(): 5 })));
        let Err(ArgumentsError::Invalid { pointer, value, .. }) = checked else {
            panic!("not invalid: {checked:?}");
        };
        assert_eq!(pointer, cut(&format!("/{key}")));
        assert_eq!(value, "");
        // Below an array's item too.
        let nested = json!({"tags": [{ key.clone(): 5 }]});
        let Value::Object(tagged) = json!({
            "type": "object",
            "properties": {"tags": {"type": "array", "items": strings}},
        }) else {
            unreachable!()
        };
        let checked = now(schemas().check(&tagged, &nested));
        assert!(
            matches!(&checked, Err(ArgumentsError::Invalid { value, .. }) if value.is_empty()),
            "{checked:?}"
        );
    }

    /// F12: a cut pointer the caller's arguments do not start, or one
    /// shorter than a cut, still fails closed: nothing of the worker's is
    /// shown as the caller's.
    #[test]
    fn gat_002_a_cut_pointer_not_in_the_arguments_fails_closed() {
        let key = "k".repeat(5000);
        let arguments = json!({ key.clone(): 5, "list": [1, 2] });
        for pointer in [
            cut(&format!("/{}", "x".repeat(5000))),
            cut(&format!("/absent/{key}")),
            cut(&format!("/list/{}", "9".repeat(5000))),
            format!("/{}…", "k".repeat(100)),
        ] {
            let checker = fixed(SchemaOutcome::Invalid(Some(Problem {
                pointer: pointer.clone(),
                message: "m".to_owned(),
            })));
            let checked = now(InputSchemas::new(checker).check(&find(), &arguments));
            assert!(
                matches!(checked, Err(ArgumentsError::CheckFailed { .. })),
                "{}: {checked:?}",
                pointer.chars().take(20).collect::<String>()
            );
        }
    }
}
