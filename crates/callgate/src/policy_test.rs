//! `callgate policy test` and `callgate policy explain` (GAT-008; cli.md,
//! "`callgate policy`"): calls, with the facts the gate decides them with,
//! and the decision expected of each.
//!
//! - [`Fixtures`] reads a fixture file: TOML, with `[[fixture]]` entries and
//!   an optional `policy` path. [`FixtureCall`] reads one call as JSON, for
//!   `explain`: a fixture's keys without `expect`. Both are parsed strictly.
//!   An unknown or repeated key, a value of the wrong type, or a file over its
//!   bound is refused with the file, line and column. Both are fuzzed
//!   (`policy_fixtures`, `policy_call`; TRU-003).
//! - [`Decider`] decides each call with [`Gate::check`] itself, under a
//!   loaded config's rules, budgets and `[[label]]` entries. Its decision
//!   log keeps each record only until the decision is read back. So the
//!   decision has the compiler, evaluator, label resolution and codes that
//!   `serve` has. Nothing is started, resolved, opened or written.
//!
//! A fixture states facts: the tool's labels, or its annotations and whether
//! its server's annotations are trusted; the run's taint and calls; the
//! conversation's taint. It cannot state a clock or a random value, because
//! the gate has neither.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::io;
use std::ops::Range;
use std::path::Path;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use callgate_gate::{
    BudgetLedger, BudgetUse, Call, Charge, Decision, DecisionLog, Gate, LedgerError, LogError,
    Outcome, RunState,
};
use callgate_policy::labels::{self, Hints, Kind, LabelUse, Labels, Origin};
use callgate_policy::{Caller, Verdict};
use serde::de::{self, DeserializeSeed, MapAccess, Visitor};
use serde_json::{Map, Value, json};
use toml::Spanned;
use toml::de::{DeTable, DeValue};

use crate::config::{self, Loaded, Position};

/// The largest fixture file read, in bytes: a suite of thousands of calls
/// fits. A larger file is refused before it is parsed.
pub const MAX_FIXTURES_BYTES: usize = 4 * 1024 * 1024;

/// The largest call file `explain` reads, in bytes.
pub const MAX_CALL_BYTES: usize = 1024 * 1024;

/// How deep a call's arguments may nest, arrays and objects together, the
/// arguments object itself counting as the first level.
pub const MAX_DEPTH: usize = 64;

/// The run id every fixture's call is decided in. Nothing reads it but the
/// decision record, which is not kept.
const FIXTURE_RUN: &str = "run_fixture";

/// A call's keys, in a fixture and in a call file.
const CALL_KEYS: &[&str] = &[
    "name",
    "tool",
    "arguments",
    "caller",
    "labels",
    "annotations",
    "trust_annotations",
    "run_taint",
    "run_calls",
    "conversation_taint",
];

/// `[fixture.expect]`'s keys.
const EXPECT_KEYS: &[&str] = &["verdict", "code", "rule", "rules"];

/// The keys of MCP's tool annotations. Only the three hints decide labels
/// (gate.md, "Where labels come from"); `title` and `idempotentHint` are
/// accepted so a fixture can copy a tool's annotations as they are.
const ANNOTATION_KEYS: &[&str] = &[
    "title",
    "readOnlyHint",
    "destructiveHint",
    "idempotentHint",
    "openWorldHint",
];

/// A fixture or call file that is refused, or a fixture whose facts do not
/// fit the policy (a label it neither builds in nor declares): the file,
/// the place when there is one, and what is wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixtureError {
    /// The file, as named on the command line.
    pub file: String,
    /// Where the problem is; `None` when it concerns the whole file.
    pub position: Option<Position>,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for FixtureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.position {
            Some(at) => write!(
                f,
                "{}:{}:{}: {}",
                self.file, at.line, at.column, self.message
            ),
            None => write!(f, "{}: {}", self.file, self.message),
        }
    }
}

impl std::error::Error for FixtureError {}

/// A label a fixture names, with where it names it (in a fixture file;
/// a call file gives no place).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    /// The label.
    pub label: String,
    /// Where it is written.
    pub position: Option<Position>,
}

/// One call and the facts it is decided with.
#[derive(Debug, Clone, PartialEq)]
pub struct FixtureCall {
    /// `name`: required in a fixture file, optional in a call file.
    pub name: Option<String>,
    /// `tool`, as `server.tool`.
    pub tool: String,
    /// `arguments`: an object.
    pub arguments: Map<String, Value>,
    /// `caller`: `direct` (the default), `code` or `adapter`.
    pub caller: Caller,
    /// `labels`: the tool's labels, final. No `[[label]]` entry or
    /// annotation changes them. `None` resolves the tool's labels as the
    /// gate does.
    pub labels: Option<Vec<Placed>>,
    /// `annotations`: the tool's MCP annotation hints.
    pub annotations: Option<Hints>,
    /// `trust_annotations`: whether the tool's server is trusted, so its
    /// annotations give its labels (false by default).
    pub trust_annotations: bool,
    /// `run_taint`: the source labels the run has read so far.
    pub run_taint: Vec<Placed>,
    /// `run_calls`: the calls the run has made so far.
    pub run_calls: u64,
    /// `conversation_taint`: the source labels of data the conversation has
    /// returned to the model.
    pub conversation_taint: Vec<Placed>,
}

/// TRU-003: a call file is the user's, but it may be built from a model's
/// call or a server's tool; fuzzed by `policy_call`.
impl callgate_proto::UntrustedParser for FixtureCall {}

/// What a fixture expects of its decision: `[fixture.expect]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expect {
    /// `verdict`.
    pub verdict: Verdict,
    /// `code`, when stated: the decision's code (`approval_unavailable`,
    /// `denied_by_rule`, …).
    pub code: Option<String>,
    /// `rule`, when stated: the deciding rule.
    pub rule: Option<String>,
    /// `rules`, when stated: every matching rule, sorted.
    pub rules: Option<Vec<String>>,
}

/// One `[[fixture]]`.
#[derive(Debug, Clone, PartialEq)]
pub struct Fixture {
    /// `name`.
    pub name: String,
    /// Where its table starts.
    pub position: Option<Position>,
    /// The call and its facts.
    pub call: FixtureCall,
    /// What it expects.
    pub expect: Expect,
}

/// A fixture file.
#[derive(Debug, Clone, PartialEq)]
pub struct Fixtures {
    /// `policy`: the config whose policy decides, relative to the fixture
    /// file.
    pub policy: Option<String>,
    /// The `[[fixture]]` entries, in file order; at least one.
    pub fixtures: Vec<Fixture>,
}

/// TRU-003: a fixture file may be written by anyone who sends a suite;
/// fuzzed by `policy_fixtures`.
impl callgate_proto::UntrustedParser for Fixtures {}

/// Reads at most [`MAX_FIXTURES_BYTES`] + 1 bytes of the regular file
/// `path`, as the config is read: a pipe or a device is refused unopened.
pub fn read_fixtures(path: &Path) -> io::Result<Vec<u8>> {
    config::read_file(path, MAX_FIXTURES_BYTES)
}

/// Reads at most [`MAX_CALL_BYTES`] + 1 bytes of the regular file `path`.
pub fn read_call(path: &Path) -> io::Result<Vec<u8>> {
    config::read_file(path, MAX_CALL_BYTES)
}

// --- the fixture file (TOML) ---------------------------------------------------------

impl Fixtures {
    /// `bytes`, the fixture file `file`, parsed strictly.
    pub fn parse(file: &str, bytes: &[u8]) -> Result<Fixtures, FixtureError> {
        let whole = |message: String| FixtureError {
            file: file.to_owned(),
            position: None,
            message,
        };
        if bytes.len() > MAX_FIXTURES_BYTES {
            return Err(whole(format!(
                "the file is larger than the {} MiB limit for a fixture file",
                MAX_FIXTURES_BYTES / (1024 * 1024)
            )));
        }
        let text = std::str::from_utf8(bytes).map_err(|error| FixtureError {
            file: file.to_owned(),
            position: Some(config::position(bytes, error.valid_up_to())),
            message: "the file is not valid UTF-8".to_owned(),
        })?;
        let reader = Reader { file, text };
        let root = DeTable::parse(text).map_err(|error| reader.syntax(&error))?;
        let mut policy = None;
        let mut fixtures = Vec::new();
        for (key, value) in sorted(root.get_ref()) {
            match key.get_ref().as_ref() {
                "policy" => {
                    let path = reader.string(value, "`policy`")?;
                    if path.is_empty() {
                        return Err(reader.at(value.span(), "`policy` is empty".to_owned()));
                    }
                    policy = Some(path);
                }
                "fixture" => {
                    let Some(items) = value.get_ref().as_array() else {
                        return Err(reader.at(
                            value.span(),
                            "`fixture` is an array of tables: write each as `[[fixture]]`"
                                .to_owned(),
                        ));
                    };
                    for item in items.iter() {
                        fixtures.push(reader.fixture(item)?);
                    }
                }
                other => {
                    return Err(reader.at(key.span(), unknown_key(other, &["policy", "fixture"])));
                }
            }
        }
        if fixtures.is_empty() {
            return Err(whole(
                "the file has no `[[fixture]]` entries, so it would test nothing".to_owned(),
            ));
        }
        Ok(Fixtures { policy, fixtures })
    }
}

/// A table's entries in file order: a `DeTable` iterates by key.
fn sorted<'a, 'i>(
    table: &'a DeTable<'i>,
) -> Vec<(
    &'a Spanned<std::borrow::Cow<'i, str>>,
    &'a Spanned<DeValue<'i>>,
)> {
    let mut entries: Vec<_> = table.iter().collect();
    entries.sort_by_key(|(key, _)| key.span().start);
    entries
}

/// Reads the values of one fixture file, with their places.
struct Reader<'t> {
    file: &'t str,
    text: &'t str,
}

impl Reader<'_> {
    fn at(&self, span: Range<usize>, message: String) -> FixtureError {
        FixtureError {
            file: self.file.to_owned(),
            position: Some(self.position(span)),
            message,
        }
    }

    fn position(&self, span: Range<usize>) -> Position {
        config::position(self.text.as_bytes(), span.start.min(self.text.len()))
    }

    fn syntax(&self, error: &toml::de::Error) -> FixtureError {
        let mut message = error.message().trim().replace('\n', "; ");
        if message == "duplicate key"
            && let Some(key) = error.span().and_then(|span| self.text.get(span))
        {
            message = format!("duplicate key `{}`", key.trim_matches('"'));
        }
        FixtureError {
            file: self.file.to_owned(),
            position: error.span().map(|span| self.position(span)),
            message: format!("invalid TOML: {message}"),
        }
    }

    fn string(&self, value: &Spanned<DeValue<'_>>, what: &str) -> Result<String, FixtureError> {
        value
            .get_ref()
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| self.at(value.span(), format!("{what} is a string")))
    }

    fn boolean(&self, value: &Spanned<DeValue<'_>>, what: &str) -> Result<bool, FixtureError> {
        value
            .get_ref()
            .as_bool()
            .ok_or_else(|| self.at(value.span(), format!("{what} is `true` or `false`")))
    }

    fn count(&self, value: &Spanned<DeValue<'_>>, what: &str) -> Result<u64, FixtureError> {
        value
            .get_ref()
            .as_integer()
            .and_then(|n| u64::from_str_radix(n.as_str(), n.radix()).ok())
            .ok_or_else(|| {
                self.at(
                    value.span(),
                    format!("{what} is a whole number from 0 to {}", u64::MAX),
                )
            })
    }

    fn strings(
        &self,
        value: &Spanned<DeValue<'_>>,
        what: &str,
    ) -> Result<Vec<(String, Range<usize>)>, FixtureError> {
        let Some(items) = value.get_ref().as_array() else {
            return Err(self.at(value.span(), format!("{what} is an array of strings")));
        };
        let mut seen = HashSet::new();
        let mut strings = Vec::with_capacity(items.len());
        for item in items.iter() {
            let text = self.string(item, &format!("each entry of {what}"))?;
            if !seen.insert(text.clone()) {
                return Err(self.at(item.span(), format!("{what} repeats `{text}`")));
            }
            strings.push((text, item.span()));
        }
        Ok(strings)
    }

    fn labels(
        &self,
        value: &Spanned<DeValue<'_>>,
        what: &str,
    ) -> Result<Vec<Placed>, FixtureError> {
        Ok(self
            .strings(value, what)?
            .into_iter()
            .map(|(label, span)| Placed {
                label,
                position: Some(self.position(span)),
            })
            .collect())
    }

    fn table<'v, 'i>(
        &self,
        value: &'v Spanned<DeValue<'i>>,
        what: &str,
    ) -> Result<&'v DeTable<'i>, FixtureError> {
        value
            .get_ref()
            .as_table()
            .ok_or_else(|| self.at(value.span(), format!("{what} is a table")))
    }

    fn fixture(&self, item: &Spanned<DeValue<'_>>) -> Result<Fixture, FixtureError> {
        let table = self.table(item, "each `[[fixture]]` entry")?;
        let mut draft = Draft::default();
        let mut expect = None;
        for (key, value) in sorted(table) {
            let name = key.get_ref().as_ref();
            let what = format!("`{name}`");
            match name {
                "expect" => expect = Some(self.expect(value)?),
                "name" => draft.name = Some(self.string(value, &what)?),
                "tool" => {
                    let tool = self.string(value, &what)?;
                    draft.tool = Some(tool_name(tool).map_err(|m| self.at(value.span(), m))?);
                }
                "arguments" => {
                    let arguments = match self.json(value, 0)? {
                        Value::Object(arguments) => arguments,
                        _ => return Err(self.at(value.span(), arguments_not_object())),
                    };
                    draft.arguments = Some(arguments);
                }
                "caller" => {
                    let caller = self.string(value, &what)?;
                    draft.caller = Some(caller_of(&caller).map_err(|m| self.at(value.span(), m))?);
                }
                "labels" => draft.labels = Some(self.labels(value, &what)?),
                "annotations" => draft.annotations = Some(self.annotations(value)?),
                "trust_annotations" => draft.trust_annotations = Some(self.boolean(value, &what)?),
                "run_taint" => draft.run_taint = Some(self.labels(value, &what)?),
                "run_calls" => draft.run_calls = Some(self.count(value, &what)?),
                "conversation_taint" => {
                    draft.conversation_taint = Some(self.labels(value, &what)?);
                }
                other => {
                    let mut known = CALL_KEYS.to_vec();
                    known.push("expect");
                    return Err(self.at(key.span(), unknown_key(other, &known)));
                }
            }
        }
        let name = draft
            .name
            .clone()
            .ok_or_else(|| self.at(item.span(), "the fixture has no `name`".to_owned()))?;
        let expect = expect.ok_or_else(|| {
            self.at(
                item.span(),
                format!("fixture `{name}` has no `[fixture.expect]` with its `verdict`"),
            )
        })?;
        let call = draft.finish().map_err(|m| self.at(item.span(), m))?;
        Ok(Fixture {
            name,
            position: Some(self.position(item.span())),
            call,
            expect,
        })
    }

    fn expect(&self, value: &Spanned<DeValue<'_>>) -> Result<Expect, FixtureError> {
        let table = self.table(value, "`expect`")?;
        let mut verdict = None;
        let mut expect = Expect {
            verdict: Verdict::Deny,
            code: None,
            rule: None,
            rules: None,
        };
        for (key, value) in sorted(table) {
            let name = key.get_ref().as_ref();
            let what = format!("`expect.{name}`");
            match name {
                "verdict" => {
                    let text = self.string(value, &what)?;
                    verdict = Some(verdict_of(&text).ok_or_else(|| {
                        self.at(
                            value.span(),
                            format!("{what} is `allow`, `ask` or `deny`, not `{text}`"),
                        )
                    })?);
                }
                "code" => expect.code = Some(self.string(value, &what)?),
                "rule" => expect.rule = Some(self.string(value, &what)?),
                "rules" => {
                    let mut rules: Vec<String> = self
                        .strings(value, &what)?
                        .into_iter()
                        .map(|(rule, _)| rule)
                        .collect();
                    rules.sort();
                    expect.rules = Some(rules);
                }
                other => return Err(self.at(key.span(), unknown_key(other, EXPECT_KEYS))),
            }
        }
        expect.verdict = verdict.ok_or_else(|| {
            self.at(
                value.span(),
                "`[fixture.expect]` has no `verdict`".to_owned(),
            )
        })?;
        Ok(expect)
    }

    fn annotations(&self, value: &Spanned<DeValue<'_>>) -> Result<Hints, FixtureError> {
        let table = self.table(value, "`annotations`")?;
        let mut hints = Hints::default();
        for (key, value) in sorted(table) {
            let name = key.get_ref().as_ref();
            let what = format!("`annotations.{name}`");
            match name {
                "title" => {
                    self.string(value, &what)?;
                }
                "readOnlyHint" => hints.read_only = Some(self.boolean(value, &what)?),
                "destructiveHint" => hints.destructive = Some(self.boolean(value, &what)?),
                "openWorldHint" => hints.open_world = Some(self.boolean(value, &what)?),
                "idempotentHint" => {
                    self.boolean(value, &what)?;
                }
                other => return Err(self.at(key.span(), unknown_key(other, ANNOTATION_KEYS))),
            }
        }
        Ok(hints)
    }

    /// `value` as JSON: a TOML date or time has no JSON form, and nothing
    /// may nest more than [`MAX_DEPTH`] deep.
    fn json(&self, value: &Spanned<DeValue<'_>>, depth: usize) -> Result<Value, FixtureError> {
        let deeper = || {
            if depth >= MAX_DEPTH {
                Err(self.at(value.span(), too_deep()))
            } else {
                Ok(depth + 1)
            }
        };
        Ok(match value.get_ref() {
            DeValue::String(text) => Value::String(text.to_string()),
            DeValue::Boolean(b) => Value::Bool(*b),
            DeValue::Integer(n) => {
                let number = i64::from_str_radix(n.as_str(), n.radix())
                    .map(Value::from)
                    .or_else(|_| u64::from_str_radix(n.as_str(), n.radix()).map(Value::from));
                number.map_err(|_| {
                    self.at(
                        value.span(),
                        "an integer in `arguments` is out of range".to_owned(),
                    )
                })?
            }
            DeValue::Float(f) => f
                .as_str()
                .parse::<f64>()
                .ok()
                .and_then(serde_json::Number::from_f64)
                .map(Value::Number)
                .ok_or_else(|| {
                    self.at(
                        value.span(),
                        "a number in `arguments` is not finite, so it has no JSON form".to_owned(),
                    )
                })?,
            DeValue::Datetime(_) => {
                return Err(self.at(
                    value.span(),
                    "a TOML date or time in `arguments` has no JSON form; quote it as a string"
                        .to_owned(),
                ));
            }
            DeValue::Array(items) => {
                let depth = deeper()?;
                Value::Array(
                    items
                        .iter()
                        .map(|item| self.json(item, depth))
                        .collect::<Result<_, _>>()?,
                )
            }
            DeValue::Table(table) => {
                let depth = deeper()?;
                let mut object = Map::new();
                for (key, item) in sorted(table) {
                    object.insert(key.get_ref().to_string(), self.json(item, depth)?);
                }
                Value::Object(object)
            }
        })
    }
}

// --- the call file (JSON) ----------------------------------------------------------

impl FixtureCall {
    /// `bytes`, the call file `file`, parsed strictly: one JSON object with
    /// a fixture's keys but `expect`, no key repeated at any depth.
    pub fn parse(file: &str, bytes: &[u8]) -> Result<FixtureCall, FixtureError> {
        if bytes.len() > MAX_CALL_BYTES {
            return Err(FixtureError {
                file: file.to_owned(),
                position: None,
                message: format!(
                    "the file is larger than the {} MiB limit for a call file",
                    MAX_CALL_BYTES / (1024 * 1024)
                ),
            });
        }
        let refused = |error: serde_json::Error| json_error(file, &error);
        // A key repeated anywhere, in `arguments` too, would otherwise read
        // as its last value.
        serde_json::from_slice::<crate::approvals::NoRepeatedKey>(bytes).map_err(refused)?;
        let mut deserializer = serde_json::Deserializer::from_slice(bytes);
        let draft = CallSeed.deserialize(&mut deserializer).map_err(refused)?;
        deserializer.end().map_err(refused)?;
        draft.finish().map_err(|message| FixtureError {
            file: file.to_owned(),
            position: None,
            message,
        })
    }
}

/// A serde_json error as a [`FixtureError`]: its line and column, and its
/// message without them.
fn json_error(file: &str, error: &serde_json::Error) -> FixtureError {
    let shown = error.to_string();
    let suffix = format!(" at line {} column {}", error.line(), error.column());
    let message = shown.strip_suffix(&suffix).unwrap_or(&shown);
    let message = if error.is_syntax() || error.is_eof() {
        format!("invalid JSON: {message}")
    } else {
        message.to_owned()
    };
    FixtureError {
        file: file.to_owned(),
        position: (error.line() > 0).then(|| Position {
            line: error.line(),
            column: error.column().max(1),
        }),
        message,
    }
}

/// Reads a call file's object into a [`Draft`], each value checked as it is
/// read, so an error has its place.
struct CallSeed;

impl<'de> DeserializeSeed<'de> for CallSeed {
    type Value = Draft;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Draft, D::Error> {
        deserializer.deserialize_map(CallVisitor)
    }
}

struct CallVisitor;

impl<'de> Visitor<'de> for CallVisitor {
    type Value = Draft;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a call: a JSON object with `tool` and `arguments`")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Draft, A::Error> {
        let mut draft = Draft::default();
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "name" => draft.name = Some(map.next_value()?),
                "tool" => draft.tool = Some(checked(tool_name(map.next_value()?))?),
                "arguments" => match map.next_value::<Value>()? {
                    Value::Object(arguments) => {
                        if nests_deeper(&arguments, MAX_DEPTH - 1) {
                            return Err(de::Error::custom(too_deep()));
                        }
                        draft.arguments = Some(arguments);
                    }
                    _ => return Err(de::Error::custom(arguments_not_object())),
                },
                "caller" => {
                    let caller: String = map.next_value()?;
                    draft.caller = Some(checked(caller_of(&caller))?);
                }
                "labels" => draft.labels = Some(checked(json_labels(map.next_value()?, &key))?),
                "annotations" => draft.annotations = Some(map.next_value_seed(AnnotationsSeed)?),
                "trust_annotations" => draft.trust_annotations = Some(map.next_value()?),
                "run_taint" => {
                    draft.run_taint = Some(checked(json_labels(map.next_value()?, &key))?);
                }
                "run_calls" => draft.run_calls = Some(map.next_value()?),
                "conversation_taint" => {
                    draft.conversation_taint = Some(checked(json_labels(map.next_value()?, &key))?);
                }
                "expect" => {
                    return Err(de::Error::custom(
                        "unknown key `expect`: a call file holds the call only, and `policy test` \
                         reads expectations from a fixture file",
                    ));
                }
                other => return Err(de::Error::custom(unknown_key(other, CALL_KEYS))),
            }
        }
        Ok(draft)
    }
}

/// `result`, its error as a deserializer's, so it gets its place.
fn checked<T, E: de::Error>(result: Result<T, String>) -> Result<T, E> {
    result.map_err(E::custom)
}

/// A call file's `annotations`: an object of MCP's annotation keys.
struct AnnotationsSeed;

impl<'de> DeserializeSeed<'de> for AnnotationsSeed {
    type Value = Hints;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Hints, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for AnnotationsSeed {
    type Value = Hints;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the tool's annotations: an object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Hints, A::Error> {
        let mut hints = Hints::default();
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "title" => {
                    map.next_value::<String>()?;
                }
                "readOnlyHint" => hints.read_only = Some(map.next_value()?),
                "destructiveHint" => hints.destructive = Some(map.next_value()?),
                "openWorldHint" => hints.open_world = Some(map.next_value()?),
                "idempotentHint" => {
                    map.next_value::<bool>()?;
                }
                other => return Err(de::Error::custom(unknown_key(other, ANNOTATION_KEYS))),
            }
        }
        Ok(hints)
    }
}

/// A call file's list of labels, each once.
fn json_labels(labels: Vec<String>, key: &str) -> Result<Vec<Placed>, String> {
    let mut seen = HashSet::new();
    for label in &labels {
        if !seen.insert(label.as_str()) {
            return Err(format!("`{key}` repeats `{label}`"));
        }
    }
    Ok(labels
        .into_iter()
        .map(|label| Placed {
            label,
            position: None,
        })
        .collect())
}

// --- what both files share --------------------------------------------------------

/// A call's keys as read, before the checks that need them all.
#[derive(Debug, Default)]
struct Draft {
    name: Option<String>,
    tool: Option<String>,
    arguments: Option<Map<String, Value>>,
    caller: Option<Caller>,
    labels: Option<Vec<Placed>>,
    annotations: Option<Hints>,
    trust_annotations: Option<bool>,
    run_taint: Option<Vec<Placed>>,
    run_calls: Option<u64>,
    conversation_taint: Option<Vec<Placed>>,
}

impl Draft {
    /// The call: `tool` and `arguments` are required, and `labels`, which
    /// are final, exclude a tool definition.
    fn finish(self) -> Result<FixtureCall, String> {
        let tool = self.tool.ok_or("the call has no `tool`")?;
        let arguments = self
            .arguments
            .ok_or("the call has no `arguments`; write `arguments = {}` for a call without any")?;
        if self.labels.is_some() && (self.annotations.is_some() || self.trust_annotations.is_some())
        {
            return Err(
                "`labels` are final, so they come without `annotations` and `trust_annotations`: \
                 give the labels, or the tool's annotations"
                    .to_owned(),
            );
        }
        Ok(FixtureCall {
            name: self.name,
            tool,
            arguments,
            caller: self.caller.unwrap_or(Caller::Direct),
            labels: self.labels,
            annotations: self.annotations,
            trust_annotations: self.trust_annotations.unwrap_or(false),
            run_taint: self.run_taint.unwrap_or_default(),
            run_calls: self.run_calls.unwrap_or(0),
            conversation_taint: self.conversation_taint.unwrap_or_default(),
        })
    }
}

/// `tool` as the gate names tools: `server.tool`, both parts non-empty.
fn tool_name(tool: String) -> Result<String, String> {
    match tool.split_once('.') {
        Some((server, name)) if !server.is_empty() && !name.is_empty() => Ok(tool),
        _ => Err("`tool` is a tool's full name, `server.tool`, such as `github.get_issue`".into()),
    }
}

fn caller_of(text: &str) -> Result<Caller, String> {
    match text {
        "direct" => Ok(Caller::Direct),
        "code" => Ok(Caller::Code),
        "adapter" => Ok(Caller::Adapter),
        _ => Err(format!(
            "`caller` is `direct`, `code` or `adapter`, not `{text}`"
        )),
    }
}

fn verdict_of(text: &str) -> Option<Verdict> {
    match text {
        "allow" => Some(Verdict::Allow),
        "ask" => Some(Verdict::Ask),
        "deny" => Some(Verdict::Deny),
        _ => None,
    }
}

/// Whether something in `object` nests more than `levels` levels below it.
fn nests_deeper(object: &Map<String, Value>, levels: usize) -> bool {
    fn deeper(value: &Value, levels: usize) -> bool {
        let below: Box<dyn Iterator<Item = &Value>> = match value {
            Value::Array(items) => Box::new(items.iter()),
            Value::Object(object) => Box::new(object.values()),
            _ => return false,
        };
        levels == 0 || below.into_iter().any(|item| deeper(item, levels - 1))
    }
    object.values().any(|value| deeper(value, levels))
}

fn too_deep() -> String {
    format!("`arguments` nest more than {MAX_DEPTH} deep")
}

fn arguments_not_object() -> String {
    "`arguments` is an object of the call's arguments, such as `{ owner = \"acme\" }`".to_owned()
}

fn unknown_key(key: &str, known: &[&str]) -> String {
    let known: Vec<String> = known.iter().map(|k| format!("`{k}`")).collect();
    format!(
        "unknown key `{key}`; the keys here are {}",
        known.join(", ")
    )
}

// --- deciding ----------------------------------------------------------------------

/// Decides fixtures' calls under one config's policy, with the gate itself.
pub struct Decider {
    gate: Gate,
    log: Arc<Records>,
    labels: Labels,
    /// Every source label: the built-in ones and those `[label_kinds]`
    /// declares.
    sources: BTreeSet<String>,
    /// Every sink label, likewise.
    sinks: BTreeSet<String>,
}

impl fmt::Debug for Decider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decider")
            .field("gate", &self.gate)
            .finish_non_exhaustive()
    }
}

impl Decider {
    /// A decider with `loaded`'s rules, budgets, `[[label]]` entries and
    /// label kinds. An ask waits for an approval when `loaded` has
    /// approvals in use, as in `serve`, and is `approval_unavailable` at
    /// once otherwise. Every budget counts 0: a fixture states no budget
    /// as spent.
    pub fn new(loaded: Loaded) -> Decider {
        let approvals = loaded.approvals_in_use();
        let mut sources: BTreeSet<String> = labels::BUILT_IN_SOURCES
            .iter()
            .map(|label| (*label).to_owned())
            .collect();
        sources.extend(loaded.labels.declared(Kind::Source));
        let mut sinks: BTreeSet<String> = labels::BUILT_IN_SINKS
            .iter()
            .map(|label| (*label).to_owned())
            .collect();
        sinks.extend(loaded.labels.declared(Kind::Sink));
        let log = Arc::new(Records::default());
        let gate = Gate::new(loaded.policy, log.clone())
            .with_ledger(Arc::new(Unspent))
            .approvals(approvals);
        Decider {
            gate,
            log,
            labels: loaded.labels,
            sources,
            sinks,
        }
    }

    /// The hash of the policy, as every decision records it.
    pub fn policy_hash(&self) -> String {
        self.gate.policy_hash().to_string()
    }

    /// Decides `call`, from the file `file`. Refused when the call names a
    /// label the policy neither builds in nor declares, or names a sink as
    /// taint.
    pub async fn decide(&self, call: &FixtureCall, file: &str) -> Result<Decided, FixtureError> {
        let refused = |placed: &Placed, message: String| FixtureError {
            file: file.to_owned(),
            position: placed.position,
            message,
        };
        let arguments = Value::Object(call.arguments.clone());
        let uses = match &call.labels {
            Some(given) => {
                let mut uses = Vec::with_capacity(given.len());
                for placed in given {
                    let kind = self
                        .kind(&placed.label)
                        .ok_or_else(|| refused(placed, undeclared(&placed.label, "`labels`")))?;
                    uses.push(LabelUse {
                        label: placed.label.clone(),
                        kind,
                        // Final, as an operator entry's are.
                        from: Origin::Operator,
                        entry: None,
                    });
                }
                uses.sort_by(|a, b| a.label.cmp(&b.label));
                uses
            }
            None => self
                .labels
                .resolve(&call.tool, call.trust_annotations, call.annotations)
                .uses(&arguments, call.caller),
        };
        for (taint, key) in [
            (&call.run_taint, "`run_taint`"),
            (&call.conversation_taint, "`conversation_taint`"),
        ] {
            for placed in taint {
                if self.sources.contains(&placed.label) {
                    continue;
                }
                let message = if self.sinks.contains(&placed.label) {
                    format!(
                        "{key} names `{}`, a sink: taint holds source labels only, the data a \
                         run has read",
                        placed.label
                    )
                } else {
                    undeclared(&placed.label, key)
                };
                return Err(refused(placed, message));
            }
        }
        let request = Call::new(&call.tool, arguments)
            .caller(call.caller)
            .labels(uses);
        let run = RunState::new(FIXTURE_RUN).calls(call.run_calls);
        let id = match self.gate.check(&request, &run).await {
            Outcome::Allowed(permit) => permit.decision_id().to_string(),
            Outcome::Denied(decision) => decision.id.to_string(),
            Outcome::NeedsApproval(ticket) => ticket.decision().id.to_string(),
        };
        let decision = self.log.take(&id).ok_or_else(|| FixtureError {
            file: file.to_owned(),
            position: None,
            message: "the gate wrote no decision record".to_owned(),
        })?;
        Ok(Decided::of(
            decision,
            call,
            self.gate.policy_hash().to_string(),
        ))
    }

    fn kind(&self, label: &str) -> Option<Kind> {
        if self.sources.contains(label) {
            Some(Kind::Source)
        } else if self.sinks.contains(label) {
            Some(Kind::Sink)
        } else {
            None
        }
    }
}

fn undeclared(label: &str, key: &str) -> String {
    format!(
        "{key} names `{label}`, which is neither a built-in label nor one the policy's \
         [label_kinds] declares"
    )
}

/// The decision log of a [`Decider`]: each record until it is read back,
/// then nothing.
#[derive(Debug, Default)]
struct Records {
    records: Mutex<HashMap<String, Decision>>,
}

impl Records {
    fn take(&self, id: &str) -> Option<Decision> {
        self.records
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(id)
    }
}

#[async_trait]
impl DecisionLog for Records {
    async fn record(&self, decision: &Decision) -> Result<(), LogError> {
        self.records
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(decision.id.to_string(), decision.clone());
        Ok(())
    }
}

/// A fixture states no budget as spent: every budget has counted 0 calls.
#[derive(Debug)]
struct Unspent;

#[async_trait]
impl BudgetLedger for Unspent {
    async fn charge(&self, charges: &[Charge], _take: bool) -> Result<Vec<BudgetUse>, LedgerError> {
        Ok(charges
            .iter()
            .map(|charge| BudgetUse {
                id: charge.id.clone(),
                limit: charge.limit,
                count: 0,
                resets_at_ms: None,
                resets_at: None,
            })
            .collect())
    }
}

/// One of a decided call's labels: the label, its kind, where it came from
/// (`fixture` for a fixture's own `labels`, else as the decision record
/// says it), and the entry that gave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownLabel {
    /// The label.
    pub label: String,
    /// A source or a sink.
    pub kind: Kind,
    /// `fixture`, `operator`, `annotations`, `default` or `when`.
    pub from: &'static str,
    /// The operator entry's pattern, or the `when` entry's condition.
    pub entry: Option<String>,
}

/// What the gate decided for one call, with what it decided from.
#[derive(Debug, Clone, PartialEq)]
pub struct Decided {
    /// The tool.
    pub tool: String,
    /// Who made the call.
    pub caller: Caller,
    /// The verdict. An ask stays an ask while it is enforced as a deny.
    pub verdict: Verdict,
    /// Why the call was not allowed (`no_matching_rule`, `denied_by_rule`,
    /// `approval_unavailable`, `budget_exceeded`, …); none for an allow,
    /// and for an ask that waits for an approval.
    pub code: Option<String>,
    /// Every matching rule's id, sorted.
    pub rules: Vec<String>,
    /// The deciding rule of an ask or a deny a rule gave.
    pub rule: Option<String>,
    /// The deciding rule's reason, or a budget's.
    pub reason: Option<String>,
    /// The call's labels, sorted by label.
    pub labels: Vec<ShownLabel>,
    /// The run taint it was decided with, sorted.
    pub run_taint: Vec<String>,
    /// `run.calls`.
    pub run_calls: u64,
    /// The conversation taint the fixture gave, sorted.
    pub conversation_taint: Vec<String>,
    /// Every budget that applied to the call, sorted by id.
    pub budgets: Vec<BudgetUse>,
    /// The policy's hash, 64 hex characters.
    pub policy_hash: String,
}

impl Decided {
    fn of(decision: Decision, call: &FixtureCall, policy_hash: String) -> Decided {
        let given = call.labels.is_some();
        let sorted_labels = |placed: &[Placed]| {
            let set: BTreeSet<String> = placed.iter().map(|p| p.label.clone()).collect();
            set.into_iter().collect::<Vec<_>>()
        };
        Decided {
            tool: decision.tool,
            caller: decision.caller,
            verdict: decision.verdict,
            code: decision.code,
            rules: decision.rules,
            rule: decision.rule,
            reason: decision.reason,
            labels: decision
                .labels
                .into_iter()
                .map(|used| ShownLabel {
                    from: if given { "fixture" } else { used.from.as_str() },
                    label: used.label,
                    kind: used.kind,
                    entry: used.entry,
                })
                .collect(),
            run_taint: sorted_labels(&call.run_taint),
            run_calls: call.run_calls,
            conversation_taint: sorted_labels(&call.conversation_taint),
            budgets: decision.budgets,
            policy_hash,
        }
    }

    /// The decision as `explain --json` prints it (cli.md).
    pub fn json(&self) -> Value {
        json!({
            "tool": self.tool,
            "caller": self.caller.as_str(),
            "verdict": self.verdict.as_str(),
            "code": self.code,
            "rule": self.rule,
            "reason": self.reason,
            "rules": self.rules,
            "labels": self.labels.iter().map(|shown| json!({
                "label": shown.label,
                "kind": shown.kind.as_str(),
                "from": shown.from,
                "entry": shown.entry,
            })).collect::<Vec<_>>(),
            "run_taint": self.run_taint,
            "run_calls": self.run_calls,
            "conversation_taint": self.conversation_taint,
            "budgets": self.budgets.iter().map(|used| json!({
                "id": used.id,
                "limit": used.limit,
                "count": used.count,
            })).collect::<Vec<_>>(),
            "policy_hash": self.policy_hash,
        })
    }
}

impl Expect {
    /// Whether `decided` is what this expects: the verdict, and the code,
    /// the deciding rule and every matching rule where stated.
    pub fn matches(&self, decided: &Decided) -> bool {
        self.verdict == decided.verdict
            && self
                .code
                .as_ref()
                .is_none_or(|code| decided.code.as_ref() == Some(code))
            && self
                .rule
                .as_ref()
                .is_none_or(|rule| decided.rule.as_ref() == Some(rule))
            && self
                .rules
                .as_ref()
                .is_none_or(|rules| *rules == decided.rules)
    }

    /// The expectation as `policy test --json` prints it: only what it
    /// states.
    pub fn json(&self) -> Value {
        let mut expected = Map::new();
        expected.insert("verdict".into(), json!(self.verdict.as_str()));
        if let Some(code) = &self.code {
            expected.insert("code".into(), json!(code));
        }
        if let Some(rule) = &self.rule {
            expected.insert("rule".into(), json!(rule));
        }
        if let Some(rules) = &self.rules {
            expected.insert("rules".into(), json!(rules));
        }
        Value::Object(expected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixtures(text: &str) -> Result<Fixtures, FixtureError> {
        Fixtures::parse("f.toml", text.as_bytes())
    }

    const ONE: &str = "[[fixture]]\nname = \"a\"\ntool = \"svc.a\"\narguments = {}\n\
                       [fixture.expect]\nverdict = \"allow\"\n";

    #[test]
    fn gat_008_a_fixture_parses_with_its_defaults() {
        let parsed = fixtures(ONE).expect("parses");
        assert_eq!(parsed.policy, None);
        let [fixture] = parsed.fixtures.as_slice() else {
            panic!("one fixture: {parsed:?}");
        };
        assert_eq!(fixture.name, "a");
        assert_eq!(fixture.position, Some(Position { line: 1, column: 1 }));
        assert_eq!(fixture.call.caller, Caller::Direct);
        assert_eq!(fixture.call.run_calls, 0);
        assert!(fixture.call.labels.is_none() && !fixture.call.trust_annotations);
        assert_eq!(fixture.expect.verdict, Verdict::Allow);
    }

    #[test]
    fn gat_008_problems_name_their_place() {
        for (text, line, column, says) in [
            (
                "[[fixture]]\nname = \"a\"\ntool = \"svc.a\"\narguments = {}\nnow = 1\n",
                5,
                1,
                "unknown key `now`",
            ),
            (
                "[[fixture]]\nname = \"a\"\ntool = \"svca\"\narguments = {}\n",
                3,
                8,
                "`server.tool`",
            ),
            (
                "[[fixture]]\nname = \"a\"\ntool = \"svc.a\"\narguments = { a = 1979-05-27 }\n",
                4,
                19,
                "date or time",
            ),
            (
                "[[fixture]]\nname = \"a\"\ntool = \"svc.a\"\narguments = {}\nrun_calls = -1\n",
                5,
                13,
                "whole number",
            ),
            (
                "[[fixture]]\nname = \"a\"\ntool = \"svc.a\"\narguments = {}\nlabels = [\"write\", \"write\"]\n",
                5,
                20,
                "repeats `write`",
            ),
        ] {
            let error = fixtures(text).expect_err(says);
            assert_eq!(
                error.position,
                Some(Position { line, column }),
                "{says}: {error}"
            );
            assert!(error.message.contains(says), "{says}: {error}");
            assert!(error.to_string().starts_with("f.toml:"), "{error}");
        }
    }

    #[test]
    fn gat_008_labels_are_final_and_exclude_a_tool_definition() {
        let error = fixtures(
            "[[fixture]]\nname = \"a\"\ntool = \"svc.a\"\narguments = {}\nlabels = []\n\
             trust_annotations = true\n[fixture.expect]\nverdict = \"allow\"\n",
        )
        .expect_err("both");
        assert!(error.message.contains("final"), "{error}");
    }

    #[test]
    fn gat_008_a_file_without_fixtures_is_refused() {
        assert!(fixtures("").is_err());
        assert!(fixtures("policy = \"p.toml\"\n").is_err());
    }

    #[test]
    fn gat_008_arguments_nest_at_most_the_bound() {
        let deep = |n: usize| {
            format!(
                "[[fixture]]\nname = \"a\"\ntool = \"svc.a\"\narguments = {{ a = {}1{} }}\n\
                 [fixture.expect]\nverdict = \"allow\"\n",
                "[".repeat(n),
                "]".repeat(n)
            )
        };
        // The arguments table is the first level.
        if let Err(error) = fixtures(&deep(MAX_DEPTH - 1)) {
            panic!("{error}");
        }
        let error = fixtures(&deep(MAX_DEPTH)).expect_err("too deep");
        assert!(error.message.contains("nest"), "{error}");
        // Far deeper: TOML's parser stops at its own bound, with no stack
        // overflow.
        assert!(fixtures(&deep(100_000)).is_err());
        let json = |n: usize| {
            format!(
                "{{\"tool\": \"svc.a\", \"arguments\": {{\"a\": {}1{}}}}}",
                "[".repeat(n),
                "]".repeat(n)
            )
        };
        assert!(FixtureCall::parse("c.json", json(MAX_DEPTH - 1).as_bytes()).is_ok());
        let error = FixtureCall::parse("c.json", json(MAX_DEPTH).as_bytes()).expect_err("deep");
        assert!(error.message.contains("nest"), "{error}");
        assert!(FixtureCall::parse("c.json", json(100_000).as_bytes()).is_err());
    }

    #[test]
    fn gat_008_a_call_file_reads_a_fixtures_keys() {
        let call = FixtureCall::parse(
            "c.json",
            br#"{"tool": "svc.a", "arguments": {"n": 12345678901234567890},
                 "caller": "code", "annotations": {"readOnlyHint": true},
                 "trust_annotations": true, "run_taint": ["untrusted"], "run_calls": 3}"#,
        )
        .expect("parses");
        assert_eq!(call.caller, Caller::Code);
        assert_eq!(call.run_calls, 3);
        assert_eq!(call.annotations.and_then(|h| h.read_only), Some(true));
        assert_eq!(
            call.arguments["n"].to_string(),
            "12345678901234567890",
            "integers keep their digits"
        );
        for (text, line) in [
            ("{\"tool\": \"svc.a\",\n \"arguments\": {}, \"seed\": 7}", 2),
            (
                "{\"tool\": \"svc.a\",\n \"arguments\": {\"a\": 1, \"a\": 2}}",
                2,
            ),
            ("{\"tool\": \"svc.a\", \"arguments\": {}}\n{}", 2),
        ] {
            let error = FixtureCall::parse("c.json", text.as_bytes()).expect_err(text);
            assert_eq!(error.position.map(|p| p.line), Some(line), "{error}");
            assert!(error.to_string().starts_with("c.json:"), "{error}");
        }
    }
}
