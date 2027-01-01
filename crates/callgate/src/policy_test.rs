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

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::io;
use std::ops::Range;
use std::path::Path;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use callgate_gate::approvals::{
    Approval, Binding, BoundArgs, Called, KeyLine, KeyRing, approve, sign,
};
use callgate_gate::{
    Answered, BudgetLedger, BudgetUse, Call, Charge, Decision, DecisionLog, Gate, InForce,
    LOCAL_USER, LedgerError, LiveGrant, LogError, Outcome, RunState, args_hash,
};
use callgate_policy::labels::{self, Hints, Kind, LabelUse, Labels, Origin};
use callgate_policy::{Caller, Verdict};
use callgate_proto::private_key::{private_key_place, private_name};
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
    "over_budget",
    "approved",
    "grants",
];

/// The keys of each entry of a call's `grants` (APP-004).
const GRANT_KEYS: &[&str] = &["tool", "constraints", "rules", "labels"];

/// The id a fixture's grant `index` carries in its decision record.
fn fixture_grant_id(index: usize) -> String {
    format!("grt_fixture_{}", index + 1)
}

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

/// A name a fixture gives, a label or a budget id, with where it is
/// written (in a fixture file; a call file gives no place).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    /// The label or the budget id.
    pub name: String,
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
    /// `over_budget`: the budgets that are spent, by id (GAT-007; ruling on
    /// #212). Every other budget has counted no call.
    pub over_budget: Vec<Placed>,
    /// `approved`: whether a person's approval of this exact call is at
    /// hand (APP-005; ruling on #212). It turns an ask into an allow, as
    /// `Gate::answer` does, and changes no other verdict.
    pub approved: bool,
    /// `grants`: the scoped grants live for the call (APP-004; ruling 4 on
    /// #212). The gate decides with them as `serve` does with the grants
    /// live in the store.
    pub grants: Vec<FixtureGrant>,
}

/// A grant a fixture holds: `{tool, constraints, rules}` (APP-004).
#[derive(Debug, Clone, PartialEq)]
pub struct FixtureGrant {
    /// The one tool it names, `server.tool`.
    pub tool: String,
    /// Equalities on the call's top-level arguments; none matches any.
    pub constraints: Map<String, Value>,
    /// The ids of the rules whose ask it answers.
    pub rules: Vec<Placed>,
    /// The labels of the call its approver saw: it covers a call only when
    /// the call's labels are among them (R4 of the re-check of #289); none
    /// covers only a call with no labels.
    pub labels: Vec<Placed>,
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
        let reader = Reader::new(file, text);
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
    /// The byte offset each line starts at, built once, so a place is
    /// found by a binary search, not a scan of the file before it (I1 in
    /// the review of #276).
    lines: Vec<usize>,
    /// The last place found: offset, line index, column. Places are asked
    /// for mostly in file order, so the next column counts on from it, and
    /// even one very long line is read once.
    last: std::cell::Cell<(usize, usize, usize)>,
}

impl<'t> Reader<'t> {
    fn new(file: &'t str, text: &'t str) -> Self {
        let lines = std::iter::once(0)
            .chain(text.match_indices('\n').map(|(at, _)| at + 1))
            .collect();
        Self {
            file,
            text,
            lines,
            last: std::cell::Cell::new((0, 0, 1)),
        }
    }
}

impl Reader<'_> {
    fn at(&self, span: Range<usize>, message: String) -> FixtureError {
        FixtureError {
            file: self.file.to_owned(),
            position: Some(self.position(span)),
            message,
        }
    }

    /// The line and column (in characters, both from 1) of `span`'s start,
    /// as `config::position` gives them.
    fn position(&self, span: Range<usize>) -> Position {
        let mut offset = span.start.min(self.text.len());
        while !self.text.is_char_boundary(offset) {
            offset -= 1;
        }
        let line = self.lines.partition_point(|&start| start <= offset) - 1;
        let start = self.lines[line];
        let (last_offset, last_line, last_column) = self.last.get();
        let column = if last_line == line && (start..=offset).contains(&last_offset) {
            last_column + self.text[last_offset..offset].chars().count()
        } else {
            self.text[start..offset].chars().count() + 1
        };
        self.last.set((offset, line, column));
        Position {
            line: line + 1,
            column,
        }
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
            .map(|(name, span)| Placed {
                name,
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
                "over_budget" => draft.over_budget = Some(self.labels(value, &what)?),
                "approved" => draft.approved = Some(self.boolean(value, &what)?),
                "grants" => draft.grants = Some(self.grants(value)?),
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

    /// `grants`: an array of `{tool, constraints, rules}` tables.
    fn grants(&self, value: &Spanned<DeValue<'_>>) -> Result<Vec<FixtureGrant>, FixtureError> {
        let Some(items) = value.get_ref().as_array() else {
            return Err(self.at(
                value.span(),
                "`grants` is an array of `{tool, constraints, rules}` tables".to_owned(),
            ));
        };
        let mut grants = Vec::with_capacity(items.len());
        for item in items.iter() {
            let table = self.table(item, "each entry of `grants`")?;
            let (mut tool, mut constraints, mut rules, mut labels) = (None, None, None, None);
            for (key, value) in sorted(table) {
                let name = key.get_ref().as_ref();
                let what = format!("`grants.{name}`");
                match name {
                    "tool" => {
                        let text = self.string(value, &what)?;
                        tool = Some(tool_name(text).map_err(|m| self.at(value.span(), m))?);
                    }
                    "constraints" => match self.json(value, 0)? {
                        Value::Object(map) => constraints = Some(map),
                        _ => {
                            return Err(self.at(
                                value.span(),
                                format!("{what} is a table of the arguments it requires"),
                            ));
                        }
                    },
                    "rules" => rules = Some(self.labels(value, &what)?),
                    "labels" => labels = Some(self.labels(value, &what)?),
                    other => return Err(self.at(key.span(), unknown_key(other, GRANT_KEYS))),
                }
            }
            grants.push(FixtureGrant {
                tool: tool
                    .ok_or_else(|| self.at(item.span(), "a grant has no `tool`".to_owned()))?,
                constraints: constraints.unwrap_or_default(),
                rules: rules.unwrap_or_default(),
                labels: labels.unwrap_or_default(),
            });
        }
        Ok(grants)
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
                    if let Some(name) = private_name(key.get_ref()) {
                        return Err(self.at(key.span(), has_private_key(name)));
                    }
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
        // The gate never gets such a call from a client or a script (#588).
        if let Some(found) = private_key_place(bytes) {
            return Err(FixtureError {
                file: file.to_owned(),
                position: Some(Position {
                    line: found.line,
                    column: found.column,
                }),
                message: has_private_key(found.name),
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

fn has_private_key(name: &str) -> String {
    format!("`{name}` is a key serde_json keeps for itself: a call with it is refused")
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
                "over_budget" => {
                    draft.over_budget = Some(checked(json_labels(map.next_value()?, &key))?);
                }
                "approved" => draft.approved = Some(map.next_value()?),
                "grants" => {
                    let grants: Vec<Value> = map.next_value()?;
                    draft.grants = Some(checked(json_grants(grants))?);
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

/// A call file's `grants`: objects of `tool`, `constraints` and `rules`.
fn json_grants(grants: Vec<Value>) -> Result<Vec<FixtureGrant>, String> {
    grants
        .into_iter()
        .map(|grant| {
            let Value::Object(grant) = grant else {
                return Err("`grants` is an array of `{tool, constraints, rules}` objects".into());
            };
            if let Some(other) = grant.keys().find(|key| !GRANT_KEYS.contains(&key.as_str())) {
                return Err(unknown_key(other, GRANT_KEYS));
            }
            let tool = match grant.get("tool") {
                Some(Value::String(tool)) => tool_name(tool.clone())?,
                _ => return Err("a grant's `tool` is a tool's full name, `server.tool`".into()),
            };
            let constraints = match grant.get("constraints") {
                None => Map::new(),
                Some(Value::Object(map)) => map.clone(),
                Some(_) => {
                    return Err(
                        "`grants.constraints` is an object of the arguments it requires".into(),
                    );
                }
            };
            let names = |key: &str, what: &str| -> Result<Vec<Placed>, String> {
                match grant.get(key) {
                    None => Ok(Vec::new()),
                    Some(Value::Array(items)) => {
                        let items = items
                            .iter()
                            .map(|item| {
                                item.as_str()
                                    .map(str::to_owned)
                                    .ok_or_else(|| format!("`grants.{key}` is an array of {what}"))
                            })
                            .collect::<Result<Vec<_>, _>>()?;
                        json_labels(items, &format!("grants.{key}"))
                    }
                    Some(_) => Err(format!("`grants.{key}` is an array of {what}")),
                }
            };
            Ok(FixtureGrant {
                tool,
                constraints,
                rules: names("rules", "rule ids")?,
                labels: names("labels", "labels")?,
            })
        })
        .collect()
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
        .map(|name| Placed {
            name,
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
    over_budget: Option<Vec<Placed>>,
    approved: Option<bool>,
    grants: Option<Vec<FixtureGrant>>,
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
            over_budget: self.over_budget.unwrap_or_default(),
            approved: self.approved.unwrap_or(false),
            grants: self.grants.unwrap_or_default(),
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
    /// The same gate with approvals in use: an `approved` fixture's ask
    /// waits here for its answer, which `Gate::answer` decides.
    asking: Gate,
    /// The policy both gates decide under, as `serve` would (GAT-009).
    in_force: InForce,
    log: Arc<Records>,
    /// The budgets the deciding fixture states as spent.
    ledger: Arc<Spent>,
    /// One fixture at a time, since the ledger holds the deciding one's.
    turn: tokio::sync::Mutex<()>,
    /// Every `[[budget]]` id, and whether it is a rate.
    budgets: BTreeMap<String, bool>,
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
    /// as spent. A call that names one of callgate's protected paths is
    /// refused with `protected_path` before the policy, as `serve` refuses
    /// it: the paths are computed as `check` and `serve` compute them, from
    /// the working directory and the home (#297; I3 of the review of #276).
    /// One whose arguments cost too much to check is refused with
    /// `arguments_too_costly`, also as `serve` refuses it (#846).
    pub fn new(loaded: Loaded) -> Decider {
        let cwd = std::env::current_dir().unwrap_or_default();
        let home = crate::config::home();
        let protected =
            crate::protected::Protected::of(&loaded, &cwd, home.as_deref()).gate_paths(&cwd, home);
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
        let budgets = loaded
            .policy
            .budgets()
            .iter()
            .map(|budget| {
                (
                    budget.id().to_owned(),
                    budget.limit().window_seconds().is_some(),
                )
            })
            .collect();
        let log = Arc::new(Records::default());
        let ledger = Arc::new(Spent::default());
        let asking = Gate::new(log.clone())
            .with_ledger(ledger.clone())
            .approvals(true);
        let gate = Gate::new(log.clone())
            .with_ledger(ledger.clone())
            .approvals(approvals);
        // The value `serve` decides under, so the hash is the one `serve`
        // records (GAT-009).
        let in_force = InForce::new(
            loaded.policy,
            loaded.labels.clone(),
            loaded.trusted_servers.clone(),
        )
        .protecting(protected);
        Decider {
            gate,
            asking,
            in_force,
            log,
            ledger,
            turn: tokio::sync::Mutex::new(()),
            budgets,
            labels: loaded.labels,
            sources,
            sinks,
        }
    }

    /// The hash of the policy, as every decision records it.
    pub fn policy_hash(&self) -> String {
        self.in_force.hash().to_string()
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
                        .kind(&placed.name)
                        .ok_or_else(|| refused(placed, undeclared(&placed.name, "`labels`")))?;
                    uses.push(LabelUse {
                        label: placed.name.clone(),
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
                if self.sources.contains(&placed.name) {
                    continue;
                }
                let message = if self.sinks.contains(&placed.name) {
                    format!(
                        "{key} names `{}`, a sink: taint holds source labels only, the data a \
                         run has read",
                        placed.name
                    )
                } else {
                    undeclared(&placed.name, key)
                };
                return Err(refused(placed, message));
            }
        }
        for placed in &call.over_budget {
            if !self.budgets.contains_key(&placed.name) {
                return Err(refused(
                    placed,
                    format!(
                        "`over_budget` names `{}`, which is no `[[budget]]` id of the policy",
                        placed.name
                    ),
                ));
            }
        }
        for grant in &call.grants {
            for placed in &grant.rules {
                if self.in_force.policy().verdict_of(&placed.name).is_none() {
                    return Err(refused(
                        placed,
                        format!(
                            "`grants` names rule `{}`, which is no `[[rule]]` id of the policy",
                            placed.name
                        ),
                    ));
                }
            }
        }
        let request = Call::new(&call.tool, arguments)
            .caller(call.caller)
            .labels(uses);
        // The conversation's taint is the fixture's, as `serve` reads it
        // from the store for a live call (GAT-005).
        let run = RunState::new(FIXTURE_RUN)
            .calls(call.run_calls)
            .taint(call.run_taint.iter().map(|placed| placed.name.clone()))
            .conversation_taint(
                call.conversation_taint
                    .iter()
                    .map(|placed| placed.name.clone()),
            )
            .grants(call.grants.iter().enumerate().map(|(index, grant)| {
                LiveGrant {
                    grant_id: fixture_grant_id(index),
                    tool: grant.tool.clone(),
                    constraints: grant.constraints.clone(),
                    rules: grant
                        .rules
                        .iter()
                        .map(|placed| placed.name.clone())
                        .collect(),
                    labels: grant
                        .labels
                        .iter()
                        .map(|placed| placed.name.clone())
                        .collect(),
                }
            }));
        let _turn = self.turn.lock().await;
        self.ledger
            .set(call.over_budget.iter().map(|placed| placed.name.clone()));
        // An approved fixture's ask waits for an answer, and the answer is
        // the approval it states (ruling on #212).
        let gate = if call.approved {
            &self.asking
        } else {
            &self.gate
        };
        // The fixture gives the run's state, so none is read after this.
        let paths = gate
            .read_paths(&self.in_force, request.shared_args(), "")
            .await;
        let (id, approved) = match gate.check(&self.in_force, &request, &paths, &run).await {
            Outcome::Allowed(permit) => (permit.decision_id().to_string(), Verdict::Allow),
            Outcome::Denied(decision) => (decision.id.to_string(), decision.verdict),
            Outcome::NeedsApproval(ticket) if call.approved => {
                let approval = approval_of(&request).map_err(|message| FixtureError {
                    file: file.to_owned(),
                    position: None,
                    message,
                })?;
                let id = match gate
                    .answer(&self.in_force, ticket, Answered::Approved(approval))
                    .await
                {
                    Outcome::Allowed(permit) => permit.decision_id().to_string(),
                    Outcome::Denied(decision) => decision.id.to_string(),
                    Outcome::NeedsApproval(ticket) => ticket.decision().id.to_string(),
                };
                (id, Verdict::Ask)
            }
            Outcome::NeedsApproval(ticket) => (ticket.decision().id.to_string(), Verdict::Ask),
        };
        let decision = self.log.take(&id);
        self.log.clear();
        let decision = decision.ok_or_else(|| FixtureError {
            file: file.to_owned(),
            position: None,
            message: "the gate wrote no decision record".to_owned(),
        })?;
        let approved = call.approved.then(|| {
            if approved == Verdict::Ask {
                Approved::Used
            } else {
                Approved::NotUsed(approved)
            }
        });
        Ok(Decided::of(
            decision,
            call,
            self.in_force.hash().to_string(),
            approved,
            &self.budgets,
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

    /// Drops every record: an approved ask leaves the ask's own.
    fn clear(&self) {
        self.records
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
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

/// The budgets a fixture states as spent (`over_budget`): each has counted
/// its limit, and every other one none. A fixture has no clock, so no
/// window has a reset time (ruling on #212).
#[derive(Debug, Default)]
struct Spent {
    ids: Mutex<BTreeSet<String>>,
}

impl Spent {
    fn set(&self, ids: impl IntoIterator<Item = String>) {
        *self
            .ids
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = ids.into_iter().collect();
    }
}

#[async_trait]
impl BudgetLedger for Spent {
    async fn charge(&self, charges: &[Charge], _take: bool) -> Result<Vec<BudgetUse>, LedgerError> {
        let spent = self
            .ids
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Ok(charges
            .iter()
            .map(|charge| BudgetUse {
                id: charge.id.clone(),
                limit: charge.limit,
                count: if spent.contains(&charge.id) {
                    charge.limit
                } else {
                    0
                },
                resets_at_ms: None,
                resets_at: None,
            })
            .collect())
    }
}

/// A person's approval of exactly `call`, as `approvals::approve` proves
/// one (invariant I3): a binding of its tool, arguments, run and user,
/// signed under a key of this process only, verified and spent. No other
/// call can use it, and nothing outside this process can.
fn approval_of(call: &Call) -> Result<Approval, String> {
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret)
        .map_err(|error| format!("no randomness for an approval's key: {error}"))?;
    let ring = KeyRing::new(vec![KeyLine {
        secret,
        expires_at_ms: None,
    }])
    .map_err(|error| error.message)?;
    let binding = Binding {
        approval_id: "apr_fixture".to_owned(),
        item: 1,
        tool: call.tool().to_owned(),
        args: BoundArgs::Hash(args_hash(call.args())),
        run_id: FIXTURE_RUN.to_owned(),
        user: LOCAL_USER.to_owned(),
        // No clock: valid before the end of time, checked at time 0.
        expires_at_ms: u64::MAX,
    };
    let token = sign(&ring, &binding);
    let called = Called {
        tool: call.tool(),
        arguments: call.args(),
        args_mac: None,
        run_id: FIXTURE_RUN,
        user: LOCAL_USER,
    };
    approve(&ring, &token, &binding, called, 0, &mut HashSet::new())
        .map_err(|error| format!("the fixture's approval did not verify: {error:?}"))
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

/// One budget that applied to a decided call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownBudget {
    /// The budget's id.
    pub id: String,
    /// The calls it allows, in all or per window.
    pub limit: u64,
    /// The calls it had counted: its limit when the fixture states it
    /// spent (`over_budget`), else 0.
    pub count: u64,
    /// Whether it refused the call.
    pub spent: bool,
    /// Whether it is a rate, whose reset time a fixture cannot give.
    pub rate: bool,
}

/// What a fixture's `approved = true` did (ruling on #212).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Approved {
    /// The verdict was an ask, and the approval allowed it.
    Used,
    /// The verdict was this, not an ask, so the approval changed nothing.
    NotUsed(Verdict),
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
    pub budgets: Vec<ShownBudget>,
    /// What allowed an allow, as the gate records it: `rule`, `approval`
    /// for an ask the fixture's `approved` allowed, or `grant` for one a
    /// fixture's grant allowed.
    pub allowed_by: Option<String>,
    /// The fixture's grant that allowed an ask (APP-004): `grt_fixture_<n>`
    /// for its `n`th entry of `grants`.
    pub grant_id: Option<String>,
    /// What the fixture's `approved` did, when it gave one.
    pub approved: Option<Approved>,
    /// The approval the deciding record carries: the fixture's own
    /// (`apr_fixture`) when `Gate::answer` allowed it, so the record is
    /// the gate's answer, not one made up beside it (I4 in the review of
    /// #276).
    pub approval_id: Option<String>,
    /// The policy's hash, 64 hex characters.
    pub policy_hash: String,
}

impl Decided {
    fn of(
        decision: Decision,
        call: &FixtureCall,
        policy_hash: String,
        approved: Option<Approved>,
        rates: &BTreeMap<String, bool>,
    ) -> Decided {
        let given = call.labels.is_some();
        let sorted_labels = |placed: &[Placed]| {
            let set: BTreeSet<String> = placed.iter().map(|p| p.name.clone()).collect();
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
            run_taint: decision.run_taint,
            run_calls: call.run_calls,
            conversation_taint: sorted_labels(&call.conversation_taint),
            budgets: decision
                .budgets
                .into_iter()
                .map(|used| ShownBudget {
                    spent: used.spent(),
                    rate: rates.get(&used.id).copied().unwrap_or(false),
                    id: used.id,
                    limit: used.limit,
                    count: used.count,
                })
                .collect(),
            allowed_by: decision.allowed_by,
            grant_id: decision.grant_id,
            approved,
            approval_id: decision.approval_id,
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
                "spent": used.spent,
            })).collect::<Vec<_>>(),
            "allowed_by": self.allowed_by,
            "approved": self.approved.map(|approved| match approved {
                Approved::Used => json!({"used": true}),
                Approved::NotUsed(verdict) => json!({"used": false, "verdict": verdict.as_str()}),
            }),
            "approval_id": self.approval_id,
            "grant_id": self.grant_id,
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
    use callgate_testkit::gate::FixedState as _;

    fn fixtures(text: &str) -> Result<Fixtures, FixtureError> {
        Fixtures::parse("f.toml", text.as_bytes())
    }

    const ONE: &str = "[[fixture]]\nname = \"a\"\ntool = \"svc.a\"\narguments = {}\n\
                       [fixture.expect]\nverdict = \"allow\"\n";

    /// I1 in the review of #276: the line index gives every place exactly
    /// as `config::position` does, in any order, across multi-byte
    /// characters and very long lines.
    #[test]
    fn gat_008_the_line_index_gives_the_same_places() {
        let text = format!(
            "a = 1\n\n# é ü 中文 🙂\nb = \"{}\"\n{}\nend",
            "x".repeat(300),
            "é".repeat(500)
        );
        let reader = Reader::new("f.toml", &text);
        let offsets: Vec<usize> = (0..=text.len()).collect();
        // In order, backwards, and jumping about.
        let mut orders = vec![offsets.clone(), offsets.iter().rev().copied().collect()];
        orders.push(
            offsets
                .iter()
                .map(|&o| (o * 7919) % (text.len() + 1))
                .collect(),
        );
        for order in orders {
            for offset in order {
                let mut boundary = offset;
                while !text.is_char_boundary(boundary) {
                    boundary -= 1;
                }
                assert_eq!(
                    reader.position(offset..offset),
                    config::position(text.as_bytes(), boundary),
                    "offset {offset}"
                );
            }
        }
    }

    /// I1: a fixture file near the 4 MiB bound parses in linear time (it
    /// took minutes when each place scanned the file before it), with
    /// every fixture's and label's place right.
    #[test]
    fn gat_008_a_large_fixture_file_parses_in_linear_time() {
        let one = |n: usize| {
            format!(
                "[[fixture]]\nname = \"f{n}\"\ntool = \"svc.a\"\narguments = {{}}\n\
                 labels = [\"read\", \"write\", \"pii\"]\n[fixture.expect]\nverdict = \"allow\"\n"
            )
        };
        let mut text = String::new();
        let mut n = 0;
        while text.len() + one(n).len() < MAX_FIXTURES_BYTES - 1024 {
            text.push_str(&one(n));
            n += 1;
        }
        let parsed = fixtures(&text).expect("parses");
        assert_eq!(parsed.fixtures.len(), n);
        let last = parsed.fixtures.last().expect("a fixture");
        let lines_before = text.lines().count() - 7;
        assert_eq!(
            last.position,
            Some(Position {
                line: lines_before + 1,
                column: 1
            })
        );
    }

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

    /// #588, criterion 3: a fixture's or a call file's arguments with
    /// serde_json's own key for a number are refused at the line they are
    /// on, as the gate never sees such a call.
    #[test]
    fn gat_008_arguments_with_the_number_key_are_refused() {
        for arguments in [
            "{ \"$serde_json::private::Number\" = \"12\" }",
            "{ a = 1, \"$serde_json::private::Number\" = \"x\" }",
            "{ a = [{ \"$serde_json::private::Number\" = \"12\" }] }",
            "{ a = { \"\\u0024serde_json::private::Number\" = \"12\" } }",
        ] {
            let text = format!(
                "[[fixture]]\nname = \"a\"\ntool = \"svc.a\"\narguments = {arguments}\n\
                 [fixture.expect]\nverdict = \"allow\"\n"
            );
            let error = fixtures(&text).expect_err(arguments);
            assert_eq!(error.position.map(|p| p.line), Some(4), "{error}");
            assert!(error.message.contains("$serde_json"), "{error}");
        }
        for arguments in [
            r#"{"$serde_json::private::Number": "12"}"#,
            r#"{"a": 1, "$serde_json::private::Number": "x"}"#,
            r#"{"a": [{"$serde_json::private::Number": "12"}]}"#,
            r#"{"a": {"\u0024serde_json::private::Number": "12"}}"#,
        ] {
            let text = format!("{{\"tool\": \"svc.a\",\n \"arguments\": {arguments}}}");
            let error = FixtureCall::parse("c.json", text.as_bytes()).expect_err(arguments);
            assert_eq!(error.position.map(|p| p.line), Some(2), "{error}");
            assert!(error.message.contains("$serde_json"), "{error}");
        }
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

    /// The policy of the decisions below: reads allowed, sends asked about,
    /// with a run budget and a rate.
    fn decider() -> Decider {
        let config = r#"version = 1

[[rule]]
id      = "reads"
tools   = ["svc.get"]
verdict = "allow"

[[rule]]
id      = "sends"
tools   = ["svc.send"]
verdict = "ask"
reason  = "A person decides sends."

[[budget]]
id        = "runs"
scope     = "run"
tools     = ["svc.*"]
max_calls = 5

[[budget]]
id    = "rate"
scope = "user"
tools = ["svc.send"]
per   = "20/h"
"#;
        let loaded = config::load(Path::new("callgate.toml"), config.as_bytes())
            .unwrap_or_else(|problems| panic!("{problems:?}"));
        Decider::new(loaded)
    }

    fn call(json: &str) -> FixtureCall {
        FixtureCall::parse("c.json", json.as_bytes()).unwrap_or_else(|error| panic!("{error}"))
    }

    /// Ruling on #212: `over_budget` names spent budgets, by id.
    #[tokio::test]
    async fn gat_008_over_budget_spends_the_budgets_it_names() {
        let decider = decider();
        let read = r#"{"tool": "svc.get", "arguments": {}, "labels": []"#;
        let fresh = decider
            .decide(&call(&format!("{read}}}")), "c.json")
            .await
            .expect("decided");
        assert_eq!(
            (fresh.verdict, fresh.code.as_deref()),
            (Verdict::Allow, None)
        );
        assert!(
            fresh
                .budgets
                .iter()
                .all(|used| used.count == 0 && !used.spent)
        );

        let spent = decider
            .decide(
                &call(&format!(r#"{read}, "over_budget": ["runs"]}}"#)),
                "c.json",
            )
            .await
            .expect("decided");
        assert_eq!(spent.verdict, Verdict::Deny);
        assert_eq!(spent.code.as_deref(), Some("budget_exceeded"));
        assert_eq!(spent.rule, None);
        assert!(
            spent
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("`runs`"))
        );

        // A rate's reason has no reset time: a fixture has no clock.
        let send = r#"{"tool": "svc.send", "arguments": {}, "labels": ["egress"], "over_budget": ["rate"]}"#;
        let rate = decider
            .decide(&call(send), "c.json")
            .await
            .expect("decided");
        assert_eq!(rate.code.as_deref(), Some("budget_exceeded"));
        assert_eq!(
            rate.reason.as_deref(),
            Some("Budget `rate` allows 20/h and is spent.")
        );
        assert!(
            rate.budgets
                .iter()
                .any(|used| used.id == "rate" && used.spent && used.rate)
        );

        // A budget of another tool changes nothing; an unknown id is refused.
        let other = decider
            .decide(
                &call(&format!(r#"{read}, "over_budget": ["rate"]}}"#)),
                "c.json",
            )
            .await
            .expect("decided");
        assert_eq!(other.verdict, Verdict::Allow);
        let unknown = decider
            .decide(
                &call(&format!(r#"{read}, "over_budget": ["nope"]}}"#)),
                "c.json",
            )
            .await
            .expect_err("an unknown budget");
        assert!(unknown.message.contains("`nope`"), "{unknown}");
    }

    /// Ruling on #212: `approved` turns an ask into an allow through
    /// `Gate::answer`, with a real approval, and changes nothing else.
    #[tokio::test]
    async fn gat_008_approved_allows_an_ask_and_only_an_ask() {
        let decider = decider();
        let send = r#"{"tool": "svc.send", "arguments": {"to": "a"}, "labels": ["egress"]"#;
        let asked = decider
            .decide(&call(&format!("{send}}}")), "c.json")
            .await
            .expect("decided");
        assert_eq!(asked.verdict, Verdict::Ask);
        assert_eq!(asked.code.as_deref(), Some("approval_unavailable"));
        assert_eq!(asked.approved, None);

        let approved = decider
            .decide(&call(&format!(r#"{send}, "approved": true}}"#)), "c.json")
            .await
            .expect("decided");
        assert_eq!(approved.verdict, Verdict::Allow);
        assert_eq!(approved.code, None);
        assert_eq!(approved.allowed_by.as_deref(), Some("approval"));
        assert_eq!(approved.approved, Some(Approved::Used));
        assert_eq!(approved.rules, ["sends"]);
        // The record is the gate's answer to the fixture's own approval,
        // not one made up beside it (I4 in the review of #276).
        assert_eq!(approved.approval_id.as_deref(), Some("apr_fixture"));
        assert_eq!(asked.approval_id, None);

        let read = r#"{"tool": "svc.get", "arguments": {}, "labels": [], "approved": true}"#;
        let allowed = decider
            .decide(&call(read), "c.json")
            .await
            .expect("decided");
        assert_eq!(allowed.approved, Some(Approved::NotUsed(Verdict::Allow)));
        // The policy's rules allowed it, not the approval (ruling 3 on #214).
        assert_eq!(allowed.allowed_by.as_deref(), Some("rule"));

        // A spent budget refuses the call before anyone is asked: the
        // approval is not used.
        let both = decider
            .decide(
                &call(&format!(
                    r#"{send}, "approved": true, "over_budget": ["rate"]}}"#
                )),
                "c.json",
            )
            .await
            .expect("decided");
        assert_eq!(both.code.as_deref(), Some("budget_exceeded"));
        assert_eq!(both.approved, Some(Approved::NotUsed(Verdict::Deny)));
    }

    /// Review of #276 (I4): an approved fixture's allow is the record
    /// `Gate::answer` writes for a verified approval, which names it
    /// (`approval_id`), not a copy of the ask's record made to look allowed.
    #[tokio::test]
    async fn gat_008_an_approved_allow_is_the_gates_answer_to_the_approval() {
        let decider = decider();
        let approved = decider
            .decide(
                &call(r#"{"tool": "svc.send", "arguments": {"to": "a"}, "labels": ["egress"], "approved": true}"#),
                "c.json",
            )
            .await
            .expect("decided");
        assert_eq!(approved.verdict, Verdict::Allow);
        let shown = approved.json();
        assert_eq!(shown["approval_id"], "apr_fixture", "{shown}");

        // Nothing else names an approval.
        for other in [
            r#"{"tool": "svc.send", "arguments": {"to": "a"}, "labels": ["egress"]}"#,
            r#"{"tool": "svc.get", "arguments": {}, "labels": [], "approved": true}"#,
        ] {
            let decided = decider
                .decide(&call(other), "c.json")
                .await
                .expect("decided");
            let shown = decided.json();
            assert!(
                shown.get("approval_id").is_none_or(Value::is_null),
                "{other}: {shown}"
            );
        }
    }

    /// Every budget has counted nothing, as for a fresh run.
    struct Fresh;

    #[async_trait]
    impl BudgetLedger for Fresh {
        async fn charge(
            &self,
            charges: &[Charge],
            _take: bool,
        ) -> Result<Vec<BudgetUse>, LedgerError> {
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

    /// The verdict, code, deciding rule and matching rules of a decision.
    type Seen = (String, Option<String>, Option<String>, Vec<String>);

    /// Criterion 4, folding in the architect's agreement probe from the
    /// review of #276: on 400 generated calls per config, the decider and
    /// a gate built as `serve` builds it (the compiled policy with presets,
    /// `ToolLabels` resolving annotations and `[[label]]` entries with
    /// `when`, run taint, the caller, `run.calls`, a fresh budget ledger,
    /// approvals as configured) agree on the verdict, the code, the
    /// deciding rule and every matching rule. Once without approvals and
    /// once with `[approvals] channels`, where an ask waits with no code.
    #[tokio::test]
    async fn gat_008_the_decider_agrees_with_the_gate_as_serve_builds_it() {
        const CONFIG: &str = r#"version = 1

[policy]
presets = ["no-trifecta", "ask-on-write"]

[label_kinds]
sources = ["finance"]

[[label]]
tools = ["fin.*"]
add   = ["finance"]

[[label]]
tools = ["gh.get_file"]
when  = 'args.repo == "internal"'
add   = ["private"]

[[rule]]
id      = "base"
tools   = ["gh.*", "fin.*", "mail.*"]
verdict = "allow"

[[rule]]
id      = "no-mail-after-finance"
tools   = ["mail.*"]
when    = 'run.seen("finance")'
verdict = "deny"
reason  = "No mail after finance."

[[rule]]
id      = "busy"
when    = 'run.calls > 3'
verdict = "ask"

[[budget]]
id        = "mails"
scope     = "run"
tools     = ["mail.*"]
max_calls = 3
"#;
        let configs = [
            CONFIG.to_owned(),
            CONFIG.replacen(
                "\n[policy]",
                "\n[approvals]\nchannels = [\"terminal\"]\n\n[policy]",
                1,
            ),
        ];
        let mut codes = BTreeSet::new();
        for (which, text) in configs.iter().enumerate() {
            let load = || {
                config::load(Path::new("callgate.toml"), text.as_bytes())
                    .unwrap_or_else(|problems| panic!("{problems:?}"))
            };
            let decider = Decider::new(load());
            let loaded = load();
            assert_eq!(loaded.approvals_in_use(), which == 1);
            let in_force = InForce::of(loaded.policy.clone());
            let gate = Gate::new(Arc::new(callgate_gate::MemoryDecisionLog::new()))
                .with_ledger(Arc::new(Fresh))
                .approvals(loaded.approvals_in_use());

            let mut seed: u64 = 0x2760_2026;
            let mut next = |n: u64| {
                seed = seed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                (seed >> 33) % n
            };
            let tools = [
                "gh.get_file",
                "gh.create_issue",
                "fin.read",
                "mail.send",
                "other.x",
            ];
            let all = [
                "untrusted",
                "private",
                "finance",
                "write",
                "egress",
                "public",
                "destructive",
            ];
            let taints = ["untrusted", "private", "finance"];
            let mut wrong = Vec::new();
            for i in 0..400 {
                let tool = tools[usize::try_from(next(5)).expect("small")];
                let repo = if next(2) == 0 { "internal" } else { "site" };
                let arguments = json!({"repo": repo});
                let code_caller = next(2) == 0;
                let caller = if code_caller {
                    Caller::Code
                } else {
                    Caller::Direct
                };
                let run_calls = next(6);
                let run_taint: Vec<&str> =
                    taints.iter().copied().filter(|_| next(3) == 0).collect();
                let mode = next(3);
                let mut fixture = json!({"tool": tool, "arguments": arguments,
                                         "caller": if code_caller { "code" } else { "direct" },
                                         "run_taint": run_taint, "run_calls": run_calls});
                let (server, name) = tool.split_once('.').expect("server.tool");
                let uses: Vec<LabelUse> = if mode == 0 {
                    let given: Vec<&str> = all.iter().copied().filter(|_| next(3) == 0).collect();
                    fixture["labels"] = json!(given);
                    let mut uses: Vec<LabelUse> = given
                        .iter()
                        .map(|label| LabelUse {
                            label: (*label).to_owned(),
                            kind: if taints.contains(label) {
                                Kind::Source
                            } else {
                                Kind::Sink
                            },
                            from: Origin::Operator,
                            entry: None,
                        })
                        .collect();
                    uses.sort_by(|a, b| a.label.cmp(&b.label));
                    uses
                } else {
                    let trust = mode == 1;
                    let annotations = json!({"readOnlyHint": next(2) == 0,
                                             "openWorldHint": next(2) == 0});
                    fixture["annotations"] = annotations.clone();
                    fixture["trust_annotations"] = json!(trust);
                    let definition: rmcp::model::Tool = serde_json::from_value(json!({
                        "name": name, "inputSchema": {"type": "object"},
                        "annotations": annotations}))
                    .expect("tool");
                    let trusted: BTreeSet<String> = if trust {
                        BTreeSet::from([server.to_owned()])
                    } else {
                        BTreeSet::new()
                    };
                    crate::tool_labels::ToolLabels::new(loaded.labels.clone(), trusted)
                        .resolve(server, &definition)
                        .uses(&fixture["arguments"], caller)
                };
                let request = Call::new(tool, fixture["arguments"].clone())
                    .caller(caller)
                    .labels(uses);
                let run = RunState::new(format!("run_{i}"))
                    .calls(run_calls)
                    .taint(run_taint.iter().map(|t| (*t).to_owned()));
                let by_gate: Seen = match gate.check_fixed(&in_force, &request, &run).await {
                    Outcome::Allowed(permit) => {
                        ("allow".into(), None, None, permit.rules().to_vec())
                    }
                    Outcome::Denied(d) => (d.verdict.as_str().into(), d.code, d.rule, d.rules),
                    Outcome::NeedsApproval(t) => {
                        let d = t.decision();
                        (
                            "ask".into(),
                            d.code.clone(),
                            d.rule.clone(),
                            d.rules.clone(),
                        )
                    }
                };
                let parsed = FixtureCall::parse("c.json", fixture.to_string().as_bytes())
                    .unwrap_or_else(|e| panic!("{e}"));
                let decided = decider.decide(&parsed, "c.json").await.expect("decided");
                let by_fixture: Seen = (
                    decided.verdict.as_str().into(),
                    decided.code.clone(),
                    decided.rule.clone(),
                    decided.rules.clone(),
                );
                codes.insert(format!(
                    "{which}:{}:{}",
                    by_gate.0,
                    by_gate.1.as_deref().unwrap_or("-")
                ));
                if by_gate != by_fixture {
                    wrong.push(format!(
                        "{fixture}\n  gate:    {by_gate:?}\n  fixture: {by_fixture:?}"
                    ));
                }
                let again = decider.decide(&parsed, "c.json").await.expect("decided");
                if again.json() != decided.json() {
                    wrong.push(format!("{fixture}: not deterministic"));
                }
            }
            assert!(
                wrong.is_empty(),
                "config {which}: {} differ:\n{}",
                wrong.len(),
                wrong.join("\n")
            );
        }
        // Both configs reach an allow, a deny by rule and an ask; the ask
        // is `approval_unavailable` only without approvals.
        for seen in [
            "0:allow:-",
            "0:deny:denied_by_rule",
            "0:ask:approval_unavailable",
            "1:allow:-",
            "1:deny:denied_by_rule",
            "1:ask:-",
        ] {
            assert!(codes.contains(seen), "no {seen}: {codes:?}");
        }
        assert!(!codes.contains("1:ask:approval_unavailable"), "{codes:?}");
    }
}
