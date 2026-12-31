//! An approver's answer, as every channel carries it (APP-005; interface.md,
//! "Approval callback"; rulings on #217): the callback's POSTed body,
//! `approvals watch --json`'s input lines, and the MCP channel's form, once
//! mapped onto it. Answers come from outside callgate, so they are parsed
//! strictly ([`AnswerForm::parse`]): at most [`MAX_ANSWER_BYTES`], JSON
//! objects with no key repeated at any depth and only the keys the form
//! has, each of its type. Then the answer is held to the request it answers
//! ([`AnswerForm::check`]): a grant names an item that asked and offers a
//! grant, at most once, takes a scope the item offers, constrains only
//! keys the request offered, and expires within its scope's cap. Anything else refuses the whole answer with `invalid_answer`, and
//! the request stays pending.
//!
//! A grant constrains by key (finding 6 of the architect's review of
//! #273): the value it keeps for a key is always the call's own, taken by
//! callgate (APP-004 applies it). A value the answer echoes, the call's or
//! the shown one, cut and escaped, or any other, is not read.

use std::collections::{BTreeSet, HashSet};
use std::fmt;
use std::time::Duration;

use callgate_journal::ApprovalRow;
use callgate_proto::private_key::private_key;
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

/// The longest answer read, in bytes (interface.md: 64 KiB).
pub const MAX_ANSWER_BYTES: usize = 64 * 1024;

/// The most grant entries one answer carries: one for every site a plan's
/// request can show and offer a grant on, its bound sites and its listed
/// ones (G5 of the review of `8d148ea7` on #289).
pub const MAX_GRANTS: usize =
    callgate_gate::approvals::MAX_BOUND_SITES + callgate_gate::approvals::MAX_LISTED_SITES;

/// The cap of a `conversation` grant: `[taint] conversation_ttl`'s default.
/// The key has no effect until GAT-005 (Phase 2), and the cap follows it
/// then.
pub(crate) const CONVERSATION_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// The longest approval id read, in characters.
const MAX_ID_CHARS: usize = 64;

/// The longest a `run` grant may last: a grant ends with its run anyway,
/// and no run lasts longer than callgate's longest timeout.
pub(crate) const RUN_CAP: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// How long a grant lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Until the run ends.
    Run,
    /// For the conversation, until it expires.
    Conversation,
}

/// One grant an answer asks for (APP-004 makes and applies it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The request item it answers, from 1.
    pub item: u32,
    /// How long it lasts.
    pub scope: Scope,
    /// Equalities on top-level arguments, by key, a subset of what was
    /// offered. The values are the answer's, which callgate does not read:
    /// a grant keeps the call's own value for each key.
    pub constraints: Map<String, Value>,
    /// How long it lasts, if the answer says.
    pub expires: Option<Duration>,
}

/// What an answer says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Approve the request, with a grant per entry (none for a plain
    /// approval).
    Approve(Vec<Grant>),
    /// Deny it.
    Deny,
}

/// An answer, parsed: the request it names and what it says. A `grant`
/// answer is an approval with one grant (ruling of 2026-11-09 on #217).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnswerForm {
    /// The request it answers.
    pub id: String,
    /// What it says.
    pub verdict: Verdict,
}

/// Why an answer was refused: `invalid_answer` and why, never quoting the
/// answer's values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnswerRefused {
    message: String,
    /// Which refusal of [`AnswerForm::check`] it is, when it is one.
    check: Option<CheckRefusal>,
}

/// Each way [`AnswerForm::check`] refuses an answer, by a fixed name (APP-005,
/// #676; 8245363604): the MCP channel tells a 2025-era client asked once
/// more why, from a closed list, and needs the refusal it is, not its text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckRefusal {
    /// The answer's `id` is not the request's.
    NotTheRequest,
    /// An item has more than one grant entry.
    ItemTwice,
    /// The request has no such item.
    NoSuchItem,
    /// The item did not ask, so it takes no grant.
    DidNotAsk,
    /// The item offers no grant.
    OffersNoGrant,
    /// The item offers no grant of that scope.
    ScopeNotOffered,
    /// The grant names constraints the item was not offered as they are.
    ConstraintsNotOffered,
    /// The grant expires past its scope's cap.
    PastCap,
}

impl CheckRefusal {
    /// Every kind, in the order `check` tests them.
    #[cfg(test)]
    pub const ALL: [CheckRefusal; 8] = [
        CheckRefusal::NotTheRequest,
        CheckRefusal::ItemTwice,
        CheckRefusal::NoSuchItem,
        CheckRefusal::DidNotAsk,
        CheckRefusal::OffersNoGrant,
        CheckRefusal::ScopeNotOffered,
        CheckRefusal::ConstraintsNotOffered,
        CheckRefusal::PastCap,
    ];

    /// Its fixed name, for a log line.
    pub fn name(self) -> &'static str {
        match self {
            CheckRefusal::NotTheRequest => "not_the_request",
            CheckRefusal::ItemTwice => "item_twice",
            CheckRefusal::NoSuchItem => "no_such_item",
            CheckRefusal::DidNotAsk => "did_not_ask",
            CheckRefusal::OffersNoGrant => "offers_no_grant",
            CheckRefusal::ScopeNotOffered => "scope_not_offered",
            CheckRefusal::ConstraintsNotOffered => "constraints_not_offered",
            CheckRefusal::PastCap => "past_cap",
        }
    }
}

impl AnswerRefused {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            check: None,
        }
    }

    /// A refusal of [`AnswerForm::check`], of `kind`.
    fn checked(kind: CheckRefusal, message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            check: Some(kind),
        }
    }

    /// Which refusal of [`AnswerForm::check`] it is, when it is one.
    pub fn check_refusal(&self) -> Option<CheckRefusal> {
        self.check
    }

    /// A refusal of `kind`, as `check` gives it for item 7 (test builds
    /// only).
    #[cfg(test)]
    pub(crate) fn of_kind(kind: CheckRefusal) -> Self {
        Self::checked(kind, format!("item 7: {}", kind.name()))
    }

    /// The code every channel gives a refused answer.
    pub fn code(&self) -> &'static str {
        "invalid_answer"
    }

    /// Why, for the approver.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for AnswerRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.message)
    }
}

impl std::error::Error for AnswerRefused {}

// TRU-003: an answer comes from the approver's screen, a terminal or a
// client; fuzzed by `approval_answer`.
impl callgate_proto::UntrustedParser for AnswerForm {}

impl AnswerForm {
    /// `bytes`, parsed strictly as an answer: one JSON object, at most
    /// [`MAX_ANSWER_BYTES`], with no key repeated at any depth (finding 7 of
    /// the review of #273), with `id` and `answer` and only the keys that
    /// answer takes.
    pub fn parse(bytes: &[u8]) -> Result<Self, AnswerRefused> {
        if bytes.len() > MAX_ANSWER_BYTES {
            return Err(AnswerRefused::new(format!(
                "the answer is over {} KiB",
                MAX_ANSWER_BYTES / 1024
            )));
        }
        let not_json = || AnswerRefused::new("the answer is not a JSON object");
        // It can read as another value, or not at all (#588).
        if let Some(name) = private_key(bytes) {
            return Err(AnswerRefused::new(format!(
                "the answer has a key serde_json keeps for itself, `{name}`"
            )));
        }
        // A repeated key would otherwise read as its last value.
        serde_json::from_slice::<NoRepeatedKey>(bytes).map_err(|error| {
            if error.is_data() {
                AnswerRefused::new("the answer repeats a key")
            } else {
                not_json()
            }
        })?;
        let value: Value = serde_json::from_slice(bytes).map_err(|_| not_json())?;
        Self::from_value(&value)
    }

    /// `value`, as [`parse`](Self::parse) reads it.
    pub fn from_value(value: &Value) -> Result<Self, AnswerRefused> {
        let object = value
            .as_object()
            .ok_or_else(|| AnswerRefused::new("the answer is not a JSON object"))?;
        let id = match object.get("id") {
            Some(Value::String(id))
                if !id.is_empty()
                    && id.chars().count() <= MAX_ID_CHARS
                    && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') =>
            {
                id.clone()
            }
            Some(_) => return Err(AnswerRefused::new("`id` is not an approval id")),
            None => return Err(AnswerRefused::new("the answer has no `id`")),
        };
        let verdict = match object.get("answer").and_then(Value::as_str) {
            Some("approve") => {
                only(object, &["id", "answer", "grants"])?;
                let grants = match object.get("grants") {
                    None => Vec::new(),
                    Some(Value::Array(entries)) => {
                        if entries.len() > MAX_GRANTS {
                            return Err(AnswerRefused::new(format!(
                                "the answer has more than {MAX_GRANTS} grant entries"
                            )));
                        }
                        entries
                            .iter()
                            .map(|entry| {
                                let entry = entry.as_object().ok_or_else(|| {
                                    AnswerRefused::new("a grant entry is not an object")
                                })?;
                                only(entry, &["item", "scope", "constraints", "expires"])?;
                                grant(entry)
                            })
                            .collect::<Result<Vec<_>, _>>()?
                    }
                    Some(_) => return Err(AnswerRefused::new("`grants` is not an array")),
                };
                Verdict::Approve(grants)
            }
            Some("deny") => {
                only(object, &["id", "answer"])?;
                Verdict::Deny
            }
            Some("grant") => {
                only(
                    object,
                    &["id", "answer", "item", "scope", "constraints", "expires"],
                )?;
                Verdict::Approve(vec![grant(object)?])
            }
            Some(_) => {
                return Err(AnswerRefused::new(
                    "`answer` is not one of `approve`, `deny` and `grant`",
                ));
            }
            None => return Err(AnswerRefused::new("the answer has no `answer`")),
        };
        Ok(Self { id, verdict })
    }

    /// The answer in interface.md's form, as [`parse`](Self::parse) reads
    /// it: a `grant` answer is written as `approve` with its one grant, which
    /// reads back the same.
    pub fn to_json(&self) -> Value {
        match &self.verdict {
            Verdict::Deny => serde_json::json!({"id": self.id, "answer": "deny"}),
            Verdict::Approve(grants) if grants.is_empty() => {
                serde_json::json!({"id": self.id, "answer": "approve"})
            }
            Verdict::Approve(grants) => {
                let grants: Vec<Value> = grants
                    .iter()
                    .map(|grant| {
                        let mut entry = serde_json::json!({
                            "item": grant.item,
                            "scope": match grant.scope {
                                Scope::Run => "run",
                                Scope::Conversation => "conversation",
                            },
                            "constraints": grant.constraints,
                        });
                        if let Some(expires) = grant.expires {
                            let ms = expires.as_millis();
                            entry["expires"] = Value::String(if ms % 1000 == 0 {
                                format!("{}s", ms / 1000)
                            } else {
                                format!("{ms}ms")
                            });
                        }
                        entry
                    })
                    .collect();
                serde_json::json!({"id": self.id, "answer": "approve", "grants": grants})
            }
        }
    }

    /// The answer held to `row`, the request it answers, with `[taint]
    /// conversation_ttl` as the cap of a conversation grant: it names that
    /// request, and each grant entry is one the request can take (module
    /// docs). The whole answer is refused if any entry is not.
    pub fn check(
        &self,
        row: &ApprovalRow,
        conversation_ttl: Duration,
    ) -> Result<(), AnswerRefused> {
        if self.id != row.approval_id {
            return Err(AnswerRefused::checked(
                CheckRefusal::NotTheRequest,
                "the answer's `id` is not the request's",
            ));
        }
        let Verdict::Approve(grants) = &self.verdict else {
            return Ok(());
        };
        let mut seen = BTreeSet::new();
        for grant in grants {
            if !seen.insert(grant.item) {
                return Err(AnswerRefused::checked(
                    CheckRefusal::ItemTwice,
                    format!("item {} has more than one grant entry", grant.item),
                ));
            }
            let Some(item) = row.items.iter().find(|item| item.item == grant.item) else {
                return Err(AnswerRefused::checked(
                    CheckRefusal::NoSuchItem,
                    format!("the request has no item {}", grant.item),
                ));
            };
            if item.detail["verdict"] != "ask" {
                return Err(AnswerRefused::checked(
                    CheckRefusal::DidNotAsk,
                    format!("item {} did not ask, so it takes no grant", grant.item),
                ));
            }
            // An item offers a grant only for scopes that can cover a later
            // call, and none when what it shows and what it would grant
            // differ (F5 to F7 of the review of #289).
            let Some(offered) = offer(&item.detail) else {
                return Err(AnswerRefused::checked(
                    CheckRefusal::OffersNoGrant,
                    format!("item {} offers no grant", grant.item),
                ));
            };
            if !scopes(&item.detail).contains(&grant.scope) {
                return Err(AnswerRefused::checked(
                    CheckRefusal::ScopeNotOffered,
                    format!("item {} offers no grant of that scope", grant.item),
                ));
            }
            // By key: the value is the call's own (finding 6).
            if granted_constraints(&item.detail, &offered, &grant.constraints).is_err() {
                // The key is the approver's: not quoted.
                return Err(AnswerRefused::checked(
                    CheckRefusal::ConstraintsNotOffered,
                    format!(
                        "item {}'s grant names constraints it was not offered as they are",
                        grant.item
                    ),
                ));
            }
            let cap = match grant.scope {
                Scope::Run => RUN_CAP,
                Scope::Conversation => conversation_ttl,
            };
            if grant.expires.is_some_and(|expires| expires > cap) {
                return Err(AnswerRefused::checked(
                    CheckRefusal::PastCap,
                    format!("item {}'s grant expires past its scope's cap", grant.item),
                ));
            }
        }
        Ok(())
    }
}

/// The constraints a grant of the item with `detail` keeps, from what the
/// answer named (`named`, by key) and what the item `offered`: each value is
/// the call's own (finding 6 of the review of #273). A plan's item takes its
/// whole offer or none (G2 of the review of `8d148ea7` on #289), so an
/// answer that names nothing takes the whole offer, and one that names keys
/// must name exactly the offered ones (item 4 of the review of `2d47678b`).
/// Another item keeps the named keys, each of which must be offered. `Err`
/// when the answer names what was not offered as it is.
pub(crate) fn granted_constraints(
    detail: &Value,
    offered: &Map<String, Value>,
    named: &Map<String, Value>,
) -> Result<Map<String, Value>, ()> {
    if detail["plan"].is_object() {
        let whole = named.is_empty()
            || (named.len() == offered.len() && named.keys().all(|key| offered.contains_key(key)));
        return if whole { Ok(offered.clone()) } else { Err(()) };
    }
    named
        .keys()
        .map(|key| {
            offered
                .get(key)
                .map(|value| (key.clone(), value.clone()))
                .ok_or(())
        })
        .collect()
}

/// A text that is not the item numbers of items that offer a grant
/// ([`item_numbers`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotItemNumbers;

/// The item numbers a grant names (`2,5`), as the request's message labels
/// them (items 1 and 6 of the review of `2d47678b` on #289): digits only,
/// without a leading zero, each one of `offering`, none twice, joined by
/// `,`. The one parser of them, for the MCP form's `items` and the
/// terminal's prompt. `Err` for anything else.
pub fn item_numbers(text: &str, offering: &[u32]) -> Result<Vec<u32>, NotItemNumbers> {
    let mut numbers: Vec<u32> = Vec::new();
    for part in text.split(',') {
        let canonical = !part.is_empty()
            && part.len() <= 9
            && part.bytes().all(|byte| byte.is_ascii_digit())
            && !(part.len() > 1 && part.starts_with('0'));
        if !canonical {
            return Err(NotItemNumbers);
        }
        let number: u32 = part.parse().map_err(|_| NotItemNumbers)?;
        if !offering.contains(&number) || numbers.contains(&number) {
            return Err(NotItemNumbers);
        }
        numbers.push(number);
    }
    Ok(numbers)
}

/// The constraints a request item offers a grant on (APP-004), from the
/// item's `detail`, or `None` when it offers no grant: no scope can cover a
/// later call (`detail.scopes`, F1 and F7 of the review of #289), or two of
/// its keys read the same (F6). Else an equality on each shown top-level
/// argument whose value is a string, a number or a boolean shown whole,
/// with the call's value, at most [`MAX_SHOWN_ARGUMENTS`] (F5;
/// [`offer_constraints`]). An argument the host's redaction touched
/// (`detail.redacted`) is offered to no one, whatever its shown value looks
/// like: nobody can see it (finding 6 of the review of #273). Nor is a
/// plan site's dynamic argument (`detail.dynamic`, APP-001), whose shown
/// value is its expression's text. A plan's site offers none at all when
/// its offer is not shown whole ([`offer_shown_whole`]; G2 and G3 of the
/// review of `8d148ea7` on #289).
///
/// [`offer_shown_whole`]: callgate_gate::approvals::offer_shown_whole
/// [`MAX_SHOWN_ARGUMENTS`]: callgate_gate::approvals::MAX_SHOWN_ARGUMENTS
/// [`offer_constraints`]: callgate_gate::approvals::offer_constraints
pub fn offer(detail: &Value) -> Option<Map<String, Value>> {
    // An item whose offer the request left out to stay under the
    // callback's limit (item 3 of the review of `2d47678b` on #289).
    if scopes(detail).is_empty() || detail["offer_left_out"] == Value::Bool(true) {
        return None;
    }
    // A plan's item from before #403 has no `positional`: its `arguments`
    // may key a position `#1` or a mapping `**`, which cannot be told from a
    // property of that name, so it offers no grant (refused closed). Its
    // plan is still answered, and approving it binds as before.
    if detail["plan"].is_object() && detail.get("positional").is_none() {
        return None;
    }
    let redacted: HashSet<&str> = ["redacted", "dynamic"]
        .iter()
        .filter_map(|key| detail[*key].as_array())
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    // A plan site's line shows its positions ahead of its keywords, out of
    // one budget: only keywords the line shows are offered (item 2 of the
    // architect's source read of #509).
    let positions = detail["positional"].as_array().map_or(0, Vec::len);
    let offered = callgate_gate::approvals::offer_constraints_after(
        &detail["arguments"],
        &redacted,
        positions,
    )?;
    // A plan's site offers a grant only when its offer is shown whole (G2
    // and G3 of the review of `8d148ea7`), a literal the line would cut
    // included (the architect's answer 1 on #289, 15:30): the text, the
    // body and this check all read this one answer.
    if detail["plan"].is_object()
        && (!callgate_gate::approvals::offer_shown_whole(&offered)
            || callgate_gate::approvals::offer_leaves_cut_after(
                &detail["arguments"],
                &redacted,
                positions,
            ))
    {
        return None;
    }
    Some(offered)
}

/// The scopes a grant of a request item is offered in: its [`scopes`] when
/// it [`offer`]s a grant at all, else none. Every form of the request (the
/// callback's body, the MCP form, the terminal's text) shows these, so no
/// form offers a grant the engine would refuse (the tester's finding at
/// `27bc922d` on #289: two keys that read the same offer no grant, and the
/// body still gave their scopes).
pub fn offered_scopes(detail: &Value) -> Vec<Scope> {
    if offer(detail).is_none() {
        return Vec::new();
    }
    scopes(detail)
}

/// The scopes a request item's grant may take (`detail.scopes`, F1 and F7
/// of the review of #289): `run` for a script's call, `conversation` for a
/// call whose run has a conversation of its own. An item kept with none
/// offers no grant.
pub fn scopes(detail: &Value) -> Vec<Scope> {
    detail["scopes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|scope| match scope.as_str() {
            Some("run") => Some(Scope::Run),
            Some("conversation") => Some(Scope::Conversation),
            _ => None,
        })
        .collect()
}

/// A JSON value read only to find a key repeated in an object, at any
/// depth: deserializing it fails there (finding 7 of the review of #273),
/// with an error that names the key. `policy explain`'s call file is read
/// with it too (GAT-008).
pub(crate) struct NoRepeatedKey;

impl<'de> Deserialize<'de> for NoRepeatedKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(NoRepeatedKey)
    }
}

impl<'de> Visitor<'de> for NoRepeatedKey {
    type Value = NoRepeatedKey;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_str<E>(self, _: &str) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_unit<E>(self) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self, A::Error> {
        while seq.next_element::<NoRepeatedKey>()?.is_some() {}
        Ok(self)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self, A::Error> {
        let mut keys = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if keys.contains(&key) {
                return Err(serde::de::Error::custom(format!("repeated key `{key}`")));
            }
            keys.insert(key);
            map.next_value::<NoRepeatedKey>()?;
        }
        Ok(self)
    }
}

/// `object` holds only `keys`.
fn only(object: &Map<String, Value>, keys: &[&str]) -> Result<(), AnswerRefused> {
    match object.keys().find(|key| !keys.contains(&key.as_str())) {
        // The key is the approver's: not quoted.
        Some(_) => Err(AnswerRefused::new(format!(
            "the answer has a key this form does not take; it takes {}",
            keys.iter()
                .map(|key| format!("`{key}`"))
                .collect::<Vec<_>>()
                .join(", ")
        ))),
        None => Ok(()),
    }
}

/// One grant: `item`, `scope`, and optional `constraints` and `expires`.
fn grant(object: &Map<String, Value>) -> Result<Grant, AnswerRefused> {
    let item = object
        .get("item")
        .and_then(Value::as_u64)
        .and_then(|item| u32::try_from(item).ok())
        .filter(|item| *item >= 1)
        .ok_or_else(|| AnswerRefused::new("a grant's `item` is not an item number"))?;
    let scope = match object.get("scope").and_then(Value::as_str) {
        Some("run") => Scope::Run,
        Some("conversation") => Scope::Conversation,
        _ => {
            return Err(AnswerRefused::new(
                "a grant's `scope` is not `run` or `conversation`",
            ));
        }
    };
    let constraints = match object.get("constraints") {
        None => Map::new(),
        Some(Value::Object(constraints)) => constraints.clone(),
        Some(_) => {
            return Err(AnswerRefused::new(
                "a grant's `constraints` is not an object",
            ));
        }
    };
    let expires = match object.get("expires") {
        None => None,
        Some(Value::String(text)) => Some(
            crate::config::parse_duration(text)
                .filter(|duration| !duration.is_zero())
                .ok_or_else(|| AnswerRefused::new("a grant's `expires` is not a duration"))?,
        ),
        Some(_) => return Err(AnswerRefused::new("a grant's `expires` is not a duration")),
    };
    Ok(Grant {
        item,
        scope,
        constraints,
        expires,
    })
}

#[cfg(test)]
mod tests {
    use callgate_journal::{ApprovalItem, ApprovalState};
    use serde_json::json;

    use super::*;

    fn row() -> ApprovalRow {
        ApprovalRow {
            approval_id: "apr_1".into(),
            run_id: "run_1".into(),
            user: "local".into(),
            kind: "call".into(),
            text: String::new(),
            created_ms: 0,
            expires_at_ms: 1,
            items: vec![ApprovalItem {
                item: 1,
                tool: "svc.refund".into(),
                args: String::new(),
                seal: String::new(),
                detail: json!({"verdict": "ask", "scopes": ["run", "conversation"], "redacted": ["token"], "arguments": {
                    "order": "o-1", "n": 2, "token": "[REDACTED:tok]", "nested": {"a": 1}}}),
                grant_expiry: None,
            }],
            state: ApprovalState::Pending,
            tokens: Default::default(),
            approver: None,
            channel: None,
            decided_ms: None,
        }
    }

    fn parsed(value: Value) -> Result<AnswerForm, AnswerRefused> {
        AnswerForm::parse(value.to_string().as_bytes())
    }

    const DAY: Duration = Duration::from_secs(24 * 60 * 60);

    /// Items 1 and 6 of the architect's review of `2d47678b` on #289: one
    /// parser of the item numbers a grant names, for the MCP form's `items`
    /// and the terminal's prompt. A number is written as the message labels
    /// it: digits only, no leading zero, each an item that offers a grant,
    /// none twice, joined by `,`.
    #[test]
    fn app_004_item_numbers_are_parsed_strictly() {
        let offering = [2, 3, 5];
        for (text, expected) in [
            ("3", Some(vec![3])),
            ("2,5", Some(vec![2, 5])),
            ("5,2,3", Some(vec![5, 2, 3])),
            ("03", None),
            ("0", None),
            ("1", None),
            ("4", None),
            ("", None),
            ("3,", None),
            (",3", None),
            ("3,,5", None),
            (" 3", None),
            ("3 ", None),
            ("3, 5", None),
            ("3,3", None),
            ("+3", None),
            ("-3", None),
            ("3.0", None),
            ("x", None),
            ("\u{663}", None),
            ("1234567890", None),
            ("99999999999999999999", None),
        ] {
            assert_eq!(item_numbers(text, &offering).ok(), expected, "{text:?}");
        }
    }

    /// G5 of the architect's review of `8d148ea7` on #289: an answer may
    /// grant every site a plan can show (its bound and its listed sites), and
    /// no more.
    #[test]
    fn app_004_an_answer_holds_a_grant_for_every_site_a_plan_shows() {
        use callgate_gate::approvals::{MAX_BOUND_SITES, MAX_LISTED_SITES};
        assert_eq!(MAX_GRANTS, MAX_BOUND_SITES + MAX_LISTED_SITES);
        let answer = |entries: usize| {
            let grants: Vec<Value> = (1..=entries)
                .map(|item| json!({"item": item, "scope": "run", "constraints": {}}))
                .collect();
            parsed(json!({"id": "apr_1", "answer": "approve", "grants": grants}))
        };
        assert!(answer(MAX_GRANTS).is_ok(), "an entry for every site");
        assert!(answer(MAX_GRANTS + 1).is_err(), "one entry past it");
    }

    #[test]
    fn app_005_the_answer_forms_parse() {
        let approve = parsed(json!({"id": "apr_1", "answer": "approve"})).expect("approve");
        assert_eq!(approve.verdict, Verdict::Approve(Vec::new()));
        let deny = parsed(json!({"id": "apr_1", "answer": "deny"})).expect("deny");
        assert_eq!(deny.verdict, Verdict::Deny);
        let grant = parsed(
            json!({"id": "apr_1", "answer": "grant", "item": 1, "scope": "run",
                                   "constraints": {"order": "o-1"}, "expires": "1h"}),
        )
        .expect("grant");
        let Verdict::Approve(grants) = &grant.verdict else {
            panic!("{grant:?}")
        };
        assert_eq!(grants[0].expires, Some(Duration::from_secs(3600)));
        grant.check(&row(), DAY).expect("offered");
        let several = parsed(json!({"id": "apr_1", "answer": "approve", "grants": [
            {"item": 1, "scope": "conversation", "constraints": {"n": 2}}]}))
        .expect("grants");
        several.check(&row(), DAY).expect("offered");
    }

    #[test]
    fn app_005_an_answer_reads_back_from_its_own_form() {
        for value in [
            json!({"id": "apr_1", "answer": "approve"}),
            json!({"id": "apr_1", "answer": "deny"}),
            json!({"id": "apr_1", "answer": "grant", "item": 2, "scope": "conversation",
                   "constraints": {"a": 1}, "expires": "1500ms"}),
            json!({"id": "apr_1", "answer": "approve", "grants": [
                {"item": 1, "scope": "run", "expires": "2d"}, {"item": 3, "scope": "run"}]}),
        ] {
            let form = parsed(value).expect("parses");
            let again = AnswerForm::parse(form.to_json().to_string().as_bytes()).expect("again");
            assert_eq!(again, form);
        }
    }

    #[test]
    fn app_005_an_answer_outside_the_form_is_refused() {
        for bad in [
            json!(null),
            json!([]),
            json!({"answer": "approve"}),
            json!({"id": "", "answer": "approve"}),
            json!({"id": "apr 1", "answer": "approve"}),
            json!({"id": 7, "answer": "approve"}),
            json!({"id": "apr_1"}),
            json!({"id": "apr_1", "answer": "maybe"}),
            json!({"id": "apr_1", "answer": "approve", "extra": 1}),
            json!({"id": "apr_1", "answer": "deny", "item": 1}),
            json!({"id": "apr_1", "answer": "grant"}),
            json!({"id": "apr_1", "answer": "grant", "item": 0, "scope": "run"}),
            json!({"id": "apr_1", "answer": "grant", "item": 1, "scope": "forever"}),
            json!({"id": "apr_1", "answer": "grant", "item": 1, "scope": "run", "constraints": []}),
            json!({"id": "apr_1", "answer": "grant", "item": 1, "scope": "run", "expires": "soon"}),
            json!({"id": "apr_1", "answer": "approve", "grants": {}}),
            json!({"id": "apr_1", "answer": "approve", "grants": [{"item": 1, "scope": "run", "x": 1}]}),
        ] {
            let refused = parsed(bad.clone()).expect_err(&bad.to_string());
            assert_eq!(refused.code(), "invalid_answer");
        }
        let many: Vec<Value> = (1..=MAX_GRANTS + 1)
            .map(|item| json!({"item": item, "scope": "run"}))
            .collect();
        assert!(parsed(json!({"id": "apr_1", "answer": "approve", "grants": many})).is_err());
        let big = format!(
            "{{\"id\":\"apr_1\",\"answer\":\"approve\",\"pad\":\"{}\"}}",
            "x".repeat(MAX_ANSWER_BYTES)
        );
        assert!(AnswerForm::parse(big.as_bytes()).is_err());
        assert!(AnswerForm::parse(b"{").is_err());
    }

    #[test]
    fn app_005_an_answer_is_held_to_its_request() {
        let check = |value: Value| parsed(value).expect("parses").check(&row(), DAY);
        assert!(
            check(json!({"id": "apr_2", "answer": "approve"})).is_err(),
            "another id"
        );
        for refused in [
            json!({"id": "apr_1", "answer": "grant", "item": 2, "scope": "run"}),
            json!({"id": "apr_1", "answer": "grant", "item": 1, "scope": "run", "constraints": {"token": "[REDACTED:tok]"}}),
            json!({"id": "apr_1", "answer": "grant", "item": 1, "scope": "run", "constraints": {"nested": {"a": 1}}}),
            json!({"id": "apr_1", "answer": "grant", "item": 1, "scope": "run", "constraints": {"other": 1}}),
            json!({"id": "apr_1", "answer": "grant", "item": 1, "scope": "conversation", "expires": "25h"}),
            json!({"id": "apr_1", "answer": "approve", "grants": [
                {"item": 1, "scope": "run"}, {"item": 1, "scope": "run"}]}),
            json!({"id": "apr_1", "answer": "approve", "grants": [
                {"item": 1, "scope": "run", "constraints": {"order": "o-1"}}, {"item": 7, "scope": "run"}]}),
        ] {
            assert!(check(refused.clone()).is_err(), "{refused}");
        }
        assert!(check(json!({"id": "apr_1", "answer": "deny"})).is_ok());
        // By key (finding 6): another value for an offered key is not read.
        assert!(
            check(json!({"id": "apr_1", "answer": "grant", "item": 1, "scope": "run", "constraints": {"order": "o-2"}}))
                .is_ok()
        );
    }

    /// `row` with one asking item whose `order` argument is `order`.
    fn asking(order: &str) -> ApprovalRow {
        let mut row = row();
        row.expires_at_ms = u64::MAX;
        row.items[0].detail = json!({"verdict": "ask", "scopes": ["run", "conversation"], "arguments": {"order": order}});
        row
    }

    /// Finding 6 of the architect's review of #273: `offer` shows each value
    /// escaped, as the request's text does. A grant that keeps an offered
    /// constraint exactly as shown (what the interactive `watch`'s grant, or
    /// a receiver, sends back) is taken, for a value with a newline: a grant
    /// constrains by key, and the value it keeps is the call's raw value.
    ///
    /// Item 8 of the architect's review of `2d47678b` on #289: a value over
    /// 200 characters, which the line shows cut, is no longer offered, and a
    /// grant that names it is refused (nobody consents to a constraint they
    /// did not see whole).
    #[test]
    fn app_005_a_grant_of_what_offer_shows_is_taken() {
        let order = "o-1\nsecond line".to_owned();
        let row = asking(&order);
        let body = crate::approvals::body::request_body(&row);
        let shown = body["items"][0]["offer"].clone();
        assert!(shown.get("order").is_some(), "not offered: {body}");
        for constraints in [shown, json!({"order": order})] {
            let answer = json!({"id": "apr_1", "answer": "grant", "item": 1,
                                "scope": "run", "constraints": constraints});
            let form = AnswerForm::from_value(&answer).expect("parses");
            let checked = form.check(&row, CONVERSATION_TTL);
            assert!(checked.is_ok(), "{constraints}: {checked:?}");
        }
        let long = "x".repeat(300);
        let row = asking(&long);
        let body = crate::approvals::body::request_body(&row);
        assert!(
            body["items"][0]["offer"].get("order").is_none(),
            "offered: {body}"
        );
        let answer = json!({"id": "apr_1", "answer": "grant", "item": 1,
                            "scope": "run", "constraints": {"order": long}});
        let form = AnswerForm::from_value(&answer).expect("parses");
        assert!(
            form.check(&row, CONVERSATION_TTL).is_err(),
            "a cut value was granted"
        );
    }

    /// Finding 7 of the architect's review of #273: a repeated key is
    /// refused at any depth, never read as its last value.
    #[test]
    fn app_005_a_repeated_key_is_refused_at_any_depth() {
        for bytes in [
            &br#"{"id":"apr_1","answer":"deny","answer":"approve"}"#[..],
            br#"{"id":"apr_1","id":"apr_2","answer":"deny"}"#,
            br#"{"id":"apr_1","answer":"grant","item":1,"scope":"run","constraints":{"order":"o-1","order":"o-1"}}"#,
            br#"{"id":"apr_1","answer":"approve","grants":[{"item":1,"item":1,"scope":"run","constraints":{}}]}"#,
        ] {
            let parsed = AnswerForm::parse(bytes);
            assert!(
                parsed.is_err(),
                "{}: {parsed:?}",
                String::from_utf8_lossy(bytes)
            );
        }
    }

    /// #588, criterion 3: an answer whose constraints hold serde_json's own
    /// key for a number is refused, wherever the key is and however it is
    /// escaped, never read as a number.
    #[test]
    fn app_005_an_answer_with_the_number_key_is_refused() {
        for constraints in [
            r#"{"$serde_json::private::Number":"12"}"#,
            r#"{"order":"o-1","$serde_json::private::Number":"x"}"#,
            r#"{"order":{"$serde_json::private::Number":"12"}}"#,
            r#"{"order":{"\u0024serde_json::private::Number":"12"}}"#,
        ] {
            let bytes = format!(
                r#"{{"id":"apr_1","answer":"grant","item":1,"scope":"run","constraints":{constraints}}}"#
            );
            let refused = AnswerForm::parse(bytes.as_bytes()).expect_err(constraints);
            // Its own reason, and nothing of the answer.
            assert!(refused.to_string().contains("a key"), "{refused}");
            assert!(!refused.to_string().contains("o-1"), "{refused}");
        }
        let fine = br#"{"id":"apr_1","answer":"grant","item":1,"scope":"run","constraints":{"order":"$serde_json::private::Number","amount":12}}"#;
        AnswerForm::parse(fine).expect("a value is no key");
    }

    /// #403, criterion 4: a plan's item from before #403 has no
    /// `positional` in its sealed detail, and its `arguments` may key a
    /// position `#1`, which cannot be told from a property of that name.
    /// It offers no grant: refused closed. The same item made since, with
    /// its positions apart, offers every keyword, `#1` included.
    #[test]
    fn app_001_a_plan_item_from_before_kinds_offers_no_grant() {
        let detail = |kinds: bool| {
            let mut detail = json!({
                "arguments": {"#1": "o-1", "amount": 5},
                "verdict": "ask",
                "scopes": ["run"],
                "dynamic": [],
                "site": {"line": 1, "column": 1},
                "context": "once",
                "bound": false,
                "literal": false,
                "plan": {"sites_total": 1, "sites_shown": 1, "unresolved": 0},
            });
            if kinds {
                detail["positional"] = json!([]);
                detail["mapping"] = json!([]);
            }
            detail
        };
        assert_eq!(
            offer(&detail(false)),
            None,
            "an item from before #403 offers"
        );
        assert_eq!(
            offer(&detail(true)).map(Value::Object),
            Some(json!({"#1": "o-1", "amount": 5}))
        );
    }
}
