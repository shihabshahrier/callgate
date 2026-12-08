//! Observed output types (TYP-004; interface.md, "Script stubs"; rulings on
//! #230). For a tool without an `outputSchema`, callgate learns a type from
//! the results it receives: [`Observed::sample`] adds one result, and
//! [`Observed::schema`] gives the type as a JSON Schema, which the stub
//! writer maps like a declared `outputSchema` and marks as observed.
//!
//! - **Types, names and counts only** (ADR-012). No value is kept: no
//!   literal, no enum. A key enters the type only once it is in 2 samples
//!   (ruling 2): 2 different results, so a key repeated in the items of one
//!   list, or in the values of one map, stays pending (H1 in the review of
//!   #278). Until then it is kept only as a salted hash of its text, with
//!   the type of its values, so a key seen in one result is written nowhere
//!   as text.
//! - **Required or not** (criterion 1, as ruled). A field in every sample
//!   of its object is required, one in 2 or more is `NotRequired`, and one
//!   in a single sample is left out.
//! - **`dict[str, T]`** (ruling 2). A level with more than [`MAX_KEYS`]
//!   distinct keys, or with a key longer than [`MAX_KEY_CHARS`] characters
//!   or holding a character the fail-safe rule does not show raw (a control
//!   or format character among them), keeps only the type of its values.
//! - **Bounded** (item 5). At most [`MAX_FIELDS`] fields per tool, pending
//!   keys counted, and nesting to [`MAX_DEPTH`], as the stub rule. Deeper is
//!   `Any`. Keys past the field bound are not tracked, and the type says so.
//! - **Order-independent** (item 4). Each sample merges into the stored type
//!   with its keys in plain text, so the same samples in any order, split
//!   across processes, give the same type. Only which keys are left out past
//!   [`MAX_FIELDS`] can depend on the order.

use std::collections::BTreeMap;

use callgate_proto::text::raw_chars;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::stubs::MAX_DEPTH;

/// Most distinct keys one level may have, pending keys counted, before it
/// becomes `dict[str, T]` (ruling 2 on #230).
pub const MAX_KEYS: usize = 50;

/// Longest key, in characters, that may enter a type; a longer one turns its
/// level into `dict[str, T]` (ruling 2 on #230).
pub const MAX_KEY_CHARS: usize = 64;

/// Most fields one tool's type tracks, pending keys counted (item 5 on #230).
pub const MAX_FIELDS: u64 = 500;

/// The samples a key needs to enter the type (ruling 2 on #230).
pub const MIN_SAMPLES: u64 = 2;

/// A salt for pending keys' hashes: random, one per store.
pub type Salt = [u8; 32];

/// One tool's observed type.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observed {
    /// Results sampled.
    results: u64,
    /// Fields tracked, named and pending, at every level.
    fields: u64,
    /// Whether a sample had a key past [`MAX_FIELDS`], left untracked.
    #[serde(default, skip_serializing_if = "is_false")]
    past_bound: bool,
    root: Node,
}

/// The types one place in a result has had.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Node {
    #[serde(default, skip_serializing_if = "is_false")]
    null: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    bool: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    int: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    float: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    str: bool,
    /// Deeper than [`MAX_DEPTH`]: `Any`.
    #[serde(default, skip_serializing_if = "is_false")]
    any: bool,
    /// A list: the type of its items, all merged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    list: Option<Box<Node>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    object: Option<Box<Object>>,
}

/// The objects one place has held.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Object {
    /// Samples in which it was an object.
    seen: u64,
    /// Keys seen in [`MIN_SAMPLES`] samples or more, by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    fields: BTreeMap<String, Field>,
    /// Keys seen once, by the salted hash of their text.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pending: BTreeMap<String, Field>,
    /// When the level became `dict[str, T]`: the type of its values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dict: Option<Box<Node>>,
}

/// One key of an object: the samples it was in, and its values' types.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Field {
    count: u64,
    node: Node,
    /// A pending key the sample being added put there: seen again in the
    /// same sample, it stays pending. Never stored, and cleared when the
    /// sample is in, so the stored type does not depend on sample order.
    #[serde(skip)]
    fresh: bool,
}

fn is_false(value: &bool) -> bool {
    !value
}

impl Observed {
    /// The type from no results.
    pub fn new() -> Observed {
        Observed::default()
    }

    /// The type stored as `text` ([`text`](Self::text)), or `None` when it
    /// does not parse.
    pub fn parse(text: &str) -> Option<Observed> {
        serde_json::from_str(text).ok()
    }

    /// The type as stored: types, field names, hashes and counts only.
    pub fn text(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// The results sampled.
    pub fn results(&self) -> u64 {
        self.results
    }

    /// Whether a sample had keys past [`MAX_FIELDS`], which are not tracked.
    pub fn past_bound(&self) -> bool {
        self.past_bound
    }

    /// Adds one result, `value`, as a script gets it: normalized and
    /// redacted. `salt` hashes the keys seen once.
    pub fn sample(&mut self, value: &Value, salt: &Salt) {
        self.results = self.results.saturating_add(1);
        let mut budget = Budget {
            fields: &mut self.fields,
            past_bound: &mut self.past_bound,
            salt,
        };
        self.root.absorb(value, 0, &mut budget);
        self.root.settle();
    }

    /// The type as a JSON Schema, which the stub writer maps as it maps an
    /// `outputSchema`: `None` before any result.
    pub fn schema(&self) -> Option<Value> {
        (self.results > 0).then(|| self.root.schema())
    }
}

/// What a sample may still add, and the salt for pending keys.
struct Budget<'a> {
    fields: &'a mut u64,
    past_bound: &'a mut bool,
    salt: &'a Salt,
}

impl Node {
    fn absorb(&mut self, value: &Value, depth: usize, budget: &mut Budget<'_>) {
        if depth > MAX_DEPTH {
            self.any = true;
            return;
        }
        match value {
            Value::Null => self.null = true,
            Value::Bool(_) => self.bool = true,
            Value::Number(number) if number.is_i64() || number.is_u64() => self.int = true,
            // An integer past `u64` keeps its digits (arbitrary precision)
            // and is an integer too.
            Value::Number(number) if is_integer_text(&number.to_string()) => self.int = true,
            Value::Number(_) => self.float = true,
            Value::String(_) => self.str = true,
            Value::Array(items) => {
                let item = self.list.get_or_insert_with(Box::default);
                for value in items {
                    item.absorb(value, depth + 1, budget);
                }
            }
            Value::Object(entries) => self
                .object
                .get_or_insert_with(Box::default)
                .absorb(entries, depth, budget),
        }
    }

    /// The node as a JSON Schema. Several types are an `anyOf`, sorted by
    /// the name of the Python type each gives (a class first, then `bool`,
    /// `dict`, `float`, `int`, `list`, `str`), `None` last (item 4).
    fn schema(&self) -> Value {
        if self.any {
            return json!({});
        }
        let mut members: Vec<(&str, Value)> = Vec::new();
        if let Some(object) = &self.object {
            members.push(object.schema());
        }
        if self.bool {
            members.push(("bool", json!({"type": "boolean"})));
        }
        if self.float {
            members.push(("float", json!({"type": "number"})));
        }
        if self.int {
            members.push(("int", json!({"type": "integer"})));
        }
        if let Some(item) = &self.list {
            members.push(("list", json!({"type": "array", "items": item.schema()})));
        }
        if self.str {
            members.push(("str", json!({"type": "string"})));
        }
        members.sort_by(|a, b| a.0.cmp(b.0));
        if self.null {
            members.push(("~", json!({"type": "null"})));
        }
        match members.len() {
            0 => json!({}),
            1 => members.remove(0).1,
            _ => {
                json!({"anyOf": members.into_iter().map(|(_, schema)| schema).collect::<Vec<_>>()})
            }
        }
    }

    /// Merges `other` in: the union of their types.
    fn merge(&mut self, other: Node) {
        self.null |= other.null;
        self.bool |= other.bool;
        self.int |= other.int;
        self.float |= other.float;
        self.str |= other.str;
        self.any |= other.any;
        if let Some(item) = other.list {
            match &mut self.list {
                Some(mine) => mine.merge(*item),
                None => self.list = Some(item),
            }
        }
        if let Some(object) = other.object {
            match &mut self.object {
                Some(mine) => mine.merge(*object),
                None => self.object = Some(object),
            }
        }
    }

    /// Ends a sample: no pending key is fresh any more.
    fn settle(&mut self) {
        if let Some(item) = &mut self.list {
            item.settle();
        }
        if let Some(object) = &mut self.object {
            for field in object.fields.values_mut() {
                field.node.settle();
            }
            for field in object.pending.values_mut() {
                field.fresh = false;
                field.node.settle();
            }
            if let Some(values) = &mut object.dict {
                values.settle();
            }
        }
    }

    /// The fields this node tracks, at every level below it. Its depth is
    /// at most [`MAX_DEPTH`], and its fields are counted in the budget, so
    /// this is bounded.
    fn fields(&self) -> u64 {
        let list = self.list.as_ref().map_or(0, |item| item.fields());
        let object = self.object.as_ref().map_or(0, |object| {
            object
                .fields
                .values()
                .chain(object.pending.values())
                .map(|field| 1 + field.node.fields())
                .sum::<u64>()
                + object.dict.as_ref().map_or(0, |node| node.fields())
        });
        list + object
    }
}

impl Object {
    fn absorb(&mut self, entries: &Map<String, Value>, depth: usize, budget: &mut Budget<'_>) {
        self.seen = self.seen.saturating_add(1);
        if self.dict.is_none() {
            let unsafe_key = entries.keys().any(|key| !shown_in_types(key));
            let distinct = self.fields.len()
                + self.pending.len()
                + entries
                    .keys()
                    .filter(|key| {
                        !self.fields.contains_key(*key)
                            && !self.pending.contains_key(&hash(budget.salt, key))
                    })
                    .count();
            if unsafe_key || distinct > MAX_KEYS {
                self.collapse(budget);
            }
        }
        if let Some(values) = &mut self.dict {
            for value in entries.values() {
                values.absorb(value, depth + 1, budget);
            }
            return;
        }
        for (key, value) in entries {
            if let Some(field) = self.fields.get_mut(key) {
                field.count = field.count.saturating_add(1);
                field.node.absorb(value, depth + 1, budget);
                continue;
            }
            let hashed = hash(budget.salt, key);
            if let Some(field) = self.pending.get_mut(&hashed) {
                field.count = field.count.saturating_add(1);
                field.node.absorb(value, depth + 1, budget);
                // In an earlier sample too: it enters the type by name. A
                // key this sample put there (another item of the same list,
                // another value of the same map) stays pending.
                if !field.fresh
                    && let Some(field) = self.pending.remove(&hashed)
                {
                    self.fields.insert(key.clone(), field);
                }
                continue;
            }
            if *budget.fields >= MAX_FIELDS {
                *budget.past_bound = true;
                continue;
            }
            *budget.fields += 1;
            let mut field = Field {
                count: 1,
                node: Node::default(),
                fresh: true,
            };
            field.node.absorb(value, depth + 1, budget);
            self.pending.insert(hashed, field);
        }
    }

    /// Turns the level into `dict[str, T]`: its fields' types merge into
    /// the type of its values, and its keys are dropped. The budget is
    /// recounted: the keys and every field below them leave it, and the
    /// fields of the merged type of the values enter it (H2 in the review
    /// of #278), so a map of records keeps one record's fields counted.
    fn collapse(&mut self, budget: &mut Budget<'_>) {
        let mut values = Node::default();
        let fields = std::mem::take(&mut self.fields);
        let pending = std::mem::take(&mut self.pending);
        let mut before = 0u64;
        for field in fields.into_values().chain(pending.into_values()) {
            before = before.saturating_add(1).saturating_add(field.node.fields());
            values.merge(field.node);
        }
        *budget.fields = budget
            .fields
            .saturating_sub(before)
            .saturating_add(values.fields());
        self.dict = Some(Box::new(values));
    }

    fn merge(&mut self, other: Object) {
        self.seen = self.seen.saturating_add(other.seen);
        for (key, field) in other.fields {
            let mine = self.fields.entry(key).or_default();
            mine.count = mine.count.saturating_add(field.count);
            mine.node.merge(field.node);
        }
        for (key, field) in other.pending {
            let mine = self.pending.entry(key).or_default();
            mine.count = mine.count.saturating_add(field.count);
            mine.fresh |= field.fresh;
            mine.node.merge(field.node);
        }
        if let Some(values) = other.dict {
            match &mut self.dict {
                Some(mine) => mine.merge(*values),
                None => self.dict = Some(values),
            }
        }
    }

    /// The level as a schema, with the name of the Python type it gives for
    /// sorting: a class (an upper-case name), or `dict`.
    fn schema(&self) -> (&'static str, Value) {
        if let Some(values) = &self.dict {
            return (
                "dict",
                json!({"type": "object", "additionalProperties": values.schema()}),
            );
        }
        let shown: Vec<(&String, &Field)> = self
            .fields
            .iter()
            .filter(|(_, field)| field.count >= MIN_SAMPLES)
            .collect();
        if shown.is_empty() {
            return ("dict", json!({"type": "object"}));
        }
        let properties: Map<String, Value> = shown
            .iter()
            .map(|(key, field)| ((*key).clone(), field.node.schema()))
            .collect();
        let required: Vec<&String> = shown
            .iter()
            .filter(|(_, field)| field.count >= self.seen)
            .map(|(key, _)| *key)
            .collect();
        (
            "A",
            json!({"type": "object", "properties": properties, "required": required}),
        )
    }
}

/// Whether `key` may enter a type: at most [`MAX_KEY_CHARS`] characters,
/// each shown raw by the fail-safe rule (R7.3 on #241), so no control,
/// format, bidi or invisible character.
fn shown_in_types(key: &str) -> bool {
    key.chars().count() <= MAX_KEY_CHARS && raw_chars(key).all(|(_, raw)| raw)
}

/// A pending key as stored: the first 16 bytes of `SHA-256(salt ‖ key)`, in
/// hex.
fn hash(salt: &Salt, key: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(salt);
    digest.update(key.as_bytes());
    digest.finalize()[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Whether `text`, a JSON number's digits, is an integer.
fn is_integer_text(text: &str) -> bool {
    let digits = text.strip_prefix('-').unwrap_or(text);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SALT: Salt = [7; 32];

    fn observed(samples: &[Value]) -> Observed {
        let mut observed = Observed::new();
        for sample in samples {
            observed.sample(sample, &SALT);
        }
        observed
    }

    #[test]
    fn typ_004_fields_in_every_sample_are_required_in_two_not_required_in_one_absent() {
        let schema = observed(&[
            json!({"id": 1, "name": "a", "pair": 10, "once": "x"}),
            json!({"id": 2, "name": "b", "pair": 20}),
            json!({"id": 3, "name": "c"}),
        ])
        .schema()
        .expect("a schema");
        assert_eq!(
            schema,
            json!({"type": "object",
                   "properties": {"id": {"type": "integer"}, "name": {"type": "string"},
                                  "pair": {"type": "integer"}},
                   "required": ["id", "name"]})
        );
    }

    #[test]
    fn typ_004_a_key_seen_once_is_kept_only_as_a_hash() {
        let once = observed(&[json!({"secret_key_once": "value-canary"})]);
        let text = once.text();
        assert!(!text.contains("secret_key_once"), "{text}");
        assert!(!text.contains("value-canary"), "{text}");
        assert_eq!(Observed::parse(&text), Some(once));
    }

    /// Item 4: the same samples in any order, or merged into a stored type
    /// one at a time from several writers, give the same type.
    #[test]
    fn typ_004_samples_merge_in_any_order() {
        let samples = [
            json!({"id": 1, "tags": ["a"], "meta": {"x": 1}, "k": null}),
            json!({"id": "s", "tags": [], "meta": {"x": 2.5, "y": true}}),
            json!({"id": 3, "meta": {"y": false}, "k": 1}),
            json!([1, {"z": 1}]),
            json!({"id": 4, "tags": ["b", 1]}),
        ];
        let reference = observed(&samples);
        let mut order: Vec<usize> = (0..samples.len()).collect();
        // Every rotation and its reverse.
        for shift in 0..samples.len() {
            order.rotate_left(1);
            for reversed in [false, true] {
                let mut indices = order.clone();
                if reversed {
                    indices.reverse();
                }
                let picked: Vec<Value> = indices.iter().map(|&i| samples[i].clone()).collect();
                assert_eq!(
                    observed(&picked),
                    reference,
                    "shift {shift}, reversed {reversed}"
                );
                // Through the stored text, one sample per writer.
                let mut stored = Observed::new().text();
                for value in &picked {
                    let mut again = Observed::parse(&stored).expect("parses");
                    again.sample(value, &SALT);
                    stored = again.text();
                }
                assert_eq!(Observed::parse(&stored), Some(reference.clone()));
            }
        }
    }

    #[test]
    fn typ_004_unions_are_sorted_by_name_none_last() {
        let schema = observed(&[
            json!({"v": "s"}),
            json!({"v": 1}),
            json!({"v": null}),
            json!({"v": {"a": 1}}),
            json!({"v": {"a": 2}}),
        ])
        .schema()
        .expect("a schema");
        let members: Vec<&Value> = schema["properties"]["v"]["anyOf"]
            .as_array()
            .expect("a union")
            .iter()
            .collect();
        let kinds: Vec<&str> = members
            .iter()
            .map(|m| m["type"].as_str().unwrap_or_default())
            .collect();
        assert_eq!(kinds, ["object", "integer", "string", "null"]);
    }

    #[test]
    fn typ_004_a_level_past_50_keys_or_with_an_unsafe_key_is_a_dict() {
        let keys =
            |n: usize| Value::Object((0..n).map(|i| (format!("k{i:03}"), json!(i))).collect());
        let fifty = observed(&[keys(50), keys(50)]).schema().expect("schema");
        assert_eq!(fifty["properties"].as_object().map(Map::len), Some(50));
        let fifty_one = observed(&[keys(51), keys(51)]).schema().expect("schema");
        assert_eq!(
            fifty_one,
            json!({"type": "object", "additionalProperties": {"type": "integer"}})
        );
        for key in [
            "k".repeat(65),
            "bell\u{7}".to_owned(),
            "zw\u{200b}".to_owned(),
        ] {
            let sample = json!({key.clone(): 1, "plain": "x"});
            let schema = observed(&[sample.clone(), sample])
                .schema()
                .expect("schema");
            assert_eq!(
                schema["additionalProperties"]["anyOf"],
                json!([{"type": "integer"}, {"type": "string"}]),
                "{key:?}"
            );
            assert!(!schema.to_string().contains(&key));
        }
        let at_bound = json!({"k".repeat(64): 1});
        let schema = observed(&[at_bound.clone(), at_bound])
            .schema()
            .expect("schema");
        assert!(schema["properties"].get("k".repeat(64)).is_some());
    }

    #[test]
    fn typ_004_types_stop_at_500_fields_and_depth_16() {
        let wide = |extra: bool| {
            let mut value = Value::Object(
                (0..10)
                    .map(|i| {
                        let leaves: Map<String, Value> = (0..49)
                            .map(|j| (format!("o{i}_{j:03}"), json!(j)))
                            .collect();
                        (format!("o{i}"), Value::Object(leaves))
                    })
                    .collect(),
            );
            if extra {
                value["o9"]["o9_049"] = json!(1);
            }
            value
        };
        let at = observed(&[wide(false), wide(false)]);
        assert!(!at.past_bound());
        assert_eq!(at.root.fields(), MAX_FIELDS);
        let past = observed(&[wide(true), wide(true)]);
        assert!(past.past_bound());
        assert_eq!(past.root.fields(), MAX_FIELDS);
        let nested =
            |depth: usize| (0..depth).fold(json!({"leaf": 1}), |inner, _| json!({"next": inner}));
        let deep = observed(&[nested(17), nested(17)])
            .schema()
            .expect("schema");
        assert!(!deep.to_string().contains("leaf"), "{deep}");
        let shallow = observed(&[nested(15), nested(15)])
            .schema()
            .expect("schema");
        assert!(shallow.to_string().contains("leaf"), "{shallow}");
    }

    #[test]
    fn typ_004_collapsing_frees_its_fields() {
        let keys = |n: usize, prefix: &str| {
            Value::Object(
                (0..n)
                    .map(|i| (format!("{prefix}{i:03}"), json!(i)))
                    .collect(),
            )
        };
        let mut observed = Observed::new();
        observed.sample(&json!({"a": keys(30, "x")}), &SALT);
        observed.sample(&json!({"a": keys(30, "y")}), &SALT);
        assert_eq!(observed.root.fields(), 1, "collapsed: only `a` is a field");
        assert_eq!(observed.fields, observed.root.fields());
    }

    /// H2 in the review of #278: a map of records collapses to one record
    /// type, and the budget counts that record's fields once, not once per
    /// former key, so later fields still fit under the bound.
    #[test]
    fn typ_004_collapsing_a_map_of_records_frees_their_fields() {
        let users = |prefix: &str| {
            Value::Object(
                (0..45)
                    .map(|i| {
                        let record: Map<String, Value> =
                            (0..9).map(|j| (format!("f{j}"), json!(j))).collect();
                        (format!("{prefix}{i:02}"), Value::Object(record))
                    })
                    .collect(),
            )
        };
        let mut observed = Observed::new();
        observed.sample(&json!({"users": users("a")}), &SALT);
        observed.sample(&json!({"users": users("b")}), &SALT);
        assert_eq!(observed.fields, observed.root.fields());
        assert_eq!(
            observed.root.fields(),
            10,
            "`users` and one record's 9 fields"
        );
        let more = |n: usize| {
            Value::Object(
                (0..49)
                    .map(|i| (format!("o{n}_{i:02}"), json!(i)))
                    .collect(),
            )
        };
        let extra = json!({"o1": more(1), "o2": more(2)});
        observed.sample(&extra, &SALT);
        observed.sample(&extra, &SALT);
        assert_eq!(observed.fields, observed.root.fields());
        assert!(!observed.past_bound());
        assert_eq!(observed.root.fields(), 10 + 2 + 98);
    }

    /// H1 in the review of #278: a key repeated in the items of one list,
    /// or in the values of one map, is in one result: it stays pending,
    /// and is in neither the type nor the stored text.
    #[test]
    fn typ_004_a_key_from_one_result_stays_pending() {
        const PRIVATE: &str = "alice.CANARY@corp.example";
        let pivot = json!([{"date": "d1", PRIVATE: 3}, {"date": "d2", PRIVATE: 4}]);
        let once = observed(std::slice::from_ref(&pivot));
        let schema = once.schema().expect("schema").to_string();
        assert!(!schema.contains(PRIVATE), "{schema}");
        assert!(!once.text().contains(PRIVATE), "{}", once.text());
        // Under a map that collapses, too.
        let map = Value::Object(
            (0..60)
                .map(|i| (format!("u{i:02}"), json!({PRIVATE: i})))
                .collect(),
        );
        let collapsed = observed(&[json!({"by_user": map})]);
        assert!(!collapsed.text().contains(PRIVATE), "{}", collapsed.text());
        // A second result is a second sample: then it enters the type.
        let twice = observed(&[pivot.clone(), pivot]);
        let schema = twice.schema().expect("schema").to_string();
        assert!(schema.contains(PRIVATE), "{schema}");
    }
}
