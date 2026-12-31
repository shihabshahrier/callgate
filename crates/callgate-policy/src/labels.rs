//! Tool labels (GAT-003; gate.md, "Where labels come from"), resolved for
//! each tool in this order:
//!
//! 1. **Operator labels.** The most specific `[[label]]` entry without
//!    `when` whose tool pattern matches the tool sets its labels, and they
//!    are authoritative: an exact `server.tool` beats any pattern with a
//!    wildcard, and among those the one with more literal characters wins
//!    (so `server.*` beats `*`). Two entries with equally specific patterns
//!    that can match the same tool are a load error, so one always wins.
//! 2. **Annotations, from a server the operator trusts**
//!    (`trust_annotations = true`). A missing hint takes the MCP
//!    specification's default: `readOnlyHint` false, `destructiveHint`
//!    true, `openWorldHint` true. An open-world tool is `untrusted` and
//!    `egress`, read or write: its results come from the world, and its
//!    arguments go out to it (#345); a tool that is not read-only is
//!    `write`, and `destructive` unless it says otherwise.
//! 3. **The pessimistic default:** the worst case for every built-in
//!    source and sink a tool can have without saying so, all six: sources
//!    `untrusted` and `private`, sinks `write`, `egress`, `public` and
//!    `destructive` (R2 and R2.1 on #207). A trusted tool with no hints
//!    keeps the hint table's four, since MCP has no privacy or publishing
//!    hint.
//!
//! Entries with `when` add their labels to a call whose arguments make the
//! condition true. A condition that cannot be evaluated adds them too (fail
//! closed: a label never loosens a decision). Annotations from a server the
//! operator does not trust never change a tool's labels (threat-model
//! invariant I5).
//!
//! The host resolves each call's labels here and gives them to the gate
//! with where each came from ([`Resolved::uses`]): the gate decides with
//! them and its decision record lists them (data.md, "Phase 2 records").

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use regex::Regex;
use serde_json::Value as Json;

use crate::{
    Base, CallFacts, Caller, Condition, ToolPattern, call_context, compile_condition,
    condition_needs,
};

/// The labels of a tool that nothing says anything about: all six built-in
/// labels, every source and every sink (R2 and R2.1 on #207).
pub const PESSIMISTIC: [&str; 6] = [
    "destructive",
    "egress",
    "private",
    "public",
    "untrusted",
    "write",
];

/// The built-in labels that are sources: data a tool returns (gate.md,
/// "Concepts").
pub const BUILT_IN_SOURCES: [&str; 2] = ["private", "untrusted"];

/// The built-in labels that are sinks: effects a call has.
pub const BUILT_IN_SINKS: [&str; 4] = ["destructive", "egress", "public", "write"];

/// The longest `when` condition a decision record quotes, in characters
/// (#207, ruling 1).
pub const MAX_ENTRY_CHARS: usize = 256;

/// What a label says about a tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// Data the tool returns (`tool.sources`).
    Source,
    /// An effect of the call (`tool.sinks`).
    Sink,
}

impl Kind {
    /// `source` or `sink`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Sink => "sink",
        }
    }
}

/// A tool's MCP annotation hints, as its server gave them (`None` when
/// missing).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Hints {
    /// `readOnlyHint`.
    pub read_only: Option<bool>,
    /// `destructiveHint`.
    pub destructive: Option<bool>,
    /// `openWorldHint`.
    pub open_world: Option<bool>,
}

impl Hints {
    /// The labels these hints give a tool on a trusted server, with the MCP
    /// specification's defaults for missing hints.
    fn labels(self) -> BTreeSet<String> {
        let read_only = self.read_only.unwrap_or(false);
        let destructive = self.destructive.unwrap_or(true);
        let open_world = self.open_world.unwrap_or(true);
        let mut labels = BTreeSet::new();
        // An open-world tool reads from the world and sends its arguments
        // into it, read-only or not: a fetch's URL, a search's query. A
        // hint cannot tell "reads from the service" from "sends its
        // arguments anywhere", so it takes the worse reading (the ruling
        // on #345, replacing the read-only row of R2 on #207).
        if open_world {
            labels.insert("untrusted".to_owned());
            labels.insert("egress".to_owned());
        }
        if !read_only {
            labels.insert("write".to_owned());
            if destructive {
                labels.insert("destructive".to_owned());
            }
        }
        labels
    }
}

/// One `[[label]]` entry, as written.
#[derive(Debug, Clone)]
pub struct LabelRule {
    tools: Vec<String>,
    add: Vec<String>,
    when: Option<String>,
}

impl LabelRule {
    /// An entry that gives the tools matching `tools` the labels `add`.
    pub fn new(
        tools: impl IntoIterator<Item = impl Into<String>>,
        add: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            tools: tools.into_iter().map(Into::into).collect(),
            add: add.into_iter().map(Into::into).collect(),
            when: None,
        }
    }

    /// Only on calls for which `cel` holds: the labels are added to the
    /// tool's other labels.
    pub fn when(mut self, cel: impl Into<String>) -> Self {
        self.when = Some(cel.into());
        self
    }
}

/// Why a set of `[[label]]` entries does not load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelError {
    /// The entry, by its index in the list given.
    pub entry: usize,
    /// What is wrong with it.
    pub message: String,
}

impl std::fmt::Display for LabelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "label entry {}: {}", self.entry + 1, self.message)
    }
}

impl std::error::Error for LabelError {}

/// How specific a tool pattern is; a greater one wins (gate.md): whether it
/// is exact (no `*`), then how many literal characters it has. `*` is the
/// least specific.
pub fn specificity(pattern: &str) -> (bool, usize) {
    let literals = pattern.bytes().filter(|&c| c != b'*').count();
    (literals == pattern.len(), literals)
}

/// Whether two `when`-less entries' patterns would tie: equally specific,
/// and some tool name matches both. Neither would win for that tool, so a
/// config with both does not load.
pub fn patterns_tie(a: &str, b: &str) -> bool {
    specificity(a) == specificity(b) && patterns_overlap(a, b)
}

/// Whether some tool name matches both tool patterns (`*`, or
/// `<server>.<tool>` globs).
pub fn patterns_overlap(a: &str, b: &str) -> bool {
    match (a.split_once('.'), b.split_once('.')) {
        (Some((a_server, a_tool)), Some((b_server, b_tool))) => {
            globs_overlap(a_server.as_bytes(), b_server.as_bytes())
                && globs_overlap(a_tool.as_bytes(), b_tool.as_bytes())
        }
        // Both `*`.
        _ => true,
    }
}

/// Whether some text matches both globs (`*` matches any run of bytes):
/// a table over the two patterns' positions, filled from the end, so no
/// recursion and O(len(a) × len(b)).
fn globs_overlap(a: &[u8], b: &[u8]) -> bool {
    let width = b.len() + 1;
    // `both[i * width + j]`: some text matches both `a[i..]` and `b[j..]`.
    let mut both = vec![false; (a.len() + 1) * width];
    for i in (0..=a.len()).rev() {
        for j in (0..=b.len()).rev() {
            let at = |i: usize, j: usize| both[i * width + j];
            let overlap = match (a.get(i), b.get(j)) {
                (None, None) => true,
                // A star matches nothing, or takes the other side's next
                // byte (a star there included) and stays.
                (Some(b'*'), _) => at(i + 1, j) || (j < b.len() && at(i, j + 1)),
                (_, Some(b'*')) => at(i, j + 1) || (i < a.len() && at(i + 1, j)),
                (Some(x), Some(y)) => x == y && at(i + 1, j + 1),
                _ => false,
            };
            both[i * width + j] = overlap;
        }
    }
    both[0]
}

/// The `[[label]]` entries, compiled.
#[derive(Debug, Clone, Default)]
pub struct Labels {
    /// `when`-less entries' patterns.
    operator: Vec<Operator>,
    conditional: Vec<Arc<Conditional>>,
    /// What the conditions are evaluated in: `matches()` over every pattern
    /// compiled at load, and the typed comparisons.
    base: Arc<Base>,
    /// The custom labels declared in `[label_kinds]`, by name.
    kinds: Arc<HashMap<String, Kind>>,
}

/// A `when`-less entry's pattern, with its specificity and the labels its
/// entry sets.
#[derive(Debug, Clone)]
struct Operator {
    pattern: ToolPattern,
    /// The pattern as written, which the decision record names.
    text: String,
    specificity: (bool, usize),
    labels: Arc<BTreeSet<String>>,
}

/// An entry with `when`.
#[derive(Debug)]
struct Conditional {
    tools: Vec<ToolPattern>,
    /// The patterns as written, which the policy's hash covers.
    texts: Vec<String>,
    add: Vec<String>,
    source: String,
    /// `source` cut at [`MAX_ENTRY_CHARS`], as the decision record quotes it.
    shown: String,
    program: Condition,
}

impl Labels {
    /// Compiles `rules`: their patterns are parsed, and their conditions
    /// compiled as rule conditions are, over `args`, `caller` and
    /// `tool.name` and `tool.server` only (a label cannot depend on labels
    /// or on taint). Two `when`-less entries whose patterns tie
    /// ([`patterns_tie`]) are an error.
    pub fn new(rules: Vec<LabelRule>) -> Result<Labels, LabelError> {
        let mut labels = Labels::default();
        let mut regexes = HashMap::new();
        let mut seen: Vec<(usize, String)> = Vec::new();
        for (entry, rule) in rules.into_iter().enumerate() {
            let error = |message: String| LabelError { entry, message };
            let patterns = rule
                .tools
                .iter()
                .map(|pattern| ToolPattern::parse(pattern))
                .collect::<Result<Vec<_>, _>>()
                .map_err(error)?;
            let Some(source) = rule.when else {
                for pattern in &rule.tools {
                    if let Some((_, first)) = seen
                        .iter()
                        .find(|(other, first)| *other != entry && patterns_tie(first, pattern))
                    {
                        return Err(error(tie_message(pattern, first)));
                    }
                }
                let add: Arc<BTreeSet<String>> = Arc::new(rule.add.into_iter().collect());
                for (pattern, text) in patterns.into_iter().zip(&rule.tools) {
                    labels.operator.push(Operator {
                        pattern,
                        text: text.clone(),
                        specificity: specificity(text),
                        labels: add.clone(),
                    });
                    seen.push((entry, text.clone()));
                }
                continue;
            };
            let program = compile_label_condition(&source, &mut regexes).map_err(error)?;
            labels.conditional.push(Arc::new(Conditional {
                tools: patterns,
                texts: rule.tools,
                add: rule.add,
                shown: source.chars().take(MAX_ENTRY_CHARS).collect(),
                source,
                program,
            }));
        }
        labels.base = Arc::new(Base::new(Arc::new(regexes)));
        Ok(labels)
    }

    /// The custom labels declared in `[label_kinds]`: `sources` and
    /// `sinks`. A label neither built in nor declared counts as a sink;
    /// `callgate check` refuses such a label, so only a caller that skips
    /// the declaration meets it.
    pub fn with_kinds(
        mut self,
        sources: impl IntoIterator<Item = impl Into<String>>,
        sinks: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        let mut kinds = HashMap::new();
        kinds.extend(
            sources
                .into_iter()
                .map(|label| (label.into(), Kind::Source)),
        );
        kinds.extend(sinks.into_iter().map(|label| (label.into(), Kind::Sink)));
        self.kinds = Arc::new(kinds);
        self
    }

    /// The entries and `[label_kinds]` as canonical JSON, for the policy's
    /// hash (GAT-009; Q3 of the ruling on #697): `None` with no entry and
    /// no declared kind, so a config without labels hashes as it did.
    /// Entries are sorted, and so are each entry's patterns and labels:
    /// which `when`-less entry a tool takes, and what entries with `when`
    /// add, do not depend on their order, and a repeated entry adds
    /// nothing. A condition is its text as written, as a rule's is.
    pub fn canonical(&self) -> Option<Json> {
        if self.operator.is_empty() && self.conditional.is_empty() && self.kinds.is_empty() {
            return None;
        }
        let mut operator: Vec<Json> = self
            .operator
            .iter()
            .map(|entry| serde_json::json!({"tool": entry.text, "add": *entry.labels}))
            .collect();
        operator.sort_by_cached_key(Json::to_string);
        operator.dedup();
        let mut conditional: Vec<Json> = self
            .conditional
            .iter()
            .map(|entry| {
                let mut tools = entry.texts.clone();
                tools.sort();
                tools.dedup();
                let mut add = entry.add.clone();
                add.sort();
                add.dedup();
                serde_json::json!({"tools": tools, "add": add, "when": entry.source})
            })
            .collect();
        conditional.sort_by_cached_key(Json::to_string);
        conditional.dedup();
        Some(serde_json::json!({
            "entries": operator,
            "conditional": conditional,
            "sources": self.declared(Kind::Source),
            "sinks": self.declared(Kind::Sink),
        }))
    }

    /// The custom labels declared as `kind`, sorted.
    pub fn declared(&self, kind: Kind) -> Vec<String> {
        let mut labels: Vec<String> = self
            .kinds
            .iter()
            .filter(|(_, declared)| **declared == kind)
            .map(|(label, _)| label.clone())
            .collect();
        labels.sort();
        labels
    }

    /// `tool`'s (`server.tool`) labels, from the operator's entries, else
    /// `hints` when its server is `trusted`, else the pessimistic default;
    /// and the entries with `when` that can add more.
    pub fn resolve(&self, tool: &str, trusted: bool, hints: Option<Hints>) -> Resolved {
        let operator = self
            .operator
            .iter()
            .filter(|entry| entry.pattern.matches(tool))
            .max_by_key(|entry| entry.specificity);
        let (labels, origin, entry) = match operator {
            Some(entry) => (
                (*entry.labels).clone(),
                Origin::Operator,
                Some(entry.text.clone()),
            ),
            None if trusted => (
                hints.unwrap_or_default().labels(),
                Origin::Annotations,
                None,
            ),
            None => (
                PESSIMISTIC
                    .iter()
                    .map(|label| (*label).to_owned())
                    .collect(),
                Origin::Default,
                None,
            ),
        };
        Resolved {
            tool: tool.to_owned(),
            labels,
            origin,
            entry,
            kinds: Arc::clone(&self.kinds),
            conditional: self
                .conditional
                .iter()
                .filter(|entry| entry.tools.iter().any(|pattern| pattern.matches(tool)))
                .cloned()
                .collect(),
            base: Arc::clone(&self.base),
        }
    }
}

/// Why two `when`-less patterns cannot both load.
pub fn tie_message(pattern: &str, first: &str) -> String {
    if pattern == first {
        format!("`{pattern}` already has operator labels from an entry without `when`")
    } else {
        format!(
            "`{pattern}` and `{first}`, each in an entry without `when`, are equally specific and \
             can match the same tool, so neither would win"
        )
    }
}

/// A label entry's condition, compiled: as a rule's, without labels or
/// taint.
fn compile_label_condition(
    source: &str,
    regexes: &mut HashMap<String, Regex>,
) -> Result<Condition, String> {
    if source.trim().is_empty() {
        return Err("the `when` is empty".to_owned());
    }
    let (program, patterns) = compile_condition(source)?;
    let needs = condition_needs(program.expression());
    if needs.labels {
        return Err(format!(
            "condition `{source}` reads labels (`tool.sources`, `tool.sinks`), which a label's \
             condition cannot: it decides them"
        ));
    }
    if needs.taint || program.references().variables().contains(&"run") {
        return Err(format!(
            "condition `{source}` reads the run or the conversation, which a label's condition \
             cannot: labels depend only on the tool and the call's arguments"
        ));
    }
    regexes.extend(patterns);
    Ok(program)
}

/// Where a tool's labels came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// An operator's `[[label]]` entry without `when`.
    Operator,
    /// The annotations of a server the operator trusts.
    Annotations,
    /// The pessimistic default.
    Default,
    /// A `[[label]]` entry with `when`, for one call: only in a
    /// [`LabelUse`], never a tool's [`Resolved::origin`].
    When,
}

impl Origin {
    /// `operator`, `annotations`, `default` or `when`, as the decision
    /// record says it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::Annotations => "annotations",
            Self::Default => "default",
            Self::When => "when",
        }
    }
}

/// One of a call's labels, as the decision record lists it (data.md,
/// "Phase 2 records"): the label, its kind, where it came from and, for an
/// operator entry, the pattern that matched, or for a `when` entry its
/// condition cut at [`MAX_ENTRY_CHARS`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelUse {
    /// The label.
    pub label: String,
    /// A source or a sink.
    pub kind: Kind,
    /// Where it came from.
    pub from: Origin,
    /// The entry that gave it, for `operator` and `when`.
    pub entry: Option<String>,
}

/// The labels of a call nothing was resolved for: the pessimistic default,
/// as a tool nothing says anything about has.
pub fn pessimistic() -> Vec<LabelUse> {
    let mut uses: Vec<LabelUse> = PESSIMISTIC
        .iter()
        .map(|label| LabelUse {
            label: (*label).to_owned(),
            kind: built_in_kind(label).unwrap_or(Kind::Sink),
            from: Origin::Default,
            entry: None,
        })
        .collect();
    sort(&mut uses);
    uses
}

/// A call's source labels and sink labels, each sorted and without repeats.
pub fn split(uses: &[LabelUse]) -> (Vec<String>, Vec<String>) {
    let mut sources = BTreeSet::new();
    let mut sinks = BTreeSet::new();
    for used in uses {
        match used.kind {
            Kind::Source => sources.insert(used.label.as_str()),
            Kind::Sink => sinks.insert(used.label.as_str()),
        };
    }
    let owned = |set: BTreeSet<&str>| set.into_iter().map(str::to_owned).collect();
    (owned(sources), owned(sinks))
}

/// The kind of a built-in label.
fn built_in_kind(label: &str) -> Option<Kind> {
    if BUILT_IN_SOURCES.contains(&label) {
        Some(Kind::Source)
    } else if BUILT_IN_SINKS.contains(&label) {
        Some(Kind::Sink)
    } else {
        None
    }
}

/// Sorted by label, then by where it came from (#207, ruling 1), then by
/// entry; one of each.
fn sort(uses: &mut Vec<LabelUse>) {
    uses.sort_by(|a, b| {
        (a.label.as_str(), a.from.as_str(), a.entry.as_deref()).cmp(&(
            b.label.as_str(),
            b.from.as_str(),
            b.entry.as_deref(),
        ))
    });
    uses.dedup();
}

/// One tool's labels.
#[derive(Debug, Clone)]
pub struct Resolved {
    tool: String,
    labels: BTreeSet<String>,
    origin: Origin,
    /// The operator entry's pattern, when one gave the labels.
    entry: Option<String>,
    kinds: Arc<HashMap<String, Kind>>,
    conditional: Vec<Arc<Conditional>>,
    base: Arc<Base>,
}

/// Labels that an entry with `when` adds to a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionalLabels {
    /// The labels, as written.
    pub labels: Vec<String>,
    /// The condition, as written.
    pub when: String,
}

impl Resolved {
    /// The labels every call of the tool has, sorted.
    pub fn labels(&self) -> &BTreeSet<String> {
        &self.labels
    }

    /// Where [`labels`](Self::labels) came from.
    pub fn origin(&self) -> Origin {
        self.origin
    }

    /// The pattern, as written, of the `when`-less entry that gave
    /// [`labels`](Self::labels): the most specific one matching the tool.
    /// `None` when they came from annotations or the default.
    pub fn entry(&self) -> Option<&str> {
        self.entry.as_deref()
    }

    /// The sinks among [`labels`](Self::labels), sorted: built-in ones,
    /// those `[label_kinds]` declares as sinks, and any undeclared label,
    /// which counts as a sink (as in [`uses`](Self::uses)).
    pub fn sinks(&self) -> Vec<&str> {
        self.labels
            .iter()
            .filter(|label| self.used(label, self.origin, None).kind == Kind::Sink)
            .map(String::as_str)
            .collect()
    }

    /// The entries with `when` that match the tool, in the order written.
    pub fn conditional(&self) -> Vec<ConditionalLabels> {
        self.conditional
            .iter()
            .map(|entry| ConditionalLabels {
                labels: entry.add.clone(),
                when: entry.source.clone(),
            })
            .collect()
    }

    /// The labels of one call with `args`, from `caller`: every call's,
    /// and those of each entry whose condition holds or cannot be
    /// evaluated. Deterministic, like the gate.
    pub fn for_call(&self, args: &Json, caller: Caller) -> BTreeSet<String> {
        let mut labels = self.labels.clone();
        for entry in self.holding(args, caller) {
            labels.extend(entry.add.iter().cloned());
        }
        labels
    }

    /// The labels of one call, as [`for_call`](Self::for_call) gives them,
    /// each with its kind and where it came from, sorted by label, then by
    /// where it came from. A label two entries give is listed for each.
    pub fn uses(&self, args: &Json, caller: Caller) -> Vec<LabelUse> {
        let mut uses: Vec<LabelUse> = self
            .labels
            .iter()
            .map(|label| self.used(label, self.origin, self.entry.clone()))
            .collect();
        for entry in self.holding(args, caller) {
            for label in &entry.add {
                uses.push(self.used(label, Origin::When, Some(entry.shown.clone())));
            }
        }
        sort(&mut uses);
        uses
    }

    fn used(&self, label: &str, from: Origin, entry: Option<String>) -> LabelUse {
        LabelUse {
            label: label.to_owned(),
            kind: built_in_kind(label)
                .or_else(|| self.kinds.get(label).copied())
                .unwrap_or(Kind::Sink),
            from,
            entry,
        }
    }

    /// The labels of a call as a plan preview sees it (APP-001), whose
    /// keyword arguments `dynamic` are known only when it runs, and which,
    /// when `opaque`, has an argument known under no name (a position or a
    /// `**mapping`), so that every argument is unknown: as
    /// [`uses`](Self::uses) gives them, in the same code, where an entry
    /// whose condition reads an unknown argument counts as holding. Its
    /// labels are also returned on their own, sorted: added, but not known
    /// to be.
    pub fn preview_uses(
        &self,
        args: &Json,
        caller: Caller,
        dynamic: &[String],
        opaque: bool,
    ) -> (Vec<LabelUse>, Vec<String>) {
        let mut uses: Vec<LabelUse> = self
            .labels
            .iter()
            .map(|label| self.used(label, self.origin, self.entry.clone()))
            .collect();
        let mut unknown = BTreeSet::new();
        for (entry, known) in self.holding_in(args, caller, Some((dynamic, opaque))) {
            for label in &entry.add {
                uses.push(self.used(label, Origin::When, Some(entry.shown.clone())));
                if !known {
                    unknown.insert(label.clone());
                }
            }
        }
        sort(&mut uses);
        // A label also given for certain is known.
        let certain: BTreeSet<&str> = self
            .labels
            .iter()
            .map(String::as_str)
            .chain(
                self.holding_in(args, caller, Some((dynamic, opaque)))
                    .into_iter()
                    .filter(|(_, known)| *known)
                    .flat_map(|(entry, _)| entry.add.iter().map(String::as_str)),
            )
            .collect();
        unknown.retain(|label| !certain.contains(label.as_str()));
        (uses, unknown.into_iter().collect())
    }

    /// The entries with `when` whose condition holds for the call, or
    /// cannot be evaluated: fail closed, so a label never loosens a
    /// decision.
    fn holding(&self, args: &Json, caller: Caller) -> Vec<&Conditional> {
        self.holding_in(args, caller, None)
            .into_iter()
            .map(|(entry, _)| entry)
            .collect()
    }

    /// [`holding`](Self::holding), each entry with whether its condition
    /// was decided. For a preview, an entry whose condition reads one of
    /// `dynamic` (or `args` as a whole while any is) holds, undecided.
    fn holding_in(
        &self,
        args: &Json,
        caller: Caller,
        dynamic: Option<(&[String], bool)>,
    ) -> Vec<(&Conditional, bool)> {
        if self.conditional.is_empty() {
            return Vec::new();
        }
        let facts = CallFacts::new(self.tool.clone(), args.clone()).caller(caller);
        let context = call_context(&facts, &self.base);
        self.conditional
            .iter()
            .filter_map(|entry| {
                if let Some((dynamic, opaque)) =
                    dynamic.filter(|(dynamic, opaque)| *opaque || !dynamic.is_empty())
                {
                    let reads = crate::condition_reads(entry.program.expression());
                    // An argument known under no name (a position, a
                    // `**mapping`) leaves every argument unknown (finding 2
                    // of the review of #288; #403).
                    if reads.all_args
                        || (opaque && !reads.args.is_empty())
                        || reads.args.iter().any(|key| dynamic.contains(key))
                    {
                        return Some((entry.as_ref(), false));
                    }
                }
                let holds = !matches!(
                    context.as_ref().map(|c| entry.program.execute(c)),
                    Some(Ok(cel::Value::Bool(false)))
                );
                holds.then_some((entry.as_ref(), true))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// APP-001 ruling 4 of the testability review of #213: a `when` label
    /// on a dynamic argument counts as added, and is named as not known;
    /// on a literal one it is decided as at runtime, in the same code.
    #[test]
    fn app_001_a_when_label_on_a_dynamic_argument_counts_as_added() {
        let labels = Labels::new(vec![
            LabelRule::new(["shop.reply"], ["egress"]),
            LabelRule::new(["shop.reply"], ["public"])
                .when(r#"has(args.to) && args.to == "everyone""#),
        ])
        .expect("valid");
        let resolved = labels.resolve("shop.reply", false, None);
        let names = |uses: &[LabelUse]| -> Vec<String> {
            let mut names: Vec<String> = uses.iter().map(|u| u.label.clone()).collect();
            names.dedup();
            names
        };
        let (uses, unknown) = resolved.preview_uses(
            &json!({"text": "hi"}),
            Caller::Code,
            &["to".to_owned()],
            false,
        );
        assert_eq!(names(&uses), ["egress", "public"]);
        assert_eq!(unknown, ["public"]);
        for (to, public) in [("c-1", false), ("everyone", true)] {
            let args = json!({"to": to});
            let (uses, unknown) = resolved.preview_uses(&args, Caller::Code, &[], false);
            assert!(unknown.is_empty());
            assert_eq!(uses, resolved.uses(&args, Caller::Code), "{to}");
            assert_eq!(names(&uses).contains(&"public".to_owned()), public, "{to}");
        }
    }

    fn names(labels: &BTreeSet<String>) -> Vec<&str> {
        labels.iter().map(String::as_str).collect()
    }

    fn hints(
        read_only: Option<bool>,
        destructive: Option<bool>,
        open_world: Option<bool>,
    ) -> Hints {
        Hints {
            read_only,
            destructive,
            open_world,
        }
    }

    /// gate.md, step 1: the most specific `when`-less entry wins, and its
    /// labels are authoritative, `add = []` included (#40, answer 6).
    #[test]
    fn gat_003_the_most_specific_operator_entry_wins() {
        let labels = Labels::new(vec![
            LabelRule::new(["svc.*"], ["write"]),
            LabelRule::new(["svc.read_doc"], Vec::<String>::new()),
            LabelRule::new(["*"], ["private"]),
            LabelRule::new(["*.delete_*"], ["destructive"]),
        ])
        .expect("loads");
        let of = |tool: &str| labels.resolve(tool, false, None);
        assert_eq!(names(of("svc.read_doc").labels()), Vec::<&str>::new());
        assert_eq!(of("svc.read_doc").origin(), Origin::Operator);
        assert_eq!(names(of("svc.write_doc").labels()), ["write"]);
        // `*.delete_*` has more literal characters than `svc.*`.
        assert_eq!(names(of("svc.delete_doc").labels()), ["destructive"]);
        assert_eq!(names(of("other.delete_all").labels()), ["destructive"]);
        assert_eq!(names(of("other.thing").labels()), ["private"]);
    }

    /// #346: a tool's winning entry, as written, and the sinks among its
    /// labels, by kind: built-in, declared, and undeclared (a sink).
    #[test]
    fn dx_005_a_resolved_tool_names_its_entry_and_its_sinks() {
        let labels = Labels::new(vec![
            LabelRule::new(["crm.*"], ["private"]),
            LabelRule::new(["crm.email_*"], ["untrusted", "egress", "notify", "stray"]),
        ])
        .expect("loads")
        .with_kinds(["crm_data"], ["notify"]);
        let wide = labels.resolve("crm.delete_customer", false, None);
        assert_eq!(wide.entry(), Some("crm.*"));
        assert!(wide.sinks().is_empty());
        let narrow = labels.resolve("crm.email_customer", false, None);
        assert_eq!(narrow.entry(), Some("crm.email_*"));
        assert_eq!(narrow.sinks(), ["egress", "notify", "stray"]);
        let default = labels.resolve("erp.thing", false, None);
        assert_eq!(default.entry(), None);
        assert_eq!(
            default.sinks(),
            ["destructive", "egress", "public", "write"]
        );
        let trusted = labels.resolve(
            "erp.thing",
            true,
            Some(hints(Some(true), None, Some(false))),
        );
        assert_eq!(trusted.entry(), None);
        assert!(trusted.sinks().is_empty());
    }

    /// #346's docs: `when = "true"` is how an entry adds a label and keeps
    /// the rest, on every call. A trusted server's read-only, closed-world
    /// tool keeps no sink and gains `private`; an untrusted server's tool
    /// keeps the pessimistic default's sinks.
    #[test]
    fn dx_005_an_entry_with_when_true_adds_a_label_and_keeps_the_rest() {
        let labels =
            Labels::new(vec![LabelRule::new(["crm.*"], ["private"]).when("true")]).expect("loads");
        let read = labels.resolve("crm.list", true, Some(hints(Some(true), None, Some(false))));
        assert_eq!(read.entry(), None);
        assert_eq!(
            names(&read.for_call(&json!({}), Caller::Direct)),
            ["private"]
        );
        let write = labels.resolve("crm.delete", false, None);
        assert_eq!(
            names(&write.for_call(&json!({}), Caller::Direct)),
            PESSIMISTIC.to_vec()
        );
        assert_eq!(write.sinks(), ["destructive", "egress", "public", "write"]);
    }

    /// Two `when`-less entries that are equally specific and can match the
    /// same tool: neither would win, so they do not load (#40, answer 6).
    #[test]
    fn gat_003_equally_specific_operator_entries_that_overlap_do_not_load() {
        for (a, b) in [
            ("svc.read_doc", "svc.read_doc"),
            ("svc.read*", "svc.*_doc"),
            ("svc.*", "svc.*"),
            ("a*.x", "*a.x"),
            ("*", "*"),
        ] {
            let error = Labels::new(vec![
                LabelRule::new([a], ["write"]),
                LabelRule::new([b], ["private"]),
            ])
            .expect_err(&format!("{a} and {b}"));
            assert_eq!(error.entry, 1, "{a} and {b}");
            assert!(error.message.contains(&format!("`{b}`")), "{error}");
        }
        // Different specificity, or no tool matches both: they load.
        for (a, b) in [
            ("svc.read_doc", "svc.*"),
            ("svc.read_*", "svc.*_doc"),
            ("svc.*", "*"),
            ("a*.x", "b*.x"),
        ] {
            assert!(
                Labels::new(vec![
                    LabelRule::new([a], ["write"]),
                    LabelRule::new([b], ["private"]),
                ])
                .is_ok(),
                "{a} and {b}"
            );
        }
        // One entry may list patterns that overlap; it does not tie itself.
        assert!(Labels::new(vec![LabelRule::new(["svc.read_*", "svc.*_doc"], ["write"])]).is_ok());
    }

    #[test]
    fn gat_003_globs_overlap_exactly_when_some_text_matches_both() {
        let cases = [
            ("a*", "*b", true),
            ("ab", "a*b", true),
            ("a*c", "*b*", true),
            ("abc", "abd", false),
            ("a*", "b*", false),
            ("*", "", true),
            ("x", "", false),
            ("**", "*a*", true),
        ];
        for (a, b, overlap) in cases {
            assert_eq!(
                globs_overlap(a.as_bytes(), b.as_bytes()),
                overlap,
                "{a} {b}"
            );
            assert_eq!(
                globs_overlap(b.as_bytes(), a.as_bytes()),
                overlap,
                "{b} {a}"
            );
        }
    }

    /// gate.md, step 2, with the MCP specification's defaults for missing
    /// hints (#40, answers 4 and 5).
    #[test]
    fn gat_003_a_trusted_servers_hints_give_the_labels_with_the_specs_defaults() {
        let labels = Labels::default();
        let of = |hints: Option<Hints>| {
            let resolved = labels.resolve("docs.lookup", true, hints);
            assert_eq!(resolved.origin(), Origin::Annotations);
            names(resolved.labels())
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        // Read-only, open world by default: its results are untrusted, and
        // its arguments go out to the world (the ruling on #345).
        assert_eq!(
            of(Some(hints(Some(true), None, None))),
            ["egress", "untrusted"]
        );
        assert_eq!(
            of(Some(hints(Some(true), None, Some(false)))),
            Vec::<String>::new()
        );
        // No hints at all: the MCP defaults' four. The pessimistic default
        // adds `private` and `public` (R2 and R2.1 on #207), which no hint
        // can say.
        let no_hints = ["destructive", "egress", "untrusted", "write"];
        assert_eq!(of(None), no_hints);
        assert_eq!(of(Some(Hints::default())), no_hints);
        // A closed-world write that says it is not destructive.
        assert_eq!(
            of(Some(hints(Some(false), Some(false), Some(false)))),
            ["write"]
        );
        // `destructiveHint` counts only for a tool that is not read-only.
        assert_eq!(
            of(Some(hints(Some(true), Some(true), Some(false)))),
            Vec::<String>::new()
        );
        assert_eq!(
            of(Some(hints(None, None, Some(false)))),
            ["destructive", "write"]
        );
    }

    /// gate.md, step 3, and invariant I5: an untrusted server's hints never
    /// change a tool's labels, and the operator's always win over hints.
    #[test]
    fn gat_003_untrusted_hints_change_nothing_and_operator_labels_win() {
        let read_only = Some(hints(Some(true), Some(false), Some(false)));
        let labels = Labels::new(vec![LabelRule::new(["docs.edit"], ["write"])]).expect("loads");
        let resolved = labels.resolve("svc.read", false, read_only);
        assert_eq!(resolved.origin(), Origin::Default);
        assert_eq!(names(resolved.labels()), PESSIMISTIC);
        let resolved = labels.resolve("docs.edit", true, read_only);
        assert_eq!(resolved.origin(), Origin::Operator);
        assert_eq!(names(resolved.labels()), ["write"]);
    }

    /// Entries with `when` add their labels to the calls that make the
    /// condition true, and to those whose condition cannot be evaluated.
    #[test]
    fn gat_003_conditional_labels_apply_per_call_and_fail_closed() {
        let labels = Labels::new(vec![
            LabelRule::new(["github.get_file"], ["untrusted"]),
            LabelRule::new(["github.*"], ["private"])
                .when(r#"args.owner == "acme" && args.repo in ["internal", "secrets"]"#),
        ])
        .expect("loads");
        let resolved = labels.resolve("github.get_file", false, None);
        assert_eq!(names(resolved.labels()), ["untrusted"]);
        assert_eq!(
            resolved.conditional(),
            [ConditionalLabels {
                labels: vec!["private".to_owned()],
                when: r#"args.owner == "acme" && args.repo in ["internal", "secrets"]"#.to_owned(),
            }]
        );
        let call = |args: Json| names(&resolved.for_call(&args, Caller::Direct)).join(",");
        assert_eq!(
            call(json!({"owner": "acme", "repo": "internal"})),
            "private,untrusted"
        );
        assert_eq!(
            call(json!({"owner": "acme", "repo": "public"})),
            "untrusted"
        );
        // No `repo`: the condition cannot be evaluated, so the label applies.
        assert_eq!(call(json!({"owner": "acme"})), "private,untrusted");
        // A tool the entry does not match has none of it.
        let other = labels.resolve("linear.get_issue", false, None);
        assert!(other.conditional().is_empty());
    }

    #[test]
    fn gat_003_a_label_condition_cannot_read_labels_or_taint() {
        for (when, needle) in [
            (r#""write" in tool.sinks"#, "reads labels"),
            (r#"run.seen("untrusted")"#, "the run or the conversation"),
            ("run.calls > 3", "the run or the conversation"),
            ("args.x ==", "invalid condition"),
            ("  ", "empty"),
        ] {
            let error =
                Labels::new(vec![LabelRule::new(["a.b"], ["private"]).when(when)]).expect_err(when);
            assert!(error.message.contains(needle), "{when}: {error}");
        }
    }

    fn used(label: &str, kind: Kind, from: Origin, entry: Option<&str>) -> LabelUse {
        LabelUse {
            label: label.to_owned(),
            kind,
            from,
            entry: entry.map(str::to_owned),
        }
    }

    /// GAT-003 (#207, ruling 1): each of a call's labels with its kind and
    /// where it came from, sorted by label, then by where it came from. A
    /// label that an operator entry and a `when` entry both give is listed
    /// for each, and the operator entry is named by the pattern that
    /// matched.
    #[test]
    fn gat_003_a_calls_labels_say_where_each_came_from() {
        let when = r#"args.repo == "secrets""#;
        let labels = Labels::new(vec![
            LabelRule::new(["svc.*", "other.*"], ["private", "write"]),
            LabelRule::new(["svc.get_*"], ["write"]).when(when),
        ])
        .expect("loads");
        let resolved = labels.resolve("svc.get_file", false, None);
        assert_eq!(
            resolved.uses(&json!({"repo": "secrets"}), Caller::Direct),
            [
                used("private", Kind::Source, Origin::Operator, Some("svc.*")),
                used("write", Kind::Sink, Origin::Operator, Some("svc.*")),
                used("write", Kind::Sink, Origin::When, Some(when)),
            ]
        );
        assert_eq!(
            resolved.uses(&json!({"repo": "docs"}), Caller::Direct),
            [
                used("private", Kind::Source, Origin::Operator, Some("svc.*")),
                used("write", Kind::Sink, Origin::Operator, Some("svc.*")),
            ]
        );
        // Annotations and the default name no entry.
        let trusted = labels.resolve("x.y", true, Some(hints(Some(true), None, None)));
        assert_eq!(
            trusted.uses(&json!({}), Caller::Direct),
            [
                used("egress", Kind::Sink, Origin::Annotations, None),
                used("untrusted", Kind::Source, Origin::Annotations, None),
            ]
        );
        assert_eq!(
            labels
                .resolve("x.y", false, None)
                .uses(&json!({}), Caller::Direct),
            pessimistic()
        );
        assert_eq!(
            split(&pessimistic()),
            (
                vec!["private".to_owned(), "untrusted".to_owned()],
                vec![
                    "destructive".to_owned(),
                    "egress".to_owned(),
                    "public".to_owned(),
                    "write".to_owned()
                ]
            )
        );
    }

    /// The record quotes a `when` condition cut at 256 characters, on a
    /// character boundary.
    #[test]
    fn gat_003_a_long_condition_is_cut_in_the_record() {
        let when = format!(r#"args.repo == "{}""#, "é".repeat(300));
        let labels =
            Labels::new(vec![LabelRule::new(["a.b"], ["private"]).when(&when)]).expect("loads");
        let uses = labels
            .resolve("a.b", false, None)
            .uses(&json!({}), Caller::Direct);
        let entry = uses
            .iter()
            .find(|u| u.from == Origin::When)
            .and_then(|u| u.entry.clone())
            .expect("the when entry");
        assert_eq!(entry.chars().count(), MAX_ENTRY_CHARS);
        assert!(when.starts_with(&entry));
    }

    /// Arguments too deep for a condition to see make every `when` entry
    /// add its labels: a label never loosens a decision.
    #[test]
    fn gat_003_arguments_too_deep_for_a_condition_add_its_labels() {
        let labels = Labels::new(vec![
            LabelRule::new(["a.b"], Vec::<String>::new()),
            LabelRule::new(["a.b"], ["private"]).when(r#"args.repo == "secrets""#),
        ])
        .expect("loads");
        let mut deep = json!("leaf");
        for _ in 0..200 {
            deep = json!({"x": deep});
        }
        let uses = labels
            .resolve("a.b", false, None)
            .uses(&json!({"repo": "docs", "deep": deep}), Caller::Direct);
        assert_eq!(uses.len(), 1, "{uses:?}");
        assert_eq!(uses[0].label, "private");
        assert_eq!(uses[0].from, Origin::When);
    }

    /// Custom labels take the kind `[label_kinds]` declares; one declared
    /// nowhere counts as a sink.
    #[test]
    fn gat_003_custom_labels_take_their_declared_kind() {
        let labels = Labels::new(vec![LabelRule::new(
            ["a.b"],
            ["finance", "notify", "stray"],
        )])
        .expect("loads")
        .with_kinds(["finance"], ["notify"]);
        assert_eq!(labels.declared(Kind::Source), ["finance"]);
        assert_eq!(labels.declared(Kind::Sink), ["notify"]);
        let kinds: Vec<(String, Kind)> = labels
            .resolve("a.b", false, None)
            .uses(&json!({}), Caller::Direct)
            .into_iter()
            .map(|u| (u.label, u.kind))
            .collect();
        assert_eq!(
            kinds,
            [
                ("finance".to_owned(), Kind::Source),
                ("notify".to_owned(), Kind::Sink),
                ("stray".to_owned(), Kind::Sink),
            ]
        );
    }

    /// R1 on #207: a `when` condition comparing across types errors, and
    /// so adds its labels; `in` with a list value included.
    #[test]
    fn gat_003_a_when_condition_comparing_across_types_adds_its_labels() {
        for (when, args) in [
            (r#"args.repo == "secrets""#, json!({"repo": 1})),
            (r#"args.repo == "secrets""#, json!({"repo": null})),
            (
                r#"args.repo in ["internal", "secrets"]"#,
                json!({"repo": ["secrets"]}),
            ),
        ] {
            let labels = Labels::new(vec![
                LabelRule::new(["a.b"], Vec::<String>::new()),
                LabelRule::new(["a.b"], ["private"]).when(when),
            ])
            .expect("loads");
            let resolved = labels.resolve("a.b", false, None);
            assert_eq!(
                names(&resolved.for_call(&args, Caller::Direct)),
                ["private"],
                "{when} {args}"
            );
        }
        // Of one type, the condition decides; `== null` is a presence test.
        let labels = Labels::new(vec![
            LabelRule::new(["a.b"], Vec::<String>::new()),
            LabelRule::new(["a.b"], ["private"]).when("args.owner == null"),
        ])
        .expect("loads");
        let resolved = labels.resolve("a.b", false, None);
        assert!(
            resolved
                .for_call(&json!({"owner": "acme"}), Caller::Direct)
                .is_empty()
        );
        assert_eq!(
            names(&resolved.for_call(&json!({"owner": null}), Caller::Direct)),
            ["private"]
        );
    }
}
