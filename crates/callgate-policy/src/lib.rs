//! Policy model and evaluator (docs/architecture/gate.md; GAT-002). Pure: no
//! clock, randomness or I/O, so a decision depends only on the policy and the
//! call.
//!
//! A [`Policy`] is a set of [`Rule`]s compiled at load time. [`Policy::evaluate`]
//! collects every rule whose tool patterns match the call and whose `when`
//! condition holds, and returns the most restrictive verdict among them
//! (deny > ask > allow). No matching rule means deny (`no_matching_rule`).
//!
//! Conditions are CEL over `args`, `caller`, `tool.name`, `tool.server`,
//! `tool.sources`, `tool.sinks` and `run.calls`. A condition that cannot be
//! evaluated (a missing argument, a non-boolean result) never loosens a
//! verdict: it counts as false for an `allow` rule and as true for `ask` and
//! `deny` rules.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, OnceLock};

use cel::common::types::{CelBool, CelDouble, CelInt, CelList, CelMap, CelUInt, DYN_TYPE, Kind};
use cel::common::value::{CowVal, Val};
use cel::extractors::This;
use cel::{Context, Env, ExecutionError, Program};
use regex::{Regex, RegexBuilder};
use serde_json::Value as Json;

pub mod budgets;
pub mod labels;
pub mod presets;

/// A rule's or a decision's verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// The call may proceed.
    Allow,
    /// The call needs an approval.
    Ask,
    /// The call is refused.
    Deny,
}

impl Verdict {
    /// `allow`, `ask` or `deny`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Ask => "ask",
            Self::Deny => "deny",
        }
    }

    /// Restrictiveness: allow < ask < deny.
    fn rank(self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::Ask => 1,
            Self::Deny => 2,
        }
    }
}

/// Who made the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Caller {
    /// The model called the tool directly.
    Direct,
    /// A script called the tool from `execute_code`.
    Code,
    /// A framework adapter called the tool.
    Adapter,
}

impl Caller {
    /// `direct`, `code` or `adapter`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Code => "code",
            Self::Adapter => "adapter",
        }
    }
}

/// Why a call was denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DenyCode {
    /// No rule matched the call (default deny).
    NoMatchingRule,
    /// A matching `deny` rule.
    Rule,
}

/// One policy rule, as written in `[[rule]]`.
#[derive(Debug, Clone)]
pub struct Rule {
    id: String,
    verdict: Verdict,
    tools: Vec<String>,
    when: Option<String>,
    reason: Option<String>,
}

impl Rule {
    /// A rule with this id and verdict that matches every tool.
    pub fn new(id: impl Into<String>, verdict: Verdict) -> Self {
        Self {
            id: id.into(),
            verdict,
            tools: Vec::new(),
            when: None,
            reason: None,
        }
    }

    /// The tool patterns the rule applies to; none means every tool.
    pub fn tools(mut self, patterns: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.tools = patterns.into_iter().map(Into::into).collect();
        self
    }

    /// A CEL condition the call must meet.
    pub fn when(mut self, cel: impl Into<String>) -> Self {
        self.when = Some(cel.into());
        self
    }

    /// A reason for the model, reported with the decision.
    pub fn reason(mut self, text: impl Into<String>) -> Self {
        self.reason = Some(text.into());
        self
    }
}

/// What the policy can see about one call.
#[derive(Debug, Clone)]
pub struct CallFacts {
    tool: String,
    args: Json,
    caller: Caller,
    sources: Vec<String>,
    sinks: Vec<String>,
    /// Whether the tool's labels were given. When they were not,
    /// conditions see the pessimistic default (gate.md, "Where labels come
    /// from"), as for a tool nothing says anything about.
    labels_known: bool,
    run_calls: u64,
    /// The labels the run has seen (GAT-004), as `run.seen` reads them.
    run_taint: Vec<String>,
    /// The labels the conversation has seen (GAT-005), as `conv.seen`
    /// reads them.
    conversation_taint: Vec<String>,
}

impl CallFacts {
    /// A call to `tool` (`server.tool`) with `args`, made directly.
    pub fn new(tool: impl Into<String>, args: Json) -> Self {
        Self {
            tool: tool.into(),
            args,
            caller: Caller::Direct,
            sources: Vec::new(),
            sinks: Vec::new(),
            labels_known: false,
            run_calls: 0,
            run_taint: Vec::new(),
            conversation_taint: Vec::new(),
        }
    }

    /// Who made the call (default: [`Caller::Direct`]).
    pub fn caller(mut self, caller: Caller) -> Self {
        self.caller = caller;
        self
    }

    /// The tool's source labels. Giving sources or sinks (even none) makes
    /// the labels known; without either, conditions that read `tool.sources`
    /// or `tool.sinks` see the pessimistic default ([`labels::PESSIMISTIC`]).
    pub fn sources(mut self, labels: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.sources = labels.into_iter().map(Into::into).collect();
        self.labels_known = true;
        self
    }

    /// The tool's sink labels. See [`sources`](Self::sources) on known labels.
    pub fn sinks(mut self, labels: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.sinks = labels.into_iter().map(Into::into).collect();
        self.labels_known = true;
        self
    }

    /// Calls made so far in this run.
    pub fn run_calls(mut self, n: u64) -> Self {
        self.run_calls = n;
        self
    }

    /// The run's taint (GAT-004): the source labels of the results the run
    /// has read so far, which `run.seen` tests in every form.
    pub fn run_taint(mut self, labels: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.run_taint = labels.into_iter().map(Into::into).collect();
        self
    }

    /// The conversation's taint (GAT-005): the source labels of everything
    /// that reached the model in this conversation before the call, which
    /// `conv.seen` tests in every form. The host reads it from the store,
    /// expired or not, with its own clock; the policy reads no clock.
    pub fn conversation_taint(
        mut self,
        labels: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.conversation_taint = labels.into_iter().map(Into::into).collect();
        self
    }
}

/// The result of evaluating a policy on one call.
#[derive(Debug, Clone, PartialEq)]
pub struct Evaluation {
    /// The most restrictive verdict among the matching rules, or deny.
    pub verdict: Verdict,
    /// The ids of every matching rule, sorted.
    pub matched: Vec<String>,
    /// For a deny: no matching rule, or a matching deny rule.
    pub code: Option<DenyCode>,
    /// For a deny or an ask: the reason of the rule with the smallest id among
    /// those giving the verdict that have one.
    pub reason: Option<String>,
    /// For a deny or an ask that a rule gave: the rule that decided, the one
    /// [`reason`](Self::reason) comes from, or, when none of the rules giving
    /// the verdict has a reason, the one with the smallest id. A denial
    /// names this rule to the model, and no other (DX-002).
    pub rule: Option<String>,
}

/// A policy that cannot be loaded. Names the rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError {
    /// The id of the rule at fault (empty for an empty id).
    pub rule: String,
    /// What is wrong with it.
    pub message: String,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rule `{}`: {}", self.rule, self.message)
    }
}

impl std::error::Error for PolicyError {}

/// A compiled policy.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    /// Sorted by id, so evaluation does not depend on rule order.
    rules: Vec<Compiled>,
    /// What conditions are evaluated in: `matches()` over every pattern
    /// compiled at load, and the typed comparisons.
    base: Arc<Base>,
    /// The budgets (GAT-007), sorted by id.
    budgets: Vec<budgets::Budget>,
}

/// A rule's condition and patterns are compiled from config, and its
/// evaluation reads a call's arguments, which the model writes.
impl callgate_proto::UntrustedParser for Policy {}

#[derive(Debug, Clone)]
struct Compiled {
    id: String,
    verdict: Verdict,
    /// Empty: every tool.
    tools: Vec<ToolPattern>,
    when: Option<Arc<Condition>>,
    /// The labels the condition tests the absence of (R2 on #207).
    absent: Vec<String>,
    /// Every label test's literal, with the list it tests (#261, ruling 1).
    tested: Vec<LabelTested>,
    /// Label tests its value can be read from without CEL.
    shortcut: Shortcut,
    /// What the condition reads that may not be known yet.
    needs: Needs,
    /// What the condition reads of a call that a plan preview may not know
    /// yet (APP-001).
    reads: Reads,
    /// The condition's `matches()` patterns that set the `i` flag.
    case_insensitive: Vec<String>,
    reason: Option<String>,
    /// The rule as written, for [`Policy::canonical`].
    source: Rule,
}

/// What a condition reads beyond the call itself. Run taint (GAT-004) and
/// conversation taint (GAT-005) are tracked, so `run.seen` and `conv.seen`
/// evaluate. A `seen()` on anything else reads no taint: a condition with
/// it evaluates fail-closed, like a condition that fails at run time (false
/// for an allow rule, true for an ask or deny rule).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Needs {
    /// Taint that is not tracked: `seen()` on anything but `run` and `conv`
    /// (`args.seen("x")`, whose list the model writes).
    pub taint: bool,
    /// Tool labels: `tool.sources`, `tool.sinks` (GAT-003). A label's own
    /// condition cannot read them.
    pub labels: bool,
}

impl Needs {
    /// Whether the condition reads anything not tracked yet, so it
    /// evaluates fail-closed.
    pub fn any(self) -> bool {
        self.taint
    }
}

/// Most bytes of a rule's id, as UTF-8 (#407: bytes, not characters, since
/// what a request may hold is counted in bytes). An id is on every grant offer whose ask
/// it answers, and on every request's text, so it is bounded: a policy
/// with a longer id is refused at load (item 3 of the review of `2d47678b`
/// on #289). Every preset id is far under it.
pub const MAX_RULE_ID_BYTES: usize = 64;

/// Most bytes of a rule's `reason`, as UTF-8. It is on every request a rule
/// asks with, once for each of a plan's sites, so it is bounded as the id is
/// (#407).
pub const MAX_REASON_BYTES: usize = 256;

impl Policy {
    /// Compiles `rules`: patterns are parsed and conditions are compiled and
    /// checked against the variables and functions policies may use.
    pub fn new(rules: Vec<Rule>) -> Result<Policy, PolicyError> {
        let mut ids = HashSet::new();
        let mut compiled = Vec::with_capacity(rules.len());
        let mut regexes = HashMap::new();
        for rule in rules {
            let error = |message: String| PolicyError {
                rule: rule.id.clone(),
                message,
            };
            if rule.id.is_empty() {
                return Err(error("the rule id is empty".into()));
            }
            if rule.id.len() > MAX_RULE_ID_BYTES {
                return Err(error(format!(
                    "the rule id is longer than {MAX_RULE_ID_BYTES} bytes"
                )));
            }
            if rule.id.chars().any(char::is_control) {
                return Err(error("the rule id holds a control character".into()));
            }
            if let Some(reason) = &rule.reason {
                if reason.len() > MAX_REASON_BYTES {
                    return Err(error(format!(
                        "its `reason` is longer than {MAX_REASON_BYTES} bytes"
                    )));
                }
                if reason.chars().any(char::is_control) {
                    return Err(error("its `reason` holds a control character".into()));
                }
            }
            if !ids.insert(rule.id.clone()) {
                return Err(error("another rule has the same id".into()));
            }
            let tools = rule
                .tools
                .iter()
                .map(|pattern| ToolPattern::parse(pattern))
                .collect::<Result<Vec<_>, _>>()
                .map_err(error)?;
            let (when, needs, case_insensitive, absent, tested) = match rule.when.as_deref() {
                Some(source) => {
                    let (program, patterns) = compile_condition(source).map_err(error)?;
                    let case_insensitive = patterns
                        .iter()
                        .filter(|(pattern, _)| sets_case_insensitive(pattern))
                        .map(|(pattern, _)| pattern.clone())
                        .collect();
                    regexes.extend(patterns);
                    let needs = condition_needs(program.expression());
                    let absent = labels_tested_absent(program.expression());
                    let tested = labels_tested(program.expression());
                    (
                        Some(Arc::new(program)),
                        needs,
                        case_insensitive,
                        absent,
                        tested,
                    )
                }
                None => (None, Needs::default(), Vec::new(), Vec::new(), Vec::new()),
            };
            let reads = when
                .as_ref()
                .map(|condition| condition_reads(condition.expression()))
                .unwrap_or_default();
            let shortcut = when
                .as_ref()
                .map(|condition| Shortcut::of(condition.expression()))
                .unwrap_or_default();
            compiled.push(Compiled {
                id: rule.id.clone(),
                verdict: rule.verdict,
                tools,
                when,
                absent,
                tested,
                shortcut,
                needs,
                reads,
                case_insensitive,
                reason: rule.reason.clone(),
                source: rule,
            });
        }
        compiled.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(Policy {
            rules: compiled,
            base: Arc::new(Base::new(Arc::new(regexes))),
            budgets: Vec::new(),
        })
    }

    /// The policy as canonical text, for hashing: rules sorted by id, each
    /// rule's patterns sorted. Two policies with the same rules, in any order,
    /// give the same text; any change to a rule changes it.
    pub fn canonical(&self) -> String {
        self.canonical_json().to_string()
    }

    /// [`canonical`](Self::canonical) before it is written as text, for a
    /// hash that covers more than the policy (GAT-009).
    pub fn canonical_json(&self) -> Json {
        let rules: Vec<Json> = self
            .rules
            .iter()
            .map(|rule| {
                let mut tools = rule.source.tools.clone();
                tools.sort();
                tools.dedup();
                serde_json::json!({
                    "id": rule.id,
                    "verdict": rule.verdict.as_str(),
                    "tools": tools,
                    "when": rule.source.when,
                    "reason": rule.source.reason,
                })
            })
            .collect();
        if self.budgets.is_empty() {
            return Json::Array(rules);
        }
        // Budgets decide calls too (step 5), so they are part of the hash;
        // a policy without them hashes as before.
        let budgets: Vec<Json> = self
            .budgets
            .iter()
            .map(budgets::Budget::canonical)
            .collect();
        serde_json::json!({"rules": rules, "budgets": budgets})
    }

    /// The policy with `budgets` (GAT-007), which must have unique ids.
    pub fn with_budgets(
        mut self,
        mut budgets: Vec<budgets::Budget>,
    ) -> Result<Policy, PolicyError> {
        budgets.sort_by(|a, b| a.id().cmp(b.id()));
        if let Some(pair) = budgets.windows(2).find(|pair| pair[0].id() == pair[1].id()) {
            return Err(PolicyError {
                rule: pair[0].id().to_owned(),
                message: "another budget has the same id".into(),
            });
        }
        self.budgets = budgets;
        Ok(self)
    }

    /// Every budget, sorted by id.
    pub fn budgets(&self) -> &[budgets::Budget] {
        &self.budgets
    }

    /// The budgets that count calls to `tool`, sorted by id.
    pub fn budgets_for(&self, tool: &str) -> Vec<&budgets::Budget> {
        self.budgets.iter().filter(|b| b.applies_to(tool)).collect()
    }

    /// The policy with no rules: it denies every call.
    pub fn empty() -> Policy {
        Policy::default()
    }

    /// The `matches()` patterns of rule `id`'s condition that set the `i`
    /// flag, in the order written: `(?i)` folds case by Unicode's simple
    /// case folding, so `k` also matches `K` (U+212A) and `s` matches `ſ`
    /// (#150). Harmless in a deny rule; `callgate check` warns about them in
    /// an allow rule.
    pub fn case_insensitive_patterns(&self, id: &str) -> &[String] {
        self.rules
            .iter()
            .find(|rule| rule.id == id)
            .map_or(&[], |rule| &rule.case_insensitive)
    }

    /// The labels rule `id`'s condition tests the absence of, sorted: each
    /// string literal `x` of an `x in tool.sources` or `x in tool.sinks`
    /// read negated, by `!`, `== false` or `!= true`, or as a ternary's
    /// condition with an `else` branch that can hold (for `callgate
    /// check`'s warning on an allow rule that reads a custom label negated,
    /// R2 on #207).
    pub fn labels_tested_absent(&self, id: &str) -> &[String] {
        self.rules
            .iter()
            .find(|rule| rule.id == id)
            .map_or(&[], |rule| &rule.absent)
    }

    /// Every label test in rule `id`'s condition: the string literal `x` of
    /// each `x in tool.sources` or `x in tool.sinks` (or `tool["…"]`), at any
    /// depth and under any negation, sorted, one of each. `callgate check`
    /// refuses a literal no tool can carry in that list (#261, ruling 1).
    pub fn labels_tested(&self, id: &str) -> &[LabelTested] {
        self.rules
            .iter()
            .find(|rule| rule.id == id)
            .map_or(&[], |rule| &rule.tested)
    }

    /// What rule `id`'s condition reads beyond the call; [`Needs::any`] says
    /// whether it evaluates fail-closed (for `callgate check`'s warnings).
    pub fn needs(&self, id: &str) -> Option<Needs> {
        self.rules
            .iter()
            .find(|rule| rule.id == id)
            .map(|rule| rule.needs)
    }

    /// The verdict of rule `id`, if the policy has such a rule: which of a
    /// call's matching rules asked, for a grant (APP-004, ruling 4 on #216).
    pub fn verdict_of(&self, id: &str) -> Option<Verdict> {
        self.rules
            .iter()
            .find(|rule| rule.id == id)
            .map(|rule| rule.verdict)
    }

    /// Whether a decision can be an ask: some rule's verdict is `ask`. It
    /// is static, read from the rules alone and never from a tool, so
    /// every command that asks it of one config gets the same answer
    /// (ruling 3 on #221).
    pub fn can_ask(&self) -> bool {
        self.rules.iter().any(|rule| rule.verdict == Verdict::Ask)
    }

    /// Of the rule ids `matched`, those whose verdict is `ask`, in order:
    /// the rules that ask in an evaluation that matched them (APP-001,
    /// ruling 7 on #288). An id that is no rule of this policy is left out.
    pub fn asking(&self, matched: &[String]) -> Vec<String> {
        matched
            .iter()
            .filter(|id| {
                self.rules
                    .iter()
                    .any(|rule| &rule.id == *id && rule.verdict == Verdict::Ask)
            })
            .cloned()
            .collect()
    }

    /// Decides on one call. Deterministic: the same policy and call always give
    /// the same evaluation.
    pub fn evaluate(&self, call: &CallFacts) -> Evaluation {
        self.evaluate_in(call, None).0
    }

    /// A plan preview's evaluation of `call` (APP-001): what
    /// [`evaluate`](Self::evaluate) gives, in the same code, deciding only
    /// with the rules whose conditions read nothing in `unknowns`; and
    /// whether a rule that does could make the call's verdict another
    /// ("depends on runtime value"). Such a rule never counts towards the
    /// verdict, so a deny this gives with `depends` false is certain.
    pub fn preview(&self, call: &CallFacts, unknowns: &Unknowns) -> Preview {
        let (evaluation, depends) = self.evaluate_in(call, Some(unknowns));
        Preview {
            evaluation,
            depends,
        }
    }

    /// [`evaluate`](Self::evaluate), and, for a preview, whether a rule it
    /// could not decide (`unknowns`) could change the verdict.
    fn evaluate_in(&self, call: &CallFacts, unknowns: Option<&Unknowns>) -> (Evaluation, bool) {
        let context = call_context(call, &self.base);
        let pessimistic;
        let (sources, sinks) = if call.labels_known {
            (call.sources.as_slice(), call.sinks.as_slice())
        } else {
            pessimistic = labels::split(&labels::pessimistic());
            (pessimistic.0.as_slice(), pessimistic.1.as_slice())
        };
        let known = Known {
            sources,
            sinks,
            run_taint: &call.run_taint,
            conversation_taint: &call.conversation_taint,
        };
        let mut undecided: Vec<Verdict> = Vec::new();
        let matching: Vec<&Compiled> = self
            .rules
            .iter()
            .filter(|rule| rule.matches_tool(&call.tool))
            .filter(|rule| match unknowns {
                Some(unknowns) if rule.reads_unknown(unknowns) => {
                    undecided.push(rule.verdict);
                    false
                }
                _ => rule.holds(context.as_ref(), known),
            })
            .collect();
        // A rule that was not decided could change the verdict when it
        // would raise it, or, with no rule decided, make it anything but
        // the default deny.
        let depends = match matching.iter().map(|rule| rule.verdict.rank()).max() {
            Some(certain) => undecided.iter().any(|verdict| verdict.rank() > certain),
            None => undecided.iter().any(|verdict| *verdict != Verdict::Deny),
        };

        let Some(verdict) = matching
            .iter()
            .map(|rule| rule.verdict)
            .max_by_key(|verdict| verdict.rank())
        else {
            return (
                Evaluation {
                    verdict: Verdict::Deny,
                    matched: Vec::new(),
                    code: Some(DenyCode::NoMatchingRule),
                    reason: None,
                    rule: None,
                },
                depends,
            );
        };
        // Rules are sorted by id, so the first one found has the smallest.
        let deciding = match verdict {
            Verdict::Allow => None,
            Verdict::Ask | Verdict::Deny => {
                let mut giving = matching.iter().filter(|rule| rule.verdict == verdict);
                let first = giving.clone().next();
                giving.find(|rule| rule.reason.is_some()).or(first)
            }
        };
        (
            Evaluation {
                verdict,
                matched: matching.iter().map(|rule| rule.id.clone()).collect(),
                code: (verdict == Verdict::Deny).then_some(DenyCode::Rule),
                reason: deciding.and_then(|rule| rule.reason.clone()),
                rule: deciding.map(|rule| rule.id.clone()),
            },
            depends,
        )
    }
}

impl Compiled {
    /// Whether the condition reads something a plan preview does not know:
    /// an argument whose value is dynamic (or `args` as a whole while any
    /// is), the run's call count, or a label a `when` entry adds only on a
    /// dynamic argument.
    fn reads_unknown(&self, unknowns: &Unknowns) -> bool {
        if self.when.is_none() {
            return false;
        }
        let reads = &self.reads;
        // An argument known under no name leaves every argument unknown.
        let arguments = (unknowns.opaque && (reads.all_args || !reads.args.is_empty()))
            || (!unknowns.arguments.is_empty()
                && (reads.all_args
                    || reads
                        .args
                        .iter()
                        .any(|key| unknowns.arguments.contains(key))));
        let run_taint = !unknowns.run_taint.is_empty()
            && (reads.run_taint_whole
                || reads
                    .run_labels
                    .iter()
                    .any(|label| unknowns.run_taint.contains(label)));
        let labels = !unknowns.labels.is_empty()
            && (self
                .tested
                .iter()
                .any(|tested| unknowns.labels.contains(&tested.label))
                || (self.needs.labels && self.tested.is_empty()));
        arguments || (reads.run_calls && unknowns.run_calls) || labels || run_taint
    }

    fn matches_tool(&self, tool: &str) -> bool {
        self.tools.is_empty() || self.tools.iter().any(|pattern| pattern.matches(tool))
    }

    /// Whether the condition holds, for a call with these labels and run
    /// taint. A condition that cannot be evaluated (or whose context could
    /// not be built), or that reads conversation taint, not tracked yet,
    /// never loosens the verdict. One whose value its label tests decide
    /// ([`Shortcut`]) is not run.
    fn holds(&self, context: Option<&Context<'_, '_>>, known: Known<'_>) -> bool {
        let Some(program) = &self.when else {
            return true;
        };
        let fail_closed = self.verdict != Verdict::Allow;
        // Conversation taint, not tracked yet, and arguments too deep to
        // represent fail every condition closed, before any label test is
        // read.
        let Some(context) = context.filter(|_| !self.needs.taint) else {
            return fail_closed;
        };
        let result = match self.shortcut.decide(known) {
            Decision::Value(value) => return value,
            Decision::Residual(residual) => cel::Value::resolve(residual, context),
            Decision::Whole => program.execute(context),
        };
        match result {
            Ok(cel::Value::Bool(holds)) => holds,
            _ => fail_closed,
        }
    }
}

// --- tool patterns -------------------------------------------------------------

/// `*`, or `<server>.<tool>` where `*` matches any run of characters within a
/// part. A tool name splits at its first `.`, so the tool part may contain dots.
#[derive(Debug, Clone)]
pub struct ToolPattern {
    /// `None` for `*`, which matches every tool.
    parts: Option<(String, String)>,
}

impl ToolPattern {
    /// The pattern `pattern`, if it is one a rule may use
    /// ([`check_tool_pattern`]).
    pub fn parse(pattern: &str) -> Result<ToolPattern, String> {
        check_tool_pattern(pattern)
            .map_err(|why| format!("invalid tool pattern `{pattern}`: {why}"))?;
        Ok(ToolPattern {
            parts: pattern
                .split_once('.')
                .map(|(server, tool)| (server.to_owned(), tool.to_owned())),
        })
    }

    /// Whether the tool `tool` (`server.tool`) matches.
    pub fn matches(&self, tool: &str) -> bool {
        let Some((p_server, p_tool)) = &self.parts else {
            return true;
        };
        let Some((server, name)) = tool.split_once('.') else {
            return false;
        };
        glob(p_server.as_bytes(), server.as_bytes()) && glob(p_tool.as_bytes(), name.as_bytes())
    }
}

/// Whether `pattern` is a tool pattern a rule may use: `*`, or
/// `<server>.<tool>` with letters, digits, `_`, `-` and `*` (and `.` in the
/// tool part). The reason when it is not. `callgate check` uses this same
/// function, so it accepts exactly the patterns the gate loads (#31).
pub fn check_tool_pattern(pattern: &str) -> Result<(), &'static str> {
    if pattern == "*" {
        return Ok(());
    }
    if pattern.is_empty() {
        return Err("it is empty");
    }
    let Some((server, tool)) = pattern.split_once('.') else {
        return Err("expected `<server>.<tool>` or `*`");
    };
    let allowed = |part: &str, dot: bool| {
        part.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '*') || (dot && c == '.'))
    };
    if server.is_empty() {
        return Err("the server part is empty");
    }
    if tool.is_empty() {
        return Err("the tool part is empty");
    }
    if !allowed(server, false) {
        return Err("the server part may use only letters, digits, `_`, `-` and `*`");
    }
    if !allowed(tool, true) {
        return Err("the tool part may use only letters, digits, `_`, `-`, `.` and `*`");
    }
    Ok(())
}

/// Whether tool pattern `pattern` can match a tool of server `server`: `*`
/// matches every server, and otherwise the server part (before the first
/// `.`, `*` matching any run) must match the whole name. `check` uses it to
/// warn about a budget that names no server (#260, ruling 8).
pub fn pattern_names_server(pattern: &str, server: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    pattern
        .split_once('.')
        .is_some_and(|(part, _)| glob(part.as_bytes(), server.as_bytes()))
}

/// Whole-text match where `*` matches any run of bytes (empty included).
/// Iterative, with one backtrack point: linear in practice, never recursive.
fn glob(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        if p < pattern.len() && pattern[p] == b'*' {
            star = Some((p, t));
            p += 1;
        } else if p < pattern.len() && pattern[p] == text[t] {
            p += 1;
            t += 1;
        } else if let Some((star_p, star_t)) = star {
            p = star_p + 1;
            t = star_t + 1;
            star = Some((star_p, star_t + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&c| c == b'*')
}

// --- conditions ------------------------------------------------------------------

/// The variables a condition may use (gate.md, "Expression context";
/// `run.seen` is the run's taint since GAT-004, and `conv.seen` the
/// conversation's since GAT-005).
const VARIABLES: &[&str] = &["args", "caller", "tool", "run", "conv"];

/// Functions a condition may call, besides operators. Nothing here reads a
/// clock, random numbers or the outside world, and nothing iterates a map:
/// map order is not stable, and decisions must be.
const FUNCTIONS: &[&str] = &[
    "matches",
    // `run.seen()` tests the run's taint (GAT-004) and `conv.seen()` the
    // conversation's (GAT-005). On anything else it reads no taint, and
    // evaluates fail-closed ([`Needs::taint`]).
    "seen",
    "size",
    "contains",
    "startsWith",
    "endsWith",
    "int",
    "uint",
    "double",
    "string",
    "bool",
    "type",
    "dyn",
];

/// Most bytes one compiled `matches()` pattern may take (#31).
const MAX_REGEX_BYTES: usize = 1024 * 1024;
/// Deepest nesting of groups, repetitions and classes in a `matches()` pattern.
const MAX_REGEX_NESTING: u32 = 64;

/// Whether the expression has a comprehension anywhere. The macros (`exists`,
/// `all`, `exists_one`, `map`, `filter`) expand into one, whatever their
/// iteration variable is called.
fn contains_comprehension(root: &cel::IdedExpr) -> bool {
    nodes(root)
        .iter()
        .any(|node| matches!(node.expr, cel::common::ast::Expr::Comprehension(_)))
}

/// Every node of the expression, from an explicit stack (no recursion).
fn nodes(root: &cel::IdedExpr) -> Vec<&cel::IdedExpr> {
    use cel::common::ast::{EntryExpr, Expr};
    let mut stack = vec![root];
    let mut all = Vec::new();
    while let Some(node) = stack.pop() {
        all.push(node);
        match &node.expr {
            // Refused before anything else looks inside a condition.
            Expr::Comprehension(_) => {}
            Expr::Call(call) => {
                stack.extend(call.target.as_deref());
                stack.extend(call.args.iter());
            }
            Expr::List(list) => stack.extend(list.elements.iter()),
            Expr::Map(map) => {
                for entry in &map.entries {
                    match &entry.expr {
                        EntryExpr::MapEntry(e) => stack.extend([&e.key, &e.value]),
                        EntryExpr::StructField(f) => stack.push(&f.value),
                    }
                }
            }
            Expr::Struct(structure) => {
                for entry in &structure.entries {
                    match &entry.expr {
                        EntryExpr::MapEntry(e) => stack.extend([&e.key, &e.value]),
                        EntryExpr::StructField(f) => stack.push(&f.value),
                    }
                }
            }
            Expr::Select(select) => stack.push(&select.operand),
            Expr::Ident(_) | Expr::Literal(_) | Expr::Unspecified => {}
        }
    }
    all
}

/// What the condition reads that may not be known yet: taint that is not
/// tracked (a `seen()` call on anything but `run` and `conv`) and labels
/// (`tool.sources`, `tool.sinks`, or `tool` used other than as `tool.name`
/// and `tool.server`). An index by a string literal is its field
/// (`tool["name"]` is `tool.name`); an index by anything else counts as
/// another use. `run` and `conv` are known in every form: the run's calls
/// and taint (GAT-004), and the conversation's taint (GAT-005). `callgate check` warns from this same analysis, so it warns
/// for exactly the conditions the gate evaluates fail-closed.
fn condition_needs(root: &cel::IdedExpr) -> Needs {
    use cel::common::ast::{Expr, LiteralValue, operators};
    let mut needs = Needs::default();
    let (mut tool_uses, mut name_uses) = (0, 0);
    for node in nodes(root) {
        // The variable and the field a select, or an index by a string
        // literal, reads.
        let (operand, field) = match &node.expr {
            Expr::Call(call) if call.func_name == "seen" => {
                let on_taint = call
                    .target
                    .as_deref()
                    .is_some_and(|target| taint_variable(target).is_some());
                needs.taint |= !on_taint;
                continue;
            }
            Expr::Ident(name) if name == "tool" => {
                tool_uses += 1;
                continue;
            }
            Expr::Select(select) => (&select.operand.expr, select.field.as_str()),
            Expr::Call(call) if call.func_name == operators::INDEX && call.target.is_none() => {
                let [operand, key] = call.args.as_slice() else {
                    continue;
                };
                let Expr::Literal(LiteralValue::String(key)) = &key.expr else {
                    continue;
                };
                (&operand.expr, key.inner())
            }
            _ => continue,
        };
        let Expr::Ident(operand) = operand else {
            continue;
        };
        if operand == "tool" && matches!(field, "name" | "server") {
            name_uses += 1;
        }
    }
    needs.labels = tool_uses > name_uses;
    needs
}

/// What a plan preview (APP-001) does not know about a call before its
/// script runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Unknowns {
    /// The keyword arguments whose values are dynamic, by name.
    pub arguments: Vec<String>,
    /// Whether some argument is known under no name: a position, a
    /// `**mapping`, or a keyword given twice. Then every argument is
    /// unknown (finding 2 of the review of #288). It is the site's own
    /// fact, never read from a key's text, so no property name can stand
    /// for it (APP-001, #403).
    pub opaque: bool,
    /// The labels a `when` entry adds only on a dynamic argument: counted
    /// as added, but not known to be.
    pub labels: Vec<String>,
    /// Whether the run's call count (`run.calls`) is unknown: before a
    /// script runs, it is.
    pub run_calls: bool,
    /// The labels of the run's taint that the script's own calls may add
    /// before this one: counted as held, but not known to be, since the
    /// analysis does not know the order calls run in (finding 4 of the
    /// review of #288). A rule that tests one, or reads the run's taint as
    /// a whole, is not decided.
    pub run_taint: Vec<String>,
}

impl Unknowns {
    /// Whether no argument is known under its name
    /// ([`opaque`](Self::opaque)).
    pub fn every_argument(&self) -> bool {
        self.opaque
    }
}

/// A plan preview's evaluation of a call (APP-001).
#[derive(Debug, Clone, PartialEq)]
pub struct Preview {
    /// The verdict from the rules the preview could decide.
    pub evaluation: Evaluation,
    /// Whether a rule it could not decide could change that verdict:
    /// "depends on runtime value". A deny is certain only without it.
    pub depends: bool,
}

/// What a condition reads of a call that a plan preview may not know yet.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Reads {
    /// The argument keys it reads, by `args.k` or `args["k"]`.
    args: Vec<String>,
    /// Whether it reads `args` other than by a literal key.
    all_args: bool,
    /// Whether it reads `run.calls`, or `run` as a whole.
    run_calls: bool,
    /// The labels it tests in the run's taint, by `run.seen("x")` or
    /// `"x" in run.seen` (also `run["seen"]`).
    run_labels: Vec<String>,
    /// Whether it reads the run's taint other than by such a test, or
    /// `run` as a whole.
    run_taint_whole: bool,
}

/// What `root` reads of a call that a plan preview may not know: argument
/// keys read as fields, `args` read any other way, and `run.calls`.
fn condition_reads(root: &cel::IdedExpr) -> Reads {
    use cel::common::ast::{Expr, LiteralValue, operators};
    let mut reads = Reads::default();
    let (mut args_uses, mut args_fields, mut run_uses, mut run_fields) = (0, 0, 0, 0);
    for node in nodes(root) {
        let (operand, field) = match &node.expr {
            Expr::Ident(name) if name == "args" => {
                args_uses += 1;
                continue;
            }
            Expr::Ident(name) if name == "run" => {
                run_uses += 1;
                continue;
            }
            // `run.seen("x")` reads the run's taint, which the preview
            // simulates.
            Expr::Call(call)
                if call.func_name == "seen"
                    && matches!(
                        call.target.as_deref().map(|target| &target.expr),
                        Some(Expr::Ident(name)) if name == "run"
                    ) =>
            {
                run_fields += 1;
                continue;
            }
            Expr::Select(select) => (&select.operand.expr, select.field.as_str()),
            Expr::Call(call) if call.func_name == operators::INDEX && call.target.is_none() => {
                let [operand, key] = call.args.as_slice() else {
                    continue;
                };
                let Expr::Literal(LiteralValue::String(key)) = &key.expr else {
                    continue;
                };
                (&operand.expr, key.inner())
            }
            _ => continue,
        };
        match operand {
            Expr::Ident(name) if name == "args" => {
                args_fields += 1;
                reads.args.push(field.to_owned());
            }
            Expr::Ident(name) if name == "run" => {
                run_fields += 1;
                reads.run_calls |= field == "calls";
            }
            _ => {}
        }
    }
    reads.all_args = args_uses > args_fields;
    reads.run_calls |= run_uses > run_fields;
    reads.args.sort();
    reads.args.dedup();
    let (run_labels, run_taint_whole) = run_taint_reads(root);
    reads.run_labels = run_labels;
    reads.run_taint_whole = run_taint_whole || run_uses > run_fields;
    reads
}

/// The labels `root` tests in the run's taint, by `run.seen("x")` or
/// `"x" in run.seen` (also `run["seen"]`), and whether it reads the run's
/// taint any other way (APP-001, finding 4 of the review of #288).
fn run_taint_reads(root: &cel::IdedExpr) -> (Vec<String>, bool) {
    use cel::common::ast::{Expr, LiteralValue, operators};
    let is_run = |expr: &cel::IdedExpr| matches!(&expr.expr, Expr::Ident(name) if name == "run");
    let literal = |expr: &cel::IdedExpr| match &expr.expr {
        Expr::Literal(LiteralValue::String(label)) => Some(label.inner().to_owned()),
        _ => None,
    };
    let (mut labels, mut accesses, mut tests) = (Vec::new(), 0usize, 0usize);
    for node in nodes(root) {
        match &node.expr {
            // `run.seen("x")`: one access, a test when "x" is a literal.
            Expr::Call(call)
                if call.func_name == "seen" && call.target.as_deref().is_some_and(is_run) =>
            {
                accesses += 1;
                if let [label] = call.args.as_slice()
                    && let Some(label) = literal(label)
                {
                    labels.push(label);
                    tests += 1;
                }
            }
            // `"x" in run.seen`: the list is counted as an access below.
            Expr::Call(call)
                if call.func_name == operators::IN
                    && call.args.len() == 2
                    && taint_list(&call.args[1]) == Some(Within::RunTaint) =>
            {
                if let Some(label) = literal(&call.args[0]) {
                    labels.push(label);
                    tests += 1;
                }
            }
            Expr::Select(select)
                if !select.test && select.field == "seen" && is_run(&select.operand) =>
            {
                accesses += 1;
            }
            Expr::Call(call)
                if call.func_name == operators::INDEX
                    && call.args.len() == 2
                    && is_run(&call.args[0])
                    && literal(&call.args[1]).as_deref() == Some("seen") =>
            {
                accesses += 1;
            }
            _ => {}
        }
    }
    labels.sort();
    labels.dedup();
    (labels, accesses > tests)
}

/// The patterns of every `matches()` call in the expression, compiled: each
/// must be a string literal, as the subject's method (`s.matches("p")`) or
/// as the second argument (`matches(s, "p")`). They are checked in the order
/// they are written, so an error is about the first bad one.
fn matches_patterns(root: &cel::IdedExpr) -> Result<Vec<(String, Regex)>, String> {
    use cel::common::ast::{Expr, LiteralValue};
    let mut patterns = Vec::new();
    let mut all = nodes(root);
    // The parser numbers nodes as it reads them.
    all.sort_by_key(|node| node.id);
    for node in all {
        let Expr::Call(call) = &node.expr else {
            continue;
        };
        if call.func_name != "matches" {
            continue;
        }
        let pattern = match (&call.target, call.args.as_slice()) {
            (Some(_), [pattern]) | (None, [_, pattern]) => pattern,
            _ => {
                return Err(
                    "`matches()` takes a subject and a pattern: `s.matches(\"p\")` or \
                     `matches(s, \"p\")`"
                        .into(),
                );
            }
        };
        let Expr::Literal(LiteralValue::String(pattern)) = &pattern.expr else {
            return Err(
                "the pattern of `matches()` must be a string literal, written in the \
                        policy: it is compiled once, when the policy loads"
                    .into(),
            );
        };
        let pattern = pattern.inner().to_owned();
        let regex = RegexBuilder::new(&pattern)
            .size_limit(MAX_REGEX_BYTES)
            .nest_limit(MAX_REGEX_NESTING)
            .build()
            .map_err(|error| match error {
                regex::Error::CompiledTooBig(_) => format!(
                    "the `matches()` pattern `{pattern}` is too large: it compiles to more than \
                     1 MiB"
                ),
                regex::Error::Syntax(reason) => format!(
                    "the `matches()` pattern `{pattern}` is not a valid regular expression \
                     (nested at most {MAX_REGEX_NESTING} deep): {reason}"
                ),
                other => format!("the `matches()` pattern `{pattern}` cannot be compiled: {other}"),
            })?;
        unicode_escapes(&pattern)?;
        patterns.push((pattern, regex));
    }
    Ok(patterns)
}

/// Whether `pattern` (one that compiles) turns on case-insensitive
/// matching anywhere: `(?i)`, or a group such as `(?i:…)`.
fn sets_case_insensitive(pattern: &str) -> bool {
    use regex_syntax::ast::{self, Ast, Flag, GroupKind, Visitor};

    /// Stops at the first flag set that turns `i` on.
    struct Find;

    impl Visitor for Find {
        type Output = ();
        type Err = ();

        fn finish(self) -> Result<(), ()> {
            Ok(())
        }

        fn visit_pre(&mut self, ast: &Ast) -> Result<(), ()> {
            let flags = match ast {
                Ast::Flags(set) => &set.flags,
                Ast::Group(group) => match &group.kind {
                    GroupKind::NonCapturing(flags) => flags,
                    _ => return Ok(()),
                },
                _ => return Ok(()),
            };
            match flags.flag_state(Flag::CaseInsensitive) {
                Some(true) => Err(()),
                _ => Ok(()),
            }
        }
    }

    ast::parse::ParserBuilder::new()
        .nest_limit(MAX_REGEX_NESTING)
        .build()
        .parse(pattern)
        .is_ok_and(|tree| ast::visit(&tree, Find).is_err())
}

/// Refuses a pattern (one that compiles) that uses an escape `regex` gives a
/// Unicode meaning (#149): `\d \D \w \W \s \S`, and every word boundary
/// (`\b`, `\B`, `\b{start}`, `\<` and the others). `\d` matches Bengali
/// digits and `\b` sees no boundary before `এ`, so an ASCII-minded deny
/// pattern lets non-ASCII input past it, and an ASCII meaning would be just
/// as wrong for a Unicode-minded one. The error names the explicit forms, so
/// a pattern means the same to everyone who reads it.
fn unicode_escapes(pattern: &str) -> Result<(), String> {
    use regex_syntax::ast::{
        self, AssertionKind, Ast, ClassPerl, ClassSetItem, Flag, GroupKind, Span, Visitor,
    };

    /// Stops at the first escape with a Unicode meaning, keeping track of
    /// the `u` flag: on by default, set by `(?u)`/`(?-u)` for the rest of
    /// the group, and by `(?u:…)`/`(?-u:…)` inside it.
    struct Find {
        /// The `u` flag at each open group; the last is the current one.
        unicode: Vec<bool>,
    }

    /// What it found: the escape's span, what it matches, and what to
    /// write instead.
    type Found = (Span, String, &'static str);

    /// Who the escape's characters are: Unicode's, or ASCII's when the
    /// `u` flag is off (still refused, so a pattern reads the same either
    /// way; #150 review).
    fn whose(unicode: bool) -> &'static str {
        if unicode { "Unicode" } else { "ASCII" }
    }

    fn perl(class: &ClassPerl, unicode: bool) -> Found {
        use regex_syntax::ast::ClassPerlKind::{Digit, Space, Word};
        let who = whose(unicode);
        let (what, instead) = match (&class.kind, class.negated) {
            (Digit, false) => (
                if unicode {
                    "any Unicode decimal digit (`১` too)".to_owned()
                } else {
                    "any ASCII digit, since the `u` flag is off here".to_owned()
                },
                r"`[0-9]` for ASCII digits, or `\p{Nd}` for every script's",
            ),
            (Digit, true) => (
                format!("anything but {} decimal digit", article(who)),
                r"`[^0-9]`, or `\P{Nd}`",
            ),
            (Word, false) => (
                if unicode {
                    "any Unicode word character (`এ` and `é` too)".to_owned()
                } else {
                    "any ASCII word character, since the `u` flag is off here".to_owned()
                },
                r"`[A-Za-z0-9_]` for ASCII, or a class such as `[\p{L}\p{Nd}_]`",
            ),
            (Word, true) => (
                format!("anything but {} word character", article(who)),
                r"`[^A-Za-z0-9_]`, or a class such as `[^\p{L}\p{Nd}_]`",
            ),
            (Space, false) => (
                if unicode {
                    "any Unicode white space (U+00A0 and U+3000 too)".to_owned()
                } else {
                    "any ASCII white space, since the `u` flag is off here".to_owned()
                },
                r"`[ \t\n\v\f\r]` for ASCII, or `\p{White_Space}`",
            ),
            (Space, true) => (
                format!("anything but {who} white space"),
                r"`[^ \t\n\v\f\r]`, or `\P{White_Space}`",
            ),
        };
        (class.span, what, instead)
    }

    /// `a Unicode` or `an ASCII`.
    fn article(who: &str) -> String {
        if who.starts_with('A') {
            format!("an {who}")
        } else {
            format!("a {who}")
        }
    }

    impl Find {
        fn unicode(&self) -> bool {
            self.unicode.last().copied().unwrap_or(true)
        }

        fn set(&mut self, flags: &ast::Flags) {
            if let (Some(on), Some(current)) =
                (flags.flag_state(Flag::Unicode), self.unicode.last_mut())
            {
                *current = on;
            }
        }
    }

    impl Visitor for Find {
        type Output = ();
        type Err = Found;

        fn finish(self) -> Result<(), Found> {
            Ok(())
        }

        fn visit_pre(&mut self, ast: &Ast) -> Result<(), Found> {
            let unicode = self.unicode();
            match ast {
                Ast::Group(group) => {
                    self.unicode.push(unicode);
                    if let GroupKind::NonCapturing(flags) = &group.kind {
                        self.set(flags);
                    }
                    Ok(())
                }
                Ast::Flags(set) => {
                    self.set(&set.flags);
                    Ok(())
                }
                Ast::ClassPerl(class) => Err(perl(class, unicode)),
                Ast::Assertion(assertion) => match assertion.kind {
                    AssertionKind::StartLine
                    | AssertionKind::EndLine
                    | AssertionKind::StartText
                    | AssertionKind::EndText => Ok(()),
                    AssertionKind::NotWordBoundary => Err((
                        assertion.span,
                        format!(
                            "where two {} word characters, or two others, meet",
                            whose(unicode)
                        ),
                        "the neighbouring character instead, such as `[A-Za-z0-9_]`",
                    )),
                    AssertionKind::WordBoundary
                    | AssertionKind::WordBoundaryStart
                    | AssertionKind::WordBoundaryEnd
                    | AssertionKind::WordBoundaryStartAngle
                    | AssertionKind::WordBoundaryEndAngle
                    | AssertionKind::WordBoundaryStartHalf
                    | AssertionKind::WordBoundaryEndHalf => Err((
                        assertion.span,
                        if unicode {
                            "a boundary between a Unicode word character and another character \
                             (there is none between `com` and `এ`)"
                                .to_owned()
                        } else {
                            "a boundary between an ASCII word character and another character, \
                             since the `u` flag is off here"
                                .to_owned()
                        },
                        "the neighbour instead: `(?:^|[^A-Za-z0-9_])` before a word, \
                         `(?:[^A-Za-z0-9_]|$)` after one",
                    )),
                },
                _ => Ok(()),
            }
        }

        fn visit_post(&mut self, ast: &Ast) -> Result<(), Found> {
            if let Ast::Group(_) = ast {
                self.unicode.pop();
            }
            Ok(())
        }

        fn visit_class_set_item_pre(&mut self, item: &ClassSetItem) -> Result<(), Found> {
            match item {
                ClassSetItem::Perl(class) => Err(perl(class, self.unicode())),
                _ => Ok(()),
            }
        }
    }

    // The pattern compiled, so it parses, within the same nesting limit.
    let Ok(tree) = ast::parse::ParserBuilder::new()
        .nest_limit(MAX_REGEX_NESTING)
        .build()
        .parse(pattern)
    else {
        return Err(format!(
            "the `matches()` pattern `{pattern}` is not a valid regular expression"
        ));
    };
    ast::visit(
        &tree,
        Find {
            unicode: vec![true],
        },
    )
    .map_err(|(span, what, instead)| {
        let escape = pattern
            .get(span.start.offset..span.end.offset)
            .unwrap_or_default();
        format!(
            "the `matches()` pattern `{pattern}` uses `{escape}`, which matches {what}; write \
             {instead}, so the pattern says which characters it means (gate.md, \"Expression \
             context\")"
        )
    })
}

/// Whether `name` is one of CEL's operators as the parser names them
/// (`_==_`, `_[_]`, `!_`, `@in`, ...), which a condition may use. Only the
/// names in `cel::common::ast::operators` are (#261, ruling 4): any other
/// name starting with `_`, such as callgate's own `__typed_equals`, is a
/// function a condition cannot call.
fn is_operator(name: &str) -> bool {
    use cel::common::ast::operators;
    [
        operators::CONDITIONAL,
        operators::LOGICAL_AND,
        operators::LOGICAL_OR,
        operators::LOGICAL_NOT,
        operators::SUBSTRACT,
        operators::ADD,
        operators::MULTIPLY,
        operators::DIVIDE,
        operators::MODULO,
        operators::EQUALS,
        operators::NOT_EQUALS,
        operators::GREATER_EQUALS,
        operators::LESS_EQUALS,
        operators::GREATER,
        operators::LESS,
        operators::NEGATE,
        operators::INDEX,
        operators::OPT_INDEX,
        operators::OPT_SELECT,
        operators::NOT_STRICTLY_FALSE,
        operators::IN,
    ]
    .contains(&name)
}

/// The program for `source`, and its `matches()` patterns, compiled.
fn compile_condition(source: &str) -> Result<(Condition, Vec<(String, Regex)>), String> {
    let program =
        Program::compile(source).map_err(|e| format!("invalid condition `{source}`: {e}"))?;
    if contains_comprehension(program.expression()) {
        return Err(format!(
            "condition `{source}` uses a comprehension (`exists`, `all`, `exists_one`, `map` or \
             `filter`), which policies cannot use yet: CEL maps iterate in a random order, so \
             decisions would not be deterministic"
        ));
    }
    let references = program.references();
    let mut variables = references.variables();
    variables.sort_unstable();
    if variables.contains(&"user") {
        return Err(format!(
            "condition `{source}` uses `user`: `user.id` and `user.groups` arrive with team mode \
             (Phase 4), and conditions cannot use them until then (gate.md, \"Expression \
             context\")"
        ));
    }
    if let Some(unknown) = variables.iter().find(|v| !VARIABLES.contains(v)) {
        return Err(format!(
            "condition `{source}` uses the unknown variable `{unknown}`; conditions can use {} \
             (comprehensions such as `exists()` are not supported yet)",
            VARIABLES.join(", ")
        ));
    }
    let mut functions = references.functions();
    functions.sort_unstable();
    if let Some(unknown) = functions
        .iter()
        .find(|f| !is_operator(f) && !FUNCTIONS.contains(f))
    {
        return Err(format!(
            "condition `{source}` calls `{unknown}()`, which policies cannot use; they can call \
             {} (no clock, randomness or I/O)",
            FUNCTIONS.join(", ")
        ));
    }
    let patterns = matches_patterns(program.expression())
        .map_err(|why| format!("condition `{source}`: {why}"))?;
    Ok((Condition::new(program), patterns))
}

/// Deepest JSON nesting converted into a condition's `args`; deeper arguments
/// make every condition fail closed.
const MAX_ARGS_DEPTH: usize = 128;

/// The variables a condition sees for `call`, in a scope of `base`, or
/// `None` when the call's arguments cannot be represented (too deep).
fn call_context<'b>(call: &CallFacts, base: &'b Base) -> Option<Context<'b, 'static>> {
    let args = to_cel(&call.args, 0)?;
    let (server, name) = call
        .tool
        .split_once('.')
        .unwrap_or((call.tool.as_str(), ""));
    let list = |labels: &[String]| {
        cel::Value::List(Arc::new(
            labels
                .iter()
                .map(|l| cel::Value::from(l.as_str()))
                .collect(),
        ))
    };
    let mut tool: HashMap<&str, cel::Value> = HashMap::new();
    tool.insert("name", name.into());
    tool.insert("server", server.into());
    if call.labels_known {
        tool.insert("sources", list(&call.sources));
        tool.insert("sinks", list(&call.sinks));
    } else {
        let (sources, sinks) = labels::split(&labels::pessimistic());
        tool.insert("sources", list(&sources));
        tool.insert("sinks", list(&sinks));
    }
    let mut run: HashMap<&str, cel::Value> = HashMap::new();
    // `int`, as gate.md's expression table says.
    run.insert(
        "calls",
        cel::Value::Int(i64::try_from(call.run_calls).unwrap_or(i64::MAX)),
    );
    // The run's taint, a list of labels: `"pii" in run.seen`,
    // `run.seen.size()`, and `run.seen("pii")` through [`Base`]'s `seen`.
    run.insert("seen", list(&call.run_taint));
    // The conversation's taint (GAT-005), read the same ways as the run's.
    let mut conv: HashMap<&str, cel::Value> = HashMap::new();
    conv.insert("seen", list(&call.conversation_taint));

    let mut context = base.0.new_inner_scope();
    context.add_variable_from_value("args", args);
    context.add_variable_from_value("caller", call.caller.as_str());
    context.add_variable_from_value("tool", tool);
    context.add_variable_from_value("run", run);
    context.add_variable_from_value("conv", conv);
    Some(context)
}

/// What conditions are evaluated in, set up once for a policy or a set of
/// labels: [`environment`] and `matches()` over the patterns compiled at
/// load. Each call adds its variables in a scope of its own
/// ([`call_context`]).
pub(crate) struct Base(Context<'static, 'static>);

impl Base {
    pub(crate) fn new(regexes: Arc<HashMap<String, Regex>>) -> Base {
        let mut context = Context::with_env(Arc::clone(environment()));
        // `matches` is compiled out of the `cel` crate (no `regex`
        // feature), so the name is free; registering cannot fail.
        let _ = context.add_function(
            "matches",
            move |This(subject): This<Arc<String>>,
                  pattern: Arc<String>|
                  -> Result<bool, ExecutionError> {
                regexes
                    .get(pattern.as_str())
                    .map(|regex| regex.is_match(&subject))
                    .ok_or_else(|| {
                        ExecutionError::function_error("matches", "the pattern was not compiled")
                    })
            },
        );
        // `run.seen("label")`: whether the run's taint has the label
        // (GAT-004). On anything but `run` it fails, and the condition with
        // it fails closed.
        let _ = context.add_function(
            "seen",
            |This(target): This<cel::Value>, label: Arc<String>| -> Result<bool, ExecutionError> {
                let cel::Value::Map(run) = target else {
                    return Err(ExecutionError::function_error(
                        "seen",
                        "only `run.seen()` is known",
                    ));
                };
                match run.map.get(&cel::objects::Key::from("seen")) {
                    Some(cel::Value::List(labels)) => Ok(labels
                        .iter()
                        .any(|seen| matches!(seen, cel::Value::String(seen) if **seen == *label))),
                    _ => Err(ExecutionError::function_error(
                        "seen",
                        "only `run.seen()` is known",
                    )),
                }
            },
        );
        Base(context)
    }
}

impl Default for Base {
    fn default() -> Self {
        Base::new(Arc::default())
    }
}

impl fmt::Debug for Base {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Base")
    }
}

/// CEL's standard library (without clock functions), with the typed
/// comparisons [`retype`] rewrites `==`, `!=` and `in` into, built once
/// rather than for every evaluation. Their names start with `__`, which a
/// condition cannot call, so they are only ever the rewrite's.
fn environment() -> &'static Arc<Env> {
    static ENVIRONMENT: OnceLock<Arc<Env>> = OnceLock::new();
    ENVIRONMENT.get_or_init(|| {
        let mut env = Env::stdlib();
        let any = || vec![DYN_TYPE, DYN_TYPE];
        for (name, op) in [
            (
                TYPED_EQUALS,
                typed_equals as cel::common::functions::Function,
            ),
            (TYPED_NOT_EQUALS, typed_not_equals),
            (TYPED_IN, typed_in),
            (TYPED_LESS, typed_less),
            (TYPED_LESS_EQUALS, typed_less_equals),
            (TYPED_GREATER, typed_greater),
            (TYPED_GREATER_EQUALS, typed_greater_equals),
        ] {
            env.add_overload(name, name, any(), op)
                .expect("the typed comparisons are declared once");
        }
        Arc::new(env)
    })
}

/// What decides a condition's value from the call's labels and its run's
/// taint alone, so it need not run (the review of #240, finding 2: a cheap
/// reject before CEL; GAT-004 criterion 12 for the run's taint).
/// In a top-level `&&` chain, one conjunct that is a label test and false
/// makes the whole condition false; in a top-level `||` chain, one such
/// disjunct that is true makes it true. CEL's `&&` and `||` absorb errors
/// that way (`false && error` is `false`), and a label test cannot error,
/// so the value is exactly the one CEL would give.
///
/// When no label test decides, each is the neutral value (`true` in an
/// `&&` chain, `false` in an `||` chain), and `X && true` is `X` in CEL,
/// errors included. So the condition's value is that of the chain of its
/// other parts, the residual, which is what runs then.
#[derive(Debug, Clone, Default)]
struct Shortcut {
    /// `true` for an `||` chain, `false` for an `&&` chain (or one test).
    any: bool,
    tests: Vec<LabelTest>,
    /// The other parts, chained and typed; `None` when there are none.
    residual: Option<Arc<cel::IdedExpr>>,
}

/// What a [`Shortcut`] leaves to run.
enum Decision<'s> {
    /// The label tests decide the value.
    Value(bool),
    /// The residual decides it.
    Residual(&'s cel::IdedExpr),
    /// The whole condition must run.
    Whole,
}

/// `"x" in tool.sources` (or `tool.sinks`), or `run.seen("x")` (or
/// `"x" in run.seen`), negated or not.
#[derive(Debug, Clone)]
struct LabelTest {
    label: String,
    within: Within,
    negated: bool,
}

/// The list a [`LabelTest`] looks in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Within {
    Sources,
    Sinks,
    RunTaint,
    ConversationTaint,
}

/// What label tests read: the call's sources and sinks, its run's taint and
/// its conversation's.
#[derive(Debug, Clone, Copy)]
struct Known<'a> {
    sources: &'a [String],
    sinks: &'a [String],
    run_taint: &'a [String],
    conversation_taint: &'a [String],
}

impl Shortcut {
    fn of(expr: &cel::IdedExpr) -> Shortcut {
        use cel::common::ast::{Expr, operators};
        fn chain<'e>(expr: &'e cel::IdedExpr, op: &str, out: &mut Vec<&'e cel::IdedExpr>) {
            match &expr.expr {
                Expr::Call(call) if call.func_name == op && call.args.len() == 2 => {
                    chain(&call.args[0], op, out);
                    chain(&call.args[1], op, out);
                }
                _ => out.push(expr),
            }
        }
        let any = matches!(&expr.expr, Expr::Call(call) if call.func_name == operators::LOGICAL_OR);
        let op = if any {
            operators::LOGICAL_OR
        } else {
            operators::LOGICAL_AND
        };
        let mut parts = Vec::new();
        chain(expr, op, &mut parts);
        let mut tests = Vec::new();
        let mut rest: Vec<cel::IdedExpr> = Vec::new();
        for part in parts {
            match label_test(part) {
                Some(test) => tests.push(test),
                None => rest.push(part.clone()),
            }
        }
        let residual = rest.into_iter().reduce(|left, right| cel::IdedExpr {
            id: 0,
            expr: Expr::Call(cel::common::ast::CallExpr {
                func_name: op.to_owned(),
                target: None,
                args: vec![left, right],
            }),
        });
        let residual = residual.map(|mut residual| {
            retype(&mut residual);
            Arc::new(residual)
        });
        Shortcut {
            any,
            tests,
            residual,
        }
    }

    /// What decides the condition for a call with these labels and run
    /// taint.
    fn decide(&self, known: Known<'_>) -> Decision<'_> {
        if self.tests.is_empty() {
            return Decision::Whole;
        }
        for test in &self.tests {
            let labels = match test.within {
                Within::Sources => known.sources,
                Within::Sinks => known.sinks,
                Within::RunTaint => known.run_taint,
                Within::ConversationTaint => known.conversation_taint,
            };
            let value = labels.contains(&test.label) != test.negated;
            if value == self.any {
                return Decision::Value(value);
            }
        }
        match &self.residual {
            Some(residual) => Decision::Residual(residual),
            // Every part was a label test, and each the neutral value.
            None => Decision::Value(!self.any),
        }
    }
}

/// `expr` as a label test, under any number of `!`: `"x" in tool.sources`
/// or `tool.sinks` (also `tool["…"]`), or a test of the run's or the
/// conversation's taint, `run.seen("x")` or `"x" in run.seen` (also
/// `run["seen"]`, and the same on `conv`). None can error: `run` and `conv`
/// are always their maps, and each `seen` a list of strings.
fn label_test(expr: &cel::IdedExpr) -> Option<LabelTest> {
    use cel::common::ast::{Expr, LiteralValue, operators};
    let Expr::Call(call) = &expr.expr else {
        return None;
    };
    if call.func_name == operators::LOGICAL_NOT && call.args.len() == 1 {
        return label_test(&call.args[0]).map(|test| LabelTest {
            negated: !test.negated,
            ..test
        });
    }
    let literal = |arg: &cel::IdedExpr| match &arg.expr {
        Expr::Literal(LiteralValue::String(label)) => Some(label.inner().to_owned()),
        _ => None,
    };
    // `run.seen("x")` or `conv.seen("x")`, the function Base registers.
    if call.func_name == "seen" {
        let within = taint_variable(call.target.as_deref()?)?;
        let [label] = call.args.as_slice() else {
            return None;
        };
        return Some(LabelTest {
            label: literal(label)?,
            within,
            negated: false,
        });
    }
    if call.func_name != operators::IN || call.args.len() != 2 {
        return None;
    }
    let label = literal(&call.args[0])?;
    let within = if let Some(within) = taint_list(&call.args[1]) {
        within
    } else if label_list(&call.args[1])? {
        Within::Sinks
    } else {
        Within::Sources
    };
    Some(LabelTest {
        label,
        within,
        negated: false,
    })
}

/// The taint `expr` names when it is the variable `run` (the run's) or
/// `conv` (the conversation's).
fn taint_variable(expr: &cel::IdedExpr) -> Option<Within> {
    match &expr.expr {
        cel::common::ast::Expr::Ident(name) if name == "run" => Some(Within::RunTaint),
        cel::common::ast::Expr::Ident(name) if name == "conv" => Some(Within::ConversationTaint),
        _ => None,
    }
}

/// The taint `expr` is when it is `run.seen` or `conv.seen`, selected or
/// indexed by a string literal.
fn taint_list(expr: &cel::IdedExpr) -> Option<Within> {
    use cel::common::ast::{Expr, LiteralValue, operators};
    match &expr.expr {
        Expr::Select(select) if !select.test && select.field == "seen" => {
            taint_variable(&select.operand)
        }
        Expr::Call(call)
            if call.func_name == operators::INDEX
                && call.args.len() == 2
                && matches!(&call.args[1].expr, Expr::Literal(LiteralValue::String(field)) if field.inner() == "seen") =>
        {
            taint_variable(&call.args[0])
        }
        _ => None,
    }
}

/// Whether `expr` is `tool.sources` (`Some(false)`) or `tool.sinks`
/// (`Some(true)`), selected or indexed by a string literal.
fn label_list(expr: &cel::IdedExpr) -> Option<bool> {
    use cel::common::ast::{Expr, LiteralValue, operators};
    let is_tool = |expr: &cel::IdedExpr| matches!(&expr.expr, Expr::Ident(name) if name == "tool");
    let field = match &expr.expr {
        Expr::Select(select) if !select.test && is_tool(&select.operand) => select.field.as_str(),
        Expr::Call(call) if call.func_name == operators::INDEX && call.args.len() == 2 => {
            match (&call.args[1].expr, is_tool(&call.args[0])) {
                (Expr::Literal(LiteralValue::String(field)), true) => field.inner(),
                _ => return None,
            }
        }
        _ => return None,
    };
    match field {
        "sources" => Some(false),
        "sinks" => Some(true),
        _ => None,
    }
}

/// A label test's literal: `label` in `tool.sinks` (`sinks`) or in
/// `tool.sources`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LabelTested {
    /// The string literal, as written.
    pub label: String,
    /// Whether it is tested in `tool.sinks` (else `tool.sources`).
    pub sinks: bool,
}

/// Every label test in `expr`, at any depth: the string literal of each
/// `"x" in tool.sources` or `"x" in tool.sinks` (also `tool["…"]`). Sorted,
/// one of each.
fn labels_tested(expr: &cel::IdedExpr) -> Vec<LabelTested> {
    use cel::common::ast::{Expr, LiteralValue, operators};
    let mut found: Vec<LabelTested> = nodes(expr)
        .into_iter()
        .filter_map(|node| {
            let Expr::Call(call) = &node.expr else {
                return None;
            };
            if call.func_name != operators::IN || call.args.len() != 2 {
                return None;
            }
            let Expr::Literal(LiteralValue::String(label)) = &call.args[0].expr else {
                return None;
            };
            Some(LabelTested {
                label: label.inner().to_owned(),
                sinks: label_list(&call.args[1])?,
            })
        })
        .collect();
    found.sort();
    found.dedup();
    found
}

/// The labels `expr` tests the absence of: a string literal `x` in
/// `x in tool.sources` or `x in tool.sinks` (`tool["sources"]` too) read
/// negated: under an odd number of `!`, compared `== false` or `!= true`
/// (`e == true` and `e != false` keep the reading; compared with anything
/// but a boolean literal, `e` is read both ways), or as the condition of a
/// ternary whose `else` branch can hold. Sorted, one of each.
fn labels_tested_absent(expr: &cel::IdedExpr) -> Vec<String> {
    use cel::common::ast::{Expr, LiteralValue, operators};
    /// The value of a boolean literal.
    fn literal(expr: &cel::IdedExpr) -> Option<bool> {
        match &expr.expr {
            Expr::Literal(LiteralValue::Boolean(value)) => Some(*value.inner()),
            _ => None,
        }
    }
    fn walk(expr: &cel::IdedExpr, negated: bool, found: &mut Vec<String>) {
        let Expr::Call(call) = &expr.expr else {
            match &expr.expr {
                Expr::Select(select) => walk(&select.operand, negated, found),
                Expr::List(list) => list.elements.iter().for_each(|e| walk(e, negated, found)),
                _ => {}
            }
            return;
        };
        if call.func_name == operators::LOGICAL_NOT && call.args.len() == 1 {
            walk(&call.args[0], !negated, found);
            return;
        }
        let equals = call.func_name == operators::EQUALS;
        if (equals || call.func_name == operators::NOT_EQUALS) && call.args.len() == 2 {
            let (left, right) = (&call.args[0], &call.args[1]);
            match (literal(left), literal(right)) {
                (Some(_), Some(_)) => {}
                (Some(value), None) => walk(right, negated ^ (value != equals), found),
                (None, Some(value)) => walk(left, negated ^ (value != equals), found),
                (None, None) => {
                    for side in [left, right] {
                        walk(side, negated, found);
                        walk(side, !negated, found);
                    }
                }
            }
            return;
        }
        // `c ? a : b` is `(c && a) || (!c && b)`, and negated, `(c && !a) ||
        // (!c && !b)`: `c` is read as it is when `a` can make the whole hold,
        // and negated when `b` can.
        if call.func_name == operators::CONDITIONAL && call.args.len() == 3 {
            let can_hold = |branch: &cel::IdedExpr| literal(branch) != Some(negated);
            if can_hold(&call.args[1]) {
                walk(&call.args[0], false, found);
            }
            if can_hold(&call.args[2]) {
                walk(&call.args[0], true, found);
            }
            walk(&call.args[1], negated, found);
            walk(&call.args[2], negated, found);
            return;
        }
        if negated
            && call.func_name == operators::IN
            && call.args.len() == 2
            && label_list(&call.args[1]).is_some()
            && let Expr::Literal(LiteralValue::String(label)) = &call.args[0].expr
        {
            found.push(label.inner().to_owned());
        }
        if let Some(target) = &call.target {
            walk(target, negated, found);
        }
        for arg in &call.args {
            walk(arg, negated, found);
        }
    }
    let mut found = Vec::new();
    walk(expr, false, &mut found);
    found.sort();
    found.dedup();
    found
}

// --- typed comparisons (R1 on #207) ----------------------------------------------

/// `==` across types, as conditions run it.
const TYPED_EQUALS: &str = "__typed_equals";
/// `!=` across types, as conditions run it.
const TYPED_NOT_EQUALS: &str = "__typed_not_equals";
/// `in`, as conditions run it.
const TYPED_IN: &str = "__typed_in";
/// `<`, as conditions run it (numbers exactly, #261 ruling 2).
const TYPED_LESS: &str = "__typed_less";
/// `<=`, as conditions run it.
const TYPED_LESS_EQUALS: &str = "__typed_less_equals";
/// `>`, as conditions run it.
const TYPED_GREATER: &str = "__typed_greater";
/// `>=`, as conditions run it.
const TYPED_GREATER_EQUALS: &str = "__typed_greater_equals";

/// A condition, compiled: the program as written, which says what it reads,
/// and the same expression with `==`, `!=` and `in` typed (R1 on #207),
/// which is what runs.
#[derive(Debug)]
pub(crate) struct Condition {
    program: Program,
    typed: cel::IdedExpr,
}

impl Condition {
    fn new(program: Program) -> Condition {
        let mut typed = program.expression().clone();
        retype(&mut typed);
        Condition { program, typed }
    }

    /// The expression as written.
    pub(crate) fn expression(&self) -> &cel::IdedExpr {
        self.program.expression()
    }

    /// The variables and functions it references, as written.
    pub(crate) fn references(&self) -> cel::parser::ExpressionReferences<'_> {
        self.program.references()
    }

    /// Evaluates it in `context`.
    pub(crate) fn execute(&self, context: &Context<'_, '_>) -> cel::ResolveResult {
        cel::Value::resolve(&self.typed, context)
    }
}

/// Rewrites `==`, `!=` and `in` into their typed functions, everywhere in
/// `expr`. A comparison with the literal `null` stays as it is: it is a
/// presence test (`args.x == null`), and the one comparison across types a
/// condition may make.
fn retype(expr: &mut cel::IdedExpr) {
    use cel::common::ast::{EntryExpr, Expr, LiteralValue, operators};
    match &mut expr.expr {
        Expr::Call(call) => {
            if let Some(target) = &mut call.target {
                retype(target);
            }
            for arg in &mut call.args {
                retype(arg);
            }
            if call.target.is_none() && call.args.len() == 2 {
                let with_null = call
                    .args
                    .iter()
                    .any(|arg| matches!(arg.expr, Expr::Literal(LiteralValue::Null)));
                let typed = match call.func_name.as_str() {
                    operators::EQUALS if !with_null => Some(TYPED_EQUALS),
                    operators::NOT_EQUALS if !with_null => Some(TYPED_NOT_EQUALS),
                    operators::IN => Some(TYPED_IN),
                    operators::LESS => Some(TYPED_LESS),
                    operators::LESS_EQUALS => Some(TYPED_LESS_EQUALS),
                    operators::GREATER => Some(TYPED_GREATER),
                    operators::GREATER_EQUALS => Some(TYPED_GREATER_EQUALS),
                    _ => None,
                };
                if let Some(typed) = typed {
                    typed.clone_into(&mut call.func_name);
                }
            }
        }
        Expr::List(list) => list.elements.iter_mut().for_each(retype),
        Expr::Map(map) => {
            for entry in &mut map.entries {
                if let EntryExpr::MapEntry(entry) = &mut entry.expr {
                    retype(&mut entry.key);
                    retype(&mut entry.value);
                }
            }
        }
        Expr::Struct(structure) => {
            for entry in &mut structure.entries {
                if let EntryExpr::StructField(field) = &mut entry.expr {
                    retype(&mut field.value);
                }
            }
        }
        Expr::Select(select) => retype(&mut select.operand),
        Expr::Comprehension(comprehension) => {
            retype(&mut comprehension.iter_range);
            retype(&mut comprehension.accu_init);
            retype(&mut comprehension.loop_cond);
            retype(&mut comprehension.loop_step);
            retype(&mut comprehension.result);
        }
        Expr::Ident(_) | Expr::Literal(_) | Expr::Unspecified => {}
    }
}

/// The kind of value a comparison holds to: numbers (`int`, `uint` and
/// `double`) compare with each other, as CEL defines; every other type only
/// with itself.
fn family(value: &dyn Val) -> &'static str {
    match value.get_type().kind() {
        Kind::Int | Kind::UInt | Kind::Double => "a number",
        Kind::String => "a string",
        Kind::Boolean => "a bool",
        Kind::Bytes => "bytes",
        Kind::NullType => "null",
        Kind::List => "a list",
        Kind::Map => "a map",
        _ => "a value of another type",
    }
}

/// The two operands of a typed comparison.
fn operands<'b, 'v>(
    operator: &str,
    args: Vec<CowVal<'b, 'v>>,
) -> Result<[CowVal<'b, 'v>; 2], ExecutionError> {
    <[CowVal<'b, 'v>; 2]>::try_from(args)
        .map_err(|_| ExecutionError::function_error(operator, "takes two operands"))
}

fn mismatch(operator: &str, left: &str, right: &str) -> ExecutionError {
    ExecutionError::function_error(
        operator,
        format!("compares {left} with {right}; a comparison across types is an error"),
    )
}

/// Deepest nesting a typed comparison looks into; past it, the comparison
/// is an error. Arguments nest at most [`MAX_ARGS_DEPTH`].
const MAX_COMPARE_DEPTH: usize = 2 * MAX_ARGS_DEPTH;

/// Whether `left` and `right` may be compared: of one kind, and so, at
/// every depth, their elements (lists, by position), and their keys (all
/// of one kind across both maps) and the values under the keys both have
/// (maps). R1.1 on #207: a mismatch anywhere is an evaluation error.
fn comparable(
    operator: &str,
    left: &dyn Val,
    right: &dyn Val,
    depth: usize,
) -> Result<(), ExecutionError> {
    let (l, r) = (family(left), family(right));
    if l != r {
        return Err(mismatch(operator, l, r));
    }
    if depth > MAX_COMPARE_DEPTH {
        return Err(ExecutionError::function_error(
            operator,
            "compares values nested too deep",
        ));
    }
    if let (Some(a), Some(b)) = (
        left.downcast_ref::<CelList>(),
        right.downcast_ref::<CelList>(),
    ) {
        for (x, y) in a.inner().iter().zip(b.inner()) {
            comparable(operator, x.as_ref(), y.as_ref(), depth + 1)?;
        }
    } else if let (Some(a), Some(b)) = (
        left.downcast_ref::<CelMap>(),
        right.downcast_ref::<CelMap>(),
    ) {
        let (a, b) = (a.inner(), b.inner());
        if let Some(first) = a.keys().chain(b.keys()).next() {
            for key in a.keys().chain(b.keys()) {
                comparable(operator, first.inner(), key.inner(), depth + 1)?;
            }
        }
        for (key, x) in a {
            if let Some(y) = b.get(key) {
                comparable(operator, x.as_ref(), y.as_ref(), depth + 1)?;
            }
        }
    }
    Ok(())
}

/// `left == right`, or an evaluation error when they, or any of their
/// elements, are of different types (R1 and R1.1 on #207): a type
/// mismatch must never quietly make a condition false, which could loosen
/// a decision.
fn equal(operator: &str, args: Vec<CowVal<'_, '_>>) -> Result<bool, ExecutionError> {
    let [left, right] = operands(operator, args)?;
    comparable(operator, left.as_ref(), right.as_ref(), 0)?;
    Ok(exactly_equal(left.as_ref(), right.as_ref()))
}

/// A number as an exact value (#261, ruling 2).
#[derive(Debug, Clone, Copy)]
enum Number {
    Int(i64),
    UInt(u64),
    Double(f64),
}

fn number(value: &dyn Val) -> Option<Number> {
    if let Some(i) = value.downcast_ref::<CelInt>() {
        Some(Number::Int(*i.inner()))
    } else if let Some(u) = value.downcast_ref::<CelUInt>() {
        Some(Number::UInt(*u.inner()))
    } else {
        value
            .downcast_ref::<CelDouble>()
            .map(|d| Number::Double(*d.inner()))
    }
}

/// How the double `d` orders against the integer `n`, exactly, with no
/// rounding of either: `None` for NaN. Every `i64` and `u64` is an `i128`,
/// and every finite integral double below 2^127 in magnitude converts to
/// `i128` exactly.
fn double_against_integer(d: f64, n: i128) -> Option<std::cmp::Ordering> {
    use std::cmp::Ordering;
    if d.is_nan() {
        return None;
    }
    // 2^127, as a double: exact.
    let limit = 170_141_183_460_469_231_731_687_303_715_884_105_728_f64;
    if d >= limit {
        return Some(Ordering::Greater);
    }
    if d < -limit {
        return Some(Ordering::Less);
    }
    let whole = d.trunc();
    // `whole` is integral and within (-2^127, 2^127): the cast is exact.
    let integer = whole as i128;
    Some(match integer.cmp(&n) {
        Ordering::Equal if d > whole => Ordering::Greater,
        Ordering::Equal if d < whole => Ordering::Less,
        order => order,
    })
}

/// How two numbers order, exactly (#261, ruling 2): an int, a uint and a
/// double compare as the values they are, never through `i as f64`. `None`
/// when either is NaN.
fn compare_numbers(left: Number, right: Number) -> Option<std::cmp::Ordering> {
    match (left, right) {
        (Number::Double(a), Number::Double(b)) => a.partial_cmp(&b),
        (Number::Double(a), Number::Int(b)) => double_against_integer(a, i128::from(b)),
        (Number::Double(a), Number::UInt(b)) => double_against_integer(a, i128::from(b)),
        (Number::Int(_) | Number::UInt(_), Number::Double(_)) => {
            compare_numbers(right, left).map(std::cmp::Ordering::reverse)
        }
        (Number::Int(a), Number::Int(b)) => Some(a.cmp(&b)),
        (Number::UInt(a), Number::UInt(b)) => Some(a.cmp(&b)),
        (Number::Int(a), Number::UInt(b)) => Some(i128::from(a).cmp(&i128::from(b))),
        (Number::UInt(a), Number::Int(b)) => Some(i128::from(a).cmp(&i128::from(b))),
    }
}

/// `left == right` with numbers compared exactly at every depth (#261,
/// ruling 2): a double equals an int or uint only when it is finite,
/// integral and the same integer. Lists are equal when their lengths are
/// and their elements are, in order; maps when they have the same keys
/// (compared the same way) and equal values under them. Anything else
/// compares as CEL does. The caller has already checked that the two are
/// [`comparable`].
fn exactly_equal(left: &dyn Val, right: &dyn Val) -> bool {
    if let (Some(a), Some(b)) = (number(left), number(right)) {
        return compare_numbers(a, b) == Some(std::cmp::Ordering::Equal);
    }
    if let (Some(a), Some(b)) = (
        left.downcast_ref::<CelList>(),
        right.downcast_ref::<CelList>(),
    ) {
        let (a, b) = (a.inner(), b.inner());
        return a.len() == b.len()
            && a.iter()
                .zip(b)
                .all(|(x, y)| exactly_equal(x.as_ref(), y.as_ref()));
    }
    if let (Some(a), Some(b)) = (
        left.downcast_ref::<CelMap>(),
        right.downcast_ref::<CelMap>(),
    ) {
        let (a, b) = (a.inner(), b.inner());
        return a.len() == b.len()
            && a.iter().all(|(key, x)| {
                b.iter().any(|(other, y)| {
                    exactly_equal(key.inner(), other.inner())
                        && exactly_equal(x.as_ref(), y.as_ref())
                })
            });
    }
    left.equals(right)
}

/// `left < right` and the other orderings, with numbers compared exactly
/// (#261, ruling 2). Values of different types, and NaN, cannot be ordered:
/// an evaluation error, as CEL has it, so the condition fails closed.
fn order(
    operator: &str,
    args: Vec<CowVal<'_, '_>>,
    holds: fn(std::cmp::Ordering) -> bool,
) -> Result<bool, ExecutionError> {
    let [left, right] = operands(operator, args)?;
    let (l, r) = (family(left.as_ref()), family(right.as_ref()));
    if l != r {
        return Err(mismatch(operator, l, r));
    }
    if let (Some(a), Some(b)) = (number(left.as_ref()), number(right.as_ref())) {
        return compare_numbers(a, b)
            .map(holds)
            .ok_or_else(|| ExecutionError::function_error(operator, "cannot order NaN"));
    }
    let comparer = left
        .as_comparer()
        .ok_or_else(|| ExecutionError::function_error(operator, format!("cannot order {l}")))?;
    Ok(holds(comparer.compare(right.as_ref())?))
}

fn typed_less<'b, 'v>(args: Vec<CowVal<'b, 'v>>) -> Result<CowVal<'b, 'v>, ExecutionError> {
    order("<", args, std::cmp::Ordering::is_lt).map(|b| CowVal::owned(CelBool::from(b)))
}

fn typed_less_equals<'b, 'v>(args: Vec<CowVal<'b, 'v>>) -> Result<CowVal<'b, 'v>, ExecutionError> {
    order("<=", args, std::cmp::Ordering::is_le).map(|b| CowVal::owned(CelBool::from(b)))
}

fn typed_greater<'b, 'v>(args: Vec<CowVal<'b, 'v>>) -> Result<CowVal<'b, 'v>, ExecutionError> {
    order(">", args, std::cmp::Ordering::is_gt).map(|b| CowVal::owned(CelBool::from(b)))
}

fn typed_greater_equals<'b, 'v>(
    args: Vec<CowVal<'b, 'v>>,
) -> Result<CowVal<'b, 'v>, ExecutionError> {
    order(">=", args, std::cmp::Ordering::is_ge).map(|b| CowVal::owned(CelBool::from(b)))
}

fn typed_equals<'b, 'v>(args: Vec<CowVal<'b, 'v>>) -> Result<CowVal<'b, 'v>, ExecutionError> {
    equal("==", args).map(|equal| CowVal::owned(CelBool::from(equal)))
}

fn typed_not_equals<'b, 'v>(args: Vec<CowVal<'b, 'v>>) -> Result<CowVal<'b, 'v>, ExecutionError> {
    equal("!=", args).map(|equal| CowVal::owned(CelBool::from(!equal)))
}

/// `item in container`, or an evaluation error when an element (of a list)
/// or a key (of a map) cannot be compared with `item`, at any depth, or
/// `container` is neither (R1 and R1.1 on #207).
fn typed_in<'b, 'v>(args: Vec<CowVal<'b, 'v>>) -> Result<CowVal<'b, 'v>, ExecutionError> {
    let [item, container] = operands("in", args)?;
    let check = |other: &dyn Val| comparable("in", item.as_ref(), other, 0);
    if let Some(list) = container.downcast_ref::<CelList>() {
        list.inner()
            .iter()
            .try_for_each(|element| check(element.as_ref()))?;
    } else if let Some(map) = container.downcast_ref::<CelMap>() {
        map.inner().keys().try_for_each(|key| check(key.inner()))?;
    } else {
        return Err(ExecutionError::function_error(
            "in",
            format!(
                "looks in {}, which is neither a list nor a map",
                family(container.as_ref())
            ),
        ));
    }
    // Exactly, as `==` (#261, ruling 2): an element of a list, or a key
    // of a map.
    let found = if let Some(list) = container.downcast_ref::<CelList>() {
        list.inner()
            .iter()
            .any(|element| exactly_equal(item.as_ref(), element.as_ref()))
    } else if let Some(map) = container.downcast_ref::<CelMap>() {
        map.inner()
            .keys()
            .any(|key| exactly_equal(item.as_ref(), key.inner()))
    } else {
        false
    };
    Ok(CowVal::owned(CelBool::from(found)))
}

/// JSON to a CEL value: integers that fit become `int`, larger ones `uint`.
fn to_cel(value: &Json, depth: usize) -> Option<cel::Value> {
    if depth > MAX_ARGS_DEPTH {
        return None;
    }
    Some(match value {
        Json::Null => cel::Value::Null,
        Json::Bool(b) => cel::Value::Bool(*b),
        Json::Number(n) => match (n.as_i64(), n.as_u64(), n.as_f64()) {
            (Some(i), _, _) => cel::Value::Int(i),
            (None, Some(u), _) => cel::Value::UInt(u),
            (None, None, Some(f)) => cel::Value::Float(f),
            (None, None, None) => return None,
        },
        Json::String(s) => s.as_str().into(),
        Json::Array(items) => cel::Value::List(Arc::new(
            items
                .iter()
                .map(|item| to_cel(item, depth + 1))
                .collect::<Option<Vec<_>>>()?,
        )),
        Json::Object(map) => {
            let mut converted: HashMap<String, cel::Value> = HashMap::with_capacity(map.len());
            for (key, item) in map {
                converted.insert(key.clone(), to_cel(item, depth + 1)?);
            }
            converted.into()
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether an allow rule with `condition` allows a call with `args`.
    fn allows(condition: &str, args: serde_json::Value) -> bool {
        let policy =
            Policy::new(vec![Rule::new("r", Verdict::Allow).when(condition)]).expect("valid");
        policy.evaluate(&CallFacts::new("a.b", args)).verdict == Verdict::Allow
    }

    /// The verdict of a policy whose only rule is `verdict` with `when`.
    /// APP-001 (note 2 on #288): the preview is the evaluation itself. With
    /// nothing unknown it gives exactly what `evaluate` gives, and depends
    /// on nothing.
    #[test]
    fn app_001_a_preview_with_nothing_unknown_is_the_evaluation() {
        let policy = Policy::new(vec![
            Rule::new("reads", Verdict::Allow).tools(["shop.get_*"]),
            Rule::new("refunds", Verdict::Ask).tools(["shop.refund"]),
            Rule::new("big", Verdict::Deny)
                .tools(["shop.refund"])
                .when("args.amount > 1000")
                .reason("Never."),
            Rule::new("public", Verdict::Deny).when(r#""public" in tool.sinks"#),
            Rule::new("many", Verdict::Ask).when("run.calls > 3"),
        ])
        .expect("valid");
        for (tool, args, sinks, calls) in [
            ("shop.get_order", serde_json::json!({}), vec![], 0),
            ("shop.refund", serde_json::json!({"amount": 5}), vec![], 0),
            (
                "shop.refund",
                serde_json::json!({"amount": 5000}),
                vec![],
                0,
            ),
            ("shop.reply", serde_json::json!({}), vec!["public"], 9),
            ("shop.other", serde_json::json!({}), vec![], 0),
        ] {
            let call = CallFacts::new(tool, args)
                .sources(Vec::<String>::new())
                .sinks(sinks)
                .run_calls(calls);
            let preview = policy.preview(&call, &Unknowns::default());
            assert_eq!(preview.evaluation, policy.evaluate(&call), "{tool}");
            assert!(!preview.depends, "{tool}");
        }
    }

    /// Criterion 5 of #213 and ruling 4 of its testability review: a rule
    /// whose condition reads what the preview does not know is not
    /// decided; it never counts as a certain deny, and it makes the call
    /// "depend on runtime value" when it could change the verdict.
    #[test]
    fn app_001_a_rule_on_an_unknown_depends_on_runtime() {
        let policy = Policy::new(vec![
            Rule::new("reads", Verdict::Allow).tools(["shop.reply"]),
            Rule::new("refunds", Verdict::Ask).tools(["shop.refund"]),
            Rule::new("big", Verdict::Deny)
                .tools(["shop.refund"])
                .when("args.amount > 1000"),
            Rule::new("broadcast", Verdict::Deny)
                .tools(["shop.reply"])
                .when(r#""public" in tool.sinks"#),
            Rule::new("busy", Verdict::Deny)
                .tools(["shop.busy"])
                .when("run.calls > 3"),
            Rule::new("any", Verdict::Allow)
                .tools(["shop.maybe"])
                .when("size(args) > 1"),
        ])
        .expect("valid");
        let facts = |tool: &str, args: serde_json::Value, sinks: &[&str]| {
            CallFacts::new(tool, args)
                .sources(Vec::<String>::new())
                .sinks(sinks.iter().copied())
        };
        let dynamic = |keys: &[&str]| Unknowns {
            arguments: keys.iter().map(|k| (*k).to_owned()).collect(),
            ..Unknowns::default()
        };
        // A dynamic `amount`: the refund asks, and the deny may apply.
        let refund = policy.preview(
            &facts("shop.refund", serde_json::json!({}), &[]),
            &dynamic(&["amount"]),
        );
        assert_eq!(refund.evaluation.verdict, Verdict::Ask);
        assert!(refund.depends);
        // A label only a dynamic argument may add: the reply is allowed,
        // and the deny may apply.
        let reply = policy.preview(
            &facts("shop.reply", serde_json::json!({}), &["public"]),
            &Unknowns {
                arguments: vec!["to".into()],
                labels: vec!["public".into()],
                run_calls: false,
                ..Unknowns::default()
            },
        );
        assert_eq!(reply.evaluation.verdict, Verdict::Allow);
        assert!(reply.depends);
        // The same label for certain is a certain deny.
        let certain = policy.preview(
            &facts("shop.reply", serde_json::json!({}), &["public"]),
            &dynamic(&["to"]),
        );
        assert_eq!(certain.evaluation.verdict, Verdict::Deny);
        assert!(!certain.depends);
        // `run.calls` is unknown before the run: no rule decided, and the
        // only undecided one denies, so the deny is certain either way.
        let busy = policy.preview(
            &facts("shop.busy", serde_json::json!({}), &[]),
            &Unknowns {
                run_calls: true,
                ..Unknowns::default()
            },
        );
        assert_eq!(busy.evaluation.code, Some(DenyCode::NoMatchingRule));
        assert!(!busy.depends);
        // An undecided allow could lift the default deny.
        let maybe = policy.preview(
            &facts("shop.maybe", serde_json::json!({}), &[]),
            &dynamic(&["x"]),
        );
        assert_eq!(maybe.evaluation.code, Some(DenyCode::NoMatchingRule));
        assert!(maybe.depends);
    }

    fn verdict_of(verdict: Verdict, when: &str, call: &CallFacts) -> Verdict {
        let policy = Policy::new(vec![Rule::new("r", verdict).when(when)]).expect("valid");
        policy.evaluate(call).verdict
    }

    /// #31: a taint read that is not tracked compiles, and a condition on
    /// it is fail-closed: an allow never matches, an ask or a deny always
    /// applies. Run taint is tracked since GAT-004 (#208 criterion 8) and
    /// conversation taint since GAT-005 (#209 criterion 13), so what is left
    /// is `seen()` on anything else, here the model's arguments.
    #[test]
    fn gat_002_taint_conditions_evaluate_fail_closed() {
        let call = CallFacts::new("mail.send", serde_json::json!({})).sinks(["public"]);
        for when in [
            r#"args.seen("untrusted")"#,
            r#"!args.seen("private")"#,
            r#"args.seen("untrusted") || true"#,
            r#""public" in tool.sinks && args.seen("untrusted")"#,
        ] {
            assert_eq!(
                verdict_of(Verdict::Allow, when, &call),
                Verdict::Deny,
                "{when}"
            );
            assert_eq!(
                verdict_of(Verdict::Ask, when, &call),
                Verdict::Ask,
                "{when}"
            );
            assert_eq!(
                verdict_of(Verdict::Deny, when, &call),
                Verdict::Deny,
                "{when}"
            );
        }
        let policy = Policy::new(vec![Rule::new("t", Verdict::Ask).when(r#"args.seen("x")"#)])
            .expect("taint compiles");
        assert_eq!(
            policy.needs("t"),
            Some(Needs {
                taint: true,
                labels: false
            })
        );
    }

    /// GAT-004 criterion 8 (#208): `run.seen(label)` evaluates over the run
    /// taint the call is decided with, as any other condition does: an allow
    /// rule on it matches only when the label was seen, and an ask or deny
    /// rule applies only then. The Phase 1 fail-closed rule is gone, so a
    /// rule on run taint needs nothing `check` warns about.
    #[test]
    fn gat_004_run_seen_evaluates_over_the_run_taint() {
        let clean = CallFacts::new("mail.send", serde_json::json!({})).sinks(["public"]);
        let tainted = clean.clone().run_taint(["untrusted", "finance"]);
        let seen = r#"run.seen("untrusted")"#;
        assert_eq!(verdict_of(Verdict::Allow, seen, &tainted), Verdict::Allow);
        assert_eq!(verdict_of(Verdict::Allow, seen, &clean), Verdict::Deny);
        assert_eq!(verdict_of(Verdict::Ask, seen, &tainted), Verdict::Ask);
        assert_eq!(verdict_of(Verdict::Ask, seen, &clean), Verdict::Deny);
        assert_eq!(verdict_of(Verdict::Deny, seen, &clean), Verdict::Deny);
        let unseen = r#"!run.seen("untrusted")"#;
        assert_eq!(verdict_of(Verdict::Allow, unseen, &clean), Verdict::Allow);
        assert_eq!(verdict_of(Verdict::Allow, unseen, &tainted), Verdict::Deny);
        // A declared custom source is a label like any other.
        let finance = r#"run.seen("finance") && "public" in tool.sinks"#;
        assert_eq!(verdict_of(Verdict::Ask, finance, &tainted), Verdict::Ask);
        // A label the run has not seen.
        assert_eq!(
            verdict_of(Verdict::Ask, r#"run.seen("private")"#, &tainted),
            Verdict::Deny
        );
        let policy = Policy::new(vec![Rule::new("t", Verdict::Ask).when(seen)]).expect("valid");
        assert!(
            !policy.needs("t").expect("the rule").taint,
            "run taint is tracked, so nothing is fail-closed"
        );
    }

    /// GAT-004 criterion 8, the tester's proposal on #208: every form that
    /// reads `run.seen` reads the run taint, as a list of labels: the field
    /// (`"pii" in run.seen`, `run.seen.size()`), the index by a literal
    /// (`run["seen"]`) and the function. None is fail-closed any more.
    #[test]
    fn gat_004_every_form_of_run_seen_reads_the_run_taint() {
        let clean = CallFacts::new("a.b", serde_json::json!({}));
        let tainted = clean.clone().run_taint(["pii"]);
        for when in [
            r#"run.seen("pii")"#,
            r#""pii" in run.seen"#,
            "run.seen.size() > 0",
            "size(run.seen) == 1",
            r#""pii" in run["seen"]"#,
            r#"size(run["seen"]) > 0"#,
            r#"run.calls >= 0 && "pii" in run.seen"#,
        ] {
            assert_eq!(
                verdict_of(Verdict::Allow, when, &tainted),
                Verdict::Allow,
                "{when}, tainted"
            );
            assert_eq!(
                verdict_of(Verdict::Allow, when, &clean),
                Verdict::Deny,
                "{when}, clean"
            );
            let policy = Policy::new(vec![Rule::new("r", Verdict::Deny).when(when)])
                .unwrap_or_else(|error| panic!("{when}: {error}"));
            assert!(!policy.needs("r").expect("the rule").taint, "{when}");
        }
    }

    /// GAT-004, review of #274: only `seen()` on `run` reads the run taint
    /// (gate.md, "Expression context"). Called on anything else (`args`,
    /// `tool`, a literal map) or in its global form, it reads neither the
    /// run's taint nor the conversation's, so it stays fail-closed and
    /// `check` warns, whatever the call holds. The arguments
    /// are the model's: `args.seen("x")` must never read a list the model
    /// put there.
    /// Tester's re-check of #274 (`baf0616`): the label shortcut takes only
    /// `run.seen` and `run["seen"]` as tests of the run's taint. Any other
    /// field of `run` in an `in` test (`run.calls` is a number, `run.nope`
    /// is missing) fails at run time, so its condition stays fail-closed:
    /// an allow rule never matches and an ask rule always applies, whatever
    /// the taint holds.
    #[test]
    fn gat_004_only_run_seen_is_a_taint_test() {
        let clean = CallFacts::new("a.b", serde_json::json!({}));
        let tainted = clean.clone().run_taint(["pii"]);
        for when in [
            r#""pii" in run["calls"]"#,
            r#""pii" in run.calls"#,
            r#""pii" in run["nope"]"#,
            r#""pii" in run.nope"#,
        ] {
            for call in [&clean, &tainted] {
                assert_eq!(
                    verdict_of(Verdict::Allow, when, call),
                    Verdict::Deny,
                    "{when}: an allow rule never matches"
                );
                assert_eq!(
                    verdict_of(Verdict::Ask, when, call),
                    Verdict::Ask,
                    "{when}: an ask rule always applies"
                );
            }
        }
    }

    #[test]
    fn gat_004_seen_on_anything_but_run_stays_fail_closed() {
        let call = CallFacts::new("a.b", serde_json::json!({"seen": ["pii"]})).run_taint(["pii"]);
        for when in [
            r#"args.seen("pii")"#,
            r#"tool.seen("pii")"#,
            r#"{"seen": ["pii"]}.seen("pii")"#,
            r#"seen(run, "pii")"#,
        ] {
            let policy = Policy::new(vec![Rule::new("r", Verdict::Deny).when(when)])
                .unwrap_or_else(|error| panic!("{when}: {error}"));
            assert!(policy.needs("r").expect("the rule").taint, "{when}");
            assert_eq!(
                verdict_of(Verdict::Allow, when, &call),
                Verdict::Deny,
                "{when}: an allow rule never matches"
            );
            assert_eq!(
                verdict_of(Verdict::Ask, when, &call),
                Verdict::Ask,
                "{when}: an ask rule always applies"
            );
        }
        // The model's own list, empty, loosens nothing.
        let empty = CallFacts::new("a.b", serde_json::json!({"seen": []}));
        assert_eq!(
            verdict_of(Verdict::Ask, r#"args.seen("pii")"#, &empty),
            Verdict::Ask
        );
        assert_eq!(
            verdict_of(Verdict::Allow, r#"!args.seen("pii")"#, &empty),
            Verdict::Deny
        );
    }

    /// GAT-005 criterion 13 (#209): `conv.seen(label)` evaluates over the
    /// conversation taint the call is decided with, in every form, as any
    /// other condition does. Its Phase 1 fail-closed rule is gone, so a rule
    /// on conversation taint needs nothing `check` warns about.
    #[test]
    fn gat_005_conv_seen_evaluates_over_the_conversation_taint() {
        let clean = CallFacts::new("mail.send", serde_json::json!({})).sinks(["egress"]);
        let tainted = clean.clone().conversation_taint(["untrusted", "finance"]);
        let seen = r#"conv.seen("untrusted") && "egress" in tool.sinks"#;
        assert_eq!(verdict_of(Verdict::Allow, seen, &tainted), Verdict::Allow);
        assert_eq!(verdict_of(Verdict::Allow, seen, &clean), Verdict::Deny);
        assert_eq!(verdict_of(Verdict::Ask, seen, &tainted), Verdict::Ask);
        assert_eq!(verdict_of(Verdict::Ask, seen, &clean), Verdict::Deny);
        let unseen = r#"!conv.seen("untrusted")"#;
        assert_eq!(verdict_of(Verdict::Allow, unseen, &clean), Verdict::Allow);
        assert_eq!(verdict_of(Verdict::Allow, unseen, &tainted), Verdict::Deny);
        // A declared custom source is a label like any other.
        assert_eq!(
            verdict_of(Verdict::Ask, r#"conv.seen("finance")"#, &tainted),
            Verdict::Ask
        );
        // A label the conversation has not seen.
        assert_eq!(
            verdict_of(Verdict::Ask, r#"conv.seen("private")"#, &tainted),
            Verdict::Deny
        );
        for when in [
            r#"conv.seen("finance")"#,
            r#""finance" in conv.seen"#,
            "conv.seen.size() == 2",
            "size(conv.seen) == 2",
            r#""finance" in conv["seen"]"#,
            "has(conv.seen)",
        ] {
            assert_eq!(
                verdict_of(Verdict::Allow, when, &tainted),
                Verdict::Allow,
                "{when}, tainted"
            );
            assert_eq!(
                verdict_of(
                    Verdict::Allow,
                    when,
                    &clean.clone().conversation_taint(["x"])
                ),
                if when == "has(conv.seen)" {
                    Verdict::Allow
                } else {
                    Verdict::Deny
                },
                "{when}, another label"
            );
            let policy = Policy::new(vec![Rule::new("r", Verdict::Deny).when(when)])
                .unwrap_or_else(|error| panic!("{when}: {error}"));
            assert!(
                !policy.needs("r").expect("the rule").taint,
                "{when}: conversation taint is tracked, so nothing is fail-closed"
            );
        }
        // The run's taint is not the conversation's: a label only the
        // conversation has leaves `run.seen` false once run taint is
        // tracked (GAT-004), and the reverse.
        let conv_only = CallFacts::new("a.b", serde_json::json!({})).conversation_taint(["pii"]);
        assert_eq!(
            verdict_of(
                Verdict::Allow,
                r#"!("pii" in run.seen) && conv.seen("pii")"#,
                &conv_only
            ),
            Verdict::Allow
        );
    }

    /// GAT-005: `seen()` reads taint only on `run` and `conv`. Called on
    /// anything else (`args`, `tool`, a literal map) it reads no taint, so a
    /// condition with it stays fail-closed whatever the call holds: the
    /// arguments are the model's, and `args.seen("x")` must never read a
    /// list the model put there.
    #[test]
    fn gat_005_seen_on_anything_but_run_or_conv_stays_fail_closed() {
        let empty = CallFacts::new("a.b", serde_json::json!({"seen": []}));
        let full =
            CallFacts::new("a.b", serde_json::json!({"seen": ["pii"]})).conversation_taint(["pii"]);
        for when in [
            r#"args.seen("pii")"#,
            r#"tool.seen("pii")"#,
            r#"{"seen": ["pii"]}.seen("pii")"#,
        ] {
            for call in [&empty, &full] {
                assert_eq!(
                    verdict_of(Verdict::Allow, when, call),
                    Verdict::Deny,
                    "{when}: an allow rule never matches"
                );
                assert_eq!(
                    verdict_of(Verdict::Ask, when, call),
                    Verdict::Ask,
                    "{when}: an ask rule always applies"
                );
            }
        }
        assert_eq!(
            verdict_of(Verdict::Allow, r#"!args.seen("pii")"#, &empty),
            Verdict::Deny
        );
    }

    /// GAT-003 criterion 7: a condition on labels evaluates normally. A call
    /// given no labels has the pessimistic default, all six built-in labels
    /// (R2.1 on #207), where Phase 1 evaluated it fail-closed.
    #[test]
    fn gat_003_label_conditions_see_the_default_labels() {
        let unlabelled = CallFacts::new("github.get_issue", serde_json::json!({}));
        let labelled = unlabelled.clone().sinks(Vec::<String>::new());
        let when = "tool.sinks.size() == 0";
        assert_eq!(verdict_of(Verdict::Allow, when, &labelled), Verdict::Allow);
        assert_eq!(verdict_of(Verdict::Allow, when, &unlabelled), Verdict::Deny);
        // Fail-closed, these would not match: the default labels make them hold.
        assert_eq!(
            verdict_of(Verdict::Allow, "tool.sinks.size() == 4", &unlabelled),
            Verdict::Allow
        );
        assert_eq!(
            verdict_of(
                Verdict::Allow,
                r#""untrusted" in tool.sources"#,
                &unlabelled
            ),
            Verdict::Allow
        );
        // Fail-closed, an ask would match: a false condition does not.
        assert_eq!(verdict_of(Verdict::Ask, when, &unlabelled), Verdict::Deny);
        assert_eq!(
            verdict_of(Verdict::Allow, r#"tool.server == "github""#, &unlabelled),
            Verdict::Allow
        );
        let needs = |when: &str| {
            Policy::new(vec![Rule::new("r", Verdict::Allow).when(when)])
                .expect("valid")
                .needs("r")
                .expect("rule r")
        };
        // A label's own condition may not read labels, so they are still
        // noticed; they no longer make a condition fail closed.
        assert!(needs(r#""egress" in tool.sources"#).labels);
        assert!(!needs(r#""egress" in tool.sources"#).any());
        assert!(needs("has(tool.sinks)").labels);
        assert!(!needs(r#"tool.name == "x" && tool.server == "y""#).any());
    }

    /// R1 on #207: `==`, `!=` and `in` across types are an evaluation
    /// error, which a rule condition handles as GAT-002 handles any error:
    /// an allow rule does not match, an ask or deny rule does.
    #[test]
    fn gat_003_a_comparison_across_types_is_an_evaluation_error() {
        let call = |args: Json| CallFacts::new("svc.get", args);
        for (when, args) in [
            (r#"args.repo == "secrets""#, serde_json::json!({"repo": 1})),
            (
                r#"args.repo == "secrets""#,
                serde_json::json!({"repo": ["secrets"]}),
            ),
            (
                r#"args.repo == "secrets""#,
                serde_json::json!({"repo": {"name": "secrets"}}),
            ),
            (
                r#"args.repo == "secrets""#,
                serde_json::json!({"repo": null}),
            ),
            (r#"args.repo != "secrets""#, serde_json::json!({"repo": 1})),
            (
                r#"args.repo in ["internal", "secrets"]"#,
                serde_json::json!({"repo": ["secrets"]}),
            ),
            (
                r#"args.repo in ["internal", "secrets"]"#,
                serde_json::json!({"repo": 7}),
            ),
            (
                r#""secrets" in args.repos"#,
                serde_json::json!({"repos": [1, 2]}),
            ),
            (
                r#""secrets" in args.repos"#,
                serde_json::json!({"repos": "secrets"}),
            ),
        ] {
            let call = call(args.clone());
            assert_eq!(
                verdict_of(Verdict::Allow, when, &call),
                Verdict::Deny,
                "{when} {args}"
            );
            assert_eq!(
                verdict_of(Verdict::Ask, when, &call),
                Verdict::Ask,
                "{when} {args}"
            );
            assert_eq!(
                verdict_of(Verdict::Deny, when, &call),
                Verdict::Deny,
                "{when} {args}"
            );
        }
    }

    /// R1: comparisons of one type keep their meaning, numbers compare
    /// with each other, and a comparison with the literal `null` is a
    /// presence test, never an error.
    #[test]
    fn gat_003_comparisons_of_one_type_and_null_tests_still_evaluate() {
        let allows = |when: &str, args: Json| {
            verdict_of(Verdict::Allow, when, &CallFacts::new("svc.get", args)) == Verdict::Allow
        };
        assert!(allows(
            r#"args.repo == "secrets""#,
            serde_json::json!({"repo": "secrets"})
        ));
        assert!(!allows(
            r#"args.repo == "secrets""#,
            serde_json::json!({"repo": "docs"})
        ));
        assert!(allows(
            r#"args.repo != "secrets""#,
            serde_json::json!({"repo": "docs"})
        ));
        assert!(allows(
            r#"args.repo in ["internal", "secrets"]"#,
            serde_json::json!({"repo": "secrets"})
        ));
        assert!(allows(
            r#""a" in args.tags"#,
            serde_json::json!({"tags": ["a", "b"]})
        ));
        assert!(allows(
            r#""a" in args.meta"#,
            serde_json::json!({"meta": {"a": 1}})
        ));
        assert!(allows("args.n == 3.0", serde_json::json!({"n": 3})));
        assert!(allows("args.n in [1, 2.5, 3]", serde_json::json!({"n": 3})));
        assert!(allows(
            "args.list == [1, 2]",
            serde_json::json!({"list": [1, 2]})
        ));
        assert!(allows("args.x == null", serde_json::json!({"x": null})));
        assert!(!allows("args.x == null", serde_json::json!({"x": "a"})));
        assert!(allows("args.x != null", serde_json::json!({"x": 5})));
        assert!(allows("null == args.x", serde_json::json!({"x": null})));
    }

    /// R1.1 on #207: equality and `in` compare element types at every
    /// depth, so a mismatch inside a list or a map is an evaluation error
    /// too, never a quiet `false`.
    #[test]
    fn gat_003_a_comparison_checks_types_at_every_depth() {
        let call = |args: Json| CallFacts::new("svc.get", args);
        for (when, args) in [
            // The ruling's three examples.
            (r#"args.tags == ["a"]"#, serde_json::json!({"tags": [1]})),
            (
                r#"args.meta == {"repo": "secrets"}"#,
                serde_json::json!({"meta": {"repo": ["secrets"]}}),
            ),
            (
                r#"["secrets"] in args.lists"#,
                serde_json::json!({"lists": [[1]]}),
            ),
            // Deeper, and the other operators.
            (
                r#"args.tags != [["a"]]"#,
                serde_json::json!({"tags": [[1]]}),
            ),
            (
                r#"args.meta == {"a": {"b": ["c"]}}"#,
                serde_json::json!({"meta": {"a": {"b": [true]}}}),
            ),
            (
                r#"args.rows == [{"id": "x"}]"#,
                serde_json::json!({"rows": [{"id": 1}]}),
            ),
            (
                r#"{"repo": "secrets"} in args.metas"#,
                serde_json::json!({"metas": [{"repo": 1}]}),
            ),
            // Map keys of another kind.
            (
                r#"args.meta == {1: "a"}"#,
                serde_json::json!({"meta": {"1": "a"}}),
            ),
            // A mismatch after a matching element.
            (
                r#"args.tags == ["a", "b"]"#,
                serde_json::json!({"tags": ["a", 2]}),
            ),
        ] {
            let call = call(args.clone());
            for (verdict, failed) in [
                (Verdict::Allow, Verdict::Deny),
                (Verdict::Ask, Verdict::Ask),
                (Verdict::Deny, Verdict::Deny),
            ] {
                assert_eq!(
                    verdict_of(verdict, when, &call),
                    failed,
                    "{verdict:?} when {when} with {args}"
                );
            }
        }
    }

    /// R1.1 on #207: nested values of one type compare as CEL does, numbers
    /// as one kind; lists of different lengths are unequal, not an error.
    #[test]
    fn gat_003_nested_comparisons_of_one_type_still_evaluate() {
        let allows = |when: &str, args: Json| {
            verdict_of(Verdict::Allow, when, &CallFacts::new("svc.get", args)) == Verdict::Allow
        };
        assert!(allows(
            r#"args.tags == ["a"]"#,
            serde_json::json!({"tags": ["a"]})
        ));
        assert!(!allows(
            r#"args.tags == ["a"]"#,
            serde_json::json!({"tags": ["b"]})
        ));
        assert!(!allows(
            r#"args.tags == ["a"]"#,
            serde_json::json!({"tags": ["a", 1]})
        ));
        assert!(allows(
            r#"args.tags == []"#,
            serde_json::json!({"tags": []})
        ));
        assert!(allows(
            r#"args.mixed == ["a", 1]"#,
            serde_json::json!({"mixed": ["a", 1]})
        ));
        assert!(allows(
            "args.ns == [1.0, 2]",
            serde_json::json!({"ns": [1, 2.0]})
        ));
        assert!(allows(
            r#"args.meta == {"repo": ["secrets"]}"#,
            serde_json::json!({"meta": {"repo": ["secrets"]}})
        ));
        assert!(!allows(
            r#"args.meta == {"repo": "secrets"}"#,
            serde_json::json!({"meta": {"owner": 1}})
        ));
        assert!(allows(
            r#"["secrets"] in args.lists"#,
            serde_json::json!({"lists": [["docs"], ["secrets"]]})
        ));
        assert!(allows(
            r#"args.meta != {"a": [1]}"#,
            serde_json::json!({"meta": {"a": [2]}})
        ));
    }

    /// The review of #240, finding 2, and fix 3 of its re-review: a label
    /// shortcut never changes a verdict. When label tests decide a
    /// condition without CEL, the value is the one CEL gives, whatever the
    /// other parts do, a part that errors or is not a boolean included.
    /// When they leave the residual, its value may differ from CEL's (a part
    /// that is an `int` is the residual's value, where CEL's `&&` gives an
    /// error), but never what a rule of any verdict decides.
    #[test]
    fn gat_003_a_label_shortcut_agrees_with_cel() {
        let conditions = [
            r#""destructive" in tool.sinks && args.database == "prod""#,
            r#"args.database == "prod" && "destructive" in tool.sinks"#,
            r#""untrusted" in tool.sources && "egress" in tool.sinks"#,
            r#"!("private" in tool.sources) && args.repo.startsWith("docs")"#,
            r#"args.owner.matches("^evil-") || "public" in tool.sinks"#,
            r#""public" in tool.sinks || args.missing.x"#,
            r#"args.missing.x && !("write" in tool["sinks"])"#,
            r#"!!("write" in tool.sinks) && args.n > 1"#,
            r#"("write" in tool.sinks && args.n > 1) || "egress" in tool.sinks"#,
            // Parts that are not booleans, or are, depending on the call.
            r#""destructive" in tool.sinks && args.n"#,
            r#"args.n && "destructive" in tool.sinks"#,
            r#"args.flag && "write" in tool.sinks && args.owner"#,
            r#"args.repo || "public" in tool.sinks"#,
            r#""untrusted" in tool.sources || args.tags || args.flag"#,
            r#"!("private" in tool.sources) && args.meta"#,
            r#"args.flag || !("egress" in tool.sinks) || args.n"#,
            // The run's taint (GAT-004 criterion 12), in each form.
            r#"run.seen("private") && "destructive" in tool.sinks && args.database == "prod""#,
            r#"run.seen("untrusted") && "egress" in tool.sinks"#,
            r#"!run.seen("private") && !("private" in tool.sources) && args.repo.startsWith("docs")"#,
            r#""pii" in run.seen || args.flag"#,
            r#"args.missing.x && !("finance" in run["seen"])"#,
            r#"args.n || run.seen("untrusted")"#,
            r#"size(run.seen) > 1 && args.n > 1"#,
            // The conversation's taint (GAT-005 criterion 13), in each form,
            // beside the run's.
            r#"conv.seen("untrusted") && "egress" in tool.sinks"#,
            r#"!conv.seen("private") && run.seen("untrusted") && args.flag"#,
            r#""pii" in conv.seen || args.flag"#,
            r#"args.missing.x && !("finance" in conv["seen"])"#,
            r#"size(conv.seen) > 1 && args.n > 1"#,
        ];
        let taints: [&[&str]; 3] = [&[], &["untrusted", "finance"], &["private", "pii"]];
        let labels: [(&[&str], &[&str]); 4] = [
            (&[], &[]),
            (&["untrusted"], &["write"]),
            (
                &["private", "untrusted"],
                &["destructive", "egress", "public", "write"],
            ),
            (&["private"], &["egress"]),
        ];
        let args = [
            serde_json::json!({"owner": "acme", "repo": "docs", "database": "prod", "n": 2,
                               "flag": true, "tags": ["a"], "meta": {"a": 1}}),
            serde_json::json!({"owner": "evil-x", "repo": 7, "database": 1, "flag": false}),
            serde_json::json!({"flag": "yes", "n": true, "meta": false, "tags": true}),
            serde_json::json!({}),
        ];
        // What a rule of `verdict` makes of a condition's value (GAT-002):
        // a value that is not a boolean fails closed.
        let holds = |value: &Result<cel::Value, ExecutionError>, verdict: Verdict| match value {
            Ok(cel::Value::Bool(holds)) => *holds,
            _ => verdict != Verdict::Allow,
        };
        let (mut decided, mut reduced, mut other_values) = (0, 0, 0);
        for when in conditions {
            let (condition, patterns) = compile_condition(when).expect("compiles");
            let base = Base::new(Arc::new(patterns.into_iter().collect()));
            let shortcut = Shortcut::of(condition.expression());
            // An allow rule alone; an ask or deny rule after an allow-all,
            // so each verdict shows whether its condition held.
            let policies = [Verdict::Allow, Verdict::Ask, Verdict::Deny].map(|verdict| {
                let rule = Rule::new("r", verdict).when(when);
                let rules = if verdict == Verdict::Allow {
                    vec![rule]
                } else {
                    vec![Rule::new("all", Verdict::Allow), rule]
                };
                (verdict, Policy::new(rules).expect("valid"))
            });
            let mut cases = Vec::new();
            for labels in &labels {
                for taint in &taints {
                    for conv in &taints {
                        cases.push((labels, taint, conv));
                    }
                }
            }
            for ((sources, sinks), taint, conv) in cases {
                let sources: Vec<String> = sources.iter().map(|l| (*l).to_owned()).collect();
                let sinks: Vec<String> = sinks.iter().map(|l| (*l).to_owned()).collect();
                let taint: Vec<String> = taint.iter().map(|l| (*l).to_owned()).collect();
                let conv: Vec<String> = conv.iter().map(|l| (*l).to_owned()).collect();
                for args in &args {
                    let call = CallFacts::new("svc.t", args.clone())
                        .sources(sources.clone())
                        .sinks(sinks.clone())
                        .run_taint(taint.clone())
                        .conversation_taint(conv.clone());
                    let context = call_context(&call, &base).expect("a context");
                    let whole = condition.execute(&context);
                    let case =
                        format!("{when} with {sources:?} {sinks:?} {taint:?} {conv:?} {args}");
                    let known = Known {
                        sources: &sources,
                        sinks: &sinks,
                        run_taint: &taint,
                        conversation_taint: &conv,
                    };
                    match shortcut.decide(known) {
                        Decision::Value(value) => {
                            decided += 1;
                            assert_eq!(whole, Ok(cel::Value::Bool(value)), "{case}");
                        }
                        Decision::Residual(residual) => {
                            reduced += 1;
                            let part = cel::Value::resolve(residual, &context);
                            if part != whole {
                                other_values += 1;
                            }
                            for verdict in [Verdict::Allow, Verdict::Ask, Verdict::Deny] {
                                assert_eq!(
                                    holds(&part, verdict),
                                    holds(&whole, verdict),
                                    "residual of {case}, {verdict:?}: {part:?} for {whole:?}"
                                );
                            }
                        }
                        Decision::Whole => {}
                    }
                    for (verdict, policy) in &policies {
                        let expected = match (holds(&whole, *verdict), verdict) {
                            (true, verdict) => *verdict,
                            (false, Verdict::Allow) => Verdict::Deny,
                            (false, _) => Verdict::Allow,
                        };
                        assert_eq!(
                            policy.evaluate(&call).verdict,
                            expected,
                            "{verdict:?} rule, {case}: CEL gives {whole:?}"
                        );
                    }
                }
            }
        }
        assert!(decided > 40, "the shortcut decided only {decided} cases");
        assert!(reduced > 40, "the residual ran in only {reduced} cases");
        assert!(
            other_values > 5,
            "only {other_values} residuals differ from CEL in value"
        );
    }

    /// The architect's re-review of #240, fix 1, as given: arguments too
    /// deep for a condition fail every condition closed, whatever its label
    /// tests say.
    #[test]
    fn review_deep_args_skip_fail_closed() {
        let mut deep = serde_json::json!(1);
        for _ in 0..200 {
            deep = serde_json::json!([deep]);
        }
        let policy = Policy::new(vec![
            Rule::new("all", Verdict::Allow),
            Rule::new("guard", Verdict::Ask)
                .when(r#""egress" in tool.sinks && args.url.startsWith("http:")"#),
        ])
        .unwrap();
        let call = CallFacts::new("svc.t", serde_json::json!({"x": deep}))
            .sources(Vec::<String>::new())
            .sinks(Vec::<String>::new());
        assert_ne!(policy.evaluate(&call).verdict, Verdict::Allow); // observed: Allow
    }

    /// The re-review of #240, fix 2: a condition cannot call callgate's own
    /// `__` functions, the typed comparisons included.
    #[test]
    fn gat_003_a_condition_cannot_call_a_reserved_name() {
        for when in [
            r#"__typed_equals(args.x, "a")"#,
            r#"__typed_in("a", args.tags)"#,
            "__anything(1)",
        ] {
            let error = compile_condition(when).expect_err(when);
            assert!(error.contains("cannot use"), "{when}: {error}");
        }
        assert!(compile_condition(r#"args.x == "a" && "b" in args.tags"#).is_ok());
    }

    /// #31: `matches()` with a string-literal pattern, in both call forms.
    #[test]
    fn gat_002_matches_a_literal_pattern() {
        let url = |u: &str| serde_json::json!({"url": u});
        let shop = r#"args.url.matches("^https://([a-z]+\\.)?bikroybuddy\\.test/")"#;
        assert!(allows(shop, url("https://shop.bikroybuddy.test/item/7")));
        assert!(!allows(shop, url("https://evil.test/?u=bikroybuddy.test/")));
        assert!(allows(
            r#"matches(args.url, "^https://")"#,
            url("https://a")
        ));
        assert!(!allows(
            r#"matches(args.url, "^https://")"#,
            url("http://a")
        ));
        // A subject that is not a string cannot match: the allow fails closed.
        assert!(!allows(
            r#"args.url.matches("7")"#,
            serde_json::json!({"url": 7})
        ));
    }

    /// #31: the pattern is a string literal compiled at load, within a size
    /// and a nesting limit; anything else is a load error.
    #[test]
    fn gat_002_matches_needs_a_literal_pattern_that_compiles() {
        let nested = format!(
            r#"args.url.matches("{}a{}")"#,
            "(".repeat(100),
            ")".repeat(100)
        );
        let cases = [
            (
                r#"args.url.matches(args.pattern)"#.to_owned(),
                "a string literal",
            ),
            (
                r#"matches(args.url, "^a" + "b")"#.to_owned(),
                "a string literal",
            ),
            (
                r#"args.url.matches("(")"#.to_owned(),
                "not a valid regular expression",
            ),
            (r#"args.url.matches("\\w{1000}{1000}")"#.to_owned(), "1 MiB"),
            (nested, "not a valid regular expression"),
        ];
        for (condition, message) in cases {
            let error = Policy::new(vec![Rule::new("r", Verdict::Allow).when(&condition)])
                .expect_err(&condition);
            assert!(error.message.contains(message), "{condition}: {error}");
        }
    }

    /// #149: every word boundary `regex` gives a Unicode meaning is refused,
    /// not only `\b` and `\B`, and the error names it as written. Escapes
    /// are found in the syntax tree, so one in an `(?x)` comment is not.
    #[test]
    fn gat_002_every_unicode_word_boundary_is_refused() {
        for escape in [
            r"\b{start}",
            r"\b{end}",
            r"\b{start-half}",
            r"\b{end-half}",
            r"\<",
            r"\>",
            r"(?-u:\b)",
        ] {
            let condition = format!(r#"args.url.matches("x{}y")"#, escape.replace('\\', r"\\"));
            let error = Policy::new(vec![Rule::new("r", Verdict::Deny).when(&condition)])
                .expect_err(&condition);
            let named = escape.trim_start_matches("(?-u:").trim_end_matches(')');
            assert!(
                error.message.contains(&format!("uses `{named}`")),
                "{condition}: {error}"
            );
        }
        let comment = r#"args.url.matches("(?x) a  # digits: \\d")"#;
        assert!(
            Policy::new(vec![Rule::new("r", Verdict::Deny).when(comment)]).is_ok(),
            "{comment}"
        );
    }

    /// #150 review: with the `u` flag off, the escape is still refused, and
    /// the error says it matches ASCII's characters there. The flag lasts
    /// to the end of its group, alternatives included.
    #[test]
    fn gat_002_an_escape_with_the_u_flag_off_is_described_as_ascii() {
        for (pattern, who) in [
            (r"(?-u)x\w", "ASCII word character"),
            (r"(?-u:\d)", "ASCII digit"),
            (r"(?-u)a|\b", "ASCII word character"),
            (r"(?-u:a)\w", "Unicode word character"),
            (r"(?-u)(?u:\s)", "Unicode white space"),
            (r"(?-u)[a\s]", "ASCII white space"),
            (r"\B", "two Unicode word characters"),
            (r"(?-u)\B", "two ASCII word characters"),
        ] {
            let condition = format!(r#"args.url.matches("{}")"#, pattern.replace('\\', r"\\"));
            let error = Policy::new(vec![Rule::new("r", Verdict::Deny).when(&condition)])
                .expect_err(&condition);
            assert!(error.message.contains(who), "{pattern}: {error}");
        }
    }

    /// #163: every form of reading taint or labels is seen as what it
    /// needs, so `check` warns for each, and the gate evaluates each
    /// fail-closed; `run.calls` and `tool.name` are tracked.
    #[test]
    fn gat_002_every_form_of_taint_and_labels_is_needed() {
        let needs = |condition: &str| {
            Policy::new(vec![Rule::new("r", Verdict::Deny).when(condition)])
                .unwrap_or_else(|error| panic!("{condition}: {error}"))
                .needs("r")
                .expect("the rule")
        };
        // Run taint is tracked since GAT-004 (#208 criterion 8): its forms
        // are in `gat_004_every_form_of_run_seen_reads_the_run_taint`.
        // Conversation taint is tracked since GAT-005 (#209, criterion 13):
        // no form of it is needed any more.
        for condition in [
            r#""pii" in conv.seen"#,
            "conv.seen.size() > 0",
            "has(conv.seen)",
            r#"conv.seen("pii")"#,
            r#"run.calls > 3 && "pii" in conv.seen"#,
        ] {
            let needs = needs(condition);
            assert!(!needs.any(), "{condition}: {needs:?}");
        }
        for condition in [
            r#""write" in tool.sinks"#,
            "tool.sinks.size() > 0",
            "has(tool.sinks)",
            r#""untrusted" in tool.sources"#,
            "tool.sources.size() == 0",
            "has(tool.sources)",
        ] {
            let needs = needs(condition);
            assert!(needs.labels && !needs.taint, "{condition}: {needs:?}");
        }
        for condition in [
            "run.calls > 3",
            "has(run.calls)",
            r#"tool.name == "x" && tool.server == "y""#,
            r#"args.x == "y""#,
        ] {
            let needs = needs(condition);
            assert!(!needs.any(), "{condition}: {needs:?}");
        }
        // A comprehension is refused, whatever it reads.
        for condition in [
            r#"run.seen.exists(x, x == "pii")"#,
            r#"tool.sinks.exists(x, x == "write")"#,
        ] {
            assert!(
                Policy::new(vec![Rule::new("r", Verdict::Deny).when(condition)]).is_err(),
                "{condition}"
            );
        }
    }

    /// Tester's review of #165: the index and function forms read taint or
    /// labels too, and are seen as needing them.
    #[test]
    fn gat_002_index_and_function_forms_of_taint_and_labels_are_needed() {
        let needs = |condition: &str| {
            Policy::new(vec![Rule::new("r", Verdict::Deny).when(condition)])
                .unwrap_or_else(|error| panic!("{condition}: {error}"))
                .needs("r")
                .expect("the rule")
        };
        // Run taint is tracked since GAT-004 (#208 criterion 8), and
        // conversation taint since GAT-005 (#209, criterion 13).
        for condition in [
            r#""pii" in conv["seen"]"#,
            "size(conv.seen) > 0",
            r#"size(conv["seen"]) > 0"#,
        ] {
            let needs = needs(condition);
            assert!(!needs.any(), "{condition}: {needs:?}");
        }
        for condition in [
            r#""write" in tool["sinks"]"#,
            "size(tool.sources) > 0",
            r#"size(tool["sinks"]) > 0"#,
        ] {
            let needs = needs(condition);
            assert!(needs.labels && !needs.taint, "{condition}: {needs:?}");
        }
    }

    /// #163: a deny rule on `conv.seen` read as a field applied fail-closed
    /// while conversation taint was not tracked. Since GAT-005 (#209
    /// criterion 13) the field read evaluates over the conversation taint,
    /// as `run.seen` does over the run taint since GAT-004: each rule
    /// applies exactly when the label is, or is not, in it.
    #[test]
    fn gat_002_a_field_read_of_conv_seen_evaluates_over_the_conversation_taint() {
        let clean = CallFacts::new("a.b", serde_json::json!({}));
        let tainted = clean.clone().conversation_taint(["pii"]);
        let deny = Policy::new(vec![
            Rule::new("all", Verdict::Allow),
            Rule::new("r", Verdict::Deny).when(r#""pii" in conv.seen"#),
        ])
        .expect("valid");
        assert_eq!(deny.evaluate(&clean).verdict, Verdict::Allow);
        assert_eq!(deny.evaluate(&tainted).verdict, Verdict::Deny);
        let allow = Policy::new(vec![
            Rule::new("r", Verdict::Allow).when(r#"!("pii" in conv.seen)"#),
        ])
        .expect("valid");
        assert_eq!(allow.evaluate(&clean).verdict, Verdict::Allow);
        assert_eq!(allow.evaluate(&tainted).verdict, Verdict::Deny);
    }

    /// #165 review: an index by a string literal reads what the field form
    /// reads. `run["calls"]` is `run.calls`, so it needs nothing and an allow
    /// rule on it matches, as on main; `tool["name"]` and `tool["server"]`
    /// are `tool.name` and `tool.server`, so they need no labels. An index by
    /// anything else (`run[key]`, `run["cal" + "ls"]`) still needs taint.
    #[test]
    fn gat_002_an_index_by_a_literal_reads_as_its_field() {
        let needs = |condition: &str| {
            Policy::new(vec![Rule::new("r", Verdict::Deny).when(condition)])
                .unwrap_or_else(|error| panic!("{condition}: {error}"))
                .needs("r")
                .expect("the rule")
        };
        for condition in [
            r#"run["calls"] < 5"#,
            r#"run["calls"] < 5 && run.calls >= 0"#,
            r#"tool["name"] == "b""#,
            r#"tool["server"] == "a""#,
            r#"tool["name"] == "b" && run["calls"] == 0"#,
        ] {
            let needs = needs(condition);
            assert!(!needs.taint && !needs.labels, "{condition}: {needs:?}");
        }
        // Every field of `run` is known since GAT-004 (`calls`, and the run
        // taint as `seen`; #208 criterion 8), so an index by anything else
        // needs nothing either: it reads a known field, or none.
        for condition in [r#"run["cal" + "ls"] < 5"#, r#"run[["calls"][0]] < 5"#] {
            let needs = needs(condition);
            assert!(!needs.taint && !needs.labels, "{condition}: {needs:?}");
        }
        for condition in [r#"tool["sinks"] == []"#, r#"tool["na" + "me"] == "b""#] {
            let needs = needs(condition);
            assert!(needs.labels, "{condition}: {needs:?}");
        }
        let call = CallFacts::new("a.b", serde_json::json!({}));
        assert_eq!(
            verdict_of(Verdict::Allow, r#"run["calls"] < 5"#, &call),
            Verdict::Allow
        );
        assert_eq!(
            verdict_of(Verdict::Allow, r#"tool["name"] == "b""#, &call),
            Verdict::Allow
        );
    }

    /// #149: of two bad patterns, the error is about the one written first.
    #[test]
    fn gat_002_the_first_bad_pattern_is_reported() {
        let condition = r#"args.a.matches("a\\b") || args.b.matches("[\\d]")"#;
        let error =
            Policy::new(vec![Rule::new("r", Verdict::Deny).when(condition)]).expect_err(condition);
        assert!(error.message.contains(r"uses `\b`"), "{error}");
    }

    #[test]
    fn gat_002_run_calls_is_an_int() {
        // Negation is defined for int, not uint: on a uint the condition errors
        // and the allow rule fails closed.
        let policy = Policy::new(vec![Rule::new("r", Verdict::Allow).when("-run.calls < 0")])
            .expect("valid");
        let evaluation =
            policy.evaluate(&CallFacts::new("a.b", serde_json::json!({})).run_calls(3));
        assert_eq!(evaluation.verdict, Verdict::Allow);
    }

    #[test]
    fn gat_002_glob_is_whole_part_and_backtracks() {
        for (pattern, text, expected) in [
            ("*", "", true),
            ("a*", "a", true),
            ("*b", "ab", true),
            ("a*b", "axxb", true),
            ("a*b", "axbx", false),
            ("a*b*c", "abxbxc", true),
            ("**", "x", true),
            ("abc", "ab", false),
            ("", "", true),
            ("", "x", false),
        ] {
            assert_eq!(
                glob(pattern.as_bytes(), text.as_bytes()),
                expected,
                "{pattern} {text}"
            );
        }
    }

    #[test]
    fn gat_001_canonical_text_ignores_rule_and_pattern_order() {
        let a = Policy::new(vec![
            Rule::new("x", Verdict::Allow).tools(["b.*", "a.*"]),
            Rule::new("y", Verdict::Deny)
                .when("args.n > 1")
                .reason("no"),
        ])
        .expect("valid");
        let b = Policy::new(vec![
            Rule::new("y", Verdict::Deny)
                .when("args.n > 1")
                .reason("no"),
            Rule::new("x", Verdict::Allow).tools(["a.*", "b.*"]),
        ])
        .expect("valid");
        let c =
            Policy::new(vec![Rule::new("x", Verdict::Ask).tools(["a.*", "b.*"])]).expect("valid");

        assert_eq!(a.canonical(), b.canonical());
        assert_ne!(a.canonical(), c.canonical());
    }

    #[test]
    fn gat_002_comprehensions_are_rejected_with_a_clear_message() {
        for source in [
            r#"args.tags.exists(t, t == "bug")"#,
            // Named after context variables, which the variable lint allows.
            r#"args.tags.exists(args, args == "bug")"#,
            r#"args.m.map(args, args)[0] == "a""#,
            r#"[1, 2].all(run, run > 0) && true"#,
            r#"{"k": args.m.filter(tool, tool == "x")}.size() > 0"#,
        ] {
            let error = compile_condition(source).unwrap_err();
            assert!(error.contains("comprehension"), "{source}: {error}");
        }
        assert!(compile_condition("has(args.repo) && size(args.tags) > 0").is_ok());
    }

    /// Not a budget test (those are criterion benchmarks): a rough guard that
    /// evaluation stays in microseconds for a 200-rule policy.
    #[test]
    // The test times the evaluation; the clock stays out of the code that
    // decides (GAT-003, ruling 3 on #207).
    #[allow(clippy::disallowed_methods)]
    fn gat_002_evaluation_of_200_rules_is_fast_enough() {
        let rules = (0..200)
            .map(|i| {
                Rule::new(format!("r{i:03}"), Verdict::Allow)
                    .tools([format!("server{i}.*")])
                    .when(r#"args.owner == "acme" && tool.sinks.size() == 0"#)
            })
            .chain([Rule::new("all", Verdict::Allow).when(r#"args.owner == "acme""#)])
            .collect();
        let policy = Policy::new(rules).expect("valid");
        let call = CallFacts::new("server7.get", serde_json::json!({"owner": "acme"}));

        let started = std::time::Instant::now();
        for _ in 0..200 {
            assert_eq!(policy.evaluate(&call).verdict, Verdict::Allow);
        }
        let each = started.elapsed() / 200;
        assert!(
            each < std::time::Duration::from_millis(5),
            "{each:?} per evaluation"
        );
    }

    #[test]
    fn gat_002_very_deep_arguments_fail_closed() {
        let mut deep = Json::Null;
        for _ in 0..(MAX_ARGS_DEPTH + 10) {
            deep = Json::Array(vec![deep]);
        }
        let policy = Policy::new(vec![
            Rule::new("allow", Verdict::Allow).when("true"),
            Rule::new("guard", Verdict::Deny).when("false"),
        ])
        .expect("valid");

        let evaluation = policy.evaluate(&CallFacts::new("a.b", serde_json::json!({ "x": deep })));

        assert_eq!(evaluation.verdict, Verdict::Deny);
        assert_eq!(evaluation.matched, ["guard"]);
    }

    /// The deciding rule is the one whose reason is given; without reasons,
    /// the smallest id among the rules giving the verdict. Allow rules that
    /// also matched are never it.
    #[test]
    fn gat_001_evaluation_names_the_deciding_rule() {
        let policy = Policy::new(vec![
            Rule::new("a-allow", Verdict::Allow),
            Rule::new("b-deny", Verdict::Deny),
            Rule::new("c-deny", Verdict::Deny).reason("Not here."),
        ])
        .expect("valid");
        let evaluation = policy.evaluate(&CallFacts::new("a.b", serde_json::json!({})));
        assert_eq!(evaluation.rule.as_deref(), Some("c-deny"));
        assert_eq!(evaluation.reason.as_deref(), Some("Not here."));

        let policy = Policy::new(vec![
            Rule::new("a-allow", Verdict::Allow),
            Rule::new("c-deny", Verdict::Deny),
            Rule::new("b-deny", Verdict::Deny),
        ])
        .expect("valid");
        let evaluation = policy.evaluate(&CallFacts::new("a.b", serde_json::json!({})));
        assert_eq!(evaluation.rule.as_deref(), Some("b-deny"));
        assert_eq!(evaluation.reason, None);

        let allowed = Policy::new(vec![Rule::new("a-allow", Verdict::Allow)])
            .expect("valid")
            .evaluate(&CallFacts::new("a.b", serde_json::json!({})));
        assert_eq!(allowed.rule, None);
        let unmatched = Policy::empty().evaluate(&CallFacts::new("a.b", serde_json::json!({})));
        assert_eq!(unmatched.rule, None);
    }

    /// APP-001, finding 2 of the review of #288: a site with `**mapping` or
    /// positional arguments has arguments the preview does not know under
    /// any key. A rule that reads `args.amount` then depends on a runtime
    /// value; it is never a certain deny because the preview's arguments
    /// lack the key. The site says so by its kind, `opaque` (#403): its
    /// preview's arguments are its keywords only, and no key's text stands
    /// for it.
    #[test]
    fn app_001_a_spread_or_positional_argument_makes_every_key_unknown() {
        let policy = Policy::new(vec![
            Rule::new("refunds", Verdict::Ask).tools(["shop.refund"]),
            Rule::new("big", Verdict::Deny)
                .tools(["shop.refund"])
                .when("args.amount > 1000"),
        ])
        .expect("valid");
        // `shop.refund(**params)`, `shop.refund('o-1', 5)` and
        // `shop.refund(order, note='n')`: the keywords, and the dynamic ones.
        for (args, unknown) in [
            (serde_json::json!({}), Vec::new()),
            (serde_json::json!({}), Vec::new()),
            (serde_json::json!({"note": "n"}), vec!["note".to_owned()]),
        ] {
            let call = CallFacts::new("shop.refund", args.clone())
                .sources(Vec::<String>::new())
                .sinks(Vec::<String>::new());
            let unknowns = Unknowns {
                arguments: unknown,
                opaque: true,
                labels: Vec::new(),
                run_calls: true,
                ..Unknowns::default()
            };
            let preview = policy.preview(&call, &unknowns);
            assert!(
                preview.evaluation.verdict != Verdict::Deny || preview.depends,
                "{args}: a certain deny by {:?}",
                preview.evaluation.rule
            );
        }
        // A property named `#1` or `**` is a keyword like any other: a site
        // that passes it, and nothing known under no name, is decided.
        for key in ["#1", "**"] {
            let policy = Policy::new(vec![
                Rule::new("refunds", Verdict::Ask).tools(["shop.refund"]),
                Rule::new("odd", Verdict::Deny)
                    .tools(["shop.refund"])
                    .when(format!(r#"args["{key}"] == "x""#)),
            ])
            .expect("valid");
            let call = CallFacts::new("shop.refund", serde_json::json!({ key: "x" }))
                .sources(Vec::<String>::new())
                .sinks(Vec::<String>::new());
            let unknowns = Unknowns {
                run_calls: true,
                ..Unknowns::default()
            };
            let preview = policy.preview(&call, &unknowns);
            assert_eq!(preview.evaluation.verdict, Verdict::Deny, "{key}");
            assert!(!preview.depends, "{key}: depends");
        }
    }
}
