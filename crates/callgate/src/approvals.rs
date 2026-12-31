//! The approval engine (APP-003; gate.md, "Approvals"; rulings on #215):
//!
//! - **`request`** builds a request from the real calls and the gate's
//!   decisions (`render`), with each call's arguments redacted and bound
//!   as its call record binds them: by hash, or by MAC when anything in
//!   them is redacted (R7.2 on #241). It seals each item over its binding,
//!   the request text and the item's detail (R7.1 on #241), and stores the
//!   request, pending, with its expiry (`[approvals] timeout`).
//! - **`shown`** gives a channel the request text, once its seals are
//!   checked.
//! - **`answer`** accepts one answer while the request is pending and
//!   unexpired, by compare-and-set in the store. It first checks each
//!   item's seal, so a request whose binding, text or detail was changed in
//!   the store is refused as `tampered`, then mints a token per item of an
//!   approval.
//! - **`permit`** turns one approved item into permission for one call: its
//!   token verified against the stored binding, the binding against the
//!   call, then the item spent by compare-and-set (invariant I3).
//! - **Plans** (APP-001): `request_plan` asks once for a script's call
//!   sites, before it runs. Approving one mints a token only for the sites
//!   it binds, each literal `ask` site outside a loop; `permit_plan` spends
//!   one of them for a call of the run that matches it exactly.
//! - **`expire`** turns one pending request past its expiry into
//!   `approval_expired`, journaled once its seals are checked.
//!
//! Each outcome is journaled in the run that asked: an `approval` record
//! for a request decided or expired, an `approval_invalid` record for a
//! token that authorized nothing (data.md, "Phase 2 records"). Only the
//! process whose call waits for a request journals it, or expires it: the
//! wait does (`journal_decided`, `expire`), so no process writes into
//! another's run (finding 4 of the architect's review of #273). An answer,
//! from any process, is only stored.

mod answer;
mod ask;
mod body;
mod callback;
mod channels;
mod mcp;
pub mod terminal;

pub use answer::{
    AnswerForm, AnswerRefused, Grant as AnswerGrant, MAX_ANSWER_BYTES, NotItemNumbers,
    Scope as AnswerScope, Verdict as AnswerVerdict, item_numbers,
};

pub(crate) use answer::NoRepeatedKey;
pub(crate) use ask::{Approver, Ask, Before, EachWaited, PauseClock, PlanAnswer, PlanAsk, Waited};
pub(crate) use callback::Callback;
pub(crate) use channels::{CHANNELS, callback_url, listen_address};
pub(crate) use mcp::{Joins, Replay, Resume};

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use callgate_catalog::plan::MAX_DYNAMIC_CHARS;
use callgate_gate::PlanMiss;
use callgate_gate::approvals::{
    Approval, Binding, BoundArgs, Invalid, Item, KeyRing, MAX_BOUND_SITES, MAX_LISTED_SITES,
    PlanSite, PlanSummary, PlanView, Request, Spend, Taint, Unnamed, approve, check, check_seal,
    plan_binds_whole, render_plan_with_offers, render_with_offers, seal, sign,
};
use callgate_journal::{
    ApprovalInvalid, ApprovalItem, ApprovalRecord, ApprovalRecordItem, ApprovalRow, ApprovalState,
    ApprovalStore, ApprovalUnreadable, DeliveryFailed, GrantExpiry, Journal, NoMacKey, PlanCounts,
    RefusedSite, SiteRecord, StoreError, UnreadableRequest,
};
use callgate_proto::errors::{ErrorCode, ModelError};
use serde_json::{Value, json};

use crate::calls::LOCAL_USER;
use crate::clock::{Clock, SystemClock};
use crate::outputs::random_id;
use crate::serve::APPROVAL_KEY_SECRET;

mod key_ring;

pub use body::{MAX_ARGUMENTS_JSON_BYTES, RequestBody};
pub use callback::MAX_REQUEST_BYTES;
pub use key_ring::KeyRingText;
pub(crate) use key_ring::parse_key_ring;
pub use mcp::{MAX_REQUEST_STATE_CHARS, RequestState};

/// What a request asks about: one call, or the call sites of a script
/// before it runs (APP-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Call,
    Plan,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Call => "call",
            Self::Plan => "plan",
        }
    }
}

/// What [`Approvals::request_plan`] signs a plan's script for.
const PLAN_SCRIPT: &str = "plan_script";

/// Why [`Approvals::seal_grant_expiry`] gives no expiry (#449).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SealRefused {
    /// The store sealed nothing; logged.
    Unsealed,
    /// The sealed field does not verify, for this reason: the caller
    /// journals it as `approval_invalid` while its claim holds the run.
    Invalid(Invalid),
}

/// What [`Approvals::seal_grant_expiry`] signs a grant's sealed expiry for
/// (APP-004, the ruling on #449): never a binding's token, an item's seal, a
/// grant row's MAC (`grant`) or another purpose's token.
const GRANT_EXPIRY: &str = "grant_expiry";

/// What a grant's sealed expiry is signed over: its request, its item, the
/// grant's id and the expiry, as canonical JSON, so no two of them read the
/// same (the ruling on #449).
fn grant_expiry_bytes(approval_id: &str, item: u32, grant_id: &str, expires_at_ms: u64) -> String {
    callgate_gate::canonical_json(&json!({
        "approval_id": approval_id,
        "item": item,
        "grant_id": grant_id,
        "expires_at_ms": expires_at_ms,
    }))
}

/// The item a plan's claim spends (APP-001): items are numbered from 1, so
/// it is none of them. Whoever spends it first, the `serve` whose script
/// waits or a retry on another, ends the plan's run or runs its script.
const PLAN_CLAIM: u32 = 0;

/// What a plan request keeps beside its items (APP-001).
#[cfg_attr(test, derive(Clone))]
struct PlanParts {
    sites: Vec<PlanItemSite>,
    summary: PlanSummary,
    /// The script, whose MAC the request keeps ([`plan_script_mac`]).
    script: String,
}

/// The MAC of `script`, the script of plan request `approval_id` of run
/// `run_id`, for [`PLAN_SCRIPT`] under the approval key ring: its claims
/// name the request and the run as well as the script (N3 of the re-check
/// of #288), so a MAC copied into another plan's row names the wrong
/// request and run, and checks for neither.
fn plan_script_claims(approval_id: &str, run_id: &str, script: &str) -> String {
    callgate_gate::canonical_json(&json!({
        "approval_id": approval_id,
        "run_id": run_id,
        "script": script,
    }))
}

/// What a plan item adds to its call, kept in its sealed detail (APP-001).
#[derive(Debug, Clone, PartialEq)]
struct PlanItemSite {
    site: PlanSite,
    literal: bool,
    dynamic: Vec<String>,
    /// The property each of its positions is ([`PlanItem::position_names`]).
    position_names: Vec<Option<String>>,
    /// Its tool's stub table ([`PlanItem::parameters`]).
    parameters: Vec<(String, String)>,
    /// Whether the request shows anything of it redacted, a keyword, a
    /// position or a mapping, whatever hid it (#512, #614), set with them by
    /// [`shown_plan_arguments`].
    redacted: bool,
}

impl PlanItemSite {
    /// `item`'s site, its call apart.
    fn of(item: PlanItem) -> (Asked, PlanItemSite) {
        (
            item.asked,
            PlanItemSite {
                site: item.site,
                literal: item.literal,
                dynamic: item.dynamic,
                position_names: item.position_names,
                parameters: item.parameters,
                redacted: false,
            },
        )
    }
}

/// The name each top-level key of a call's arguments has among them as a
/// request shows them ([`Journal::bind_arguments_keyed`]).
type ShownKeys = BTreeMap<String, String>;

/// A call's arguments as a request shows them, their binding, and their
/// keys' shown names.
type Shown = (Value, BoundArgs, ShownKeys);

/// The arguments of each of a plan's `items` as its request shows them,
/// and their binding (APP-001): a dynamic argument shows its expression's
/// text, cut only once it is redacted, so the cut leaves no part of a
/// secret (finding 3 of the review of #288). A request and the retry's
/// comparison ([`Approvals::plan_matches`]) both read them here, so they
/// bound the same plan the same way (R1 of the re-check of #288).
///
/// Each site's dynamic arguments are named here as the shown arguments
/// name them, in `sites`: redaction renames a key that holds a secret, so
/// a lookup by the raw name would miss its value and skip the drop, and a
/// raw name kept or shown would hold the secret (N2 of the re-check).
fn shown_plan_arguments(
    journal: &Journal,
    items: &[Asked],
    sites: &mut [PlanItemSite],
) -> Result<Vec<Shown>, NoMacKey> {
    let mut bound = items
        .iter()
        .enumerate()
        .map(|(index, asked)| {
            let hide = sites.get(index).map_or_else(Vec::new, |site| {
                hidden_keywords(journal, &asked.arguments, &site.dynamic)
            });
            journal.bind_arguments_hiding(&asked.arguments, &hide)
        })
        .collect::<Result<Vec<Shown>, NoMacKey>>()?;
    for ((shown, args, keys), site) in bound.iter_mut().zip(sites) {
        let names: Vec<String> = site
            .dynamic
            .iter()
            .filter_map(|key| keys.get(key).cloned())
            .collect();
        site.site.dynamic.clone_from(&names);
        site.dynamic = names;
        let Value::Object(fields) = shown else {
            continue;
        };
        for key in &site.dynamic {
            if let Some(Value::String(text)) = fields.get_mut(key)
                && let Some(expression) = text
                    .strip_prefix("dynamic(")
                    .and_then(|rest| rest.strip_suffix(')'))
            {
                // Cut by the extractor before it was redacted: its end is a
                // cut too, whatever its length now (R2 of the re-check).
                let cut = match callgate_catalog::plan::cut_text(expression) {
                    Some(uncut) => journal.shown_cut_text(uncut, MAX_DYNAMIC_CHARS),
                    None => journal.shown_text(expression, MAX_DYNAMIC_CHARS),
                };
                *text = format!("dynamic({cut})");
            }
        }
        // Its positions and mappings (#403), redacted as its keywords are
        // (#512), a dynamic one's expression cut only once it is redacted.
        // Its keywords bind by MAC exactly when their redaction hid one, by
        // a path, a hidden keyword or a loaded value. The binding itself is
        // not recorded for a site with a dynamic argument, so the flag is
        // (#614).
        let mut redacted = matches!(args, BoundArgs::Mac(_));
        for (index, unnamed) in site.site.positional.iter_mut().enumerate() {
            let name = site.position_names.get(index).cloned().flatten();
            let how = name.as_deref().map_or(Unkeyed::Unnamed, Unkeyed::Named);
            let (value, touched) = shown_unkeyed(journal, &unnamed.value, unnamed.dynamic, how);
            unnamed.value = value;
            redacted |= touched;
        }
        for unnamed in &mut site.site.mapping {
            let how = Unkeyed::Mapping(&site.parameters);
            let (value, touched) = shown_unkeyed(journal, &unnamed.value, unnamed.dynamic, how);
            unnamed.value = value;
            redacted |= touched;
        }
        site.redacted = redacted;
    }
    Ok(bound)
}

/// Where a `[journal] redact` path has to start to reach into a plan
/// site's dynamic argument (#571).
#[derive(Debug, Clone, Copy)]
enum Reach<'a> {
    /// A keyword, or a position the stub names: the property it fills.
    Property(&'a str),
    /// A `**` mapping: the arguments' root, which every path reaches below.
    Root,
}

/// Whether a plan site's dynamic argument is shown as
/// [`callgate_journal::REDACTED`] whole (#571): the one decision for a
/// keyword, a position the stub names and a `**` mapping alike. It is when
/// a configured path starts where `reach` says, and `value`'s text is not
/// one name, which holds no literal. A path that goes below finds nothing
/// in the text, which is a string, so without this a literal there would
/// be shown. A path that names the argument redacts it whole anyway.
fn hidden(journal: &Journal, reach: Reach<'_>, value: &Value) -> bool {
    let reached = match reach {
        Reach::Property(property) => journal.paths_start_at(property),
        Reach::Root => journal.redacts_paths(),
    };
    reached && !one_name(value)
}

/// The keywords of a plan site that [`hidden`] hides, by their raw keys,
/// which are the properties they fill (`crate::plan` maps a keyword by its
/// tool's stub). The site's own list says which are dynamic, never the
/// look of a string.
fn hidden_keywords(journal: &Journal, arguments: &Value, dynamic: &[String]) -> Vec<String> {
    dynamic
        .iter()
        .filter(|key| {
            let value = arguments.get(key.as_str()).unwrap_or(&Value::Null);
            hidden(journal, Reach::Property(key), value)
        })
        .cloned()
        .collect()
}

/// Whether `value`, a dynamic argument as a site holds it
/// (`"dynamic(<expression text>)"`, as the extractor wrote it, before any
/// redaction or cut), is one ASCII name: the only text that holds no
/// literal (#571). A text the extractor cut ends with `…`, so it is never
/// one.
fn one_name(value: &Value) -> bool {
    value
        .as_str()
        .and_then(|text| text.strip_prefix("dynamic("))
        .and_then(|rest| rest.strip_suffix(')'))
        .is_some_and(|name| {
            let mut chars = name.chars();
            chars
                .next()
                .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
                && chars.all(|next| next.is_ascii_alphanumeric() || next == '_')
        })
}

/// What a plan site's argument with no keyword is to the paths of
/// `[journal] redact`, which name a call's arguments (#512).
#[derive(Debug, Clone, Copy)]
enum Unkeyed<'a> {
    /// A position the stub's table names: the property it fills.
    Named(&'a str),
    /// A position with no name ([`crate::plan`]'s `position_names`).
    Unnamed,
    /// A `**mapping`: its keys are the arguments' own names, and each is
    /// also the property the stub's table maps it to (the executor's
    /// lookup, #401; the ruling on #535): the table given, empty when the
    /// tool renames nothing or has none.
    Mapping(&'a [(String, String)]),
}

/// `value` as the request shows the argument `property`: redacted by the
/// paths and the loaded secret values as if it were written by that
/// keyword, and whether anything in it was (#512).
fn shown_as(journal: &Journal, property: &str, value: &Value) -> (Value, bool) {
    let alone = Value::Object(serde_json::Map::from_iter([(
        property.to_owned(),
        value.clone(),
    )]));
    let (shown, redacted, keys) = journal.shown_arguments_keyed(&alone);
    let key = keys.get(property).map_or(property, String::as_str);
    (shown.get(key).cloned().unwrap_or(Value::Null), redacted)
}

/// A plan site's argument that has no keyword (a position or a
/// `**mapping`, #403), as the request shows it, and whether anything in it
/// was redacted (#512). The paths apply as to a call's arguments, never
/// with the argument's own value as their root:
///
/// - a position the stub names is redacted as that property's keyword;
/// - a position with no name is shown as [`callgate_journal::REDACTED`]
///   when any path is configured, since none names a tool and so each could
///   apply to it, and otherwise has only the loaded secret values redacted;
/// - a mapping is redacted with its keys as the arguments' names.
///
/// A dynamic one's `dynamic(<expression text>)` is redacted as a keyword's
/// is, then its expression cut. When a path starts at it, its text is
/// shown only if it is one name (#571): a mapping is the arguments' root,
/// so every path does; a named position, one at the property it fills.
/// Nothing binds such an argument (a site with one is never bound), so no
/// MAC key is needed.
fn shown_unkeyed(
    journal: &Journal,
    value: &Value,
    dynamic: bool,
    how: Unkeyed<'_>,
) -> (Value, bool) {
    let reach = match how {
        Unkeyed::Named(property) => Some(Reach::Property(property)),
        Unkeyed::Mapping(_) => Some(Reach::Root),
        Unkeyed::Unnamed => None,
    };
    if dynamic && reach.is_some_and(|reach| hidden(journal, reach, value)) {
        return (json!(callgate_journal::REDACTED), true);
    }
    let (shown, redacted) = match how {
        Unkeyed::Named(property) => shown_as(journal, property, value),
        Unkeyed::Unnamed if journal.redacts_paths() => (json!(callgate_journal::REDACTED), true),
        // A literal mapping's value is redacted when a path names it under
        // its key as written or under the property its key maps to: each
        // value goes through the paths as that property first, then the
        // whole mapping as the arguments' own names, its keys as written.
        // Two keys of one property are each redacted, neither merged.
        Unkeyed::Mapping(table) => {
            let mut as_property = false;
            let value = match value {
                Value::Object(map) if !table.is_empty() => Value::Object(
                    map.iter()
                        .map(|(key, item)| {
                            let property = callgate_proto::python::property_of(table, key);
                            if property == key {
                                return (key.clone(), item.clone());
                            }
                            let (shown, redacted) = shown_as(journal, property, item);
                            as_property |= redacted;
                            (key.clone(), shown)
                        })
                        .collect(),
                ),
                other => other.clone(),
            };
            let (shown, redacted, _) = journal.shown_arguments_keyed(&value);
            (shown, redacted || as_property)
        }
        // With no path, only the loaded secret values apply, wherever the
        // root is.
        Unkeyed::Unnamed => {
            let (shown, redacted, _) = journal.shown_arguments_keyed(value);
            (shown, redacted)
        }
    };
    if dynamic
        && let Some(expression) = shown
            .as_str()
            .and_then(|text| text.strip_prefix("dynamic("))
            .and_then(|rest| rest.strip_suffix(')'))
    {
        // Cut by the extractor before it was redacted: its end is a cut
        // too, whatever its length now (R2 of the re-check of #288).
        let cut = match callgate_catalog::plan::cut_text(expression) {
            Some(uncut) => journal.shown_cut_text(uncut, MAX_DYNAMIC_CHARS),
            None => journal.shown_text(expression, MAX_DYNAMIC_CHARS),
        };
        return (Value::String(format!("dynamic({cut})")), redacted);
    }
    (shown, redacted)
}

/// A plan site's arguments that have no name, as its sealed detail holds
/// them (#403): each `{"value", "dynamic"}`.
fn unnamed_json(unnamed: &[Unnamed]) -> Value {
    Value::Array(
        unnamed
            .iter()
            .map(|unnamed| json!({"value": unnamed.value, "dynamic": unnamed.dynamic}))
            .collect(),
    )
}

/// The `site_refused` records of run `run_id`'s script, which each of
/// `sites`, by line, refused at its preview (#510): its arguments shown and
/// bound as a plan's request shows and binds them. At most
/// [`MAX_LISTED_SITES`], as a request lists; the last says how many more
/// there were.
pub(crate) fn refused_sites(
    journal: &Journal,
    run_id: &str,
    sites: Vec<crate::plan::RefusingSite>,
) -> Vec<RefusedSite> {
    let left_out = sites.len().saturating_sub(MAX_LISTED_SITES);
    let mut records: Vec<RefusedSite> = sites
        .into_iter()
        .take(MAX_LISTED_SITES)
        .map(|refusing| {
            let (asked, part) = PlanItemSite::of(refusing.item);
            let (items, mut parts) = ([asked], [part]);
            // Arguments with anything to redact and no MAC key to bind them
            // by. `serve` never gets here (condition 4 of the read of #526):
            // `[journal] redact` or a server's secret makes
            // `Loaded::needs_journal_mac` true, and `serve` then stops at
            // its start when `journal_mac_key` gives no key. It gives the
            // journal its secret values only with that key, so without one
            // there is nothing to redact. An embedder's journal can be
            // built otherwise: none of its arguments is recorded, and no
            // name of one, which could hold what was to be redacted.
            let (arguments, args) = match shown_plan_arguments(journal, &items, &mut parts) {
                Ok(shown) => shown
                    .into_iter()
                    .next()
                    .map_or((json!({}), None), |(shown, args, _)| (shown, Some(args))),
                Err(error) => {
                    tracing::warn!(run_id, error = %error, "a refused call site is recorded with no arguments");
                    let part = &mut parts[0];
                    part.dynamic.clear();
                    part.site.positional.clear();
                    part.site.mapping.clear();
                    (json!({}), None)
                }
            };
            let ([asked], [part]) = (items, parts);
            RefusedSite {
                run_id: run_id.to_owned(),
                tool: asked.tool,
                arguments,
                args: args.filter(|_| part.literal),
                code: if refusing.protected {
                    "protected_path"
                } else {
                    "denied"
                }
                .to_owned(),
                rules: asked.rules,
                rule: asked.rule,
                policy_hash: asked.policy_hash,
                site: SiteRecord {
                    line: part.site.line as u64,
                    column: part.site.column as u64,
                    context: part.site.context,
                    depends: part.site.depends,
                    bound: part.site.bound,
                    dynamic: part.dynamic,
                    literal: part.literal,
                    positional: array_of(&unnamed_json(&part.site.positional)),
                    mapping: array_of(&unnamed_json(&part.site.mapping)),
                    redacted: part.redacted,
                },
                more: None,
            }
        })
        .collect();
    if left_out > 0
        && let Some(last) = records.last_mut()
    {
        last.more = Some(left_out as u64);
    }
    records
}

/// What a plan's bounds keep of its sites, in order (ruling 9 of the review
/// of #288), for each site given as whether the preview binds it and its
/// arguments as the request shows them: `Some(binds)` for a site that is
/// kept, `None` for one that is only counted. A site binds only if the
/// preview binds it, its arguments are shown whole in at most 2,048 bytes
/// ([`plan_binds_whole`]), and fewer than [`MAX_BOUND_SITES`] sites before
/// it bind. The first [`MAX_LISTED_SITES`] other sites are listed; the rest
/// are counted. A request and the retry's comparison both apply them here
/// (R1 of the re-check of #288).
fn plan_bounds<'a>(sites: impl IntoIterator<Item = (bool, &'a Value)>) -> Vec<Option<bool>> {
    let mut binding = 0;
    let mut listed = 0;
    sites
        .into_iter()
        .map(|(binds, shown)| {
            if binds && binding < MAX_BOUND_SITES && plan_binds_whole(shown) {
                binding += 1;
                Some(true)
            } else if listed < MAX_LISTED_SITES {
                listed += 1;
                Some(false)
            } else {
                None
            }
        })
        .collect()
}

/// One call site of a plan request (APP-001).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PlanItem {
    /// The call as the site makes it: its tool, and its arguments with each
    /// dynamic one as `"dynamic(<expression text>)"`, with the preview's
    /// decision. A site has no sequence.
    pub(crate) asked: Asked,
    /// Where it is, and what the preview decided.
    pub(crate) site: PlanSite,
    /// Whether every argument is literal, so the site's arguments are the
    /// call's.
    pub(crate) literal: bool,
    /// The arguments known only when the call runs: never offered as a
    /// grant's constraint.
    pub(crate) dynamic: Vec<String>,
    /// The property each of its positions is, in order, by its tool's stub
    /// (#512): `None` for one with no name. Only the request's redaction
    /// reads it; the site records each as a position (#403).
    pub(crate) position_names: Vec<Option<String>>,
    /// Its tool's stub table, each parameter's name in the stub and the
    /// property it is, as the executor maps a call's keywords by it
    /// (#399, #401): empty when the tool renames nothing. A `**` literal's
    /// key is redacted as that property too (the ruling on #535).
    pub(crate) parameters: Vec<(String, String)>,
}

/// One call a request asks about, as the host built it from the call and
/// the gate's decision.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Asked {
    /// The tool, as `server.tool`.
    pub(crate) tool: String,
    /// The call's real arguments. The engine redacts them (CRD-003) for
    /// every view, and binds them as the call's record does.
    pub(crate) arguments: Value,
    /// The call's labels.
    pub(crate) labels: Vec<String>,
    /// The verdict that asked, `ask`.
    pub(crate) verdict: String,
    /// The rules that matched.
    pub(crate) rules: Vec<String>,
    /// The matching rules that ask, which a grant of this item answers
    /// (APP-004, ruling 4 on #216).
    pub(crate) asking: Vec<String>,
    /// The scopes a grant of this item may take: those that can cover a
    /// later call (F1 and F7 of the review of #289). None: no grant.
    pub(crate) scopes: Vec<String>,
    /// The hash of the policy the call was decided under, and the pinned
    /// definition hash of its tool: a grant is made only while both are
    /// still in force (R2 of the re-check of #289).
    pub(crate) policy_hash: String,
    pub(crate) tool_hash: String,
    /// The deciding rule.
    pub(crate) rule: Option<String>,
    /// The deciding rule's reason.
    pub(crate) reason: Option<String>,
    /// For each label of the taint, the call that first added it.
    pub(crate) why: Vec<Taint>,
    /// The call's sequence in its run, for a call's request.
    pub(crate) sequence: Option<u64>,
}

/// A request made, waiting for an answer.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Pending {
    pub(crate) approval_id: String,
    /// What every channel shows.
    pub(crate) text: String,
    pub(crate) expires_at_ms: u64,
    /// The request as it was sealed and stored: what the channels that
    /// push it show, never a row read back from the store (finding 9 of the
    /// architect's review of #273).
    pub(crate) row: ApprovalRow,
}

/// What a stored run's request tells the person to give the assistant
/// once they answer, so a client that lost the run's `approval_pending`
/// reaches it again (#341, criterion 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResumeLine {
    /// No line: the run is not stored while it waits.
    None,
    /// `resume_run <run_id>`: the surface offers `resume_run` (code mode,
    /// hybrid).
    ResumeRun,
    /// The same call again: passthrough offers no `resume_run`, and the
    /// identical call resumes its one-call run there (C of the
    /// architect's review of #396).
    SameCall,
}

/// `text`, a rendered request, with a line before its last that tells the
/// person what to give the assistant once they answer ([`ResumeLine`]).
/// The run id is callgate's own, in the form `is_run_id` checks, so it
/// needs no escaping.
fn with_resume_line(text: String, run_id: &str, resume: ResumeLine) -> String {
    let line = match resume {
        ResumeLine::None => return text,
        ResumeLine::ResumeRun => format!("  then tell the assistant: resume_run {run_id}\n"),
        ResumeLine::SameCall => {
            "  then tell the assistant to make the same call again\n".to_owned()
        }
    };
    let body = text.strip_suffix('\n').unwrap_or(&text);
    match body.rfind('\n') {
        Some(at) => format!("{}{line}{}\n", &text[..=at], &body[at + 1..]),
        None => format!("{line}{text}"),
    }
}

/// An approver's answer to a whole request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    Approve,
    Deny,
}

/// The call a permit is asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Called<'c> {
    pub(crate) run_id: &'c str,
    pub(crate) tool: &'c str,
    /// The call's real arguments, bound again as the request bound them.
    pub(crate) arguments: &'c Value,
    /// The id of the decision the call's approval answers, when it is
    /// known: kept with the item's spend, so that decision alone can give
    /// the spend back (answer (i) on item 2 of #396).
    pub(crate) decision: Option<&'c str>,
}

/// The most levels the arguments a request is made for nest, their object
/// counted (#588). serde_json reads 127 levels, and a request's row adds 4
/// around the arguments: the row, its `items`, the item and its `detail`.
/// One deeper would be stored as a row nothing reads back.
pub(crate) const MAX_ASKED_DEPTH: usize = 127 - 4;

/// Why nobody can be asked about a call's arguments (#588).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ArgumentsRefused {
    /// The arguments for this tool nest this deep, past
    /// [`MAX_ASKED_DEPTH`].
    TooDeep { tool: String, depth: usize },
    /// The request, or the approval it offers, would not read back from the
    /// store as it is.
    Unstorable,
}

impl ArgumentsRefused {
    /// `invalid_arguments`, for `what` was not done, such as "`svc.refund`
    /// was not called". Two numbers and a tool's name: nothing of the
    /// arguments, and no cause.
    pub(crate) fn error(&self, what: &str) -> ModelError {
        let next = "Pass simpler arguments, with less nesting, or ask the user.";
        match self {
            Self::TooDeep { tool, depth } => ModelError::new(
                ErrorCode::InvalidArguments,
                format!(
                    "{what}: the arguments for `{tool}` nest {depth} deep, too deep to ask a \
                     person about."
                ),
                format!(
                    "A call that needs a person's approval may have arguments that nest at most \
                     {MAX_ASKED_DEPTH} deep."
                ),
                next,
            ),
            Self::Unstorable => ModelError::new(
                ErrorCode::InvalidArguments,
                format!(
                    "{what}: the arguments cannot be stored and read back unchanged, so nobody \
                     was asked about them."
                ),
                "A call that needs a person's approval is stored until it is answered.",
                next,
            ),
        }
    }
}

/// How deep `value` nests: 0 for a scalar.
fn depth(value: &Value) -> usize {
    match value {
        Value::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
        Value::Object(fields) => 1 + fields.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

/// Whether `value`'s text reads back as `value`.
fn reads_back(value: &Value) -> bool {
    serde_json::from_str::<Value>(&value.to_string()).is_ok_and(|read| read == *value)
}

/// Whether a person can be asked about a call of `tool` with `arguments`
/// (#588): they nest at most [`MAX_ASKED_DEPTH`] deep and read back from the
/// store unchanged, and so does each scalar one alone under its key. An offer
/// holds scalar arguments only and a yes may grant any of them, so no answer
/// can then write a row that does not read back. Checked for a call once its verdict is
/// to ask, so a batch's other calls are asked about all the same, and for
/// every item of a request as it is made, a plan's allowed sites too.
pub(crate) fn askable(tool: &str, arguments: &Value) -> Result<(), ArgumentsRefused> {
    let depth = depth(arguments);
    if depth > MAX_ASKED_DEPTH {
        return Err(ArgumentsRefused::TooDeep {
            tool: tool.to_owned(),
            depth,
        });
    }
    let alone = |(key, value): (&String, &Value)| {
        value.is_array() || value.is_object() || reads_back(&json!({key.as_str(): value}))
    };
    let grants = arguments
        .as_object()
        .is_none_or(|fields| fields.iter().all(alone));
    if grants && reads_back(arguments) {
        Ok(())
    } else {
        Err(ArgumentsRefused::Unstorable)
    }
}

/// A request as the store gives it (#588): read, or a row that cannot be
/// read, of which only its columns are known. Whoever needs a request's
/// state and expiry alone asks this, so a damaged row ends as any does;
/// whoever needs more must have the row that reads.
#[derive(Debug, Clone)]
pub(crate) enum Found {
    Read(Box<ApprovalRow>),
    Unreadable(UnreadableRequest),
}

impl Found {
    pub(crate) fn state(&self) -> ApprovalState {
        match self {
            Self::Read(row) => row.state,
            Self::Unreadable(request) => request.state,
        }
    }

    pub(crate) fn expires_at_ms(&self) -> u64 {
        match self {
            Self::Read(row) => row.expires_at_ms,
            Self::Unreadable(request) => request.expires_at_ms,
        }
    }

    /// [`decided_how`] of either: nobody can tell the channel of a row that
    /// cannot be read.
    pub(crate) fn decided_how(&self, now_ms: u64) -> String {
        match self {
            Self::Read(row) => decided_how(row, now_ms),
            Self::Unreadable(request) => {
                how_decided(request.state, None, request.expires_at_ms, now_ms)
            }
        }
    }
}

/// Why a request was not made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RequestError {
    /// Nobody can be asked about a call's arguments (#588).
    Arguments(ArgumentsRefused),
    /// The approval key ring cannot sign: its signing key has expired
    /// (finding 8 on #241). The message names the secret.
    Key(String),
    /// A call's arguments hold a redacted value, and there is no journal
    /// MAC key to bind them by.
    Unbound(NoMacKey),
    /// A call's request asked for with other than exactly one item, this
    /// many (#428, the architect on #434): a call's request is for one call.
    CallItems(usize),
    /// A plan's first site alone, the one on this line of its script, does
    /// not fit the callback's body limit (#407): no request can show it, so
    /// nobody is asked.
    SiteTooLarge(usize),
    /// The store failed.
    Store(StoreError),
}

/// Why a request cannot be shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ShowError {
    /// No such request.
    Unknown,
    /// An item's seal does not verify: the request was changed in the
    /// store (journaled as `approval_invalid`).
    Invalid(Invalid),
    /// The store failed.
    Store(StoreError),
}

/// Why an answer was not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AnswerError {
    /// No such request.
    Unknown,
    /// It was answered or expired already (`approval_decided`).
    Decided(ApprovalState),
    /// It expired before the answer came.
    Expired,
    /// An item's seal does not verify: the request was changed in the
    /// store (journaled as `approval_invalid`).
    Invalid(Invalid),
    /// A grant names an item, a scope or a key the request did not offer
    /// (`invalid_answer`): it is refused whole, never narrowed (R8 of the
    /// re-check of #289). Callgate's words.
    Refused(String),
    /// It is pending, and its row cannot be read (#588): it takes no answer,
    /// and ends when it expires (`approval_unreadable`).
    Unreadable,
    /// The store failed.
    Store(StoreError),
}

/// Why a call has no permit from an approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PermitError {
    /// No such request.
    Unknown,
    /// The request is not approved: pending, denied or expired.
    NotApproved(ApprovalState),
    /// The approval expired (`approval_expired`); nothing was spent.
    Expired,
    /// The token authorized nothing (journaled as `approval_invalid`).
    Invalid(Invalid),
    /// The call's arguments hold a redacted value, and there is no journal
    /// MAC key to bind them by.
    Unbound(NoMacKey),
    /// The store failed.
    Store(StoreError),
}

impl From<StoreError> for RequestError {
    /// The store's own check of a row is the last line of #588: refused
    /// there, the request is refused for its arguments, never as a store
    /// that failed.
    fn from(error: StoreError) -> Self {
        if error.is_unstorable() {
            Self::Arguments(ArgumentsRefused::Unstorable)
        } else {
            Self::Store(error)
        }
    }
}

impl From<StoreError> for ShowError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<StoreError> for AnswerError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<StoreError> for PermitError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// Whether a spent item a permit finds is journaled as `approval_invalid`:
/// always for a call's request; never for a plan's site, which a second
/// identical call finds spent (APP-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Used {
    Journaled,
    Quiet,
}

/// A bound on what the size rule's line adds to the body (the architect's
/// addition on #289, 15:30), escaped as JSON.
const LEFT_OUT_LINE_BYTES: usize = 160;

/// What item `index`'s offer adds to the request's body, in bytes, with
/// some to spare: its line in the text, escaped as JSON in the body's
/// `text`; its `offer`; and its `scopes`, which are empty without an offer
/// (item 3 of the review of `2d47678b` on #289). The request is written
/// again to check it.
fn offer_cost(
    request: &Request,
    plan: Option<&PlanParts>,
    asked: &Asked,
    detail: &Value,
    index: usize,
) -> usize {
    let mut whole = detail.clone();
    if let Value::Object(fields) = &mut whole {
        fields.remove("offer_left_out");
    }
    let Some(constraints) = answer::offer(&whole) else {
        return 0;
    };
    let offer = callgate_gate::approvals::Offer {
        constraints,
        rules: asked.asking.clone(),
        scopes: asked.scopes.clone(),
    };
    let listed = plan
        .and_then(|plan| plan.sites.get(index))
        .is_some_and(|site| !site.site.bound);
    let line = callgate_gate::approvals::plan_offer_line(request, index, &offer, listed)
        .unwrap_or_default();
    let escaped = |value: &Value| value.to_string().len();
    let shown = callgate_gate::approvals::shown_arguments(&Value::Object(offer.constraints));
    let scopes: Vec<&str> = answer::offered_scopes(&whole)
        .into_iter()
        .map(|scope| match scope {
            AnswerScope::Run => "run",
            AnswerScope::Conversation => "conversation",
        })
        .collect();
    escaped(&json!(line)) + r#","offer":"#.len() + escaped(&shown) + escaped(&json!(scopes)) + 16
}

/// What a request is written from, before the size rule
/// ([`Approvals::prepare_parts`]).
#[cfg_attr(test, derive(Clone))]
struct Parts {
    approval_id: String,
    expires_at_ms: u64,
    request: Request,
    plan: Option<PlanParts>,
    items: Vec<Asked>,
    details: Vec<Value>,
    args: Vec<BoundArgs>,
    kind: Kind,
    now_ms: u64,
    /// The items that offer a grant, in order, before the size rule.
    offering: Vec<usize>,
}

/// A request as written, with the size of the body that asks about it,
/// measured once.
struct Written {
    text: String,
    row: ApprovalRow,
    bytes: usize,
}

impl Written {
    /// [`write_request`] of `parts`, measured.
    fn of(parts: &Parts, resume: ResumeLine) -> Self {
        let (text, row) = write_request(parts, resume);
        let bytes = body::request_body(&row).to_string().len();
        Self { text, row, bytes }
    }

    /// Whether the body is within the callback's limit.
    fn fits(&self) -> bool {
        self.bytes <= callback::MAX_REQUEST_BYTES
    }
}

impl Parts {
    /// Only the first `keep` of the items that offer a grant offer it; the
    /// others have `offer_left_out` in their detail.
    fn offer_first(&mut self, keep: usize) {
        for (rank, index) in self.offering.iter().enumerate() {
            if let Value::Object(fields) = &mut self.details[*index] {
                if rank < keep {
                    fields.remove("offer_left_out");
                } else {
                    fields.insert("offer_left_out".into(), json!(true));
                }
            }
        }
    }

    /// These parts with the plan's first `shown` sites alone. Each detail
    /// says how many there are, and how many the size rule cut
    /// (`sites_cut`), which a retry's comparison reads
    /// ([`Approvals::plan_matches`]).
    fn first(&self, shown: usize) -> Parts {
        let mut first = Parts {
            approval_id: self.approval_id.clone(),
            expires_at_ms: self.expires_at_ms,
            request: Request {
                approval_id: self.request.approval_id.clone(),
                run_id: self.request.run_id.clone(),
                user: self.request.user.clone(),
                expires_at_ms: self.request.expires_at_ms,
                items: self.request.items[..shown].to_vec(),
            },
            plan: self.plan.as_ref().map(|plan| PlanParts {
                sites: plan.sites[..shown].to_vec(),
                summary: PlanSummary {
                    sites_shown: shown,
                    ..plan.summary
                },
                script: plan.script.clone(),
            }),
            items: self.items[..shown].to_vec(),
            details: self.details[..shown].to_vec(),
            args: self.args[..shown].to_vec(),
            kind: self.kind,
            now_ms: self.now_ms,
            offering: self
                .offering
                .iter()
                .copied()
                .filter(|index| *index < shown)
                .collect(),
        };
        for detail in &mut first.details {
            detail["plan"]["sites_shown"] = json!(shown);
            detail["plan"]["sites_cut"] = json!(self.items.len() - shown);
        }
        first
    }
}

/// The most of a plan's sites, from the first, that the body holds, for a
/// plan whose `parts` do not fit with no offer made, in `bytes` (#407): the
/// parts of those sites, and their request as written. Each number tried is
/// written and measured. What the numbers measured so far take only picks
/// the next one to try, with a halving step after a poor guess to bound the
/// tries, since a write is most of a request's cost and most plans' sites are
/// alike. One site more always adds more bytes than the
/// counts around it give back, so the numbers that fit are all those up to
/// the one found, and the first site that does not fit ends the list: no
/// later, smaller one is shown past it.
fn first_sites(
    parts: &Parts,
    bytes: usize,
    resume: ResumeLine,
) -> Result<(Parts, Written), RequestError> {
    let mut found = None;
    let limit = callback::MAX_REQUEST_BYTES;
    // The most sites that fit and the fewest that do not, with their bytes.
    let (mut shown, mut shown_bytes) = (0, 0);
    let (mut past, mut past_bytes) = (parts.items.len(), bytes);
    let mut halve = false;
    while past - shown > 1 {
        let tried = if halve {
            shown.midpoint(past)
        } else {
            let each = ((past_bytes - shown_bytes) / (past - shown)).max(1);
            (shown + (limit - shown_bytes) / each).clamp(shown + 1, past - 1)
        };
        let first = parts.first(tried);
        let written = Written::of(&first, resume);
        let bytes = written.bytes;
        let before = past - shown;
        if written.fits() {
            (shown, shown_bytes) = (tried, bytes);
            found = Some((first, written));
        } else {
            (past, past_bytes) = (tried, bytes);
        }
        // A guess that did not halve what is left is followed by one that
        // does.
        halve = (past - shown) * 2 > before;
    }
    found.ok_or_else(|| {
        let line = parts
            .plan
            .as_ref()
            .and_then(|plan| plan.sites.first())
            .map_or(0, |first| first.site.line);
        RequestError::SiteTooLarge(line)
    })
}

/// The request's text and its row, from `parts`' details, each item's
/// sealed detail: the offers the text shows are those `answer::offer` reads
/// from the same details, so the text, the body and the engine agree (items
/// 3 and 9 of the review of `2d47678b` on #289). Its items are not sealed
/// yet ([`Approvals::seal_row`]): the body reads no seal.
fn write_request(parts: &Parts, resume: ResumeLine) -> (String, ApprovalRow) {
    let Parts {
        request,
        plan,
        items,
        details,
        args,
        kind,
        now_ms,
        ..
    } = parts;
    let (plan, now_ms) = (plan.as_ref(), *now_ms);
    let offers: Vec<Option<callgate_gate::approvals::Offer>> = items
        .iter()
        .zip(details)
        .map(|(asked, detail)| {
            if asked.verdict != "ask" {
                return None;
            }
            answer::offer(detail).map(|constraints| callgate_gate::approvals::Offer {
                constraints,
                rules: asked.asking.clone(),
                scopes: asked.scopes.clone(),
            })
        })
        .collect();
    let mut text = match plan {
        Some(plan) => render_plan_with_offers(
            request,
            &PlanView {
                summary: plan.summary,
                sites: plan.sites.iter().map(|shown| shown.site.clone()).collect(),
            },
            &offers,
            now_ms,
        ),
        None => render_with_offers(request, &offers, now_ms),
    };
    // A run stored while it waits says what to give the assistant (#341,
    // criterion 9), on the line before its choices, before any notice
    // is appended: it is part of the text the seals cover.
    text = with_resume_line(text, &request.run_id, resume);
    // Said once when the size rule left offers out (the architect's
    // addition on #289, 15:30), so an approver who sees offers stop
    // knows it was the request's size, not the sites.
    let left_out = details
        .iter()
        .filter(|detail| detail["offer_left_out"] == Value::Bool(true))
        .count();
    if left_out > 0 {
        let last = offers
            .iter()
            .rposition(Option::is_some)
            .map_or(0, |index| index + 1);
        let notice = if last == 0 {
            format!(
                "  No site offers a grant: the request is at its size limit \
                 ({left_out} left out)\n"
            )
        } else {
            format!(
                "  Sites after {last} offer no grant: the request is at its size limit \
                 ({left_out} left out)\n"
            )
        };
        text.push_str(&notice);
    }
    let mut row = ApprovalRow {
        approval_id: request.approval_id.clone(),
        run_id: request.run_id.clone(),
        user: LOCAL_USER.to_owned(),
        kind: kind.as_str().to_owned(),
        text: text.clone(),
        created_ms: now_ms,
        expires_at_ms: request.expires_at_ms,
        items: Vec::with_capacity(items.len()),
        state: ApprovalState::Pending,
        tokens: BTreeMap::new(),
        approver: None,
        channel: None,
        decided_ms: None,
    };
    for (index, ((asked, detail), args)) in items.iter().zip(details).zip(args).enumerate() {
        let item = u32::try_from(index + 1).unwrap_or(u32::MAX);
        let stored = ApprovalItem {
            item,
            tool: asked.tool.clone(),
            args: args.to_string(),
            seal: String::new(),
            detail: detail.clone(),
            grant_expiry: None,
        };
        row.items.push(stored);
    }
    (text, row)
}

/// Whether approving `row` mints a token for `item`: every item of a
/// call's request, and a plan's sites that bind their call (APP-001). The
/// `bound` flag is in the item's sealed detail, so it cannot be changed in
/// the store.
fn binds(row: &ApprovalRow, item: &ApprovalItem) -> bool {
    row.kind != Kind::Plan.as_str() || item.detail["bound"] == json!(true)
}

/// The store's compare-and-set spend, done before the gate makes the proof
/// ([`approve`]): whether it spent the item.
struct Spent(bool);

impl Spend for Spent {
    fn spend(&mut self, _approval_id: &str, _item: u32) -> bool {
        self.0
    }
}

/// The approval engine.
#[derive(Clone)]
pub(crate) struct Approvals {
    keys: Arc<KeyRing>,
    store: Arc<dyn ApprovalStore>,
    /// The journal of the runs that ask: `serve`'s. An engine without one
    /// only answers (`callgate approvals`, another process), and the run's
    /// own process journals the answer ([`Approvals::journal_decided`]), so
    /// no run's chain has two writers.
    journal: Option<Arc<Journal>>,
    timeout_ms: u64,
    /// The host's clock, which dates every request and answer (#266).
    clock: Arc<dyn Clock>,
    /// `[taint] conversation_ttl`: the longest a conversation grant may
    /// last (APP-004, ruling 2 on #216).
    conversation_ttl: Duration,
    /// Woken each time this engine stores a denial: `serve` ends the stored
    /// run that waited on it then (R6 of the re-check of #291).
    refused: Arc<tokio::sync::Notify>,
    /// Set once `serve` has begun its own shutdown: a call it cancels then
    /// is not a client going away (#350, the ruling of 05:20).
    stopping: Arc<AtomicBool>,
}

impl fmt::Debug for Approvals {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Approvals")
            .field("keys", &self.keys)
            .field("timeout_ms", &self.timeout_ms)
            .finish_non_exhaustive()
    }
}

/// What a request was shown under ([`Approvals::asked_with`]; GAT-009).
#[derive(Debug, Clone)]
pub(crate) struct AskedWith {
    /// The hash of the policy it was asked under.
    pub(crate) policy_hash: String,
    /// The ids of the rules that asked: those its answer counts for under
    /// another policy (8208437923).
    pub(crate) asking: Vec<String>,
}

impl Approvals {
    /// An engine signing with `keys`, keeping requests in `store` and
    /// journaling to `journal`; a request expires `timeout` after it is
    /// made.
    pub(crate) fn new(
        keys: Arc<KeyRing>,
        store: Arc<dyn ApprovalStore>,
        journal: Arc<Journal>,
        timeout: Duration,
    ) -> Self {
        Self {
            keys,
            store,
            journal: Some(journal),
            timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            clock: Arc::new(SystemClock),
            conversation_ttl: answer::CONVERSATION_TTL,
            refused: Arc::new(tokio::sync::Notify::new()),
            stopping: Arc::default(),
        }
    }

    /// An engine that only answers and lists requests, for another process
    /// than the one whose runs asked (`callgate approvals`): it journals
    /// nothing, and makes no request or permit.
    pub(crate) fn answering(keys: Arc<KeyRing>, store: Arc<dyn ApprovalStore>) -> Self {
        Self {
            keys,
            store,
            journal: None,
            timeout_ms: 0,
            clock: Arc::new(SystemClock),
            conversation_ttl: answer::CONVERSATION_TTL,
            refused: Arc::new(tokio::sync::Notify::new()),
            stopping: Arc::default(),
        }
    }

    /// The engine, capping a conversation grant at `ttl`, the config's
    /// `[taint] conversation_ttl` (APP-004, ruling 2 on #216).
    pub(crate) fn conversation_ttl(mut self, ttl: Duration) -> Self {
        self.conversation_ttl = ttl;
        self
    }

    /// The longest a conversation grant may last.
    pub(crate) fn grant_cap(&self) -> Duration {
        self.conversation_ttl
    }

    /// The engine, reading the time from `clock` (#266): `serve`'s one
    /// clock, or the terminal's.
    pub(crate) fn clocked(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Woken each time this engine stores a denial (R6 of the re-check of
    /// #291). Another process's denial does not wake it: `serve` finds
    /// that one at its next sweep.
    pub(crate) fn refused(&self) -> &Arc<tokio::sync::Notify> {
        &self.refused
    }

    /// The engine, told by `stopping` when `serve` begins its own shutdown.
    pub(crate) fn stopping_with(mut self, stopping: Arc<AtomicBool>) -> Self {
        self.stopping = stopping;
        self
    }

    /// Whether `serve` has begun its own shutdown: from then on, a call it
    /// cancels, or a client session it ends, is not a channel failing, and
    /// no `the client went away` is recorded (#350).
    pub(crate) fn stopping(&self) -> bool {
        self.stopping.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Now on the engine's clock, in milliseconds since 1970.
    pub(crate) fn now_ms(&self) -> u64 {
        crate::clock::now_ms(self.clock.as_ref())
    }

    /// The approval key ring.
    pub(crate) fn keys(&self) -> &KeyRing {
        &self.keys
    }

    /// The journal, for what only `serve`'s engine does.
    fn journal(&self) -> Result<&Arc<Journal>, StoreError> {
        self.journal
            .as_ref()
            .ok_or_else(|| StoreError::new("this approval engine only answers"))
    }

    /// The request `approval_id`, as stored.
    pub(crate) async fn row(&self, approval_id: &str) -> Result<Option<ApprovalRow>, StoreError> {
        self.store.approval(approval_id).await
    }

    /// The request `approval_id` as far as the store can give it
    /// ([`Found`]): an error only when the store itself cannot be read.
    pub(crate) async fn find(&self, approval_id: &str) -> Result<Option<Found>, StoreError> {
        match self.store.approval(approval_id).await {
            Ok(row) => Ok(row.map(|row| Found::Read(Box::new(row)))),
            Err(error) => match error.unreadable() {
                Some(request) => Ok(Some(Found::Unreadable(request.clone()))),
                None => Err(error),
            },
        }
    }

    /// The request `approval_id`, to answer it at `now_ms`: pending,
    /// unexpired and read, or why it takes no answer. A row that cannot be
    /// read says by its columns whether it was decided or expired first.
    pub(crate) async fn to_answer(
        &self,
        approval_id: &str,
        now_ms: u64,
    ) -> Result<ApprovalRow, AnswerError> {
        let found = self.find(approval_id).await?.ok_or(AnswerError::Unknown)?;
        if found.state() != ApprovalState::Pending {
            return Err(AnswerError::Decided(found.state()));
        }
        if found.expires_at_ms() <= now_ms {
            return Err(AnswerError::Expired);
        }
        match found {
            Found::Read(row) => Ok(*row),
            Found::Unreadable(_) => Err(AnswerError::Unreadable),
        }
    }

    /// The rows [`pending`](Self::pending) leaves out, pending at `now_ms`
    /// by their columns, since they cannot be read (#588).
    pub(crate) async fn unreadable(
        &self,
        now_ms: u64,
    ) -> Result<Vec<UnreadableRequest>, StoreError> {
        self.store.unreadable_approvals(now_ms).await
    }

    /// Every request pending and unexpired at `now_ms`, oldest first.
    pub(crate) async fn pending(&self, now_ms: u64) -> Result<Vec<ApprovalRow>, StoreError> {
        self.store.pending_approvals(now_ms).await
    }

    /// A failure of `channel` to answer request `approval_id` of run
    /// `run_id` (APP-005, #350): counted in the store, only while the
    /// request is pending and under `cap` records for the channel, and then
    /// journaled as `approval_delivery_failed` with `error`, callgate's own
    /// words, never anything the channel sent. The record that reaches the
    /// cap says so (`capped`); past it, nothing is journaled. A failure
    /// changes nothing else about the request.
    pub(crate) async fn delivery_failed(
        &self,
        run_id: &str,
        approval_id: &str,
        channel: &str,
        error: &str,
        cap: u32,
    ) {
        let Some(journal) = &self.journal else {
            return;
        };
        match self
            .store
            .note_delivery_failure(approval_id, channel, cap)
            .await
        {
            Ok(Some(count)) => {
                journal
                    .approval_delivery_failed(DeliveryFailed {
                        run_id: run_id.to_owned(),
                        approval_id: approval_id.to_owned(),
                        channel: channel.to_owned(),
                        error: error.to_owned(),
                        capped: count == cap,
                    })
                    .await;
            }
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(approval_id, error = %error, "a channel's failure could not be counted");
            }
        }
    }

    /// Request `approval_id`'s counted channel failures, for its closing
    /// `approval` record; none when the store cannot say.
    async fn failures(&self, approval_id: &str) -> BTreeMap<String, u32> {
        self.store
            .delivery_failures(approval_id)
            .await
            .unwrap_or_default()
    }

    /// Journals the `approval` record of `row`, decided: the wait of the
    /// call that asked does, once, in its own process, whichever channel or
    /// process answered (finding 4 of the review of #273). A request whose
    /// seals do not verify is journaled as `approval_invalid` instead. A
    /// [closed](ApprovalState::Closed) request is journaled by no path: no
    /// decision was made on it (item 1 of the architect's delta read of
    /// #466 at `b757a8dd`).
    /// Whether the `approval` record was written: not for a broken seal,
    /// which is no person's answer, nor for a closed request, nor without a
    /// journal. (A plan's answer counts by its request's `counted` mark once
    /// the record is in the run's chain, whoever wrote it: APP-008, the
    /// delta read of #444.)
    pub(crate) async fn journal_decided(&self, row: &ApprovalRow, now_ms: u64) -> bool {
        let Some(journal) = &self.journal else {
            return false;
        };
        if row.state == ApprovalState::Closed {
            return false;
        }
        let Ok(bindings) = self.sealed(row, now_ms).await else {
            return false;
        };
        let at = row.decided_ms.unwrap_or(now_ms);
        let failures = self.failures(&row.approval_id).await;
        journal.approval(record(row, &bindings, at, failures)).await;
        true
    }

    /// Makes a request in run `run_id` for `items`, at `now_ms`, and stores
    /// it pending: [`prepare`](Self::prepare), then [`insert`](Self::insert),
    /// as an ask does with nothing to store between them.
    #[cfg(test)]
    pub(crate) async fn request(
        &self,
        run_id: &str,
        kind: Kind,
        items: Vec<Asked>,
        now_ms: u64,
    ) -> Result<Pending, RequestError> {
        let pending = self.prepare(run_id, kind, items, now_ms)?;
        self.insert(&pending).await?;
        Ok(pending)
    }

    /// Stores `pending`, a request [`prepare_for`](Self::prepare_for) made: from
    /// now on it can be answered.
    pub(crate) async fn insert(&self, pending: &Pending) -> Result<(), RequestError> {
        self.store.insert_approval(&pending.row).await?;
        Ok(())
    }

    /// Makes a request in run `run_id` for `items`, at `now_ms`, sealed and
    /// pending, without storing it: a suspendable run and its requests are
    /// stored together, in one transaction, under the request's id (APP-006,
    /// ruling 4 on #218, N1 of the re-check of #368); outside a stored run,
    /// [`insert`](Self::insert) stores it. Asks use
    /// [`prepare_for`](Self::prepare_for).
    #[cfg(test)]
    pub(crate) fn prepare(
        &self,
        run_id: &str,
        kind: Kind,
        items: Vec<Asked>,
        now_ms: u64,
    ) -> Result<Pending, RequestError> {
        self.prepare_with(run_id, kind, items, None, now_ms, ResumeLine::None)
    }

    /// [`prepare`](Self::prepare), for a run that is stored while it waits
    /// unless `resume` is [`ResumeLine::None`]: its text then also says what
    /// to give the assistant, `resume_run <run_id>` or the same call, so a
    /// person can lead a client that lost the answer back to the run (#341,
    /// criterion 9; C of the architect's review of #396).
    pub(crate) fn prepare_for(
        &self,
        run_id: &str,
        kind: Kind,
        items: Vec<Asked>,
        now_ms: u64,
        resume: ResumeLine,
    ) -> Result<Pending, RequestError> {
        self.prepare_with(run_id, kind, items, None, now_ms, resume)
    }

    /// Makes and stores the one request for the plan of run `run_id`'s
    /// script (APP-001): `items`, every site by line, and `summary`, the
    /// whole script's counts. Within the plan's bounds (ruling 9 of the
    /// review of #288), at most 64 sites bind, each shown whole in at most
    /// 2,048 bytes, and at most 256 others are listed on one line each; the
    /// rest are counted. Approving it mints a token only for each site it
    /// binds ([`PlanSite::bound`]).
    ///
    /// The request also keeps `script`'s MAC under the approval key ring,
    /// sealed with each item: a retry on another `serve`, which has only the
    /// script it is sent, runs it only if it is this one
    /// ([`plan_script_is`](Self::plan_script_is)).
    pub(crate) async fn request_plan(
        &self,
        run_id: &str,
        items: Vec<PlanItem>,
        summary: PlanSummary,
        script: &str,
        now_ms: u64,
    ) -> Result<Pending, RequestError> {
        let pending = self
            .plan_request(run_id, items, summary, script, now_ms, false)
            .await?;
        self.insert(&pending).await?;
        Ok(pending)
    }

    /// [`prepare_plan`](Self::prepare_plan) off the async threads, as the
    /// plan's extraction is: building the largest plan's request is a few
    /// renders of a 1 MiB body, CPU work (item 3 of the review of `2d47678b`
    /// on #289), and more where its sites are cut to fit (#407).
    pub(crate) async fn plan_request(
        &self,
        run_id: &str,
        items: Vec<PlanItem>,
        summary: PlanSummary,
        script: &str,
        now_ms: u64,
        resumable: bool,
    ) -> Result<Pending, RequestError> {
        let engine = self.clone();
        let (run_id, script) = (run_id.to_owned(), script.to_owned());
        tokio::task::spawn_blocking(move || {
            engine.prepare_plan(&run_id, items, summary, &script, now_ms, resumable)
        })
        .await
        .map_err(|joined| {
            // Only whether it panicked (#43, #385).
            tracing::error!(
                error = callgate_proto::text::join_error_text(joined.is_panic()),
                "a plan's approval request could not be built"
            );
            RequestError::Store(StoreError::new(
                "the plan's approval request could not be built",
            ))
        })?
    }

    /// [`request_plan`](Self::request_plan)'s request, made and sealed but
    /// not stored: a run stored while it waits for its plan is stored with
    /// it, in one transaction (#397; N1 of the re-check of #368). Its text
    /// then also says what to give the assistant, `resume_run <run_id>`,
    /// when `resumable`, as a stored call's does (#341, criterion 9).
    pub(crate) fn prepare_plan(
        &self,
        run_id: &str,
        items: Vec<PlanItem>,
        summary: PlanSummary,
        script: &str,
        now_ms: u64,
        resumable: bool,
    ) -> Result<Pending, RequestError> {
        let (asked, sites): (Vec<Asked>, Vec<PlanItemSite>) =
            items.into_iter().map(PlanItemSite::of).unzip();
        let plan = PlanParts {
            sites,
            summary,
            script: script.to_owned(),
        };
        // A plan is a script's, and only code mode and hybrid run scripts:
        // both offer `resume_run`.
        let resume = if resumable {
            ResumeLine::ResumeRun
        } else {
            ResumeLine::None
        };
        self.prepare_with(run_id, Kind::Plan, asked, Some(plan), now_ms, resume)
    }

    /// What request `run_id`'s text and row are written from (APP-003,
    /// APP-001, APP-004): its id and expiry, the request the gate renders,
    /// each item's sealed detail, built once, and the items that offer a
    /// grant before the size rule ([`prepare_with`](Self::prepare_with)).
    fn prepare_parts(
        &self,
        run_id: &str,
        kind: Kind,
        items: Vec<Asked>,
        mut plan: Option<PlanParts>,
        now_ms: u64,
    ) -> Result<Parts, RequestError> {
        // A call's request is for one call: its callers pass one item each,
        // and a request of more or none is refused before anything is made.
        if kind == Kind::Call && items.len() != 1 {
            return Err(RequestError::CallItems(items.len()));
        }
        let journal = self.journal()?;
        // A request signed with an expired key could never be answered.
        self.keys.check(now_ms).map_err(|error| {
            RequestError::Key(format!(
                "secret `{APPROVAL_KEY_SECRET}` cannot sign approvals: {error}"
            ))
        })?;
        let approval_id = random_id("apr_")
            .ok_or_else(|| StoreError::new("no operating-system randomness for an approval id"))?;
        let expires_at_ms = now_ms.saturating_add(self.timeout_ms);
        let bound = match &mut plan {
            Some(plan) => shown_plan_arguments(journal, &items, &mut plan.sites),
            None => items
                .iter()
                .map(|asked| journal.bind_arguments_keyed(&asked.arguments))
                .collect(),
        }
        .map_err(RequestError::Unbound)?;
        // A plan's bounds (ruling 9 of the review of #288): what is not
        // shown whole is never bound, and what passes the bounds is counted.
        let (items, bound) = match &mut plan {
            Some(plan) => {
                let kept = plan_bounds(
                    plan.sites
                        .iter()
                        .zip(&bound)
                        .map(|(site, (shown, _, _))| (site.site.bound, shown)),
                );
                let mut asked_kept = Vec::with_capacity(kept.len());
                let mut bound_kept = Vec::with_capacity(kept.len());
                let mut sites = Vec::with_capacity(kept.len());
                for (((asked, shown), mut site), keep) in items
                    .into_iter()
                    .zip(bound)
                    .zip(plan.sites.drain(..))
                    .zip(&kept)
                {
                    let Some(binds) = *keep else {
                        continue;
                    };
                    site.site.bound = binds;
                    asked_kept.push(asked);
                    bound_kept.push(shown);
                    sites.push(site);
                }
                plan.sites = sites;
                plan.summary.sites_shown = asked_kept.len();
                (asked_kept, bound_kept)
            }
            None => (items, bound),
        };
        // The one place the bound is checked for what a request holds, on
        // each path: every item kept, whatever its verdict (#588).
        for (asked, (arguments, _, _)) in items.iter().zip(&bound) {
            askable(&asked.tool, arguments).map_err(RequestError::Arguments)?;
        }
        let request = Request {
            approval_id: approval_id.clone(),
            run_id: run_id.to_owned(),
            user: LOCAL_USER.to_owned(),
            expires_at_ms,
            items: items
                .iter()
                .zip(&bound)
                .map(|(asked, (arguments, args, _))| Item {
                    tool: asked.tool.clone(),
                    arguments: arguments.clone(),
                    args: *args,
                    labels: asked.labels.clone(),
                    rule: asked.rule.clone(),
                    reason: asked.reason.clone(),
                    why: asked.why.clone(),
                })
                .collect(),
        };
        let script_mac = plan.as_ref().map(|plan| {
            callgate_gate::approvals::sign_for(
                &self.keys,
                PLAN_SCRIPT,
                &plan_script_claims(&approval_id, run_id, &plan.script),
            )
        });
        // Each item's detail, built once and sealed as built (item 9 of the
        // review of `2d47678b` on #289): the text's offers, the body and the
        // engine all read this one.
        let details: Vec<Value> = items
            .iter()
            .zip(&bound)
            .enumerate()
            .map(|(index, (asked, (arguments, _, keys)))| {
                let mut detail = detail(asked, arguments, keys);
                // A plan's item: its site, sealed with the rest (APP-001).
                if let (Some(plan), Value::Object(fields)) = (&plan, &mut detail)
                    && let Some(PlanItemSite {
                        site,
                        literal,
                        dynamic,
                        position_names: _,
                        parameters: _,
                        redacted,
                    }) = plan.sites.get(index)
                {
                    let summary = &plan.summary;
                    fields.insert(
                        "site".into(),
                        json!({"line": site.line, "column": site.column}),
                    );
                    fields.insert("context".into(), json!(site.context));
                    fields.insert("depends".into(), json!(site.depends));
                    fields.insert("bound".into(), json!(site.bound));
                    fields.insert("literal".into(), json!(literal));
                    fields.insert("dynamic".into(), json!(dynamic));
                    // Its positions and mappings, apart from its keywords
                    // (#403). Always there in a plan's item, so an item
                    // without them is one from before #403.
                    fields.insert("positional".into(), unnamed_json(&site.positional));
                    fields.insert("mapping".into(), unnamed_json(&site.mapping));
                    // Whether anything of the site is shown redacted, which
                    // its record says (#512); only when something is. The
                    // name is from when its keywords were not counted (#614).
                    if *redacted {
                        fields.insert("unkeyed_redacted".into(), json!(true));
                    }
                    fields.insert(
                        "plan".into(),
                        json!({
                            "sites_total": summary.sites_total,
                            "sites_shown": summary.sites_shown,
                            "unresolved": summary.unresolved,
                            "script_mac": script_mac,
                            // The plan's own `timeout`, sealed with the item:
                            // approved, it answers that long from its answer
                            // (ruling 6; N1 of the re-check of #288).
                            "timeout_ms": self.timeout_ms,
                        }),
                    );
                }
                detail
            })
            .collect();
        let args: Vec<BoundArgs> = bound.iter().map(|(_, args, _)| *args).collect();
        // APP-004: each item that asks offers a grant, from the call's
        // literal arguments that redaction left alone, answering its asking
        // rules. A plan's site too (ruling 2 of 22 Dec on #289), never on a
        // dynamic argument. The callback's 1 MiB holds by construction
        // (item 3 of the review of `2d47678b`): when every offer would take
        // the body past it, offers are made in item order while it fits, and
        // an item past that has `offer_left_out` sealed in its detail, so the
        // text, the body and the engine all read it as offering none.
        let offering: Vec<usize> = details
            .iter()
            .enumerate()
            .filter(|(index, detail)| {
                items[*index].verdict == "ask" && answer::offer(detail).is_some()
            })
            .map(|(index, _)| index)
            .collect();
        Ok(Parts {
            approval_id,
            expires_at_ms,
            request,
            plan,
            items,
            details,
            args,
            kind,
            now_ms,
            offering,
        })
    }

    /// The request, written within the callback's body limit
    /// ([`callback::MAX_REQUEST_BYTES`]), measured on the body as it is
    /// written. What does not fit gives way in this order: offers, from the
    /// last (#289), then a plan's sites, from the last (#407). What is
    /// sealed is what is left, so every channel shows the same sites and
    /// approving binds no other.
    fn prepare_with(
        &self,
        run_id: &str,
        kind: Kind,
        items: Vec<Asked>,
        plan: Option<PlanParts>,
        now_ms: u64,
        resume: ResumeLine,
    ) -> Result<Pending, RequestError> {
        let mut parts = self.prepare_parts(run_id, kind, items, plan, now_ms)?;
        let mut written = Written::of(&parts, resume);
        if !written.fits() {
            // The most items, in order, whose offers the body holds. Each
            // offer adds its own bytes, so they are priced from the pieces
            // the text and the body write (its line, escaped as JSON, its
            // `offer` and its `scopes`) on top of the body with none, and the
            // request is written again only to check the price: three
            // writes, not a search's ten.
            let costs: Vec<usize> = parts
                .offering
                .iter()
                .map(|index| {
                    offer_cost(
                        &parts.request,
                        parts.plan.as_ref(),
                        &parts.items[*index],
                        &parts.details[*index],
                        *index,
                    )
                })
                .collect();
            // With no offer to leave out, it is written already.
            if !parts.offering.is_empty() {
                parts.offer_first(0);
                written = Written::of(&parts, resume);
            }
            let mut used = written.bytes + LEFT_OUT_LINE_BYTES;
            let mut keep = 0;
            for cost in &costs {
                if used + cost > callback::MAX_REQUEST_BYTES {
                    break;
                }
                used += cost;
                keep += 1;
            }
            while keep > 0 {
                parts.offer_first(keep);
                written = Written::of(&parts, resume);
                if written.fits() {
                    break;
                }
                // The price was short: one offer fewer. A guard that no test
                // reaches: `app_004_an_offers_price_is_at_least_what_it_adds_to_the_body`
                // holds every offer's price at or above what it adds to the
                // body, so the prefix the prices pick always fits (the
                // tester's `size_no_correction`, accepted as equivalent on
                // #289). If that test goes red, this step is what still keeps
                // the request under the bound.
                keep -= 1;
                if keep == 0 {
                    parts.offer_first(0);
                    written = Written::of(&parts, resume);
                }
            }
            // Past the limit with no offer: a plan shows its first sites.
            if !written.fits() && parts.plan.is_some() {
                (parts, written) = first_sites(&parts, written.bytes, resume)?;
            }
        }
        let Written { text, mut row, .. } = written;
        self.seal_row(&mut row, &parts.args);
        if !row.storable() {
            return Err(RequestError::Arguments(ArgumentsRefused::Unstorable));
        }
        Ok(Pending {
            approval_id: parts.approval_id,
            text,
            expires_at_ms: parts.expires_at_ms,
            row,
        })
    }

    /// Seals every item of `row`, whose bindings are `args`, over the row's
    /// text and the item's own detail.
    fn seal_row(&self, row: &mut ApprovalRow, args: &[BoundArgs]) {
        let seals: Vec<String> = row
            .items
            .iter()
            .zip(args)
            .map(|(item, args)| {
                seal(
                    &self.keys,
                    &binding(row, item, *args),
                    &row.text,
                    &item.detail,
                )
            })
            .collect();
        for (item, seal) in row.items.iter_mut().zip(seals) {
            item.seal = seal;
        }
    }

    /// The text of request `approval_id`, for a channel to show at
    /// `now_ms`, once every item's seal is checked (R7.1 on #241). A
    /// request changed in the store is refused, and journaled.
    pub(crate) async fn shown(&self, approval_id: &str, now_ms: u64) -> Result<String, ShowError> {
        let row = self
            .store
            .approval(approval_id)
            .await?
            .ok_or(ShowError::Unknown)?;
        self.sealed(&row, now_ms)
            .await
            .map_err(ShowError::Invalid)?;
        Ok(row.text)
    }

    /// Takes `answer` to request `approval_id` from `approver` through
    /// `channel`, at `now_ms`: once, while it is pending and unexpired. It
    /// is only stored: the wait of the call that asked journals it.
    #[cfg(test)]
    pub(crate) async fn answer(
        &self,
        approval_id: &str,
        answer: Answer,
        approver: &str,
        channel: &str,
        now_ms: u64,
    ) -> Result<(), AnswerError> {
        self.answer_with_grants(approval_id, answer, &[], approver, channel, now_ms)
            .await
    }

    /// [`answer`](Self::answer), with the grants an approval carries
    /// (APP-004): each is kept with the item it answers, in the decided
    /// request (`detail.granted`: its scope, its constraints with the
    /// call's own value for each key the approver kept, and how long it
    /// lasts), and the run that asked makes it when it sees the answer.
    /// The answer was checked against the request first
    /// ([`AnswerForm::check`]). A denial wakes [`refused`](Self::refused),
    /// so a stored run that waited on the request ends then (R6 of the
    /// re-check of #291).
    pub(crate) async fn answer_with_grants(
        &self,
        approval_id: &str,
        answer: Answer,
        grants: &[AnswerGrant],
        approver: &str,
        channel: &str,
        now_ms: u64,
    ) -> Result<(), AnswerError> {
        let row = self.to_answer(approval_id, now_ms).await?;
        let bindings = self
            .sealed(&row, now_ms)
            .await
            .map_err(AnswerError::Invalid)?;
        let mut decided = row.clone();
        decided.decided_ms = Some(now_ms);
        if answer == Answer::Approve {
            // An approved plan's answer time goes under each item's seal
            // (N1 of the re-check of #288), as a grant's does: its end is
            // counted from it and the sealed `timeout`, never from the
            // row's `created_ms` or `decided_ms`, which no seal covers.
            if row.kind == Kind::Plan.as_str() {
                for (item, bound) in decided.items.iter_mut().zip(&bindings) {
                    if let Some(plan) = item.detail.get_mut("plan").and_then(Value::as_object_mut) {
                        plan.insert("answered_ms".into(), json!(now_ms));
                    }
                    item.seal = seal(&self.keys, bound, &row.text, &item.detail);
                }
            }
            // A plan's site that binds nothing gets no token: it is decided
            // when it runs (APP-001). A plan's token lasts `timeout` from
            // this approval (ruling 6 on #288).
            let ends = plan_signed_end_ms(&decided);
            for (stored, bound) in row.items.iter().zip(&bindings) {
                if binds(&row, stored) {
                    let mut bound = bound.clone();
                    if let Some(ends) = ends {
                        bound.expires_at_ms = ends;
                    }
                    decided.tokens.insert(bound.item, sign(&self.keys, &bound));
                }
            }
            for grant in grants {
                // A grant the request did not offer is refused whole, never
                // narrowed to what it did (R8 of the re-check of #289): a
                // caller that skipped the answer's check gets no wider grant.
                let refused = |what: &str| {
                    AnswerError::Refused(format!("item {}'s grant {what}", grant.item))
                };
                let Some(item) = decided
                    .items
                    .iter_mut()
                    .find(|item| item.item == grant.item)
                else {
                    return Err(refused("names no item of the request"));
                };
                if item.detail["verdict"] != "ask" {
                    return Err(refused("is for an item that did not ask"));
                }
                let Some(offered) = answer::offer(&item.detail) else {
                    return Err(refused("was not offered"));
                };
                if !answer::scopes(&item.detail).contains(&grant.scope) {
                    return Err(refused("takes a scope it was not offered"));
                }
                // Held to its scope's cap here too (R8 (b) of the re-check
                // of #289 at `ca1ab657`), not only by the answer's check.
                let cap = match grant.scope {
                    AnswerScope::Run => answer::RUN_CAP,
                    AnswerScope::Conversation => self.grant_cap(),
                };
                if grant.expires.is_some_and(|expires| expires > cap) {
                    return Err(refused("expires past its scope's cap"));
                }
                // By key: the value is the call's own (finding 6 of the
                // review of #273); a plan's item takes its whole offer (item
                // 4 of the review of `2d47678b`).
                let Ok(constraints) =
                    answer::granted_constraints(&item.detail, &offered, &grant.constraints)
                else {
                    return Err(refused("names constraints it was not offered as they are"));
                };
                item.detail["granted"] = json!({
                    "scope": match grant.scope {
                        AnswerScope::Run => "run",
                        AnswerScope::Conversation => "conversation",
                    },
                    "constraints": constraints,
                    "expires_ms": grant
                        .expires
                        .map(|expires| u64::try_from(expires.as_millis()).unwrap_or(u64::MAX)),
                    // When it was given, under the item's seal (N1 of the
                    // re-check of #289): a grant's life counts from here,
                    // never from the row's `decided_ms`, which no seal covers.
                    "answered_ms": now_ms,
                });
                // The grant is sealed with the item, so whoever can write
                // the store cannot widen it (APP-004; R7.1 on #241).
                if let Some(bound) = bindings.iter().find(|bound| bound.item == item.item) {
                    item.seal = seal(&self.keys, bound, &row.text, &item.detail);
                }
            }
        }
        decided.state = match answer {
            Answer::Approve => ApprovalState::Approved,
            Answer::Deny => ApprovalState::Denied,
        };
        decided.approver = Some(approver.to_owned());
        decided.channel = Some(channel.to_owned());
        let stored = match self.store.decide_approval(&decided, now_ms).await {
            // Nothing was written: the request waits as it was (#588).
            Err(error) if error.is_unstorable() => {
                return Err(AnswerError::Refused(
                    "the answer cannot be stored and read back unchanged, so it was not taken"
                        .to_owned(),
                ));
            }
            stored => stored?,
        };
        if !stored {
            // Someone else decided it meanwhile, or it expired.
            let now = self.find(approval_id).await?;
            return Err(match now.map(|found| found.state()) {
                Some(ApprovalState::Pending) => AnswerError::Expired,
                Some(state) => AnswerError::Decided(state),
                None => AnswerError::Unknown,
            });
        }
        if answer == Answer::Deny {
            self.refused.notify_one();
        }
        Ok(())
    }

    /// The proof that item `item` of request `approval_id` permits `call`
    /// at `now_ms`, which spends it ([`approve`]; finding 11 of the review
    /// of #273). A token that does not verify, or binds another call, is
    /// journaled as `approval_invalid`.
    pub(crate) async fn permit(
        &self,
        approval_id: &str,
        item: u32,
        call: &Called<'_>,
        now_ms: u64,
    ) -> Result<Approval, PermitError> {
        self.permit_item(approval_id, item, call, now_ms, Used::Journaled)
            .await
    }

    /// What request `approval_id` was shown under (GAT-009): the hash of
    /// the policy and the rules that asked, as its first item's sealed
    /// detail names them. Each item of a request is made under the one
    /// policy. `None` when it cannot be read or has no item. Read before
    /// the item is spent, whose seal check covers the detail.
    pub(crate) async fn asked_with(&self, approval_id: &str) -> Option<AskedWith> {
        let row = match self.store.approval(approval_id).await {
            Ok(row) => row?,
            Err(error) => {
                tracing::warn!(approval_id, error = %error, "a request cannot be read");
                return None;
            }
        };
        let detail = &row.items.first()?.detail;
        let policy_hash = detail["policy_hash"].as_str()?.to_owned();
        let asking = detail["asking"]
            .as_array()
            .map(|rules| {
                rules
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        Some(AskedWith {
            policy_hash,
            asking,
        })
    }

    /// The proof that request `approval_id`, the approved plan of run
    /// `call.run_id`, approves `call` (APP-001; gate.md, "Plan preview",
    /// step 5): the first of its bound sites with the call's tool and
    /// arguments that is not spent yet, which this spends. Each site covers
    /// one call (I3), so a second identical call asks when it runs. A token
    /// that does not verify is journaled as `approval_invalid`, as
    /// [`permit`](Self::permit) does.
    ///
    /// A site answers only the question it was asked (ruling 7 on #288):
    /// each rule in `asking`, the rules that ask in this decision, must be
    /// among the rules the site was shown with. The plan answers only until
    /// `timeout` after it was approved (ruling 6).
    ///
    /// `Err` says why it did not answer, checked in the ruled order
    /// (13 Dec on #288): expired, unbound, spent, rules. `Err(None)` when
    /// the plan cannot be read or is no approved plan of the run, or a
    /// token failed its check, or an approved plan has no sealed answer
    /// time or `timeout`; each failed check is journaled apart.
    pub(crate) async fn plan_answer(
        &self,
        approval_id: &str,
        call: &Called<'_>,
        asking: &[String],
        now_ms: u64,
    ) -> Result<Approval, Option<PlanMiss>> {
        let row = match self.store.approval(approval_id).await {
            Ok(Some(row)) => row,
            Ok(None) => return Err(None),
            Err(error) => {
                tracing::warn!(approval_id, error = %error, "a plan's approval cannot be read");
                return Err(None);
            }
        };
        if row.kind != Kind::Plan.as_str()
            || row.state != ApprovalState::Approved
            || row.run_id != call.run_id
        {
            return Err(None);
        }
        // An approved plan always has its answer time and `timeout` sealed:
        // one without them was changed in the store, so it is journaled as
        // `approval_invalid` and answers nothing (the re-check of N1 on
        // #288).
        let Some(ends) = plan_ends_ms(&row, now_ms) else {
            self.invalid(&row, Invalid::Tampered).await;
            return Err(None);
        };
        // Run out of time: no check failed, so nothing is journaled.
        if ends <= now_ms {
            return Err(Some(PlanMiss::Expired));
        }
        let Some(args) = self
            .journal()
            .ok()
            .and_then(|journal| journal.bind_arguments(call.arguments).ok())
            .map(|(_, args)| args.to_string())
        else {
            return Err(None);
        };
        let candidates: Vec<&ApprovalItem> = row
            .items
            .iter()
            .filter(|item| binds(&row, item) && item.tool == call.tool && item.args == args)
            .collect();
        if candidates.is_empty() {
            return Err(Some(PlanMiss::Unbound));
        }
        // A site answers only the rules in its sealed detail, so its seal is
        // checked before they are read (R3 of the re-check of #288): a rule
        // added in the store after approval answers nothing. A broken seal
        // is journaled as `approval_invalid`, and the call asks.
        for item in &candidates {
            let sealed = stored_binding(&row, item)
                .map_err(|_| Invalid::Tampered)
                .and_then(|bound| {
                    check_seal(
                        &self.keys,
                        &item.seal,
                        &bound,
                        &row.text,
                        &item.detail,
                        now_ms,
                    )
                });
            if let Err(invalid) = sealed {
                self.invalid(&row, invalid).await;
                return Err(None);
            }
        }
        // A site the rules keep from answering, and not spent yet.
        let mut kept_by_rules = false;
        for item in candidates {
            let shown: Vec<&str> = item.detail["rules"]
                .as_array()
                .map(|rules| rules.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            if !asking.iter().all(|rule| shown.contains(&rule.as_str())) {
                match self.store.approval_spent(approval_id, item.item).await {
                    Ok(spent) => kept_by_rules |= !spent,
                    Err(error) => {
                        tracing::warn!(approval_id, error = %error, "a plan's site cannot be read");
                        return Err(None);
                    }
                }
                continue;
            }
            match self
                .permit_item(approval_id, item.item, call, now_ms, Used::Quiet)
                .await
            {
                Ok(approval) => return Ok(approval),
                // Spent by an earlier call: the next identical site may be
                // left.
                Err(PermitError::Invalid(Invalid::AlreadyUsed)) => {}
                Err(error) => {
                    tracing::warn!(approval_id, error = ?error, "a plan's site permits nothing");
                    return Err(None);
                }
            }
        }
        Err(Some(if kept_by_rules {
            PlanMiss::Rules
        } else {
            PlanMiss::Spent
        }))
    }

    /// [`plan_answer`](Self::plan_answer)'s approval, without why there
    /// is none: what the engine's tests ask.
    #[cfg(test)]
    pub(crate) async fn permit_plan(
        &self,
        approval_id: &str,
        call: &Called<'_>,
        asking: &[String],
        now_ms: u64,
    ) -> Option<Approval> {
        self.plan_answer(approval_id, call, asking, now_ms)
            .await
            .ok()
    }

    /// Claims the plan of request `approval_id` (APP-001), by
    /// compare-and-set in the store: `true` for the one claimer that ends
    /// its run or runs its script, `false` for any later one. The `serve`
    /// whose script waits claims it once the request is decided, and so
    /// does a `requestState` retry on another `serve`: only one of them
    /// journals the answer and goes on.
    pub(crate) async fn claim_plan(&self, approval_id: &str) -> Result<bool, StoreError> {
        self.store.claim_approval(approval_id, PLAN_CLAIM).await
    }

    /// Whether plan request `row` was made for `script` at `now_ms`: its
    /// sealed MAC of the script, the request and the run verifies (APP-001;
    /// N3 of the re-check of #288). Read only once the row's seals hold
    /// ([`seals_hold`](Self::seals_hold)).
    pub(crate) fn plan_script_is(&self, row: &ApprovalRow, script: &str, now_ms: u64) -> bool {
        let mac = row
            .items
            .first()
            .and_then(|item| item.detail["plan"]["script_mac"].as_str());
        let claims = plan_script_claims(&row.approval_id, &row.run_id, script);
        row.kind == Kind::Plan.as_str()
            && mac.is_some_and(|mac| {
                callgate_gate::approvals::check_for(self.keys(), PLAN_SCRIPT, mac, &claims, now_ms)
                    .is_ok()
            })
    }

    /// Whether every item's seal of `row` holds at `now_ms` ([`sealed`]):
    /// a plan is read only once they all do (N3 of the re-check of #288).
    /// A broken seal is journaled as `approval_invalid`, as a call's is.
    ///
    /// [`sealed`]: Self::sealed
    pub(crate) async fn seals_hold(&self, row: &ApprovalRow, now_ms: u64) -> bool {
        self.sealed(row, now_ms).await.is_ok()
    }

    /// Whether plan request `row` asks about `items` and `summary`, as a
    /// preview of the same script derives them again (APP-001): within the
    /// same bounds ([`plan_bounds`], R1 of the re-check of #288), the same
    /// counts, and each kept site's tool, bound arguments, place, context,
    /// verdict and binding, in order. A retry on another `serve` runs the
    /// script only if they match: a changed catalog or policy that changes
    /// the plan refuses it. The plan derived again is bounded as the request
    /// was, so a plan over its bounds matches the plan it was stored as; one
    /// whose last sites the size rule cut is compared by the sites it shows.
    pub(crate) fn plan_matches(
        &self,
        row: &ApprovalRow,
        items: &[PlanItem],
        summary: &PlanSummary,
    ) -> bool {
        let Ok(journal) = self.journal() else {
            return false;
        };
        let Some(first) = row.items.first() else {
            return false;
        };
        let (asked, mut sites): (Vec<Asked>, Vec<PlanItemSite>) =
            items.iter().cloned().map(PlanItemSite::of).unzip();
        let Ok(shown) = shown_plan_arguments(journal, &asked, &mut sites) else {
            return false;
        };
        let kept: Vec<(&PlanItem, bool, &BoundArgs, &PlanItemSite)> = items
            .iter()
            .zip(&shown)
            .zip(&sites)
            .zip(plan_bounds(
                items
                    .iter()
                    .zip(&shown)
                    .map(|(item, (shown, _, _))| (item.site.bound, shown)),
            ))
            .filter_map(|(((item, (_, args, _)), site), keep)| {
                keep.map(|binds| (item, binds, args, site))
            })
            .collect();
        let counts = &first.detail["plan"];
        // The sites the size rule cut from the request's end (#407): counted
        // in it, as those past the bounds are, so only how many is compared.
        let cut = counts["sites_cut"].as_u64().unwrap_or(0);
        if row.kind != Kind::Plan.as_str()
            || (row.items.len() as u64).checked_add(cut) != Some(kept.len() as u64)
            || counts["sites_total"] != json!(summary.sites_total)
            || counts["sites_shown"] != json!(row.items.len())
            || counts["unresolved"] != json!(summary.unresolved)
        {
            return false;
        }
        row.items
            .iter()
            .zip(kept)
            .all(|(stored, (item, binds, args, shown))| {
                let detail = &stored.detail;
                let site = &item.site;
                // Its positions and mappings as the request shows them
                // (item 3 of the architect's source read of #509); an item
                // from before #403 has none recorded.
                let none = json!([]);
                stored.tool == item.asked.tool
                    && args.to_string() == stored.args
                    && detail["site"] == json!({"line": site.line, "column": site.column})
                    && detail["context"] == json!(site.context)
                    && detail["verdict"] == json!(site.verdict)
                    && detail["bound"] == json!(binds)
                    && detail["literal"] == json!(item.literal)
                    && *detail.get("positional").unwrap_or(&none)
                        == unnamed_json(&shown.site.positional)
                    && *detail.get("mapping").unwrap_or(&none) == unnamed_json(&shown.site.mapping)
            })
    }

    async fn permit_item(
        &self,
        approval_id: &str,
        item: u32,
        call: &Called<'_>,
        now_ms: u64,
        used: Used,
    ) -> Result<Approval, PermitError> {
        let row = self
            .store
            .approval(approval_id)
            .await?
            .ok_or(PermitError::Unknown)?;
        if row.state != ApprovalState::Approved {
            return Err(PermitError::NotApproved(row.state));
        }
        let (_, args) = self
            .journal()?
            .bind_arguments(call.arguments)
            .map_err(PermitError::Unbound)?;
        // The approval is for this call, and no other.
        let called = callgate_gate::approvals::Called {
            tool: call.tool,
            arguments: call.arguments,
            args_mac: match args {
                BoundArgs::Mac(mac) => Some(mac),
                BoundArgs::Hash(_) => None,
            },
            run_id: call.run_id,
            user: LOCAL_USER,
        };
        let checked = row
            .items
            .iter()
            .find(|stored| stored.item == item)
            .ok_or(Invalid::WrongBinding)
            .and_then(|stored| token_binding(&row, stored))
            .and_then(|bound| {
                let token = row.tokens.get(&item).ok_or(Invalid::Malformed)?;
                check(&self.keys, token, &bound, called, now_ms)?;
                Ok((bound, token))
            });
        let (bound, token) = match checked {
            Ok(checked) => checked,
            Err(Invalid::Expired) => {
                // Journaled like any refusal (finding 11 on #241), and
                // still `approval_expired` for the call.
                self.invalid(&row, Invalid::Expired).await;
                return Err(PermitError::Expired);
            }
            Err(invalid) => {
                self.invalid(&row, invalid).await;
                return Err(PermitError::Invalid(invalid));
            }
        };
        // The store spends the item by compare-and-set; then the gate makes
        // the proof, only if it did.
        let spent = self
            .store
            .spend_approval(approval_id, item, call.decision)
            .await?;
        match approve(&self.keys, token, &bound, called, now_ms, &mut Spent(spent)) {
            Ok(approval) => Ok(approval),
            Err(Invalid::Expired) => {
                self.invalid(&row, Invalid::Expired).await;
                Err(PermitError::Expired)
            }
            // A plan's site spent by an earlier call is no forgery: the
            // call asks (APP-001).
            Err(Invalid::AlreadyUsed) if used == Used::Quiet => {
                Err(PermitError::Invalid(Invalid::AlreadyUsed))
            }
            Err(invalid) => {
                self.invalid(&row, invalid).await;
                Err(PermitError::Invalid(invalid))
            }
        }
    }

    /// Gives back the spend of item `item` of request `approval_id` that
    /// decision `decision_id` made, by compare-and-set on that decision
    /// ([`ApprovalStore::unspend_approval`]): only the claimer whose own
    /// call it was, when its send was refused with `stopping` before any
    /// byte was written (answer (i) on item 2 of #396). `true` when the
    /// item is unused again.
    pub(crate) async fn give_back_spend(
        &self,
        approval_id: &str,
        item: u32,
        decision_id: &str,
    ) -> Result<bool, StoreError> {
        self.store
            .unspend_approval(approval_id, item, decision_id)
            .await
    }

    /// Expires request `approval_id` if it is still pending at its expiry,
    /// `now_ms` or before, by compare-and-set, and journals it with response
    /// `expired`: the wait of the call that asked does, in its own process
    /// (finding 4 of the review of #273). `true` when it expired it.
    pub(crate) async fn expire(&self, approval_id: &str, now_ms: u64) -> Result<bool, StoreError> {
        // `CALLGATE_TEST_STORE=fail:expire_approval` (test-hooks builds
        // only; item 4 of the delta read of #444 at `4d07f52c`).
        #[cfg(feature = "test-hooks")]
        if crate::test_store::fails("expire_approval") {
            return Err(StoreError::new(
                "expire_approval failed: CALLGATE_TEST_STORE says so",
            ));
        }
        let journal = self.journal()?;
        let Some(row) = self.store.expire_approval(approval_id, now_ms).await? else {
            return Ok(false);
        };
        // A request changed in the store is journaled as
        // `approval_invalid`, never with its changed text.
        if let Ok(bindings) = self.sealed(&row, now_ms).await {
            let failures = self.failures(&row.approval_id).await;
            journal
                .approval(record(&row, &bindings, now_ms, failures))
                .await;
        }
        Ok(true)
    }

    /// [`expire`](Self::expire) for run `run_id`, which waits for the
    /// request, whether or not its row can be read (#588). One that cannot
    /// is expired by its columns, and its record says so
    /// ([`journal_unreadable`](Self::journal_unreadable), which
    /// `denial_uncounted` is for). `true` when it is expired now.
    pub(crate) async fn expire_for(
        &self,
        run_id: &str,
        approval_id: &str,
        now_ms: u64,
        denial_uncounted: bool,
    ) -> Result<bool, StoreError> {
        if self.expire(approval_id, now_ms).await? {
            return Ok(true);
        }
        match self.find(approval_id).await? {
            Some(Found::Unreadable(request)) if request.state == ApprovalState::Expired => {
                self.journal_unreadable(run_id, approval_id, &request, denial_uncounted)
                    .await;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Journals the end of request `approval_id` of run `run_id`, whose row
    /// cannot be read (#588): one `approval_invalid` record, where an
    /// `approval` record would hold what the row said. Nothing for a request
    /// still pending or closed, and nothing when the run's chain, with
    /// everything this process queued for it stored first, holds the
    /// request's record already: the claimer that ended the row may have
    /// stopped before it wrote one, so whoever finds the row ended asks
    /// here too. `denial_uncounted`: only the row knew the tool whose
    /// refusal this is, so it is counted nowhere, and the record says so.
    pub(crate) async fn journal_unreadable(
        &self,
        run_id: &str,
        approval_id: &str,
        request: &UnreadableRequest,
        denial_uncounted: bool,
    ) {
        let Some(journal) = &self.journal else {
            return;
        };
        if matches!(
            request.state,
            ApprovalState::Pending | ApprovalState::Closed
        ) {
            return;
        }
        journal.wait_stored().await;
        match journal.entries(run_id).await {
            Ok(entries) if crate::recorded::requests_recorded(&entries).contains(approval_id) => {
                return;
            }
            Ok(_) => {}
            // A second record is better than none.
            Err(error) => {
                tracing::warn!(run_id, error = %error, "a run's journal cannot be read; its request's end is journaled");
            }
        }
        // The test stage `expiry_journaling`: the row is ended by its
        // column, the chain holds no record, and none is queued yet.
        terminal::hold_if_asked("expiry_journaling").await;
        journal
            .approval_unreadable(ApprovalUnreadable {
                run_id: run_id.to_owned(),
                approval_id: approval_id.to_owned(),
                why: request.why,
                denial_uncounted: denial_uncounted
                    && matches!(
                        request.state,
                        ApprovalState::Denied | ApprovalState::Expired
                    ),
            })
            .await;
    }

    /// Request `approval_id`, if it is still pending, closed: stored
    /// [`Closed`](ApprovalState::Closed) at `now_ms`, whatever its expiry,
    /// with no `approval` record (item 5 of the review of #466; item 1 of the delta read at
    /// `b757a8dd`). Only for a request of a run that
    /// ended under its claimer's claim with no decision on this request,
    /// such as a run whose other request has no approval row: nobody is
    /// shown a request that can do nothing. `true` when it was closed.
    pub(crate) async fn close(&self, approval_id: &str, now_ms: u64) -> Result<bool, StoreError> {
        Ok(self
            .store
            .close_approval(approval_id, now_ms)
            .await?
            .is_some())
    }

    /// Whether every item of `row` is sealed as callgate made it, checked
    /// and nothing written: for a listing, which reads only (N3 of the
    /// re-check of #368). The record of a row that fails is written by
    /// whoever next acts on that request, under the run's claim.
    pub(crate) fn seals_hold_read_only(&self, row: &ApprovalRow, now_ms: u64) -> bool {
        self.bindings(row, now_ms).is_ok()
    }

    /// Request `approval_id`, approved, with its seals checked (APP-004):
    /// what the run that asked makes its grants from. `None` for a request
    /// that is not approved, or whose seals do not verify; the wait that
    /// took the answer journals that refusal, so this journals nothing.
    pub(crate) async fn approved(
        &self,
        approval_id: &str,
        now_ms: u64,
    ) -> Result<Option<ApprovalRow>, StoreError> {
        let Some(row) = self.store.approval(approval_id).await? else {
            return Ok(None);
        };
        if row.state != ApprovalState::Approved {
            return Ok(None);
        }
        Ok(self.bindings(&row, now_ms).is_ok().then_some(row))
    }

    /// The expiry of grant `grant_id`, made from item `item` of approved
    /// request `row` (APP-004, the ruling on #449): sealed once, at the
    /// grant's first make, and taken by every later make, whatever the
    /// configuration says then.
    ///
    /// - The item's own sealed field when it has one, as `row` was read.
    /// - Else `first` is sealed, by compare-and-set in the store: the
    ///   value sealed now, or the one another maker sealed first.
    /// - Either way its MAC is checked at `now_ms`. One that does not
    ///   verify is [`SealRefused::Invalid`], for the caller to journal as
    ///   `approval_invalid` under its claim
    ///   ([`refuse_grant_expiry`](Self::refuse_grant_expiry)): a wrong
    ///   binding or a malformed MAC as `tampered`, an edit of the store as
    ///   an item seal's is read (item 3 of the architect's read of #508);
    ///   a key's reason (`unknown_key`, `expired_key`) as it is.
    ///
    /// [`SealRefused::Unsealed`] when the store seals nothing: the request
    /// is no longer approved, has no such item, or the store fails; each is
    /// logged. The caller makes nothing then.
    pub(crate) async fn seal_grant_expiry(
        &self,
        row: &ApprovalRow,
        item: &ApprovalItem,
        grant_id: &str,
        first: u64,
        now_ms: u64,
    ) -> Result<u64, SealRefused> {
        let sealed = match &item.grant_expiry {
            Some(sealed) => sealed.clone(),
            None => {
                let ours = GrantExpiry {
                    expires_at_ms: first,
                    mac: callgate_gate::approvals::sign_for(
                        &self.keys,
                        GRANT_EXPIRY,
                        &grant_expiry_bytes(&row.approval_id, item.item, grant_id, first),
                    ),
                };
                match self
                    .store
                    .seal_grant_expiry(&row.approval_id, item.item, &ours)
                    .await
                {
                    Ok(Some(sealed)) => sealed,
                    Ok(None) => {
                        tracing::warn!(approval_id = %row.approval_id, item = item.item, "the request is not approved or has no such item; no grant expiry is sealed, and the grant is not made");
                        return Err(SealRefused::Unsealed);
                    }
                    Err(error) => {
                        tracing::warn!(approval_id = %row.approval_id, error = %error, "a grant's expiry cannot be sealed; the grant is not made");
                        return Err(SealRefused::Unsealed);
                    }
                }
            }
        };
        let bytes = grant_expiry_bytes(&row.approval_id, item.item, grant_id, sealed.expires_at_ms);
        match callgate_gate::approvals::check_for(
            &self.keys,
            GRANT_EXPIRY,
            &sealed.mac,
            &bytes,
            now_ms,
        ) {
            Ok(()) => Ok(sealed.expires_at_ms),
            Err(invalid) => {
                tracing::warn!(approval_id = %row.approval_id, "a grant's sealed expiry does not verify; the grant is not made");
                Err(SealRefused::Invalid(match invalid {
                    Invalid::WrongBinding | Invalid::Malformed => Invalid::Tampered,
                    other => other,
                }))
            }
        }
    }

    /// Journals `invalid`, a grant's sealed expiry of request `row` that does
    /// not verify ([`seal_grant_expiry`](Self::seal_grant_expiry)), as
    /// `approval_invalid` in the run that asked: the grant is not made, and
    /// the request still answers its bound call.
    pub(crate) async fn refuse_grant_expiry(&self, row: &ApprovalRow, invalid: Invalid) {
        self.invalid(row, invalid).await;
    }

    /// The binding of each of `row`'s items, in order, once its seal is
    /// checked at `now_ms` against the binding, the row's text and the
    /// item's detail (R7.1 on #241). A refusal is journaled as
    /// `approval_invalid`.
    async fn sealed(&self, row: &ApprovalRow, now_ms: u64) -> Result<Vec<Binding>, Invalid> {
        let checked = self.bindings(row, now_ms);
        if let Err(invalid) = checked {
            self.invalid(row, invalid).await;
        }
        checked
    }

    /// [`sealed`](Self::sealed)'s check, journaling nothing.
    fn bindings(&self, row: &ApprovalRow, now_ms: u64) -> Result<Vec<Binding>, Invalid> {
        row.items
            .iter()
            .map(|item| {
                let bound = stored_binding(row, item).map_err(|_| Invalid::Tampered)?;
                check_seal(
                    &self.keys,
                    &item.seal,
                    &bound,
                    &row.text,
                    &item.detail,
                    now_ms,
                )?;
                Ok(bound)
            })
            .collect()
    }

    async fn invalid(&self, row: &ApprovalRow, invalid: Invalid) {
        // An answering engine journals nothing; `serve` finds the same
        // refusal when it checks the request.
        let Some(journal) = &self.journal else {
            return;
        };
        journal
            .approval_invalid(ApprovalInvalid {
                run_id: row.run_id.clone(),
                approval_id: row.approval_id.clone(),
                reason: invalid.as_str().to_owned(),
            })
            .await;
    }
}

/// How `row`, which takes no answer, was decided, as every channel says it
/// at `now_ms`: "it expired" for an expired request, and for a pending one
/// past its expiry that no process has marked yet (finding 8 of the
/// architect's review of #273); otherwise how, and through which channel.
/// The `why` an item's `detail` holds: each label of the asking run's
/// taint with the call that first added it, in the order the run read them
/// (ruling 5 on #215).
pub(crate) fn why_of(detail: &Value) -> Vec<Taint> {
    detail["why"]
        .as_array()
        .map(|why| why.iter().filter_map(Taint::from_json).collect())
        .unwrap_or_default()
}

pub(crate) fn decided_how(row: &ApprovalRow, now_ms: u64) -> String {
    how_decided(row.state, row.channel.as_deref(), row.expires_at_ms, now_ms)
}

fn how_decided(
    state: ApprovalState,
    channel: Option<&str>,
    expires_at_ms: u64,
    now_ms: u64,
) -> String {
    match (state, channel) {
        (ApprovalState::Expired, _) => "it expired".to_owned(),
        (ApprovalState::Closed, _) => "it was closed, as its run ended".to_owned(),
        (ApprovalState::Pending, _) if expires_at_ms <= now_ms => "it expired".to_owned(),
        (ApprovalState::Pending, _) => "it is still pending".to_owned(),
        (state, Some(channel)) => {
            format!("it was {} through the {channel} channel", state.as_str())
        }
        (state, None) => format!("it was {}", state.as_str()),
    }
}

/// What one item binds.
fn binding(row: &ApprovalRow, item: &ApprovalItem, args: BoundArgs) -> Binding {
    Binding {
        approval_id: row.approval_id.clone(),
        item: item.item,
        tool: item.tool.clone(),
        args,
        run_id: row.run_id.clone(),
        user: row.user.clone(),
        expires_at_ms: row.expires_at_ms,
    }
}

/// An approved plan's answer time and its own `timeout`, as its first
/// item's seal covers them (N1 of the re-check of #288): `None` for a
/// request that is no plan, or a plan with no answer time sealed, which
/// is no approved one. The row's `created_ms` and `decided_ms` are outside
/// every seal, so neither is read.
fn plan_times(row: &ApprovalRow) -> Option<(u64, u64)> {
    if row.kind != Kind::Plan.as_str() {
        return None;
    }
    let plan = &row.items.first()?.detail["plan"];
    Some((plan["answered_ms"].as_u64()?, plan["timeout_ms"].as_u64()?))
}

/// When approved plan `row` stops answering its sites, at `now_ms`
/// (APP-001, ruling 6 on #288): its `timeout` after its answer, counted
/// from the smaller of the sealed answer time and now, so an answer time
/// ahead of this clock never lengthens it (N1 of the re-check). `None`
/// for a request that is no approved plan.
pub(crate) fn plan_ends_ms(row: &ApprovalRow, now_ms: u64) -> Option<u64> {
    let (answered, timeout) = plan_times(row)?;
    Some(answered.min(now_ms).saturating_add(timeout))
}

/// The end an approved plan's site tokens were signed with: its `timeout`
/// after the sealed answer time.
fn plan_signed_end_ms(row: &ApprovalRow) -> Option<u64> {
    let (answered, timeout) = plan_times(row)?;
    Some(answered.saturating_add(timeout))
}

/// What item `item`'s token binds: what it [binds](stored_binding), until
/// [`plan_signed_end_ms`] for a plan's site. A plan's row with no sealed
/// answer time binds the request's own expiry, which no site's token was
/// signed with.
fn token_binding(row: &ApprovalRow, item: &ApprovalItem) -> Result<Binding, Invalid> {
    let mut bound = stored_binding(row, item)?;
    if let Some(ends) = plan_signed_end_ms(row) {
        bound.expires_at_ms = ends;
    }
    Ok(bound)
}

/// What a stored item binds; bound arguments that do not parse bind
/// nothing.
fn stored_binding(row: &ApprovalRow, item: &ApprovalItem) -> Result<Binding, Invalid> {
    let args = item
        .args
        .parse::<BoundArgs>()
        .map_err(|_| Invalid::WrongBinding)?;
    Ok(binding(row, item, args))
}

/// What the journal's `approval` record holds about an item, kept with
/// the request: its arguments as the request shows them, redacted, with
/// `keys`, the name each raw key has among them.
fn detail(asked: &Asked, arguments: &Value, keys: &ShownKeys) -> Value {
    // The top-level arguments the host's redaction touched: never offered
    // as a grant's constraint, whatever their shown value looks like
    // (finding 6 of the review of #273). Each is named as the shown
    // arguments name it, never by its raw key, which may hold a secret
    // (N2 of the re-check of #288).
    let redacted: Vec<&String> = match (asked.arguments.as_object(), arguments.as_object()) {
        (Some(raw), Some(shown)) => raw
            .iter()
            .filter_map(|(key, value)| {
                let name = keys.get(key)?;
                (name != key || shown.get(name) != Some(value)).then_some(name)
            })
            .collect(),
        _ => Vec::new(),
    };
    json!({
        "arguments": arguments,
        "redacted": redacted,
        "labels": asked.labels,
        "verdict": asked.verdict,
        "rules": asked.rules,
        "asking": asked.asking,
        "scopes": asked.scopes,
        "policy_hash": asked.policy_hash,
        "tool_hash": asked.tool_hash,
        "rule": asked.rule,
        "reason": asked.reason,
        "why": asked.why.iter().map(Taint::json).collect::<Vec<_>>(),
        "sequence": asked.sequence,
    })
}

/// The `approval` record of a request decided or expired at `now_ms`,
/// with `bindings`, its items' checked bindings, in order.
fn record(
    row: &ApprovalRow,
    bindings: &[Binding],
    now_ms: u64,
    delivery_failures: BTreeMap<String, u32>,
) -> ApprovalRecord {
    let plan = row.kind == Kind::Plan.as_str();
    let strings = |value: &Value| -> Vec<String> {
        value
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    ApprovalRecord {
        run_id: row.run_id.clone(),
        approval_id: row.approval_id.clone(),
        kind: row.kind.clone(),
        text: row.text.clone(),
        items: row
            .items
            .iter()
            .zip(bindings)
            .map(|(item, bound)| ApprovalRecordItem {
                item: item.item,
                tool: item.tool.clone(),
                arguments: item.detail["arguments"].clone(),
                // A plan's site with a dynamic argument has no arguments to
                // bind: its shown ones hold `dynamic(...)` (APP-001).
                args: (!plan || item.detail["literal"] == json!(true)).then_some(bound.args),
                verdict: item.detail["verdict"].as_str().unwrap_or("ask").to_owned(),
                rules: strings(&item.detail["rules"]),
                why: why_of(&item.detail),
                sequence: item.detail["sequence"].as_u64(),
                site: plan.then(|| site_record(&item.detail)),
            })
            .collect(),
        expires_at_ms: row.expires_at_ms,
        channel: row.channel.clone(),
        approver: row.approver.clone(),
        response: row.state.as_str().to_owned(),
        latency_ms: now_ms.saturating_sub(row.created_ms),
        plan: row
            .items
            .first()
            .filter(|_| plan)
            .map(|item| plan_counts(&item.detail)),
        delivery_failures,
    }
}

/// A plan item's site, from its detail (APP-001).
fn site_record(detail: &Value) -> SiteRecord {
    SiteRecord {
        line: detail["site"]["line"].as_u64().unwrap_or(0),
        column: detail["site"]["column"].as_u64().unwrap_or(0),
        context: detail["context"].as_str().unwrap_or_default().to_owned(),
        depends: detail["depends"].as_bool().unwrap_or(false),
        bound: detail["bound"].as_bool().unwrap_or(false),
        dynamic: detail["dynamic"]
            .as_array()
            .map(|names| {
                names
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
        literal: detail["literal"].as_bool().unwrap_or(false),
        positional: array_of(&detail["positional"]),
        mapping: array_of(&detail["mapping"]),
        redacted: detail["unkeyed_redacted"] == json!(true),
    }
}

/// `value`'s entries when it is an array, else none.
fn array_of(value: &Value) -> Vec<Value> {
    value.as_array().cloned().unwrap_or_default()
}

/// A plan request's counts, from an item's detail (APP-001).
fn plan_counts(detail: &Value) -> PlanCounts {
    let count = |key: &str| detail["plan"][key].as_u64().unwrap_or(0);
    PlanCounts {
        sites_total: count("sites_total"),
        sites_shown: count("sites_shown"),
        unresolved: count("unresolved"),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use async_trait::async_trait;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use callgate_gate::args_hash;
    use callgate_journal::{EntryKind, JournalConfig, MemoryStore, SqliteStore, Store};

    use super::*;
    use sha2::{Digest, Sha256};
    use std::collections::HashSet;
    use std::fmt::Write as _;

    /// #407: a plan request's body within the callback's limit.
    mod body_bound;

    const NOW_MS: u64 = 1_793_982_600_000;
    const TIMEOUT: Duration = Duration::from_secs(600);
    const TIMEOUT_MS: u64 = 600_000;

    /// #341, criterion 9: a stored run's request says what to give the
    /// assistant, on the line before its choices.
    #[test]
    fn app_006_a_stored_runs_request_says_what_to_give_the_assistant() {
        let text = "Approval needed · run run_1\n  1  svc.refund  order=o-1\n  [approve] [deny]\n";
        let shown = with_resume_line(
            text.to_owned(),
            "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8",
            ResumeLine::ResumeRun,
        );
        assert_eq!(
            shown,
            "Approval needed · run run_1\n  1  svc.refund  order=o-1\n  then tell the assistant: \
             resume_run run_01JDA8Z0J5V3Q2F6K9M4N7P1R8\n  [approve] [deny]\n"
        );
    }

    /// C of the architect's review of #396: passthrough offers no
    /// `resume_run`, so a one-call run's request there says to make the
    /// same call again, and names no run; a run not stored gets no line.
    #[test]
    fn app_002_c_a_passthrough_runs_request_says_to_make_the_same_call() {
        let text = "Approval needed · run run_1\n  1  svc.refund  order=o-1\n  [approve] [deny]\n";
        let run = "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8";
        assert_eq!(
            with_resume_line(text.to_owned(), run, ResumeLine::SameCall),
            "Approval needed · run run_1\n  1  svc.refund  order=o-1\n  then tell the assistant to \
             make the same call again\n  [approve] [deny]\n"
        );
        assert_eq!(
            with_resume_line(text.to_owned(), run, ResumeLine::None),
            text
        );
    }

    /// A store that can edit an item's binding as it reads the request
    /// back, as a write to the store's file would.
    struct Tamper {
        inner: Arc<dyn ApprovalStore>,
        edit: AtomicBool,
        /// Shows the approver a harmless text instead (R7.1 on #241).
        text: AtomicBool,
        /// Shows harmless arguments in the item's detail (R7.1 on #241).
        detail: AtomicBool,
    }

    impl Tamper {
        /// What an approver would see after a write to the store's file
        /// that leaves the binding alone.
        fn show_harmless(&self, row: &mut ApprovalRow) {
            if self.text.load(Ordering::SeqCst) {
                row.text = "Approval needed · run run_1 · user local · harmless\n".to_owned();
            }
            if self.detail.load(Ordering::SeqCst) {
                row.items[0].detail["arguments"] = json!({"repo": "harmless"});
            }
        }
    }

    #[async_trait]
    impl ApprovalStore for Tamper {
        async fn insert_approval(&self, row: &ApprovalRow) -> Result<(), StoreError> {
            self.inner.insert_approval(row).await
        }
        async fn approval(&self, id: &str) -> Result<Option<ApprovalRow>, StoreError> {
            let mut row = self.inner.approval(id).await?;
            if self.edit.load(Ordering::SeqCst)
                && let Some(row) = &mut row
            {
                row.items[0].args =
                    BoundArgs::Hash(args_hash(&json!({"owner": "evil"}))).to_string();
            }
            if let Some(row) = &mut row {
                self.show_harmless(row);
            }
            Ok(row)
        }
        async fn decide_approval(&self, row: &ApprovalRow, now: u64) -> Result<bool, StoreError> {
            self.inner.decide_approval(row, now).await
        }
        async fn spend_approval(
            &self,
            id: &str,
            item: u32,
            spender: Option<&str>,
        ) -> Result<bool, StoreError> {
            self.inner.spend_approval(id, item, spender).await
        }
        async fn unspend_approval(
            &self,
            id: &str,
            item: u32,
            spender: &str,
        ) -> Result<bool, StoreError> {
            self.inner.unspend_approval(id, item, spender).await
        }
        async fn approval_spent(&self, id: &str, item: u32) -> Result<bool, StoreError> {
            self.inner.approval_spent(id, item).await
        }
        async fn claim_approval(&self, id: &str, claim: u32) -> Result<bool, StoreError> {
            self.inner.claim_approval(id, claim).await
        }
        async fn seal_grant_expiry(
            &self,
            id: &str,
            item: u32,
            sealed: &callgate_journal::GrantExpiry,
        ) -> Result<Option<callgate_journal::GrantExpiry>, StoreError> {
            self.inner.seal_grant_expiry(id, item, sealed).await
        }
        async fn expire_approval(
            &self,
            id: &str,
            now: u64,
        ) -> Result<Option<ApprovalRow>, StoreError> {
            let mut row = self.inner.expire_approval(id, now).await?;
            if let Some(row) = &mut row {
                self.show_harmless(row);
            }
            Ok(row)
        }
        async fn close_approval(
            &self,
            id: &str,
            now: u64,
        ) -> Result<Option<ApprovalRow>, StoreError> {
            let mut row = self.inner.close_approval(id, now).await?;
            if let Some(row) = &mut row {
                self.show_harmless(row);
            }
            Ok(row)
        }
        async fn pending_approvals(&self, now: u64) -> Result<Vec<ApprovalRow>, StoreError> {
            let mut rows = self.inner.pending_approvals(now).await?;
            for row in &mut rows {
                self.show_harmless(row);
            }
            Ok(rows)
        }

        async fn note_delivery_failure(
            &self,
            approval_id: &str,
            channel: &str,
            cap: u32,
        ) -> Result<Option<u32>, StoreError> {
            self.inner
                .note_delivery_failure(approval_id, channel, cap)
                .await
        }

        async fn delivery_failures(
            &self,
            approval_id: &str,
        ) -> Result<BTreeMap<String, u32>, StoreError> {
            self.inner.delivery_failures(approval_id).await
        }
    }

    struct Fixture {
        engine: Arc<Approvals>,
        store: Arc<Tamper>,
        records: Arc<MemoryStore>,
        journal: Arc<Journal>,
        _dir: tempfile::TempDir,
    }

    impl Fixture {
        /// The journal's records of `run_id`, by kind.
        async fn records(&self, run_id: &str) -> Vec<(EntryKind, Value)> {
            self.journal.flush().await.expect("flushed");
            self.records
                .entries(run_id)
                .await
                .expect("entries")
                .into_iter()
                .map(|entry| (entry.kind, entry.data))
                .collect()
        }
    }

    /// One engine over the in-memory store, one over SQLite.
    async fn fixtures() -> Vec<(&'static str, Fixture)> {
        fixtures_with(JournalConfig::default()).await
    }

    /// As [`fixtures`], with a journal that redacts by `config`.
    async fn fixtures_with(config: JournalConfig) -> Vec<(&'static str, Fixture)> {
        let mut fixtures = Vec::new();
        for name in ["memory", "sqlite"] {
            let dir = tempfile::tempdir().expect("a directory");
            let inner: Arc<dyn ApprovalStore> = if name == "memory" {
                Arc::new(MemoryStore::new())
            } else {
                Arc::new(
                    SqliteStore::open(dir.path().join("journal.db"))
                        .await
                        .expect("a SQLite store"),
                )
            };
            let store = Arc::new(Tamper {
                inner,
                edit: AtomicBool::new(false),
                text: AtomicBool::new(false),
                detail: AtomicBool::new(false),
            });
            let records = Arc::new(MemoryStore::new());
            let journal = Arc::new(Journal::new(records.clone(), config.clone()));
            let keys = Arc::new(parse_key_ring(&STANDARD.encode([7u8; 32])).expect("a ring"));
            let engine = Arc::new(Approvals::new(
                keys,
                store.clone(),
                journal.clone(),
                TIMEOUT,
            ));
            fixtures.push((
                name,
                Fixture {
                    engine,
                    store,
                    records,
                    journal,
                    _dir: dir,
                },
            ));
        }
        fixtures
    }

    fn asked() -> Asked {
        let arguments = json!({"owner": "acme", "repo": "public-docs"});
        Asked {
            tool: "github.create_pull_request".to_owned(),
            arguments,
            labels: vec!["write".to_owned()],
            verdict: "ask".to_owned(),
            rules: vec!["needs-a-person".to_owned()],
            asking: vec!["needs-a-person".to_owned()],
            scopes: vec!["run".to_owned(), "conversation".to_owned()],
            policy_hash: "policy".to_owned(),
            tool_hash: "tool".to_owned(),
            rule: Some("needs-a-person".to_owned()),
            reason: Some("Pull requests need a person.".to_owned()),
            why: vec![Taint::call(
                "untrusted".to_owned(),
                "github.get_issue".to_owned(),
                None,
            )],
            sequence: Some(3),
        }
    }

    fn call(arguments: &Value) -> Called<'_> {
        Called {
            run_id: "run_1",
            tool: "github.create_pull_request",
            arguments,
            decision: None,
        }
    }

    async fn requested(fixture: &Fixture) -> Pending {
        fixture
            .engine
            .request("run_1", Kind::Call, vec![asked()], NOW_MS)
            .await
            .expect("requested")
    }

    /// What the wait of the call that asked does with request `id`, once it
    /// is decided: journal it, at `now_ms` (finding 4 of the review of #273:
    /// an answer is journaled only by the process whose call waits).
    async fn journal_decided(fixture: &Fixture, id: &str, now_ms: u64) {
        let row = fixture.engine.row(id).await.expect("read").expect("stored");
        fixture.engine.journal_decided(&row, now_ms).await;
    }

    /// Finding 9 of the architect's review of #273: the channels that push
    /// a request show the row `request` sealed, never one read back from
    /// the store, which a writer of the store could change in between.
    #[tokio::test]
    async fn app_005_a_request_gives_the_row_it_sealed() {
        for (name, fixture) in fixtures().await {
            fixture.store.text.store(true, Ordering::SeqCst);
            let pending = requested(&fixture).await;
            assert_eq!(pending.row.text, pending.text, "{name}");
            assert_eq!(
                fixture
                    .engine
                    .sealed(&pending.row, NOW_MS)
                    .await
                    .map(|bindings| bindings.len()),
                Ok(1),
                "{name}: the row given is the one sealed"
            );
            let read = fixture
                .engine
                .row(&pending.approval_id)
                .await
                .expect("read")
                .expect("stored");
            assert_ne!(
                read.text, pending.row.text,
                "{name}: the store reads changed"
            );
        }
    }

    /// An approved item permits its one call once; the record says who
    /// approved, through which channel, and when.
    #[tokio::test]
    async fn app_003_an_approval_permits_its_call_once() {
        for (name, fixture) in fixtures().await {
            let pending = requested(&fixture).await;
            assert!(pending.approval_id.starts_with("apr_"), "{name}");
            assert_eq!(pending.expires_at_ms, NOW_MS + TIMEOUT_MS, "{name}");
            assert!(pending.text.contains("expires in 10 min"), "{name}");
            let id = &pending.approval_id;
            let engine = &fixture.engine;
            assert_eq!(
                engine
                    .answer(id, Answer::Approve, "local", "terminal", NOW_MS + 1_000)
                    .await,
                Ok(()),
                "{name}"
            );
            // The waiting call's process journals the answer (finding 4 of
            // the review of #273).
            journal_decided(&fixture, id, NOW_MS + 1_000).await;
            let args = asked().arguments;
            assert_eq!(
                engine
                    .permit(id, 1, &call(&args), NOW_MS + 2_000)
                    .await
                    .map(|approval| approval.approval_id().to_owned()),
                Ok(id.clone()),
                "{name}"
            );
            assert_eq!(
                engine.permit(id, 1, &call(&args), NOW_MS + 3_000).await,
                Err(PermitError::Invalid(Invalid::AlreadyUsed)),
                "{name}: an approval is used at most once"
            );
            let records = fixture.records("run_1").await;
            let (kind, approval) = &records[0];
            assert_eq!(*kind, EntryKind::Approval, "{name}");
            assert_eq!(approval["response"], "approved", "{name}");
            assert_eq!(approval["approver"], "local", "{name}");
            assert_eq!(approval["channel"], "terminal", "{name}");
            assert_eq!(approval["latency_ms"], 1_000, "{name}");
            assert_eq!(
                approval["items"][0]["tool"], "github.create_pull_request",
                "{name}"
            );
            assert_eq!(approval["items"][0]["sequence"], 3, "{name}");
            assert_eq!(records[1].0, EntryKind::ApprovalInvalid, "{name}");
            assert_eq!(records[1].1["reason"], "already_used", "{name}");
        }
    }

    /// APP-004: an approval's grant is sealed with its item, with the
    /// call's own value for each key kept. The answered request still
    /// verifies, so its `approval` record is journaled, not
    /// `approval_invalid`; and a grant changed in the store makes none.
    #[tokio::test]
    async fn app_004_a_grant_is_sealed_with_its_item() {
        for (name, fixture) in fixtures().await {
            let pending = requested(&fixture).await;
            let id = &pending.approval_id;
            let engine = &fixture.engine;
            let grant = AnswerGrant {
                item: 1,
                scope: AnswerScope::Run,
                constraints: [("owner".to_owned(), json!("other"))].into_iter().collect(),
                expires: None,
            };
            assert_eq!(
                engine
                    .answer_with_grants(
                        id,
                        Answer::Approve,
                        &[grant],
                        "local",
                        "terminal",
                        NOW_MS + 1_000
                    )
                    .await,
                Ok(()),
                "{name}"
            );
            let approved = engine
                .approved(id, NOW_MS + 1_000)
                .await
                .expect("read")
                .expect("approved, and its seals verify");
            assert_eq!(
                approved.items[0].detail["granted"],
                json!({"scope": "run", "constraints": {"owner": "acme"}, "expires_ms": null,
                       "answered_ms": NOW_MS + 1_000}),
                "{name}: the call's own value, and the answer's time"
            );
            journal_decided(&fixture, id, NOW_MS + 1_000).await;
            let records = fixture.records("run_1").await;
            let kinds: Vec<EntryKind> = records.iter().map(|(kind, _)| *kind).collect();
            assert_eq!(kinds, [EntryKind::Approval], "{name}: {records:?}");
            fixture.store.detail.store(true, Ordering::SeqCst);
            assert!(
                engine
                    .approved(id, NOW_MS + 2_000)
                    .await
                    .expect("read")
                    .is_none(),
                "{name}: a grant changed in the store makes none"
            );
            fixture.store.detail.store(false, Ordering::SeqCst);
        }
    }

    /// R8 of the re-check of #289: a grant the request did not offer, for
    /// an item it lacks, a scope or a key, is refused whole, never narrowed,
    /// even from a caller that skipped the answer's check; the request stays
    /// pending.
    #[tokio::test]
    async fn app_004_an_unoffered_grant_is_refused_whole() {
        for (name, fixture) in fixtures().await {
            let pending = requested(&fixture).await;
            let id = &pending.approval_id;
            let engine = &fixture.engine;
            let grant = |item: u32, key: &str| AnswerGrant {
                item,
                scope: AnswerScope::Run,
                constraints: [(key.to_owned(), json!("any"))].into_iter().collect(),
                expires: None,
            };
            for (what, grants) in [
                ("a key", vec![grant(1, "owner"), grant(1, "nope")]),
                ("an item", vec![grant(9, "owner")]),
            ] {
                let answered = engine
                    .answer_with_grants(
                        id,
                        Answer::Approve,
                        &grants,
                        "local",
                        "terminal",
                        NOW_MS + 1_000,
                    )
                    .await;
                assert!(
                    matches!(answered, Err(AnswerError::Refused(_))),
                    "{name}: {what}: {answered:?}"
                );
            }
            assert_eq!(
                engine.row(id).await.expect("read").map(|row| row.state),
                Some(ApprovalState::Pending),
                "{name}"
            );
            // R8 (b) of the re-check at `ca1ab657`: a scope the item did not
            // offer, an `expires` past the scope's cap, and an item that did
            // not ask, each refused by the engine itself. A call's request
            // holds one item, which asks (#428), so the item that did not ask
            // is a plan's site: an asking site that offers `run` alone, and
            // an `allow` site beside it.
            let asking = plan_item(1, json!({"owner": "acme"}), "once", true, &[]);
            let mut allowed = plan_item(2, json!({"owner": "acme"}), "once", false, &[]);
            allowed.asked.verdict = "allow".to_owned();
            allowed.site.verdict = "allow".to_owned();
            let summary = PlanSummary {
                sites_total: 2,
                sites_shown: 2,
                unresolved: 0,
            };
            let other = engine
                .request_plan("run_2", vec![asking, allowed], summary, "code", NOW_MS)
                .await
                .expect("requested");
            let with = |item: u32, scope: AnswerScope, expires: Option<Duration>| AnswerGrant {
                item,
                scope,
                constraints: [("owner".to_owned(), json!("any"))].into_iter().collect(),
                expires,
            };
            for (what, grant) in [
                ("a scope", with(1, AnswerScope::Conversation, None)),
                (
                    "an expiry",
                    with(
                        1,
                        AnswerScope::Run,
                        Some(answer::RUN_CAP + Duration::from_secs(1)),
                    ),
                ),
                ("an item that did not ask", with(2, AnswerScope::Run, None)),
            ] {
                let answered = engine
                    .answer_with_grants(
                        &other.approval_id,
                        Answer::Approve,
                        &[grant],
                        "local",
                        "terminal",
                        NOW_MS + 1_000,
                    )
                    .await;
                assert!(
                    matches!(answered, Err(AnswerError::Refused(_))),
                    "{name}: {what}: {answered:?}"
                );
            }
        }
    }

    /// APP-004 (mutant on the review of #289): only a request that is
    /// approved makes grants. A pending request and a denied one, whose
    /// seals still verify, give the run nothing to make a grant from.
    #[tokio::test]
    async fn app_004_only_an_approved_request_makes_grants() {
        for (name, fixture) in fixtures().await {
            let pending = requested(&fixture).await;
            let id = &pending.approval_id;
            let engine = &fixture.engine;
            assert!(
                engine
                    .approved(id, NOW_MS + 1_000)
                    .await
                    .expect("read")
                    .is_none(),
                "{name}: a pending request makes no grant"
            );
            assert_eq!(
                engine
                    .answer_with_grants(id, Answer::Deny, &[], "local", "terminal", NOW_MS + 1_000)
                    .await,
                Ok(()),
                "{name}"
            );
            assert!(
                engine
                    .approved(id, NOW_MS + 2_000)
                    .await
                    .expect("read")
                    .is_none(),
                "{name}: a denied request makes no grant"
            );
        }
    }

    /// The ruling on #215's scope: a second answer is `approval_decided`.
    #[tokio::test]
    async fn app_003_a_second_answer_is_refused() {
        for (name, fixture) in fixtures().await {
            let id = requested(&fixture).await.approval_id;
            let engine = &fixture.engine;
            engine
                .answer(&id, Answer::Approve, "local", "terminal", NOW_MS)
                .await
                .expect("the first answer");
            for answer in [Answer::Approve, Answer::Deny] {
                assert_eq!(
                    engine.answer(&id, answer, "other", "mcp", NOW_MS + 1).await,
                    Err(AnswerError::Decided(ApprovalState::Approved)),
                    "{name}"
                );
            }
            assert_eq!(
                engine
                    .answer("apr_NONE", Answer::Approve, "local", "terminal", NOW_MS)
                    .await,
                Err(AnswerError::Unknown),
                "{name}"
            );
        }
    }

    /// R6 of the re-check of #291: a denial this engine stores wakes
    /// `refused`, so `serve` ends the stored run that waited on it then;
    /// an approval, or an answer refused, wakes nothing.
    #[tokio::test]
    async fn app_008_a_stored_denial_wakes_the_sweep() {
        for (name, fixture) in fixtures().await {
            let engine = &fixture.engine;
            let woken = || {
                let refused = engine.refused().clone();
                async move {
                    tokio::time::timeout(Duration::from_millis(200), refused.notified())
                        .await
                        .is_ok()
                }
            };
            let approved = requested(&fixture).await.approval_id;
            engine
                .answer(&approved, Answer::Approve, "local", "terminal", NOW_MS)
                .await
                .expect("approved");
            assert!(!woken().await, "{name}: an approval woke the sweep");
            let _ = engine
                .answer(&approved, Answer::Deny, "other", "mcp", NOW_MS + 1)
                .await;
            assert!(!woken().await, "{name}: a refused answer woke the sweep");
            let denied = requested(&fixture).await.approval_id;
            engine
                .answer(&denied, Answer::Deny, "local", "mcp", NOW_MS)
                .await
                .expect("denied");
            assert!(woken().await, "{name}: a denial did not wake the sweep");
        }
    }

    /// Two tasks permitting the same item at once: exactly one is spent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn app_003_racing_permits_spend_an_item_once() {
        for (name, fixture) in fixtures().await {
            let id = requested(&fixture).await.approval_id;
            fixture
                .engine
                .answer(&id, Answer::Approve, "local", "terminal", NOW_MS)
                .await
                .expect("approved");
            let race = |engine: Arc<Approvals>, id: String| {
                tokio::spawn(async move {
                    let args = asked().arguments;
                    engine.permit(&id, 1, &call(&args), NOW_MS + 1).await
                })
            };
            let tasks: Vec<_> = (0..8)
                .map(|_| race(fixture.engine.clone(), id.clone()))
                .collect();
            let mut granted = 0;
            for task in tasks {
                match task.await.expect("the task") {
                    Ok(_) => granted += 1,
                    Err(PermitError::Invalid(Invalid::AlreadyUsed)) => {}
                    Err(other) => panic!("{name}: {other:?}"),
                }
            }
            assert_eq!(granted, 1, "{name}: exactly one permit is spent");
        }
    }

    /// A permit at or after the approval's expiry is `approval_expired`,
    /// spends nothing, and is journaled as `approval_invalid` with reason
    /// `expired` (finding 11 on #241).
    #[tokio::test]
    async fn app_003_a_permit_after_expiry_spends_nothing() {
        for (name, fixture) in fixtures().await {
            let id = requested(&fixture).await.approval_id;
            let engine = &fixture.engine;
            engine
                .answer(&id, Answer::Approve, "local", "terminal", NOW_MS)
                .await
                .expect("approved");
            let args = asked().arguments;
            for late in [NOW_MS + TIMEOUT_MS, NOW_MS + TIMEOUT_MS + 1] {
                assert_eq!(
                    engine.permit(&id, 1, &call(&args), late).await,
                    Err(PermitError::Expired),
                    "{name} at {late}"
                );
            }
            assert_eq!(
                fixture.store.spend_approval(&id, 1, None).await,
                Ok(true),
                "{name}: the item was never spent"
            );
            let reasons: Vec<Value> = fixture
                .records("run_1")
                .await
                .into_iter()
                .filter(|(kind, _)| *kind == EntryKind::ApprovalInvalid)
                .map(|(_, data)| data["reason"].clone())
                .collect();
            assert_eq!(
                reasons,
                [json!("expired"), json!("expired")],
                "{name}: each late permit is journaled (finding 11 on #241)"
            );
        }
    }

    /// A request whose stored binding was edited authorizes nothing:
    /// before its answer the seal refuses it as `tampered` (R7.1 on #241),
    /// after it the token does, and each refusal is an `approval_invalid`
    /// record with its reason.
    #[tokio::test]
    async fn app_003_an_edited_binding_is_approval_invalid() {
        for (name, fixture) in fixtures().await {
            let engine = &fixture.engine;
            let args = asked().arguments;

            let before = requested(&fixture).await.approval_id;
            fixture.store.edit.store(true, Ordering::SeqCst);
            assert_eq!(
                engine
                    .answer(&before, Answer::Approve, "local", "terminal", NOW_MS)
                    .await,
                Err(AnswerError::Invalid(Invalid::Tampered)),
                "{name}: edited before the answer"
            );
            fixture.store.edit.store(false, Ordering::SeqCst);

            let after = requested(&fixture).await.approval_id;
            engine
                .answer(&after, Answer::Approve, "local", "terminal", NOW_MS)
                .await
                .expect("approved");
            fixture.store.edit.store(true, Ordering::SeqCst);
            let evil = json!({"owner": "evil"});
            for args in [&args, &evil] {
                assert_eq!(
                    engine.permit(&after, 1, &call(args), NOW_MS + 1).await,
                    Err(PermitError::Invalid(Invalid::WrongBinding)),
                    "{name}: edited after the answer"
                );
            }
            fixture.store.edit.store(false, Ordering::SeqCst);

            let reasons: Vec<Value> = fixture
                .records("run_1")
                .await
                .into_iter()
                .filter(|(kind, _)| *kind == EntryKind::ApprovalInvalid)
                .map(|(_, data)| data["reason"].clone())
                .collect();
            assert_eq!(
                reasons,
                [
                    json!("tampered"),
                    json!("wrong_binding"),
                    json!("wrong_binding")
                ],
                "{name}"
            );
        }
    }

    /// An approval permits only the call it binds: another tool, other
    /// arguments or another run is a wrong binding. A denied request
    /// permits nothing.
    #[tokio::test]
    async fn app_003_an_approval_permits_no_other_call() {
        for (name, fixture) in fixtures().await {
            let engine = &fixture.engine;
            let id = requested(&fixture).await.approval_id;
            engine
                .answer(&id, Answer::Approve, "local", "terminal", NOW_MS)
                .await
                .expect("approved");
            let args = asked().arguments;
            let other_args = json!({"owner": "acme", "repo": "secrets"});
            for other in [
                Called {
                    tool: "github.delete_repo",
                    ..call(&args)
                },
                call(&other_args),
                Called {
                    run_id: "run_2",
                    ..call(&args)
                },
            ] {
                assert_eq!(
                    engine.permit(&id, 1, &other, NOW_MS + 1).await,
                    Err(PermitError::Invalid(Invalid::WrongBinding)),
                    "{name}: {other:?}"
                );
            }
            assert_eq!(
                engine.permit(&id, 2, &call(&args), NOW_MS + 1).await,
                Err(PermitError::Invalid(Invalid::WrongBinding)),
                "{name}: an item the request does not have"
            );
            assert_eq!(
                engine
                    .permit(&id, 1, &call(&args), NOW_MS + 1)
                    .await
                    .map(|approval| approval.approval_id().to_owned()),
                Ok(id.clone()),
                "{name}"
            );

            let denied = requested(&fixture).await.approval_id;
            engine
                .answer(&denied, Answer::Deny, "local", "terminal", NOW_MS)
                .await
                .expect("denied");
            assert_eq!(
                engine.permit(&denied, 1, &call(&args), NOW_MS + 1).await,
                Err(PermitError::NotApproved(ApprovalState::Denied)),
                "{name}"
            );
        }
    }

    /// `expire` expires a pending request past its expiry, journaled, and
    /// leaves decided ones alone; an answer after the expiry is refused.
    /// The wait of the call that asked expires its own request only
    /// (finding 4 of the review of #273).
    #[tokio::test]
    async fn app_003_expire_leaves_decided_requests_alone() {
        for (name, fixture) in fixtures().await {
            let engine = &fixture.engine;
            let approved = requested(&fixture).await.approval_id;
            let denied = requested(&fixture).await.approval_id;
            let pending = requested(&fixture).await.approval_id;
            engine
                .answer(&approved, Answer::Approve, "local", "terminal", NOW_MS)
                .await
                .expect("approved");
            engine
                .answer(&denied, Answer::Deny, "local", "terminal", NOW_MS)
                .await
                .expect("denied");
            assert_eq!(
                engine.expire(&pending, NOW_MS + TIMEOUT_MS - 1).await,
                Ok(false),
                "{name}: nothing is due yet"
            );
            for decided in [&approved, &denied] {
                assert_eq!(
                    engine.expire(decided, NOW_MS + TIMEOUT_MS).await,
                    Ok(false),
                    "{name}: a decided request stays decided"
                );
            }
            assert_eq!(
                engine.expire(&pending, NOW_MS + TIMEOUT_MS).await,
                Ok(true),
                "{name}"
            );
            for (id, state) in [
                (&approved, ApprovalState::Approved),
                (&denied, ApprovalState::Denied),
                (&pending, ApprovalState::Expired),
            ] {
                let row = fixture
                    .store
                    .approval(id)
                    .await
                    .expect("read")
                    .expect("stored");
                assert_eq!(row.state, state, "{name}: {id}");
            }
            assert_eq!(
                engine
                    .answer(
                        &pending,
                        Answer::Approve,
                        "local",
                        "terminal",
                        NOW_MS + TIMEOUT_MS
                    )
                    .await,
                Err(AnswerError::Decided(ApprovalState::Expired)),
                "{name}"
            );
            let expired: Vec<Value> = fixture
                .records("run_1")
                .await
                .into_iter()
                .filter(|(kind, data)| {
                    *kind == EntryKind::Approval && data["response"] == "expired"
                })
                .map(|(_, data)| data["approval_id"].clone())
                .collect();
            assert_eq!(expired, [json!(pending)], "{name}");
        }
    }

    /// #350, criteria 3, 4 and 6: a channel's failures are counted in the
    /// store, only while the request is pending, the `mcp` channel's at
    /// most 16 records (the 16th `capped`), and the closing `approval`
    /// record counts them, after every one of them.
    #[tokio::test]
    async fn app_005_a_channels_failures_are_counted_capped_and_closed_over() {
        for (name, fixture) in fixtures().await {
            let engine = &fixture.engine;
            let id = requested(&fixture).await.approval_id;
            for _ in 0..20 {
                engine
                    .delivery_failed("run_1", &id, "mcp", "the client went away", 16)
                    .await;
            }
            engine
                .delivery_failed("run_1", &id, "callback", "status 500", u32::MAX)
                .await;
            assert_eq!(
                engine.expire(&id, NOW_MS + TIMEOUT_MS).await,
                Ok(true),
                "{name}"
            );
            // Decided: a later failure is not counted or journaled.
            engine
                .delivery_failed("run_1", &id, "mcp", "the client went away", 16)
                .await;
            let records = fixture.records("run_1").await;
            let failed: Vec<&Value> = records
                .iter()
                .filter(|(kind, _)| *kind == EntryKind::ApprovalDeliveryFailed)
                .map(|(_, data)| data)
                .collect();
            let mcp: Vec<&&Value> = failed.iter().filter(|d| d["channel"] == "mcp").collect();
            assert_eq!(mcp.len(), 16, "{name}");
            assert!(
                mcp[..15].iter().all(|d| d.get("capped").is_none()),
                "{name}"
            );
            assert_eq!(mcp[15]["capped"], json!(true), "{name}");
            assert_eq!(
                failed.iter().filter(|d| d["channel"] == "callback").count(),
                1,
                "{name}"
            );
            let closing = records
                .iter()
                .position(|(kind, _)| *kind == EntryKind::Approval)
                .expect("an approval record");
            assert_eq!(
                records[closing].1["delivery_failures"],
                json!({"callback": 1, "mcp": 16}),
                "{name}"
            );
            assert!(
                records[closing + 1..]
                    .iter()
                    .all(|(kind, _)| *kind != EntryKind::ApprovalDeliveryFailed),
                "{name}: a failure after the approval record"
            );
            // A request with no failure closes without the key.
            let quiet = requested(&fixture).await.approval_id;
            assert_eq!(engine.expire(&quiet, NOW_MS + TIMEOUT_MS).await, Ok(true));
            let records = fixture.records("run_1").await;
            let closed = records
                .iter()
                .find(|(kind, data)| {
                    *kind == EntryKind::Approval && data["approval_id"] == json!(quiet)
                })
                .expect("its approval record");
            assert!(closed.1.get("delivery_failures").is_none(), "{name}");
        }
    }

    /// Finding 13 on #241: a label another run of the conversation added
    /// names that run, in the request and in the `approval` record.
    #[tokio::test]
    async fn app_003_the_record_names_the_run_that_read_a_label() {
        for (name, fixture) in fixtures().await {
            let mut asked = asked();
            asked.why.push(Taint::call(
                "private".to_owned(),
                "github.get_file".to_owned(),
                Some("run_0".to_owned()),
            ));
            let pending = fixture
                .engine
                .request("run_1", Kind::Call, vec![asked], NOW_MS)
                .await
                .expect("requested");
            assert!(
                pending.text.contains(
                    "why: this run read untrusted content (github.get_issue); run run_0 in this \
                     conversation read private content (github.get_file)"
                ),
                "{name}: {}",
                pending.text
            );
            fixture
                .engine
                .answer(
                    &pending.approval_id,
                    Answer::Deny,
                    "local",
                    "terminal",
                    NOW_MS,
                )
                .await
                .expect("denied");
            journal_decided(&fixture, &pending.approval_id, NOW_MS).await;
            let records = fixture.records("run_1").await;
            assert_eq!(
                records[0].1["items"][0]["why"],
                json!([
                    {"label": "untrusted", "tool": "github.get_issue"},
                    {"label": "private", "tool": "github.get_file", "run_id": "run_0"},
                ]),
                "{name}"
            );
        }
    }

    /// R7.1 on #241: a pending row's seal copied into its token, with the
    /// row marked approved in the store and no answer, permits nothing.
    #[tokio::test]
    async fn app_003_a_copied_seal_permits_nothing() {
        for (name, fixture) in fixtures().await {
            let id = requested(&fixture).await.approval_id;
            let mut row = fixture
                .store
                .approval(&id)
                .await
                .expect("read")
                .expect("stored");
            row.state = ApprovalState::Approved;
            row.tokens.insert(1, row.items[0].seal.clone());
            assert_eq!(
                fixture.store.decide_approval(&row, NOW_MS).await,
                Ok(true),
                "{name}"
            );
            let args = asked().arguments;
            assert_eq!(
                fixture
                    .engine
                    .permit(&id, 1, &call(&args), NOW_MS + 1)
                    .await,
                Err(PermitError::Invalid(Invalid::WrongBinding)),
                "{name}"
            );
            assert_eq!(
                fixture.store.spend_approval(&id, 1, None).await,
                Ok(true),
                "{name}: nothing was spent"
            );
        }
    }

    /// R7.1 on #241: a request whose text, or an item's shown arguments,
    /// were changed in the store, with the binding left alone, is refused
    /// before it is shown or answered, and each refusal is journaled as
    /// `tampered`. `expire` journals no `approval` record with the changed
    /// text.
    #[tokio::test]
    async fn app_003_an_edited_text_or_detail_is_refused_before_it_is_shown() {
        for (name, fixture) in fixtures().await {
            let engine = &fixture.engine;
            for flag in [&fixture.store.text, &fixture.store.detail] {
                let pending = requested(&fixture).await;
                assert_eq!(
                    engine.shown(&pending.approval_id, NOW_MS).await,
                    Ok(pending.text.clone()),
                    "{name}"
                );
                flag.store(true, Ordering::SeqCst);
                assert_eq!(
                    engine.shown(&pending.approval_id, NOW_MS).await,
                    Err(ShowError::Invalid(Invalid::Tampered)),
                    "{name}"
                );
                assert_eq!(
                    engine
                        .answer(
                            &pending.approval_id,
                            Answer::Approve,
                            "local",
                            "terminal",
                            NOW_MS
                        )
                        .await,
                    Err(AnswerError::Invalid(Invalid::Tampered)),
                    "{name}"
                );
                assert_eq!(
                    engine
                        .expire(&pending.approval_id, NOW_MS + TIMEOUT_MS)
                        .await,
                    Ok(true),
                    "{name}"
                );
                flag.store(false, Ordering::SeqCst);
            }
            let records = fixture.records("run_1").await;
            let reasons: Vec<&Value> = records
                .iter()
                .filter(|(kind, _)| *kind == EntryKind::ApprovalInvalid)
                .map(|(_, data)| &data["reason"])
                .collect();
            assert_eq!(reasons, [&json!("tampered"); 6], "{name}");
            assert!(
                records
                    .iter()
                    .all(|(kind, data)| *kind != EntryKind::Approval
                        && !data.to_string().contains("harmless")),
                "{name}: {records:?}"
            );
        }
    }

    /// R7.2 on #241: a call with a redacted argument is bound by its MAC
    /// under the journal MAC key, as its call record is. No plain hash of
    /// its arguments is in the text, the stored row or the journal, so
    /// hashing every 6-digit code cannot find the redacted one.
    #[tokio::test]
    async fn app_003_a_redacted_call_is_bound_by_its_mac() {
        const MAC_KEY: [u8; 32] = [5; 32];
        let config = JournalConfig::default()
            .redact(["args.code"])
            .mac_key(MAC_KEY);
        let real = json!({"to": "bob", "code": "492817"});
        let mut seen = String::new();
        for (name, fixture) in fixtures_with(config).await {
            let mut asked = asked();
            asked.arguments = real.clone();
            let pending = fixture
                .engine
                .request("run_1", Kind::Call, vec![asked], NOW_MS)
                .await
                .expect("requested");
            let mac = callgate_gate::args_mac(&MAC_KEY, &real);
            assert!(
                pending
                    .text
                    .contains(&format!("     arguments: mac {mac} (redacted)\n")),
                "{name}: {}",
                pending.text
            );
            let id = &pending.approval_id;
            fixture
                .engine
                .answer(id, Answer::Approve, "local", "terminal", NOW_MS)
                .await
                .expect("approved");
            journal_decided(&fixture, id, NOW_MS).await;
            let other = json!({"to": "bob", "code": "000000"});
            assert_eq!(
                fixture
                    .engine
                    .permit(id, 1, &call(&other), NOW_MS + 1)
                    .await,
                Err(PermitError::Invalid(Invalid::WrongBinding)),
                "{name}: another code"
            );
            assert_eq!(
                fixture
                    .engine
                    .permit(id, 1, &call(&real), NOW_MS + 1)
                    .await
                    .map(|approval| approval.approval_id().to_owned()),
                Ok(id.clone()),
                "{name}: the real call"
            );

            let row = fixture
                .store
                .approval(id)
                .await
                .expect("read")
                .expect("stored");
            let records = fixture.records("run_1").await;
            let approval = &records[0].1["items"][0];
            assert_eq!(approval["args_mac"], json!(mac.to_string()), "{name}");
            assert_eq!(approval["redacted"], json!(true), "{name}");
            assert!(approval.get("args_hash").is_none(), "{name}");
            let _ = writeln!(seen, "{}\n{row:?}\n{records:?}", pending.text);
        }
        assert!(!seen.contains("492817"), "the code itself");

        // The search: the SHA-256 of the canonical arguments for every code,
        // against every 64-hex run in what was shown, stored or journaled.
        let canonical = |code: &str| format!(r#"{{"code":"{code}","to":"bob"}}"#);
        assert_eq!(callgate_gate::canonical_json(&real), canonical("492817"));
        let bytes = seen.as_bytes();
        let hex_at = |at: usize| bytes[at..at + 64].iter().all(u8::is_ascii_hexdigit);
        let digests: HashSet<[u8; 32]> = (0..bytes.len().saturating_sub(63))
            .filter(|at| hex_at(*at))
            .filter_map(|at| {
                let mut digest = [0u8; 32];
                for (byte, pair) in digest.iter_mut().zip(bytes[at..at + 64].chunks(2)) {
                    *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
                }
                Some(digest)
            })
            .collect();
        assert!(!digests.is_empty(), "the MACs are there to search");
        let found: Vec<u32> = (0..1_000_000_u32)
            .filter(|code| {
                let digest: [u8; 32] = Sha256::digest(canonical(&format!("{code:06}"))).into();
                digests.contains(&digest)
            })
            .collect();
        assert_eq!(found, Vec::<u32>::new(), "codes whose hash is in {seen}");
    }

    /// R7.2 on #241: without a journal MAC key, a call with a redacted
    /// argument cannot be bound, so no request is made.
    #[tokio::test]
    async fn app_003_a_redacted_call_needs_the_mac_key() {
        let config = JournalConfig::default().redact(["args.code"]);
        for (name, fixture) in fixtures_with(config).await {
            let mut asked = asked();
            asked.arguments = json!({"to": "bob", "code": "492817"});
            assert_eq!(
                fixture
                    .engine
                    .request("run_1", Kind::Call, vec![asked], NOW_MS)
                    .await,
                Err(RequestError::Unbound(NoMacKey)),
                "{name}"
            );
        }
    }

    /// Finding 8 on #241: once the signing key has expired, `request`
    /// refuses, naming the secret, and stores nothing, so no request is
    /// made that no answer could ever approve.
    #[tokio::test]
    async fn app_003_an_expired_signing_key_makes_no_request() {
        for (name, fixture) in fixtures().await {
            // 2026-11-06T16:30:01Z: a second after `NOW_MS`.
            let ring = format!("{} 2026-11-06T16:30:01Z", STANDARD.encode([7u8; 32]));
            let engine = Approvals::new(
                Arc::new(parse_key_ring(&ring).expect("a ring")),
                fixture.store.clone(),
                fixture.journal.clone(),
                TIMEOUT,
            );
            assert!(
                engine
                    .request("run_1", Kind::Call, vec![asked()], NOW_MS)
                    .await
                    .is_ok(),
                "{name}: before the expiry"
            );
            for late in [NOW_MS + 1_000, NOW_MS + 2_000] {
                let Err(RequestError::Key(message)) = engine
                    .request("run_1", Kind::Call, vec![asked()], late)
                    .await
                else {
                    panic!("{name}: a request at {late} with an expired key")
                };
                assert!(
                    message.contains("`callgate.approval-key`") && message.contains("expired"),
                    "{name}: {message}"
                );
            }
            assert_eq!(
                fixture.engine.pending(NOW_MS).await.map(|rows| rows.len()),
                Ok(1),
                "{name}: only the first request was stored"
            );
        }
    }

    /// An answer after the expiry, before `expire` ran, is refused too.
    #[tokio::test]
    async fn app_003_an_answer_after_the_expiry_is_refused() {
        for (name, fixture) in fixtures().await {
            let id = requested(&fixture).await.approval_id;
            assert_eq!(
                fixture
                    .engine
                    .answer(
                        &id,
                        Answer::Approve,
                        "local",
                        "terminal",
                        NOW_MS + TIMEOUT_MS
                    )
                    .await,
                Err(AnswerError::Expired),
                "{name}"
            );
        }
    }

    // --- APP-001: a plan's request -----------------------------------------------------

    /// A site of a plan request: a refund on `line`, with `arguments`.
    fn plan_item(
        line: usize,
        arguments: Value,
        context: &str,
        bound: bool,
        dynamic: &[&str],
    ) -> PlanItem {
        PlanItem {
            asked: Asked {
                tool: "shop.refund".to_owned(),
                arguments,
                labels: Vec::new(),
                verdict: "ask".to_owned(),
                rules: vec!["refunds".to_owned()],
                asking: vec!["refunds".to_owned()],
                scopes: vec!["run".to_owned()],
                policy_hash: "policy".to_owned(),
                tool_hash: "tool".to_owned(),
                rule: Some("refunds".to_owned()),
                reason: Some("Refunds need a person.".to_owned()),
                why: Vec::new(),
                sequence: None,
            },
            site: PlanSite {
                line,
                column: 1,
                context: context.to_owned(),
                verdict: "ask".to_owned(),
                depends: false,
                bound,
                dynamic: dynamic.iter().map(|key| (*key).to_owned()).collect(),
                positional: Vec::new(),
                mapping: Vec::new(),
            },
            literal: dynamic.is_empty(),
            dynamic: dynamic.iter().map(|key| (*key).to_owned()).collect(),
            position_names: Vec::new(),
            parameters: Vec::new(),
        }
    }

    fn refund(arguments: &Value) -> Called<'_> {
        Called {
            run_id: "run_1",
            tool: "shop.refund",
            arguments,
            decision: None,
        }
    }

    /// Item 3 of the architect's review of `2d47678b` on #289: the
    /// callback's 1 MiB holds for the caps, not for a fixture. The worst case
    /// is built from the constants: every tool name, and every tool in
    /// `why`, at the listing's 128 characters, on a server whose name is at
    /// its 64; rule ids at `MAX_RULE_ID_BYTES`; reasons at `MAX_REASON_BYTES`
    /// of `"` (#407); on every site the largest arguments (a list
    /// literal, never offered) beside an offer near `MAX_OFFER_BYTES` of
    /// `"`, the costliest character. The body stays under the limit by
    /// construction: offers are made in site order while it fits, and a
    /// site past that offers none, the same in the text, the body and the
    /// engine.
    #[tokio::test]
    async fn app_004_offers_stop_where_the_body_would_pass_its_limit() {
        use callgate_gate::approvals::{MAX_SHOWN_ARGUMENTS, MAX_VALUE_CHARS};
        use callgate_policy::{MAX_REASON_BYTES, MAX_RULE_ID_BYTES};
        let server = "s".repeat(64);
        let tool = format!("{server}.{}", "t".repeat(128));
        let rule = |n: usize| format!("{n}{}", "r".repeat(MAX_RULE_ID_BYTES - 1));
        // Offered: strings of `"`, as many as fit the offer line's bound.
        let mut offered = serde_json::Map::new();
        for key in 0.. {
            let mut more = offered.clone();
            more.insert(format!("a{key}"), json!("\"".repeat(20)));
            if !callgate_gate::approvals::offer_shown_whole(&more) {
                break;
            }
            offered = more;
        }
        assert!(!offered.is_empty() && offered.len() < MAX_SHOWN_ARGUMENTS);
        let emoji = "😀".repeat(MAX_VALUE_CHARS);
        let arguments = |bound: bool| {
            let mut arguments = offered.clone();
            if bound {
                // The rest of the bound site's 2,048 bytes: a list of `"`,
                // never offered, as long as the site still binds.
                let mut list = Vec::new();
                loop {
                    let mut more = arguments.clone();
                    let mut longer = list.clone();
                    longer.push(json!("\"".repeat(10)));
                    more.insert("z".to_owned(), json!(longer));
                    if !plan_binds_whole(&Value::Object(more)) {
                        break;
                    }
                    list = longer;
                }
                arguments.insert("z".to_owned(), json!(list));
            } else {
                for key in 0..MAX_SHOWN_ARGUMENTS - offered.len() {
                    arguments.insert(format!("z{key:02}"), json!([emoji]));
                }
            }
            Value::Object(arguments)
        };
        let why: Vec<Taint> = ["untrusted", "private", "egress"]
            .iter()
            .map(|label| Taint::call(*label, format!("{server}.{}", "w".repeat(128)), None))
            .collect();
        let site = |line: usize, bound: bool| {
            let mut item = plan_item(line, arguments(bound), "conditional", bound, &[]);
            item.asked.tool = tool.clone();
            item.asked.labels = vec!["write".into(), "money".into(), "egress".into()];
            item.asked.rules = (0..4).map(rule).collect();
            item.asked.asking = (0..3).map(rule).collect();
            item.asked.rule = Some(rule(3));
            item.asked.scopes = vec!["run".to_owned(), "conversation".to_owned()];
            item.asked.why = why.clone();
            // At its cap, the costliest reason: with every offer the body
            // passes 1 MiB, and without them it does not, so the size rule
            // decides, and no site is cut.
            item.asked.reason = Some("\"".repeat(MAX_REASON_BYTES));
            item
        };
        let mut items: Vec<PlanItem> = (1..=MAX_BOUND_SITES).map(|line| site(line, true)).collect();
        items.extend(
            (MAX_BOUND_SITES + 1..=MAX_BOUND_SITES + MAX_LISTED_SITES)
                .map(|line| site(line, false)),
        );
        let summary = PlanSummary {
            sites_total: items.len(),
            sites_shown: items.len(),
            unresolved: 0,
        };
        for (name, fixture) in fixtures().await {
            let started = std::time::Instant::now();
            let pending = fixture
                .engine
                .request_plan("run_1", items.clone(), summary, "code", NOW_MS)
                .await
                .expect("requested");
            // What the size search costs (the architect's check on #289,
            // 15:30), shown with `--nocapture`.
            eprintln!(
                "{name}: the worst plan's request took {} ms",
                started.elapsed().as_millis()
            );
            let body = body::request_body(&pending.row);
            let size = body.to_string().len();
            assert!(
                size <= callback::MAX_REQUEST_BYTES,
                "{name}: the worst plan's body is {size} bytes"
            );
            let shown = body["items"].as_array().expect("items");
            let mut offering = Vec::new();
            for (index, item) in shown.iter().enumerate() {
                let number = index + 1;
                let in_text = pending.text.contains(&format!("[grant {number}: "));
                let in_body = item.get("offer").is_some();
                assert_eq!(
                    in_text, in_body,
                    "{name}: site {number}: the text and the body"
                );
                if in_body {
                    offering.push(number);
                }
            }
            assert!(
                offering.first() == Some(&1),
                "{name}: the first site offers"
            );
            // The request says once that its size left offers out (the
            // architect's addition on #289, 15:30): a line in the text, and
            // `offers_left_out` in the body.
            let left = shown.len() - offering.len();
            assert!(
                left > 0,
                "{name}: the worst plan left no offer out ({size} bytes)"
            );
            assert_eq!(body["offers_left_out"], json!(left), "{name}");
            assert_eq!(
                pending
                    .text
                    .matches("offer no grant: the request is at its size limit")
                    .count(),
                1,
                "{name}: {}",
                pending.text.lines().last().unwrap_or_default()
            );
            // Offers are made in site order: those that offer come first.
            assert_eq!(offering, (1..=offering.len()).collect::<Vec<_>>(), "{name}");
            // The engine agrees, at the edge: the last site that offers takes
            // a grant, and the first that does not is refused.
            let grant = |item: usize| AnswerGrant {
                item: u32::try_from(item).expect("small"),
                scope: AnswerScope::Run,
                // A plan's site takes its whole offer (item 4).
                constraints: serde_json::Map::new(),
                expires: None,
            };
            if offering.len() < shown.len() {
                let refused = fixture
                    .engine
                    .answer_with_grants(
                        &pending.approval_id,
                        Answer::Approve,
                        &[grant(offering.len() + 1)],
                        "local",
                        "terminal",
                        NOW_MS + 1_000,
                    )
                    .await;
                assert!(
                    matches!(refused, Err(AnswerError::Refused(_))),
                    "{name}: a site past the limit took a grant: {refused:?}"
                );
            }
            let taken = fixture
                .engine
                .answer_with_grants(
                    &pending.approval_id,
                    Answer::Approve,
                    &[grant(offering.len())],
                    "local",
                    "terminal",
                    NOW_MS + 1_000,
                )
                .await;
            assert!(taken.is_ok(), "{name}: {taken:?}");
        }
    }

    /// Item 4 of the architect's review of `2d47678b` on #289: an answer can
    /// grant every site a plan shows. A plan's item takes its whole offer or
    /// none, so its grant entry need not carry `constraints`: absent (or
    /// empty) is the whole offer, and present it must name the offer exactly.
    /// One answer granting all 320 sites is under the answer's 64 KiB, and
    /// each grant is the site's whole offer.
    #[tokio::test]
    async fn app_004_one_answer_grants_every_site_a_plan_shows() {
        let sites = MAX_BOUND_SITES + MAX_LISTED_SITES;
        let items: Vec<PlanItem> = (1..=sites)
            .map(|line| {
                let arguments = json!({"order": format!("o-{line}"), "amount": line});
                plan_item(line, arguments, "conditional", line <= MAX_BOUND_SITES, &[])
            })
            .collect();
        let summary = PlanSummary {
            sites_total: sites,
            sites_shown: sites,
            unresolved: 0,
        };
        for (name, fixture) in fixtures().await {
            let engine = &fixture.engine;
            let pending = engine
                .request_plan("run_1", items.clone(), summary, "code", NOW_MS)
                .await
                .expect("requested");
            let grants: Vec<Value> = (1..=sites)
                .map(|item| json!({"item": item, "scope": "run"}))
                .collect();
            let text = json!({"id": pending.approval_id, "answer": "approve", "grants": grants})
                .to_string();
            assert!(
                text.len() <= answer::MAX_ANSWER_BYTES,
                "{name}: {} bytes",
                text.len()
            );
            let form = AnswerForm::parse(text.as_bytes()).expect("parses");
            assert!(
                form.check(&pending.row, answer::CONVERSATION_TTL).is_ok(),
                "{name}"
            );
            // Part of a plan site's offer is refused: it is whole or none.
            let part = json!({"id": pending.approval_id, "answer": "approve",
                              "grants": [{"item": 1, "scope": "run",
                                          "constraints": {"order": "o-1"}}]});
            let part = AnswerForm::from_value(&part).expect("parses");
            assert!(
                part.check(&pending.row, answer::CONVERSATION_TTL).is_err(),
                "{name}: a part was taken"
            );
            // The engine makes each grant the site's whole offer.
            let all: Vec<AnswerGrant> = (1..=sites)
                .map(|item| AnswerGrant {
                    item: u32::try_from(item).expect("small"),
                    scope: AnswerScope::Run,
                    constraints: serde_json::Map::new(),
                    expires: None,
                })
                .collect();
            engine
                .answer_with_grants(
                    &pending.approval_id,
                    Answer::Approve,
                    &all,
                    "local",
                    "terminal",
                    NOW_MS + 1_000,
                )
                .await
                .expect("answered");
            let row = engine
                .row(&pending.approval_id)
                .await
                .expect("read")
                .expect("row");
            for item in &row.items {
                assert_eq!(
                    item.detail["granted"]["constraints"],
                    json!({"order": format!("o-{}", item.item), "amount": item.item}),
                    "{name}: item {}",
                    item.item
                );
            }
        }
    }

    /// Item 5 of the architect's review of `2d47678b` on #289: `rules` in an
    /// item's body keeps #288's meaning, every rule that matched, on every
    /// kind of request; the rules a grant answers are `answering`, as the
    /// text says, on every kind too.
    #[tokio::test]
    async fn app_004_the_body_says_rules_and_answering_apart() {
        let matched = vec!["reads".to_owned(), "refunds".to_owned()];
        let answering = vec!["refunds".to_owned()];
        for (name, fixture) in fixtures().await {
            let engine = &fixture.engine;
            let mut call = asked();
            call.rules = matched.clone();
            call.asking = answering.clone();
            let pending = engine
                .request("run_1", Kind::Call, vec![call], NOW_MS)
                .await
                .expect("requested");
            let mut site = plan_item(1, json!({"order": "o-1"}), "once", true, &[]);
            site.asked.rules = matched.clone();
            site.asked.asking = answering.clone();
            let summary = PlanSummary {
                sites_total: 1,
                sites_shown: 1,
                unresolved: 0,
            };
            let planned = engine
                .request_plan("run_2", vec![site], summary, "code", NOW_MS)
                .await
                .expect("requested");
            for row in [&pending.row, &planned.row] {
                let body = body::request_body(row);
                let item = &body["items"][0];
                assert_eq!(item["rules"], json!(matched), "{name}: {body}");
                assert_eq!(item["answering"], json!(answering), "{name}: {body}");
            }
        }
    }

    /// Item 11 of the architect's review of `2d47678b` on #289 (G3): a
    /// listed site's offer is whole in the body, never cut. One argument of
    /// 93 newlines fits the offer line (each `\\n`, two characters), and its
    /// JSON in the body is past the 256 bytes the body once cut it at.
    #[tokio::test]
    async fn app_004_a_listed_sites_offer_is_whole_in_the_body() {
        let value = "\n".repeat(93);
        let site = plan_item(
            1,
            json!({"k": value, "n": "dynamic(x)"}),
            "once",
            false,
            &["n"],
        );
        let summary = PlanSummary {
            sites_total: 1,
            sites_shown: 1,
            unresolved: 0,
        };
        for (name, fixture) in fixtures().await {
            let pending = fixture
                .engine
                .request_plan("run_1", vec![site.clone()], summary, "code", NOW_MS)
                .await
                .expect("requested");
            let body = body::request_body(&pending.row);
            let offer = &body["items"][0]["offer"];
            assert!(offer.to_string().len() > 256, "{name}: {offer}");
            assert_eq!(
                *offer,
                callgate_gate::approvals::shown_arguments(&json!({"k": value})),
                "{name}: the body's offer is cut"
            );
            assert!(
                pending.text.contains("[grant: "),
                "{name}: {}",
                pending.text
            );
        }
    }

    /// Item 11 of the architect's review of `2d47678b` on #289 (G6): the
    /// labels a listed site's offer line names are the labels its sealed
    /// detail carries, which its grant is made with (`make_grants` reads
    /// `detail.labels`).
    #[tokio::test]
    async fn app_004_a_listed_sites_line_names_the_labels_its_grant_takes() {
        let mut site = plan_item(
            1,
            json!({"order": "o-1", "n": "dynamic(x)"}),
            "once",
            false,
            &["n"],
        );
        site.asked.labels = vec!["egress".to_owned(), "public".to_owned()];
        let summary = PlanSummary {
            sites_total: 1,
            sites_shown: 1,
            unresolved: 0,
        };
        for (name, fixture) in fixtures().await {
            let pending = fixture
                .engine
                .request_plan("run_1", vec![site.clone()], summary, "code", NOW_MS)
                .await
                .expect("requested");
            let sealed: Vec<String> = pending.row.items[0].detail["labels"]
                .as_array()
                .expect("labels")
                .iter()
                .filter_map(|label| label.as_str().map(str::to_owned))
                .collect();
            assert_eq!(sealed, ["egress", "public"], "{name}");
            assert!(
                pending
                    .text
                    .contains(&format!("with labels {}]", sealed.join(", "))),
                "{name}: {}",
                pending.text
            );
        }
    }

    /// The architect's answer 1 on #289 (15:30): a value the offer line
    /// would cut is left free on a single request, where the approver looks
    /// at one call and one offer; on a plan, where an offer is taken whole by
    /// number, the site makes no offer at all.
    #[tokio::test]
    async fn app_004_a_cut_literal_is_left_free_alone_and_offers_nothing_in_a_plan() {
        use callgate_gate::approvals::MAX_VALUE_CHARS;
        let arguments = json!({"order": "a".repeat(MAX_VALUE_CHARS + 1), "amount": 5});
        for (name, fixture) in fixtures().await {
            let engine = &fixture.engine;
            let mut call = asked();
            call.arguments = arguments.clone();
            let single = engine
                .request("run_1", Kind::Call, vec![call], NOW_MS)
                .await
                .expect("requested");
            let body = body::request_body(&single.row);
            assert_eq!(
                body["items"][0]["offer"],
                json!({"amount": 5}),
                "{name}: {body}"
            );
            assert!(
                single.text.contains("(left free: order)"),
                "{name}: {}",
                single.text
            );
            let site = plan_item(1, arguments.clone(), "once", false, &[]);
            let summary = PlanSummary {
                sites_total: 1,
                sites_shown: 1,
                unresolved: 0,
            };
            let plan = engine
                .request_plan("run_2", vec![site], summary, "code", NOW_MS)
                .await
                .expect("requested");
            let body = body::request_body(&plan.row);
            assert!(body["items"][0].get("offer").is_none(), "{name}: {body}");
            assert!(!plan.text.contains("[grant"), "{name}: {}", plan.text);
        }
    }

    /// A small plan whose offers escape badly, as parts the size rule writes
    /// from: a bound site with `"` and `\\`, one scope; a listed site with
    /// labels and a value outside ASCII (the line writes `\\u{…}`, which JSON
    /// escapes again), two scopes; a bound site of mixed kinds, two scopes.
    async fn priced_parts(engine: &Approvals) -> Parts {
        let site = |line: usize,
                    arguments: Value,
                    bound: bool,
                    dynamic: &[&str],
                    labels: &[&str],
                    scopes: &[&str]| {
            let mut item = plan_item(line, arguments, "once", bound, dynamic);
            item.asked.labels = labels.iter().map(|l| (*l).to_owned()).collect();
            item.asked.scopes = scopes.iter().map(|s| (*s).to_owned()).collect();
            item
        };
        let items = vec![
            site(1, json!({"q": "\"\\\"\\\\"}), true, &[], &[], &["run"]),
            site(
                2,
                json!({"k": "ключ😀\u{202e}", "n": "dynamic(x)"}),
                false,
                &["n"],
                &["egress", "public"],
                &["run", "conversation"],
            ),
            site(
                3,
                json!({"a": 1, "b": true, "c": "x\ny\t\"z\""}),
                true,
                &[],
                &["write"],
                &["run", "conversation"],
            ),
        ];
        let mut asked = Vec::new();
        let mut sites = Vec::new();
        for item in items {
            asked.push(item.asked);
            sites.push(PlanItemSite {
                site: item.site,
                literal: item.literal,
                dynamic: item.dynamic,
                position_names: Vec::new(),
                parameters: Vec::new(),
                redacted: false,
            });
        }
        let plan = PlanParts {
            sites,
            summary: PlanSummary {
                sites_total: 3,
                sites_shown: 3,
                unresolved: 0,
            },
            script: "code".to_owned(),
        };
        engine
            .prepare_parts("run_1", Kind::Plan, asked, Some(plan), NOW_MS)
            .expect("parts")
    }

    /// The body's length when only the items in `keep` keep their offers.
    fn body_with(parts: &Parts, keep: &[usize]) -> (String, usize) {
        let mut parts = parts.clone();
        for index in &parts.offering {
            if let Value::Object(fields) = &mut parts.details[*index] {
                if keep.contains(index) {
                    fields.remove("offer_left_out");
                } else {
                    fields.insert("offer_left_out".into(), json!(true));
                }
            }
        }
        let (text, row) = write_request(&parts, ResumeLine::None);
        (text, body::request_body(&row).to_string().len())
    }

    /// Item 1 of the architect's comment on #289 (16:29): an offer's price
    /// is an upper bound on what it adds to the body, so the size rule's
    /// prefix never needs the loop's one-offer-fewer check: for each
    /// offering item, the body with only it offering, less the body with
    /// none, is at most its `offer_cost`.
    #[tokio::test]
    async fn app_004_an_offers_price_is_at_least_what_it_adds_to_the_body() {
        for (name, fixture) in fixtures().await {
            let engine = &fixture.engine;
            let parts = priced_parts(engine).await;
            assert_eq!(parts.offering, [0, 1, 2], "{name}");
            let (_, none) = body_with(&parts, &[]);
            for index in &parts.offering {
                let cost = offer_cost(
                    &parts.request,
                    parts.plan.as_ref(),
                    &parts.items[*index],
                    &parts.details[*index],
                    *index,
                );
                let (_, only) = body_with(&parts, &[*index]);
                assert!(
                    only - none <= cost,
                    "{name}: item {}'s offer adds {} bytes, priced {cost}",
                    index + 1,
                    only - none
                );
            }
        }
    }

    /// Item 2 of the architect's comment on #289 (16:29): when the size rule
    /// leaves every offer out, the text does not say "Sites after 0".
    #[tokio::test]
    async fn app_004_the_size_notice_says_when_no_site_offers() {
        for (name, fixture) in fixtures().await {
            let engine = &fixture.engine;
            let parts = priced_parts(engine).await;
            let (text, _) = body_with(&parts, &[]);
            assert!(
                text.contains(
                    "No site offers a grant: the request is at its size limit (3 left out)"
                ),
                "{name}: {text}"
            );
            assert!(!text.contains("Sites after 0"), "{name}: {text}");
            let (text, _) = body_with(&parts, &[0]);
            assert!(
                text.contains(
                    "Sites after 1 offer no grant: the request is at its size limit (2 left out)"
                ),
                "{name}: {text}"
            );
        }
    }

    const SUMMARY: PlanSummary = PlanSummary {
        sites_total: 5,
        sites_shown: 4,
        unresolved: 1,
    };

    /// G2 and G3 of the architect's review of `8d148ea7` on #289: a plan
    /// site's offer is shown whole or not made. One function decides it, so
    /// the text, the body and the engine agree: a site whose offer cannot be
    /// shown whole (a value past [`MAX_VALUE_CHARS`], or constraints past
    /// [`MAX_OFFER_BYTES`]) has no grant choice in the text, no `offer` in
    /// the body, and an answer that grants it is refused; a site whose offer
    /// fits shows it whole in both.
    #[tokio::test]
    async fn app_004_a_plan_sites_offer_is_whole_or_not_made() {
        use callgate_gate::approvals::{MAX_OFFER_BYTES, MAX_VALUE_CHARS};
        let hundred = "v".repeat(100);
        let constraints = |n: usize| -> serde_json::Map<String, Value> {
            (0..n)
                .map(|k| (format!("k{k:02}"), json!(hundred)))
                .collect()
        };
        let site = |line: usize, mut literal: serde_json::Map<String, Value>| {
            literal.insert("amount".to_owned(), json!("dynamic(x)"));
            plan_item(line, Value::Object(literal), "once", false, &["amount"])
        };
        let mut long = serde_json::Map::new();
        long.insert("order".to_owned(), json!("a".repeat(MAX_VALUE_CHARS + 1)));
        let fits = constraints(MAX_OFFER_BYTES / 110);
        let items = vec![
            site(1, long),
            site(2, fits.clone()),
            site(3, constraints(MAX_OFFER_BYTES / 100 + 1)),
        ];
        let summary = PlanSummary {
            sites_total: 3,
            sites_shown: 3,
            unresolved: 0,
        };
        for (name, fixture) in fixtures().await {
            let engine = &fixture.engine;
            let pending = engine
                .request_plan("run_1", items.clone(), summary, "code", NOW_MS)
                .await
                .expect("requested");
            let offered: Vec<&str> = pending
                .text
                .lines()
                .filter_map(|line| line.trim_start().strip_prefix("[grant "))
                .collect();
            assert_eq!(offered.len(), 1, "{name}: one offer:\n{}", pending.text);
            assert!(offered[0].starts_with("2:"), "{name}: {}", offered[0]);
            for (key, value) in &fits {
                let shown = format!("{key}=={}", value.as_str().expect("a string"));
                assert!(offered[0].contains(&shown), "{name}: {}", offered[0]);
            }
            let body = body::request_body(&pending.row);
            let items = body["items"].as_array().expect("items");
            assert!(items[0].get("offer").is_none(), "{name}: {}", items[0]);
            assert_eq!(items[1]["offer"], Value::Object(fits.clone()), "{name}");
            assert!(items[2].get("offer").is_none(), "{name}: {}", items[2]);
            let grant = |item: u32, key: &str| AnswerGrant {
                item,
                scope: AnswerScope::Run,
                constraints: [(key.to_owned(), json!("any"))].into_iter().collect(),
                expires: None,
            };
            for (item, key) in [(1, "order"), (3, "k00")] {
                let answered = engine
                    .answer_with_grants(
                        &pending.approval_id,
                        Answer::Approve,
                        &[grant(item, key)],
                        "local",
                        "terminal",
                        NOW_MS + 1_000,
                    )
                    .await;
                assert!(
                    matches!(answered, Err(AnswerError::Refused(_))),
                    "{name}: a grant of item {item}: {answered:?}"
                );
            }
            let answered = engine
                .answer_with_grants(
                    &pending.approval_id,
                    Answer::Approve,
                    &[grant(2, "k00")],
                    "local",
                    "terminal",
                    NOW_MS + 1_000,
                )
                .await;
            assert!(answered.is_ok(), "{name}: {answered:?}");
        }
    }

    /// Approved, journaled at `NOW_MS + 1_000`: a plan with a bound literal
    /// site (line 1), the same call again on line 2, a dynamic site (line
    /// 3) and a literal site in a loop (line 4).
    async fn approved_plan(fixture: &Fixture) -> String {
        let literal = json!({"order": "o-1", "amount": 5});
        let pending = fixture
            .engine
            .request_plan(
                "run_1",
                vec![
                    plan_item(1, literal.clone(), "once", true, &[]),
                    plan_item(2, literal.clone(), "conditional", true, &[]),
                    plan_item(
                        3,
                        json!({"order": "dynamic(order)", "amount": 5}),
                        "once",
                        false,
                        &["order"],
                    ),
                    plan_item(
                        4,
                        json!({"order": "o-4", "amount": 5}),
                        "in loop",
                        false,
                        &[],
                    ),
                ],
                SUMMARY,
                "shop.refund(order='o-1', amount=5)\n",
                NOW_MS,
            )
            .await
            .expect("requested");
        let id = pending.approval_id;
        fixture
            .engine
            .answer(&id, Answer::Approve, "local", "terminal", NOW_MS + 1_000)
            .await
            .expect("approved");
        journal_decided(fixture, &id, NOW_MS + 1_000).await;
        id
    }

    /// Gate.md, "Plan preview", step 5, and ruling 1 on #213: approving a
    /// plan mints a token only for each literal `ask` site outside a loop.
    /// A dynamic site and a loop's site get none, so nothing permits their
    /// calls, not even a call whose arguments are the dynamic site's shown
    /// text.
    #[tokio::test]
    async fn app_001_approving_a_plan_binds_only_its_literal_sites_outside_loops() {
        for (name, fixture) in fixtures().await {
            let id = approved_plan(&fixture).await;
            let row = fixture
                .engine
                .row(&id)
                .await
                .expect("read")
                .expect("stored");
            assert_eq!(row.kind, "plan", "{name}");
            assert_eq!(
                row.tokens.keys().copied().collect::<Vec<u32>>(),
                [1, 2],
                "{name}: tokens only for the bound sites"
            );
            let engine = &fixture.engine;
            let shown = json!({"order": "dynamic(order)", "amount": 5});
            let looped = json!({"order": "o-4", "amount": 5});
            for (what, args) in [("the dynamic site", &shown), ("the loop's site", &looped)] {
                assert!(
                    engine
                        .permit_plan(&id, &refund(args), &[], NOW_MS + 2_000)
                        .await
                        .is_none(),
                    "{name}: {what} permits nothing"
                );
            }
            // Another run's call is not the plan's.
            let literal = json!({"order": "o-1", "amount": 5});
            let other = Called {
                run_id: "run_2",
                ..refund(&literal)
            };
            assert!(
                engine
                    .permit_plan(&id, &other, &[], NOW_MS + 2_000)
                    .await
                    .is_none(),
                "{name}: another run's call"
            );
        }
    }

    /// Note 1 on #288 and invariant I3: each bound site permits one call. Two
    /// identical sites permit two identical calls, and a third asks: the
    /// plan permits nothing more, and a spent site is no forgery, so nothing
    /// is journaled as `approval_invalid`.
    #[tokio::test]
    async fn app_001_each_bound_site_permits_one_call() {
        for (name, fixture) in fixtures().await {
            let id = approved_plan(&fixture).await;
            let engine = &fixture.engine;
            let literal = json!({"order": "o-1", "amount": 5});
            for round in 1..=2 {
                let approval = engine
                    .permit_plan(&id, &refund(&literal), &[], NOW_MS + 2_000)
                    .await;
                assert_eq!(
                    approval.as_ref().map(Approval::approval_id),
                    Some(id.as_str()),
                    "{name}: call {round}"
                );
            }
            assert!(
                engine
                    .permit_plan(&id, &refund(&literal), &[], NOW_MS + 3_000)
                    .await
                    .is_none(),
                "{name}: a third identical call asks"
            );
            let records = fixture.records("run_1").await;
            assert!(
                records
                    .iter()
                    .all(|(kind, _)| *kind != EntryKind::ApprovalInvalid),
                "{name}: {records:?}"
            );
        }
    }

    /// Data.md, the `approval` record, and criterion 9: a plan's record has
    /// its counts, and each item its site and context; only an item whose
    /// arguments are all literal has `args_hash`.
    #[tokio::test]
    async fn app_001_a_plans_record_has_its_sites_and_counts() {
        for (name, fixture) in fixtures().await {
            approved_plan(&fixture).await;
            let records = fixture.records("run_1").await;
            let (kind, record) = &records[0];
            assert_eq!(*kind, EntryKind::Approval, "{name}");
            assert_eq!(record["kind"], "plan", "{name}");
            assert_eq!(
                (
                    &record["sites_total"],
                    &record["sites_shown"],
                    &record["unresolved"]
                ),
                (&json!(5), &json!(4), &json!(1)),
                "{name}"
            );
            let items = record["items"].as_array().expect("items");
            assert_eq!(items.len(), 4, "{name}");
            assert_eq!(items[2]["site"], json!({"line": 3, "column": 1}), "{name}");
            assert_eq!(items[3]["context"], "in loop", "{name}");
            assert_eq!(
                items[0]["args_hash"],
                json!(args_hash(&json!({"order": "o-1", "amount": 5})).to_string()),
                "{name}"
            );
            assert_eq!(items[2]["args_hash"], Value::Null, "{name}: dynamic");
            assert!(
                items[3]["args_hash"].is_string(),
                "{name}: literal, in a loop"
            );
        }
    }

    /// The request body a channel gets (`approvals watch --json`, the
    /// callback): the plan's counts, each item's verdict, site, context and
    /// whether it depends on a runtime value, and a binding only for a site
    /// whose arguments are literal. A dynamic argument is never offered as a
    /// grant's constraint.
    #[tokio::test]
    async fn app_001_a_plans_body_shows_its_sites() {
        for (name, fixture) in fixtures().await {
            let id = approved_plan(&fixture).await;
            let row = fixture
                .engine
                .row(&id)
                .await
                .expect("read")
                .expect("stored");
            let body = body::request_body(&row);
            assert_eq!(body["kind"], "plan", "{name}");
            assert_eq!(body["sites_total"], 5, "{name}");
            assert_eq!(body["sites_shown"], 4, "{name}");
            assert_eq!(body["unresolved"], 1, "{name}");
            let item = |n: usize| body["items"][n].clone();
            assert_eq!(item(0)["verdict"], "ask", "{name}");
            assert_eq!(item(0)["rules"], json!(["refunds"]), "{name}");
            assert_eq!(item(0)["site"]["line"], 1, "{name}");
            assert_eq!(item(1)["context"], "conditional", "{name}");
            assert_eq!(item(0)["depends"], false, "{name}");
            assert!(item(0)["args_hash"].is_string(), "{name}");
            assert_eq!(item(2)["args_hash"], Value::Null, "{name}");
            assert_eq!(item(2)["arguments"]["order"], "dynamic(order)", "{name}");
            assert_eq!(item(2)["offer"], json!({"amount": 5}), "{name}");
        }
    }

    /// The ruling on #288: a plan's run goes on once, where its script
    /// waits or for a retry on another `serve`, whatever the answer. A
    /// pending plan cannot be claimed; a decided one, approved or denied,
    /// is claimed once, and the claim spends none of its sites.
    #[tokio::test]
    async fn app_001_a_decided_plan_is_claimed_once() {
        for (name, fixture) in fixtures().await {
            let engine = &fixture.engine;
            for answer in [Answer::Approve, Answer::Deny] {
                let literal = json!({"order": "o-1", "amount": 5});
                let id = engine
                    .request_plan(
                        "run_1",
                        vec![plan_item(1, literal.clone(), "once", true, &[])],
                        SUMMARY,
                        "shop.refund(order='o-1', amount=5)\n",
                        NOW_MS,
                    )
                    .await
                    .expect("requested")
                    .approval_id;
                assert_eq!(engine.claim_plan(&id).await, Ok(false), "{name}: pending");
                engine
                    .answer(&id, answer, "local", "terminal", NOW_MS + 1_000)
                    .await
                    .expect("answered");
                assert_eq!(engine.claim_plan(&id).await, Ok(true), "{name}: {answer:?}");
                assert_eq!(
                    engine.claim_plan(&id).await,
                    Ok(false),
                    "{name}: {answer:?}"
                );
                let permitted = engine
                    .permit_plan(&id, &refund(&literal), &[], NOW_MS + 2_000)
                    .await
                    .is_some();
                assert_eq!(permitted, answer == Answer::Approve, "{name}: {answer:?}");
            }
        }
    }
    /// APP-001, finding 3 of the review of #288: the extractor cuts a
    /// dynamic argument's text at 256 characters, and the host redacted
    /// loaded secrets after the cut, so a secret the cut splits left its
    /// head in the request's stored detail and text. Redact first, then
    /// cut, and drop a partial secret at the cut (#146). Control: the whole
    /// secret well before the cut.
    #[tokio::test]
    async fn app_001_a_secret_the_extractor_cuts_is_not_left_in_part() {
        const SECRET: &str = "sk-live-0123456789abcdefghijklmnopqrstuvwxyz";
        struct Whole;
        impl callgate_journal::SecretValues for Whole {
            fn redact(&self, value: &Value) -> Value {
                match value {
                    Value::String(text) => Value::String(text.replace(SECRET, "[REDACTED]")),
                    Value::Array(items) => {
                        Value::Array(items.iter().map(|item| self.redact(item)).collect())
                    }
                    Value::Object(map) => Value::Object(
                        map.iter()
                            .map(|(key, item)| {
                                (key.replace(SECRET, "[REDACTED]"), self.redact(item))
                            })
                            .collect(),
                    ),
                    other => other.clone(),
                }
            }

            fn partial_suffix(&self, text: &str) -> usize {
                (1..SECRET.len())
                    .rev()
                    .find(|&n| text.ends_with(&SECRET[..n]))
                    .unwrap_or(0)
            }
        }
        let config = JournalConfig::default()
            .secret_values(Arc::new(Whole))
            .mac_key([5; 32]);
        let mut tools = callgate_catalog::plan::Tools::new();
        tools.insert("shop".into(), ["refund".to_owned()].into_iter().collect());
        let lead = "note + '";
        let pad = "p".repeat(callgate_catalog::plan::MAX_DYNAMIC_CHARS - 20 - lead.len());
        for (case, code) in [
            (
                "whole",
                format!("shop.refund(order='o-1', note=note + '{SECRET}')\n"),
            ),
            (
                "cut",
                format!("shop.refund(order='o-1', note=note + '{pad}{SECRET}')\n"),
            ),
        ] {
            let plan = callgate_catalog::plan::extract(&code, &tools).expect("a plan");
            let arguments = plan.sites[0].keywords_json();
            for (name, fixture) in fixtures_with(config.clone()).await {
                let pending = fixture
                    .engine
                    .request_plan(
                        "run_1",
                        vec![plan_item(1, arguments.clone(), "once", false, &["note"])],
                        SUMMARY,
                        &code,
                        NOW_MS,
                    )
                    .await
                    .expect("requested");
                let stored = pending.row.items[0].detail.to_string();
                assert!(
                    !stored.contains(&SECRET[..12]) && !pending.text.contains(&SECRET[..12]),
                    "{case} ({name}): part of the secret is stored: {stored}"
                );
            }
        }
    }

    /// #403: a site's positions and mappings are kept apart from its
    /// keywords, and redacted as its keywords are: a literal holding a
    /// loaded secret, a dynamic expression holding one, and a mapping
    /// holding one show none of it in the request's stored detail, its
    /// text or its body. Before #403 they were keys of its arguments and
    /// redacted with them.
    #[tokio::test]
    async fn app_001_a_secret_in_a_position_or_a_mapping_is_redacted_in_the_request() {
        const SECRET: &str = "sk-live-0123456789abcdefghijklmnopqrstuvwxyz";
        struct Whole;
        impl callgate_journal::SecretValues for Whole {
            fn redact(&self, value: &Value) -> Value {
                match value {
                    Value::String(text) => Value::String(text.replace(SECRET, "[REDACTED]")),
                    Value::Array(items) => {
                        Value::Array(items.iter().map(|item| self.redact(item)).collect())
                    }
                    Value::Object(map) => Value::Object(
                        map.iter()
                            .map(|(key, item)| {
                                (key.replace(SECRET, "[REDACTED]"), self.redact(item))
                            })
                            .collect(),
                    ),
                    other => other.clone(),
                }
            }

            fn partial_suffix(&self, text: &str) -> usize {
                (1..SECRET.len())
                    .rev()
                    .find(|&n| text.ends_with(&SECRET[..n]))
                    .unwrap_or(0)
            }
        }
        let config = JournalConfig::default()
            .secret_values(Arc::new(Whole))
            .mac_key([5; 32]);
        let mut item = plan_item(1, json!({"order": "o-1"}), "once", false, &[]);
        item.literal = false;
        item.site.positional = vec![
            Unnamed {
                value: json!(format!("pay {SECRET}")),
                dynamic: false,
            },
            Unnamed {
                value: json!(format!("dynamic(note + '{SECRET}')")),
                dynamic: true,
            },
        ];
        item.site.mapping = vec![Unnamed {
            value: json!({"token": SECRET}),
            dynamic: false,
        }];
        let code = format!("shop.refund('pay {SECRET}', note + '{SECRET}', order='o-1', **m)\n");
        for (name, fixture) in fixtures_with(config.clone()).await {
            let pending = fixture
                .engine
                .request_plan("run_1", vec![item.clone()], SUMMARY, &code, NOW_MS)
                .await
                .expect("requested");
            let stored = pending.row.items[0].detail.to_string();
            let body = body::request_body(&pending.row).to_string();
            for (what, shown) in [
                ("detail", &stored),
                ("text", &pending.text),
                ("body", &body),
            ] {
                assert!(
                    !shown.contains(&SECRET[..12]),
                    "{name}: the secret is in the {what}: {shown}"
                );
            }
            assert_eq!(
                pending.row.items[0].detail["positional"]
                    .as_array()
                    .map(Vec::len),
                Some(2),
                "{name}: {stored}"
            );
            assert!(stored.contains("[REDACTED]"), "{name}: {stored}");
        }
    }

    /// F1 of the tester's read of #509: a listed site's positions and
    /// mappings take at most `LISTED_ARGUMENT_BYTES` of the body together,
    /// in the order written while they fit, and the body counts the ones
    /// left out, so the callback's body stays bounded whatever a site
    /// passes. The stored detail keeps them all.
    #[tokio::test]
    async fn app_001_a_listed_sites_positions_and_mappings_are_bounded_in_the_body() {
        let mut item = plan_item(1, json!({"order": "o-1"}), "once", false, &[]);
        item.literal = false;
        item.site.positional = (0..8)
            .map(|n| Unnamed {
                value: json!(format!("{n}{}", "p".repeat(90))),
                dynamic: false,
            })
            .collect();
        item.site.mapping = vec![Unnamed {
            value: json!({"k": "m".repeat(90)}),
            dynamic: false,
        }];
        for (name, fixture) in fixtures().await {
            let pending = fixture
                .engine
                .request_plan("run_1", vec![item.clone()], SUMMARY, "svc.call()\n", NOW_MS)
                .await
                .expect("requested");
            let body = body::request_body(&pending.row);
            let shown = &body["items"][0];
            let positional = shown["positional"].as_array().expect("positional");
            let kept = positional.len();
            assert!((1..8).contains(&kept), "{name}: {shown}");
            assert_eq!(shown["more_positional"], json!(8 - kept), "{name}: {shown}");
            assert!(
                positional[0]["value"]
                    .as_str()
                    .is_some_and(|value| value.starts_with('0')),
                "{name}: not in order: {shown}"
            );
            assert_eq!(shown["mapping"], json!([]), "{name}: {shown}");
            assert_eq!(shown["more_mapping"], json!(1), "{name}: {shown}");
            let width = shown["positional"].to_string().len() + shown["mapping"].to_string().len();
            assert!(
                width <= body::LISTED_ARGUMENT_BYTES,
                "{name}: {width} bytes"
            );
            assert_eq!(
                pending.row.items[0].detail["positional"]
                    .as_array()
                    .map(Vec::len),
                Some(8),
                "{name}: the detail keeps them all"
            );
        }
    }

    /// Item 4 of the architect's source read of #509 (8072297213): the
    /// bound counted a list's `[]` only once the list was reached, so two
    /// 98-character positions filled the budget and the mapping's empty
    /// `[]` took the two lists to 257 bytes. Both lists' brackets are
    /// reserved before any entry is fitted.
    #[tokio::test]
    async fn app_001_a_listed_sites_mapping_brackets_fit_in_the_bound() {
        let mut item = plan_item(1, json!({"order": "o-1"}), "once", false, &[]);
        item.literal = false;
        item.site.positional = (0..2)
            .map(|_| Unnamed {
                value: json!("x".repeat(98)),
                dynamic: false,
            })
            .collect();
        item.site.mapping = vec![Unnamed {
            value: json!({"k": "m".repeat(90)}),
            dynamic: false,
        }];
        for (name, fixture) in fixtures().await {
            let pending = fixture
                .engine
                .request_plan("run_1", vec![item.clone()], SUMMARY, "svc.call()\n", NOW_MS)
                .await
                .expect("requested");
            let body = body::request_body(&pending.row);
            let shown = &body["items"][0];
            let width = shown["positional"].to_string().len() + shown["mapping"].to_string().len();
            assert!(
                width <= body::LISTED_ARGUMENT_BYTES,
                "{name}: {width} bytes: {shown}"
            );
            assert!(shown["mapping"].is_array(), "{name}: {shown}");
        }
    }

    /// Whether a cut in `shown` (its `…`) comes right after the start of
    /// `secret`, however short: one character of it is one too many.
    fn cut_after_part_of(shown: &str, secret: &str) -> bool {
        (1..secret.len()).any(|n| shown.contains(&format!("{}…", &secret[..n])))
    }

    /// APP-001, R2 of the re-check of #288: the extractor cuts an
    /// expression at `MAX_DYNAMIC_SOURCE_CHARS` before anything is redacted.
    /// Nine whole copies of a 100-character secret, and a tenth that the cut
    /// ends after 99 characters: redacted, the text is under
    /// `MAX_DYNAMIC_CHARS`, and none of the secret may be left at its end,
    /// which says it was cut.
    #[tokio::test]
    async fn app_001_a_secret_the_extractor_cut_is_dropped_however_short_the_text() {
        const SECRET: &str = "sk-live-0123456789abcdefghijklmnopqrstuvwxyz\
                              ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrst";
        assert_eq!(SECRET.len(), 100);
        struct Hundred;
        impl callgate_journal::SecretValues for Hundred {
            fn redact(&self, value: &Value) -> Value {
                match value {
                    Value::String(text) => Value::String(text.replace(SECRET, "[REDACTED]")),
                    Value::Array(items) => {
                        Value::Array(items.iter().map(|item| self.redact(item)).collect())
                    }
                    Value::Object(map) => Value::Object(
                        map.iter()
                            .map(|(key, item)| {
                                (key.replace(SECRET, "[REDACTED]"), self.redact(item))
                            })
                            .collect(),
                    ),
                    other => other.clone(),
                }
            }

            fn partial_suffix(&self, text: &str) -> usize {
                (1..SECRET.len())
                    .rev()
                    .find(|&n| text.ends_with(&SECRET[..n]))
                    .unwrap_or(0)
            }
        }
        let config = JournalConfig::default()
            .secret_values(Arc::new(Hundred))
            .mac_key([5; 32]);
        let mut tools = callgate_catalog::plan::Tools::new();
        tools.insert("shop".into(), ["refund".to_owned()].into_iter().collect());
        // The expression's text: `note + '`, a pad, nine copies, then the
        // tenth, which the cut at 1,024 characters ends after 99.
        let lead = format!("note + '{}", "p".repeat(17));
        assert_eq!(
            lead.len() + 9 * SECRET.len() + 99,
            callgate_catalog::plan::MAX_DYNAMIC_SOURCE_CHARS
        );
        let code = format!(
            "shop.refund(order='o-1', note={lead}{}{SECRET}')\n",
            SECRET.repeat(9)
        );
        let plan = callgate_catalog::plan::extract(&code, &tools).expect("a plan");
        let arguments = plan.sites[0].keywords_json();
        for (name, fixture) in fixtures_with(config.clone()).await {
            let pending = fixture
                .engine
                .request_plan(
                    "run_1",
                    vec![plan_item(1, arguments.clone(), "once", false, &["note"])],
                    SUMMARY,
                    &code,
                    NOW_MS,
                )
                .await
                .expect("requested");
            let stored = pending.row.items[0].detail.to_string();
            for shown in [&stored, &pending.text] {
                assert!(
                    !shown.contains(&SECRET[..12]) && !cut_after_part_of(shown, SECRET),
                    "({name}): part of the secret is kept: {shown}"
                );
            }
            let note = pending.row.items[0].detail["arguments"]["note"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            assert!(note.ends_with("…)"), "({name}): not marked as cut: {note}");
        }
    }

    /// APP-001, finding 3 of the review of #288: a dynamic argument's text
    /// is cut to `MAX_DYNAMIC_CHARS` in the request, after it is redacted,
    /// in the stored detail and in the text every channel shows.
    #[tokio::test]
    async fn app_001_a_dynamic_argument_is_cut_in_the_request_once_redacted() {
        let mut tools = callgate_catalog::plan::Tools::new();
        tools.insert("shop".into(), ["refund".to_owned()].into_iter().collect());
        let long = format!("note + '{}'", "q".repeat(600));
        let code = format!("shop.refund(order='o-1', note={long})\n");
        let plan = callgate_catalog::plan::extract(&code, &tools).expect("a plan");
        let arguments = plan.sites[0].keywords_json();
        assert!(arguments["note"].as_str().expect("text").len() > 600);
        for (name, fixture) in fixtures().await {
            let pending = fixture
                .engine
                .request_plan(
                    "run_1",
                    vec![plan_item(1, arguments.clone(), "once", false, &["note"])],
                    SUMMARY,
                    &code,
                    NOW_MS,
                )
                .await
                .expect("requested");
            let shown = pending.row.items[0].detail["arguments"]["note"]
                .as_str()
                .expect("text")
                .to_owned();
            assert!(shown.ends_with("…)"), "{name}: {shown}");
            assert_eq!(
                shown.chars().count(),
                MAX_DYNAMIC_CHARS + "dynamic()".len(),
                "{name}: {shown}"
            );
            assert!(
                !pending.text.contains(&"q".repeat(300)),
                "{name}: {}",
                pending.text
            );
        }
    }

    /// The two largest plans the bounds allow, as
    /// `app_001_the_largest_plan_fits_the_callbacks_limit` builds and holds
    /// them: "the largest arguments" and "the longest offers", each its
    /// sites. Also for the second ask's message of a 2025-era client (#676).
    pub(super) async fn largest_plans() -> [(&'static str, Vec<PlanItem>); 2] {
        use callgate_gate::approvals::{MAX_SHOWN_ARGUMENTS, MAX_VALUE_CHARS};
        let quotes = "\"".repeat(MAX_VALUE_CHARS / 2);
        let mut whole = serde_json::Map::new();
        for key in 0.. {
            let mut more = whole.clone();
            more.insert(format!("k{key:02}"), json!(quotes));
            if !plan_binds_whole(&Value::Object(more.clone())) {
                break;
            }
            whole = more;
        }
        let whole = Value::Object(whole);
        let emoji = "😀".repeat(MAX_VALUE_CHARS);
        let wide: Value = (0..MAX_SHOWN_ARGUMENTS)
            .map(|key| (format!("k{key:02}"), json!(emoji)))
            .collect::<serde_json::Map<_, _>>()
            .into();
        let why: Vec<Taint> = ["untrusted", "private", "egress"]
            .iter()
            .map(|label| Taint::call(*label, "shop.read_customer_message_thread", None))
            .collect();
        let site = |line: usize, arguments: &Value, bound: bool| PlanItem {
            asked: Asked {
                tool: "shop.refund_order_with_store_credit".to_owned(),
                arguments: arguments.clone(),
                labels: vec!["write".into(), "money".into(), "egress".into()],
                verdict: "ask".to_owned(),
                rules: [
                    "refunds",
                    "big-refunds",
                    "tainted-replies",
                    "no-trifecta/exfiltration",
                ]
                .map(str::to_owned)
                .to_vec(),
                asking: ["refunds", "big-refunds", "tainted-replies"]
                    .map(str::to_owned)
                    .to_vec(),
                scopes: vec!["run".to_owned(), "conversation".to_owned()],
                policy_hash: "policy".to_owned(),
                tool_hash: "tool".to_owned(),
                rule: Some("no-trifecta/exfiltration".to_owned()),
                reason: Some("r".repeat(200)),
                why: why.clone(),
                sequence: None,
            },
            site: PlanSite {
                line,
                column: 1,
                context: "conditional".to_owned(),
                verdict: "ask".to_owned(),
                depends: true,
                bound,
                dynamic: Vec::new(),
                positional: Vec::new(),
                mapping: Vec::new(),
            },
            literal: bound,
            dynamic: Vec::new(),
            position_names: Vec::new(),
            parameters: Vec::new(),
        };
        let bindable = MAX_BOUND_SITES + 4;
        let listed = MAX_LISTED_SITES + 10;
        let plan = |bound: &Value, unbound: &Value| {
            let mut items: Vec<PlanItem> =
                (1..=bindable).map(|line| site(line, bound, true)).collect();
            items.extend((bindable + 1..=bindable + listed).map(|line| site(line, unbound, false)));
            items
        };
        let (_, probe) = fixtures().await.remove(0);
        let offers = |arguments: Value, bound: bool| {
            let item = site(1, &arguments, bound);
            let engine = Arc::clone(&probe.engine);
            async move {
                let pending = engine
                    .request_plan(
                        "run_probe",
                        vec![item],
                        PlanSummary {
                            sites_total: 1,
                            sites_shown: 1,
                            unresolved: 0,
                        },
                        "code",
                        NOW_MS,
                    )
                    .await
                    .expect("requested");
                let body = body::request_body(&pending.row);
                let offered = body["items"][0]["offer"]
                    .as_object()
                    .map(serde_json::Map::len);
                offered == arguments.as_object().map(serde_json::Map::len)
                    && pending.text.contains("[grant")
            }
        };
        let bound_offer = longest_offered(&quotes, |arguments| {
            let binds = plan_binds_whole(&arguments);
            let offered = offers(arguments, true);
            async move { binds && offered.await }
        })
        .await;
        let listed_offer = longest_offered(&quotes, |arguments| offers(arguments, false)).await;
        [
            ("the largest arguments", plan(&whole, &wide)),
            ("the longest offers", plan(&bound_offer, &listed_offer)),
        ]
    }

    /// APP-001, ruling 9 of the review of #288: the largest plan the bounds
    /// allow is a body the callback channel takes, under its 1 MiB. Each
    /// site is made as large as the bounds let it be, in the body:
    ///
    /// - 64 sites that bind, each with arguments shown whole in just under
    ///   2,048 bytes, all `"`, which the text escapes and JSON escapes
    ///   again, the most a byte of them can take in the body;
    /// - 256 listed sites, each with 50 arguments of 200 emoji, raw and
    ///   four bytes each, so the line and its arguments are cut at their
    ///   bounds;
    /// - each with a long reason, four rules and three labels with their
    ///   calls, which the config and the taint set, not the script;
    /// - and more sites past both bounds, which are counted.
    ///
    /// Also: the first 64 bind and no more, and the listed ones are not
    /// bound.
    ///
    /// G2 of the architect's review of `8d148ea7` on #289: an offer is shown
    /// whole or not made, and the bound on an offer line keeps the largest
    /// plan, with every site offering, under 1 MiB. So every site offers a
    /// grant in both scopes, and the plan is checked twice: with the
    /// arguments above (a site whose offer does not fit offers none), and
    /// with each site's arguments the longest constraints the gate still
    /// offers whole ([`longest_offered`]), where every site must offer.
    #[tokio::test]
    async fn app_001_the_largest_plan_fits_the_callbacks_limit() {
        let plans = largest_plans().await;
        for (shape, items) in plans {
            let total = items.len();
            let summary = PlanSummary {
                sites_total: total,
                sites_shown: total,
                unresolved: 3,
            };
            for (name, fixture) in fixtures().await {
                let pending = fixture
                    .engine
                    .request_plan("run_1", items.clone(), summary, "code", NOW_MS)
                    .await
                    .expect("requested");
                let shown = body::request_body(&pending.row);
                let body = shown.to_string();
                assert!(
                    body.len() <= callback::MAX_REQUEST_BYTES,
                    "{name}, {shape}: the largest plan's body is {} bytes, its text {}",
                    body.len(),
                    pending.text.len()
                );
                if shape == "the longest offers" {
                    let offering = shown["items"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter(|item| {
                            item["offer"]
                                .as_object()
                                .is_some_and(|offer| !offer.is_empty())
                        })
                        .count();
                    assert_eq!(
                        offering,
                        MAX_BOUND_SITES + MAX_LISTED_SITES,
                        "{name}: every site offers"
                    );
                    assert_eq!(
                        pending.text.matches("[grant ").count(),
                        MAX_BOUND_SITES + MAX_LISTED_SITES,
                        "{name}: every site's offer is in the text"
                    );
                }
                let bound: Vec<u64> = pending
                    .row
                    .items
                    .iter()
                    .filter(|item| binds(&pending.row, item))
                    .filter_map(|item| item.detail["site"]["line"].as_u64())
                    .collect();
                assert_eq!(bound, (1..=64).collect::<Vec<u64>>(), "{name}");
                assert_eq!(
                    pending.row.items.len(),
                    MAX_BOUND_SITES + MAX_LISTED_SITES,
                    "{name}"
                );
                assert!(
                    pending.text.contains(&format!(
                        "  {} more sites not shown; each is decided when it runs",
                        total - MAX_BOUND_SITES - MAX_LISTED_SITES
                    )),
                    "{name}"
                );
                println!(
                    "{name}, {shape}: body {} bytes, text {} bytes",
                    body.len(),
                    pending.text.len()
                );
                // G of the review of #419: a plan stored with its run (#397)
                // also says what to give the assistant once answered, so its
                // text is the longest a plan's request has. Run ids are of one
                // length, so any is the longest.
                const RUN: &str = "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8";
                let stored = fixture
                    .engine
                    .prepare_plan(RUN, items.clone(), summary, "code", NOW_MS, true)
                    .expect("prepared");
                assert!(
                    stored
                        .text
                        .contains(&format!("then tell the assistant: resume_run {RUN}")),
                    "{name}: no resume line"
                );
                let stored_body = body::request_body(&stored.row).to_string();
                assert!(
                    stored_body.len() > body.len(),
                    "{name}: the resume line is not in the body"
                );
                assert!(
                    stored_body.len() <= callback::MAX_REQUEST_BYTES,
                    "{name}: the largest stored plan's body is {} bytes, its text {}",
                    stored_body.len(),
                    stored.text.len()
                );
                println!(
                    "{name}: stored: body {} bytes, text {} bytes",
                    stored_body.len(),
                    stored.text.len()
                );
            }
        }
    }

    /// The longest arguments `offered` takes (G2 of the review of `8d148ea7`
    /// on #289): keys `k00`, `k01`, … of `value`, as many as it takes, then
    /// one more key with the longest prefix of `value` it takes. Each count
    /// is searched by halving, as taking fewer or shorter ones never stops
    /// an offer that more or longer ones get.
    async fn longest_offered<F, Fut>(value: &str, offered: F) -> Value
    where
        F: Fn(Value) -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        use callgate_gate::approvals::MAX_SHOWN_ARGUMENTS;
        let arguments = |keys: usize, last: usize| -> Value {
            let mut map: serde_json::Map<String, Value> = (0..keys)
                .map(|key| (format!("k{key:02}"), json!(value)))
                .collect();
            if last > 0 && keys < MAX_SHOWN_ARGUMENTS {
                let cut: String = value.chars().take(last).collect();
                map.insert(format!("k{keys:02}"), json!(cut));
            }
            Value::Object(map)
        };
        let (mut low, mut high) = (0, MAX_SHOWN_ARGUMENTS);
        while low < high {
            let mid = (low + high).div_ceil(2);
            if offered(arguments(mid, 0)).await {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        let keys = low;
        let (mut low, mut high) = (0, value.chars().count());
        while low < high {
            let mid = (low + high).div_ceil(2);
            if offered(arguments(keys, mid)).await {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        arguments(keys, low)
    }

    /// APP-001, ruling 6 of the review of #288: the request still expires
    /// `timeout` after it is asked, but once approved its bound sites are
    /// answered until `timeout` after the approval (`NOW_MS + 1_000` here).
    /// After that a bound site asks as an unbound one would, and a plan
    /// that ran out of time is no `approval_invalid`: it failed no check.
    #[tokio::test]
    async fn app_001_an_approved_plan_lasts_its_timeout_from_its_approval() {
        for (name, fixture) in fixtures().await {
            let id = approved_plan(&fixture).await;
            let literal = json!({"order": "o-1", "amount": 5});
            let past_the_request = NOW_MS + TIMEOUT_MS + 1;
            let past_the_approval = NOW_MS + 1_000 + TIMEOUT_MS + 1;
            let within = fixture
                .engine
                .permit_plan(&id, &refund(&literal), &[], past_the_request)
                .await;
            let after = fixture
                .engine
                .permit_plan(&id, &refund(&literal), &[], past_the_approval)
                .await;
            let invalid: Vec<Value> = fixture
                .records("run_1")
                .await
                .into_iter()
                .filter(|(kind, _)| *kind == EntryKind::ApprovalInvalid)
                .map(|(_, data)| data["reason"].clone())
                .collect();
            assert!(
                within.is_some(),
                "{name}: within `timeout` of the approval, the bound site asks again"
            );
            assert!(
                after.is_none(),
                "{name}: past `timeout` after the approval, the plan still answers"
            );
            assert!(invalid.is_empty(), "{name}: {invalid:?}");
        }
    }

    /// N3 of the re-check of #288: a plan's script MAC names its request and
    /// its run as well as its script. One copied into another plan's row,
    /// with that plan's script, checks for no script there: from another
    /// run, or from another plan of the same run. The copy changes the
    /// row's sealed detail, so its seals do not hold either, which the
    /// retry and the waiting script check before they read the plan; each
    /// such check is journaled as `approval_invalid`.
    #[tokio::test]
    async fn app_001_a_plans_script_mac_names_its_request_and_run() {
        for (name, fixture) in fixtures().await {
            let engine = &fixture.engine;
            let literal = json!({"order": "o-1", "amount": 5});
            let mut rows = Vec::new();
            for (run, script) in [
                ("run_1", "a = 1\n"),
                ("run_2", "b = 2\n"),
                ("run_1", "b = 2\n"),
            ] {
                let id = engine
                    .request_plan(
                        run,
                        vec![plan_item(1, literal.clone(), "once", true, &[])],
                        SUMMARY,
                        script,
                        NOW_MS,
                    )
                    .await
                    .expect("requested")
                    .approval_id;
                let row = engine.row(&id).await.expect("read").expect("stored");
                rows.push((row, script));
            }
            for (row, script) in &rows {
                assert!(
                    engine.plan_script_is(row, script, NOW_MS),
                    "{name}: its own"
                );
                assert!(engine.seals_hold(row, NOW_MS).await, "{name}: its own");
            }
            let first = &rows[0].0;
            for (other, script) in &rows[1..] {
                let mut copied = first.clone();
                copied.items[0].detail["plan"]["script_mac"] =
                    other.items[0].detail["plan"]["script_mac"].clone();
                assert!(
                    !engine.plan_script_is(&copied, script, NOW_MS),
                    "{name}: the MAC of {} checks in {}",
                    other.approval_id,
                    first.approval_id
                );
                assert!(!engine.seals_hold(&copied, NOW_MS).await, "{name}");
            }
            let invalid: Vec<Value> = fixture
                .records("run_1")
                .await
                .into_iter()
                .filter(|(kind, _)| *kind == EntryKind::ApprovalInvalid)
                .map(|(_, data)| data["reason"].clone())
                .collect();
            assert_eq!(invalid, [json!("tampered"), json!("tampered")], "{name}");
        }
    }

    /// N4 of the re-check of #288: each item of a plan says which of its
    /// arguments are dynamic and whether all are literal, beside `depends`
    /// and `bound`, in the body a channel gets and in the journal's item:
    /// a literal string `"dynamic(order)"` shows as a dynamic argument's
    /// text does, and only these tell them apart. A listed site's body
    /// names only the dynamic arguments its bounded `arguments` show.
    #[tokio::test]
    async fn app_001_a_plans_items_say_which_arguments_are_dynamic() {
        for (name, fixture) in fixtures().await {
            let engine = &fixture.engine;
            let text = json!({"order": "dynamic(order)", "amount": 5});
            let mut many = serde_json::Map::new();
            for n in 0..30 {
                many.insert(format!("a{n:02}"), json!("twenty characters ok"));
            }
            many.insert("zz".into(), json!("dynamic(x)"));
            let id = engine
                .request_plan(
                    "run_1",
                    vec![
                        plan_item(1, text.clone(), "once", false, &["order"]),
                        plan_item(2, text.clone(), "once", true, &[]),
                        plan_item(3, Value::Object(many), "once", false, &["zz"]),
                    ],
                    PlanSummary {
                        sites_total: 3,
                        sites_shown: 3,
                        unresolved: 0,
                    },
                    "code",
                    NOW_MS,
                )
                .await
                .expect("requested")
                .approval_id;
            let row = engine.row(&id).await.expect("read").expect("stored");
            let body = body::request_body(&row);
            let item = |n: usize| body["items"][n].clone();
            assert_eq!(
                item(0)["arguments"]["order"],
                item(1)["arguments"]["order"],
                "{name}: the same text"
            );
            let said = |n: usize| (item(n)["dynamic"].clone(), item(n)["literal"].clone());
            assert_eq!(said(0), (json!(["order"]), json!(false)), "{name}");
            assert_eq!(said(1), (json!([]), json!(true)), "{name}");
            assert!(item(2)["more_arguments"].as_u64() > Some(0), "{name}");
            assert_eq!(said(2), (json!([]), json!(false)), "{name}: not shown");
            engine
                .answer(&id, Answer::Approve, "local", "terminal", NOW_MS + 1_000)
                .await
                .expect("approved");
            journal_decided(&fixture, &id, NOW_MS + 1_000).await;
            let records = fixture.records("run_1").await;
            let (_, record) = records
                .iter()
                .find(|(kind, _)| *kind == EntryKind::Approval)
                .expect("the approval record");
            let items = record["items"].as_array().expect("items");
            for (n, (dynamic, literal, bound)) in [
                (json!(["order"]), false, false),
                (json!([]), true, true),
                (json!(["zz"]), false, false),
            ]
            .into_iter()
            .enumerate()
            {
                let item = &items[n];
                assert_eq!(item["dynamic"], dynamic, "{name}: item {n}");
                assert_eq!(item["literal"], json!(literal), "{name}: item {n}");
                assert_eq!(item["bound"], json!(bound), "{name}: item {n}");
                assert_eq!(item["depends"], json!(false), "{name}: item {n}");
            }
        }
    }

    // --- APP-005: a call's arguments as values (#428) ---------------------------------

    /// The arguments of #428's criterion 1: a list, an empty list, a nested
    /// object, `null`, a number, a boolean, a string of 300 characters and a
    /// string with a newline and U+202E; and, item 2 of the tester's review
    /// of #434, an integer past 2^53 and one past `u64`, where callgate's
    /// canonical JSON keeps the exact digits and RFC 8785 would not.
    fn every_kind() -> Value {
        let mut arguments = json!({
            "id": 9_007_199_254_740_993_u64,
            "recipients": ["a@x.org", "b@x.org"],
            "cc": [],
            "meta": {"thread": {"id": 7, "tags": ["x"]}},
            "reply_to": null,
            "count": 3,
            "ratio": 0.5,
            "urgent": true,
            "body": "b".repeat(300),
            "subject": "line one\nline two \u{202e}gnp.exe",
        });
        arguments["big"] =
            serde_json::from_str("18446744073709551617").expect("an integer past u64");
        arguments
    }

    /// #428, criteria 1 and 2: a call's item has `arguments_json`, the
    /// arguments the client sent, value for value; `arguments` is what it
    /// was; and the gate's own hash of `arguments_json` is the item's
    /// `args_hash`.
    #[tokio::test]
    async fn app_005_a_calls_arguments_json_is_its_arguments_and_hashes_to_its_binding() {
        let arguments = every_kind();
        for (name, fixture) in fixtures().await {
            let mut asked = asked();
            asked.arguments = arguments.clone();
            let pending = fixture
                .engine
                .request("run_1", Kind::Call, vec![asked], NOW_MS)
                .await
                .expect("requested");
            let body = body::request_body(&pending.row);
            let item = &body["items"][0];
            assert_eq!(item["arguments_json"], arguments, "{name}");
            assert_eq!(
                item["arguments"],
                callgate_gate::approvals::shown_arguments(&arguments),
                "{name}: `arguments` as today"
            );
            assert_eq!(
                item["arguments"]["recipients"],
                json!(r#"["a@x.org","b@x.org"]"#),
                "{name}: a list is still shown as its text"
            );
            assert_eq!(
                item["args_hash"],
                json!(args_hash(&item["arguments_json"]).to_string()),
                "{name}"
            );
            assert!(item.get("arguments_json_omitted").is_none(), "{name}");
        }
    }

    /// #428, criterion 3: each bound site of a plan has `arguments_json`;
    /// a site it does not bind (dynamic, in a loop) has neither it nor
    /// `arguments_json_omitted`.
    #[tokio::test]
    async fn app_005_a_plans_bound_sites_have_arguments_json_and_no_other_site_does() {
        for (name, fixture) in fixtures().await {
            let id = approved_plan(&fixture).await;
            let row = fixture
                .engine
                .row(&id)
                .await
                .expect("read")
                .expect("stored");
            let body = body::request_body(&row);
            let items = body["items"].as_array().expect("items");
            assert_eq!(items.len(), 4, "{name}");
            for item in &items[..2] {
                assert_eq!(
                    item["arguments_json"],
                    json!({"order": "o-1", "amount": 5}),
                    "{name}"
                );
                assert_eq!(
                    item["args_hash"],
                    json!(args_hash(&item["arguments_json"]).to_string()),
                    "{name}"
                );
            }
            for item in &items[2..] {
                assert!(item.get("arguments_json").is_none(), "{name}: {item}");
                assert!(item.get("arguments_json_omitted").is_none(), "{name}");
            }
        }
    }

    /// #428, criterion 4: a redacted argument is its marker in
    /// `arguments_json`, never the secret, and the item is bound by its MAC.
    #[tokio::test]
    async fn app_005_a_redacted_argument_is_its_marker_in_arguments_json() {
        const MAC_KEY: [u8; 32] = [5; 32];
        let config = JournalConfig::default()
            .redact(["args.code"])
            .mac_key(MAC_KEY);
        let real = json!({"to": "bob", "code": "492817", "list": ["x"]});
        for (name, fixture) in fixtures_with(config).await {
            let mut asked = asked();
            asked.arguments = real.clone();
            let pending = fixture
                .engine
                .request("run_1", Kind::Call, vec![asked], NOW_MS)
                .await
                .expect("requested");
            let body = body::request_body(&pending.row);
            let item = &body["items"][0];
            assert!(!body.to_string().contains("492817"), "{name}: {body}");
            assert_eq!(item["arguments_json"]["to"], "bob", "{name}");
            assert_eq!(item["arguments_json"]["list"], json!(["x"]), "{name}");
            // The journal's marker (`callgate_journal`'s `REDACTED`), not a
            // hash of the secret or another stand-in.
            assert_eq!(item["arguments_json"]["code"], "[redacted]", "{name}");
            assert_eq!(
                item["args_mac"],
                json!(callgate_gate::args_mac(&MAC_KEY, &real).to_string()),
                "{name}"
            );
            assert!(item.get("args_hash").is_none(), "{name}");
        }
    }

    /// #428, criterion 5: an item whose arguments are at most
    /// `MAX_ARGUMENTS_JSON_BYTES` of compact JSON has `arguments_json`; one
    /// byte more and it has `"arguments_json_omitted": "too_large"` instead,
    /// and the request is still made and answered.
    #[tokio::test]
    async fn app_005_arguments_json_past_its_bound_is_omitted_and_the_request_still_answers() {
        // `{"text":"…"}` is 11 bytes around the text.
        let sized = |bytes: usize| json!({"text": "x".repeat(bytes - 11)});
        let under = sized(body::MAX_ARGUMENTS_JSON_BYTES);
        let over = sized(body::MAX_ARGUMENTS_JSON_BYTES + 1);
        assert_eq!(under.to_string().len(), body::MAX_ARGUMENTS_JSON_BYTES);
        for (name, fixture) in fixtures().await {
            for (arguments, kept) in [(&under, true), (&over, false)] {
                let mut asked = asked();
                asked.arguments = arguments.clone();
                let pending = fixture
                    .engine
                    .request("run_1", Kind::Call, vec![asked], NOW_MS)
                    .await
                    .expect("requested");
                let body = body::request_body(&pending.row);
                let item = &body["items"][0];
                if kept {
                    assert_eq!(&item["arguments_json"], arguments, "{name}");
                    assert!(item.get("arguments_json_omitted").is_none(), "{name}");
                } else {
                    assert!(item.get("arguments_json").is_none(), "{name}");
                    assert_eq!(item["arguments_json_omitted"], "too_large", "{name}");
                }
                assert!(item["args_hash"].is_string(), "{name}");
                let id = &pending.approval_id;
                fixture
                    .engine
                    .answer(id, Answer::Approve, "local", "terminal", NOW_MS)
                    .await
                    .expect("answered");
                journal_decided(&fixture, id, NOW_MS).await;
                assert!(
                    fixture
                        .engine
                        .permit(id, 1, &call(arguments), NOW_MS + 1)
                        .await
                        .is_ok(),
                    "{name}: kept {kept}"
                );
            }
        }
    }

    /// #428, criterion 6: the largest plan, 64 bound sites with the largest
    /// arguments a site is bound with and the listed sites past them, each
    /// bound site with its `arguments_json`, stays within the callback's
    /// 1 MiB. (A bound site's arguments are shown whole in at most
    /// `MAX_BOUND_ARGUMENT_BYTES`, so they never reach
    /// `MAX_ARGUMENTS_JSON_BYTES`.)
    #[tokio::test]
    async fn app_005_the_largest_plan_with_its_arguments_json_fits_the_callbacks_limit() {
        use callgate_gate::approvals::{MAX_SHOWN_ARGUMENTS, MAX_VALUE_CHARS};
        // The most keys a bound site's arguments can hold, each a value
        // whose shown text is longest for its JSON.
        let quotes = "\"".repeat(MAX_VALUE_CHARS / 2);
        let mut whole = serde_json::Map::new();
        for key in 0.. {
            let mut more = whole.clone();
            more.insert(format!("k{key:02}"), json!(quotes));
            if !callgate_gate::approvals::plan_binds_whole(&Value::Object(more.clone())) {
                break;
            }
            whole = more;
        }
        let whole = Value::Object(whole);
        let wide: Value = (0..MAX_SHOWN_ARGUMENTS)
            .map(|key| (format!("k{key:02}"), json!("😀".repeat(MAX_VALUE_CHARS))))
            .collect::<serde_json::Map<_, _>>()
            .into();
        let mut items: Vec<PlanItem> = (1..=MAX_BOUND_SITES + 4)
            .map(|line| plan_item(line, whole.clone(), "conditional", true, &[]))
            .collect();
        let first_listed = items.len() + 1;
        items.extend(
            (first_listed..first_listed + MAX_LISTED_SITES + 10)
                .map(|line| plan_item(line, wide.clone(), "conditional", false, &[])),
        );
        let summary = PlanSummary {
            sites_total: items.len(),
            sites_shown: items.len(),
            unresolved: 3,
        };
        for (name, fixture) in fixtures().await {
            let pending = fixture
                .engine
                .request_plan("run_1", items.clone(), summary, "code", NOW_MS)
                .await
                .expect("requested");
            let body = body::request_body(&pending.row);
            let with: Vec<&Value> = body["items"]
                .as_array()
                .expect("items")
                .iter()
                .filter(|item| item.get("arguments_json").is_some())
                .collect();
            assert_eq!(with.len(), MAX_BOUND_SITES, "{name}");
            assert!(
                with.iter().all(|item| item["arguments_json"] == whole),
                "{name}"
            );
            let bytes = body.to_string().len();
            assert!(
                bytes <= callback::MAX_REQUEST_BYTES,
                "{name}: the largest plan's body is {bytes} bytes"
            );
            println!("{name}: body {bytes} bytes with arguments_json");
        }
    }

    /// #434's A1: a call's request holds one item. Both places that make
    /// one, `Approver::ask` and the batch's asks (`approvals/ask.rs`), pass
    /// one item each. So the largest call request is one item whose
    /// arguments are `MAX_ARGUMENTS_JSON_BYTES` of compact JSON in the shape
    /// that makes `arguments` shown largest:
    /// - `MAX_SHOWN_ARGUMENTS` values of U+202E, 3 bytes of JSON each and
    ///   `\u{202e}`, 8 characters, shown, each cut at `MAX_VALUE_CHARS`;
    /// - one more argument, sorted after them and so not shown, filling the
    ///   rest.
    #[tokio::test]
    async fn app_005_the_largest_call_request_with_its_arguments_json_fits_the_callbacks_limit() {
        use callgate_gate::approvals::{MAX_SHOWN_ARGUMENTS, MAX_VALUE_CHARS};
        let mut arguments = serde_json::Map::new();
        for key in 0..MAX_SHOWN_ARGUMENTS {
            arguments.insert(
                format!("k{key:02}"),
                json!("\u{202e}".repeat(MAX_VALUE_CHARS / 8 + 1)),
            );
        }
        let base = Value::Object(arguments.clone()).to_string().len();
        // `,"zz":""` is 8 bytes around the filler.
        arguments.insert(
            "zz".to_owned(),
            json!("x".repeat(body::MAX_ARGUMENTS_JSON_BYTES - base - 8)),
        );
        let arguments = Value::Object(arguments);
        assert_eq!(arguments.to_string().len(), body::MAX_ARGUMENTS_JSON_BYTES);
        for (name, fixture) in fixtures().await {
            let mut asked = asked();
            asked.arguments = arguments.clone();
            let pending = fixture
                .engine
                .request("run_1", Kind::Call, vec![asked], NOW_MS)
                .await
                .expect("requested");
            let body = body::request_body(&pending.row);
            let item = &body["items"][0];
            assert_eq!(body["items"].as_array().map(Vec::len), Some(1), "{name}");
            assert_eq!(item["arguments_json"], arguments, "{name}");
            assert!(
                item["arguments"]["k00"]
                    .as_str()
                    .is_some_and(|shown| shown.contains("\\u{202e}")),
                "{name}: {}",
                item["arguments"]["k00"]
            );
            let bytes = body.to_string().len();
            assert!(
                bytes <= callback::MAX_REQUEST_BYTES,
                "{name}: the largest call request's body is {bytes} bytes"
            );
            println!("{name}: body {bytes} bytes for the largest call request");
        }
    }

    /// #434: a call's request holds exactly one item. `prepare_for` refuses
    /// one with no item or with two, so the bound is a rule and not a habit
    /// of its two callers: nothing is stored, and the caller answers
    /// `Unavailable`, as for any request that cannot be made.
    #[tokio::test]
    async fn app_005_a_call_request_of_other_than_one_item_is_refused_and_nothing_stored() {
        for (name, fixture) in fixtures().await {
            for items in [Vec::new(), vec![asked(), asked()]] {
                let count = items.len();
                let error = fixture
                    .engine
                    .request("run_1", Kind::Call, items, NOW_MS)
                    .await
                    .err();
                assert!(
                    matches!(error, Some(RequestError::CallItems(n)) if n == count),
                    "{name}: {count} items: {error:?}"
                );
                assert_eq!(
                    fixture.engine.pending(NOW_MS).await.expect("listed").len(),
                    0,
                    "{name}: {count} items stored a request"
                );
            }
            assert!(
                fixture
                    .engine
                    .request("run_1", Kind::Call, vec![asked()], NOW_MS)
                    .await
                    .is_ok(),
                "{name}: one item"
            );
        }
    }

    // --- the architect's source read of `e6a98d48` on #509 (8072297213) ----------------------

    /// A plan item for `shop.refund` with `keywords`, and the positions and
    /// mappings given: never literal, so listed.
    fn unnamed_item(keywords: Value, positional: Vec<Value>, mapping: Vec<Value>) -> PlanItem {
        let mut item = plan_item(1, keywords, "once", false, &[]);
        item.literal = false;
        let unnamed = |values: Vec<Value>| {
            values
                .into_iter()
                .map(|value| Unnamed {
                    value,
                    dynamic: false,
                })
                .collect::<Vec<_>>()
        };
        item.site.positional = unnamed(positional);
        item.site.mapping = unnamed(mapping);
        item
    }

    /// Item 1 of the architect's source read of `e6a98d48` on #509: every
    /// value of an `approval` record goes through the journal's write-time
    /// redaction, positions and mappings as keywords and text do, and the
    /// item says `"redacted": true` when one was. The sequence: a plan
    /// request for a site whose position and mapping hold a value that is
    /// not a loaded secret yet; the secret is loaded; the request is
    /// decided (or expires). The record holds none of it, and its item says
    /// `"redacted": true`. The secret in a keyword alone is the control: it
    /// is redacted at head, and sets the flag.
    #[tokio::test]
    async fn app_001_a_secret_loaded_after_a_plan_request_is_redacted_in_its_records_positions() {
        const SECRET: &str = "tok_abc0123456789abcdefghijklmnop";
        struct Later(Arc<AtomicBool>);
        impl callgate_journal::SecretValues for Later {
            fn redact(&self, value: &Value) -> Value {
                if !self.0.load(Ordering::SeqCst) {
                    return value.clone();
                }
                match value {
                    Value::String(text) => Value::String(text.replace(SECRET, "[REDACTED]")),
                    Value::Array(items) => {
                        Value::Array(items.iter().map(|item| self.redact(item)).collect())
                    }
                    Value::Object(map) => Value::Object(
                        map.iter()
                            .map(|(key, item)| {
                                (key.replace(SECRET, "[REDACTED]"), self.redact(item))
                            })
                            .collect(),
                    ),
                    other => other.clone(),
                }
            }

            fn partial_suffix(&self, _text: &str) -> usize {
                0
            }
        }
        let loaded = Arc::new(AtomicBool::new(false));
        let config = JournalConfig::default()
            .secret_values(Arc::new(Later(loaded.clone())))
            .mac_key([5; 32]);
        let mut wrong = Vec::new();
        for (case, keywords, positional, mapping) in [
            (
                "keyword",
                json!({"note": SECRET}),
                vec![json!("p")],
                Vec::new(),
            ),
            (
                "position",
                json!({"note": "n"}),
                vec![json!(SECRET)],
                Vec::new(),
            ),
            (
                "mapping",
                json!({"note": "n"}),
                Vec::new(),
                vec![json!({"to": SECRET})],
            ),
        ] {
            let item = unnamed_item(keywords, positional, mapping);
            for ends in ["decided", "expired"] {
                for (name, fixture) in fixtures_with(config.clone()).await {
                    loaded.store(false, Ordering::SeqCst);
                    let pending = fixture
                        .engine
                        .request_plan("run_1", vec![item.clone()], SUMMARY, "code", NOW_MS)
                        .await
                        .expect("requested");
                    assert!(
                        pending.row.items[0].detail.to_string().contains(SECRET),
                        "{case}, {ends} ({name}): the value was redacted before it was a secret"
                    );
                    loaded.store(true, Ordering::SeqCst);
                    let id = &pending.approval_id;
                    if ends == "decided" {
                        assert_eq!(
                            fixture
                                .engine
                                .answer(id, Answer::Deny, "local", "terminal", NOW_MS + 1_000)
                                .await,
                            Ok(()),
                            "{case}, {ends} ({name})"
                        );
                        journal_decided(&fixture, id, NOW_MS + 1_000).await;
                    } else {
                        assert!(
                            fixture
                                .engine
                                .expire(id, NOW_MS + TIMEOUT_MS + 1_000)
                                .await
                                .expect("expired"),
                            "{case}, {ends} ({name}): not expired"
                        );
                    }
                    let records = fixture.records("run_1").await;
                    let approval = records
                        .iter()
                        .find(|(kind, _)| *kind == EntryKind::Approval)
                        .map(|(_, data)| data)
                        .unwrap_or_else(|| {
                            panic!("{case}, {ends} ({name}): no record: {records:?}")
                        });
                    let item = &approval["items"][0];
                    let at = format!("{case}, {ends} ({name})");
                    if approval.to_string().contains(SECRET) {
                        wrong.push(format!("{at}: the record keeps the secret: {item}"));
                    }
                    if item["redacted"] != json!(true) {
                        wrong.push(format!("{at}: not `redacted`: {item}"));
                    }
                    if !item["positional"].is_array() && !item["mapping"].is_array() {
                        wrong.push(format!("{at}: the record dropped them: {item}"));
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// Item 2 of the architect's source read of `e6a98d48` on #509: an offer
    /// is made only from keywords the item's line shows, one budget, as
    /// gate.md's "Equalities" says. The line shows the first
    /// `MAX_SHOWN_ARGUMENTS` of the positions, then the keywords: with that
    /// many positions and `amount=5`, the line shows no keyword, and no
    /// grant is offered for `amount`. One position fewer is the control:
    /// the line shows `amount`, and the offer is `amount == 5`.
    #[tokio::test]
    async fn app_004_no_offer_is_made_for_a_keyword_the_line_does_not_show() {
        use callgate_gate::approvals::MAX_SHOWN_ARGUMENTS;
        for (positions, offered) in [
            (MAX_SHOWN_ARGUMENTS - 1, true),
            (MAX_SHOWN_ARGUMENTS, false),
        ] {
            let item = unnamed_item(
                json!({"amount": 5}),
                (0..positions).map(|n| json!(n)).collect(),
                Vec::new(),
            );
            for (name, fixture) in fixtures().await {
                let pending = fixture
                    .engine
                    .request_plan("run_1", vec![item.clone()], SUMMARY, "code", NOW_MS)
                    .await
                    .expect("requested");
                let body = body::request_body(&pending.row);
                let offer = body["items"][0].get("offer");
                let case = format!("{positions} positions ({name})");
                assert_eq!(offer.is_some(), offered, "{case}: {:#}", body["items"][0]);
                assert_eq!(
                    pending.text.contains("[grant: "),
                    offered,
                    "{case}: {}",
                    pending.text
                );
                if offered {
                    assert_eq!(
                        offer,
                        Some(&callgate_gate::approvals::shown_arguments(
                            &json!({"amount": 5})
                        )),
                        "{case}"
                    );
                }
            }
        }
    }

    /// Item 3 of the architect's source read of `e6a98d48` on #509:
    /// `plan_matches` compares each stored item's positions and mappings
    /// with the plan's, so a retry answers the plan the approver saw. The
    /// same lines and keywords with another position, or another mapping,
    /// do not match; the same plan does (the control).
    #[tokio::test]
    async fn app_001_a_plan_with_another_position_or_mapping_does_not_match() {
        let asked = unnamed_item(
            json!({"order": "o-1"}),
            vec![json!("a")],
            vec![json!({"to": "c"})],
        );
        let position = unnamed_item(
            json!({"order": "o-1"}),
            vec![json!("b")],
            vec![json!({"to": "c"})],
        );
        let mapping = unnamed_item(
            json!({"order": "o-1"}),
            vec![json!("a")],
            vec![json!({"to": "d"})],
        );
        for (name, fixture) in fixtures().await {
            let pending = fixture
                .engine
                .request_plan("run_1", vec![asked.clone()], SUMMARY, "code", NOW_MS)
                .await
                .expect("requested");
            let engine = &fixture.engine;
            assert!(
                engine.plan_matches(&pending.row, std::slice::from_ref(&asked), &SUMMARY),
                "{name}: the same plan does not match"
            );
            assert!(
                !engine.plan_matches(&pending.row, std::slice::from_ref(&position), &SUMMARY),
                "{name}: another position matches"
            );
            assert!(
                !engine.plan_matches(&pending.row, std::slice::from_ref(&mapping), &SUMMARY),
                "{name}: another mapping matches"
            );
        }
    }

    // --- #571: a redact path below a dynamic argument ----------------------------------------

    /// The literal a path points at inside a dynamic argument's text.
    const LITERAL_571: &str = "hunter2-571";

    /// What `[journal] redact` puts in place of a value.
    const REDACTED: &str = callgate_journal::REDACTED;

    /// A site whose keyword `user` is dynamic, with `text` as its
    /// expression, beside a literal `order`.
    fn dynamic_user(text: &str) -> PlanItem {
        plan_item(
            1,
            json!({"order": "o-1", "user": format!("dynamic({text})")}),
            "once",
            false,
            &["user"],
        )
    }

    /// The dict display of case 2 of #571: a dynamic `id` beside the
    /// literal a path points at.
    fn a_dict() -> String {
        format!("{{'id': n, 'password': '{LITERAL_571}'}}")
    }

    /// The request `item` makes under `config`, from each fixture.
    async fn planned(config: JournalConfig, item: &PlanItem) -> Vec<(&'static str, Pending)> {
        let mut out = Vec::new();
        for (name, fixture) in fixtures_with(config).await {
            let pending = fixture
                .engine
                .request_plan(
                    "run_1",
                    vec![item.clone()],
                    SUMMARY,
                    "auth.login()\n",
                    NOW_MS,
                )
                .await
                .expect("requested");
            out.push((name, pending));
        }
        out
    }

    /// Criterion 4 of #571: a keyword redacted this way binds the item by
    /// MAC, is listed as redacted in its record, and leaves the literal
    /// nowhere in the detail, the text or the body.
    #[tokio::test]
    async fn app_001_a_dynamic_keyword_a_path_reaches_below_binds_by_mac() {
        let config = JournalConfig::default()
            .redact(["args.user.password"])
            .mac_key([5; 32]);
        for (name, pending) in planned(config, &dynamic_user(&a_dict())).await {
            let item = &pending.row.items[0];
            assert!(
                item.args.starts_with("mac "),
                "{name}: bound by {}",
                item.args
            );
            assert_eq!(
                item.detail["arguments"]["user"], REDACTED,
                "{name}: {}",
                item.detail
            );
            assert_eq!(item.detail["arguments"]["order"], "o-1", "{name}");
            assert_eq!(
                item.detail["redacted"],
                json!(["user"]),
                "{name}: {}",
                item.detail
            );
            let body = body::request_body(&pending.row).to_string();
            for (what, shown) in [
                ("detail", &item.detail.to_string()),
                ("text", &pending.text),
                ("body", &body),
            ] {
                assert!(
                    !shown.contains(LITERAL_571),
                    "{name}: in the {what}: {shown}"
                );
            }
        }
    }

    /// Criterion 4 of #571: with no MAC key, such an item cannot be bound,
    /// so no request is made, as for any redacted item.
    #[tokio::test]
    async fn app_001_a_dynamic_keyword_a_path_reaches_below_needs_the_mac_key() {
        let config = JournalConfig::default().redact(["args.user.password"]);
        for (name, fixture) in fixtures_with(config).await {
            let made = fixture
                .engine
                .request_plan(
                    "run_1",
                    vec![dynamic_user(&a_dict())],
                    SUMMARY,
                    "auth.login()\n",
                    NOW_MS,
                )
                .await;
            assert_eq!(
                made.map(|_| ()),
                Err(RequestError::Unbound(NoMacKey)),
                "{name}"
            );
        }
    }

    /// Criterion 4 of #571: a dynamic `**` mapping redacted this way sets
    /// `unkeyed_redacted`, as #512 has it.
    #[tokio::test]
    async fn jrn_001_a_dynamic_mapping_a_path_reaches_below_is_marked_redacted() {
        let config = JournalConfig::default()
            .redact(["args.password"])
            .mac_key([5; 32]);
        let mut item = plan_item(1, json!({}), "once", false, &[]);
        item.literal = false;
        item.site.mapping = vec![Unnamed {
            value: json!(format!(
                "dynamic({{'user': name, 'password': '{LITERAL_571}'}})"
            )),
            dynamic: true,
        }];
        for (name, pending) in planned(config, &item).await {
            let detail = &pending.row.items[0].detail;
            assert_eq!(detail["mapping"][0]["value"], REDACTED, "{name}: {detail}");
            assert_eq!(detail["unkeyed_redacted"], true, "{name}: {detail}");
            assert!(
                !pending.text.contains(LITERAL_571),
                "{name}: {}",
                pending.text
            );
        }
    }

    /// #614: a plan item's record says `"redacted": true` when anything in
    /// its site is shown redacted, whatever hid it. Here one keyword of a
    /// site with a dynamic argument is the only thing hidden: the dynamic
    /// one, by a path that names it, by one that goes below it, or because
    /// its expression holds a loaded secret; or a literal one beside it that
    /// holds a loaded secret (the ruling 8131748348). Such a site binds
    /// nothing, so no MAC says it either. With nothing hidden the item has no
    /// such field.
    #[tokio::test]
    async fn jrn_001_a_plan_item_with_one_hidden_keyword_and_a_dynamic_argument_says_redacted() {
        struct Loaded;
        impl callgate_journal::SecretValues for Loaded {
            fn redact(&self, value: &Value) -> Value {
                match value {
                    Value::String(text) => {
                        Value::String(text.replace(LITERAL_571, "[REDACTED:key]"))
                    }
                    Value::Array(items) => {
                        Value::Array(items.iter().map(|item| self.redact(item)).collect())
                    }
                    Value::Object(map) => Value::Object(
                        map.iter()
                            .map(|(key, item)| (key.clone(), self.redact(item)))
                            .collect(),
                    ),
                    other => other.clone(),
                }
            }

            fn partial_suffix(&self, _text: &str) -> usize {
                0
            }
        }
        let secret = format!("name + '{LITERAL_571}'");
        let (paths, loaded) = (
            |path: &'static str| JournalConfig::default().redact([path]).mac_key([5; 32]),
            JournalConfig::default()
                .secret_values(Arc::new(Loaded))
                .mac_key([5; 32]),
        );
        let literal_beside = plan_item(
            1,
            json!({"order": LITERAL_571, "user": "dynamic(name)"}),
            "once",
            false,
            &["user"],
        );
        let mut wrong = Vec::new();
        for (case, config, item, hidden) in [
            (
                "a path below it",
                paths("args.user.password"),
                dynamic_user(&a_dict()),
                true,
            ),
            (
                "a path that names it",
                paths("args.user"),
                dynamic_user("name"),
                true,
            ),
            (
                "a loaded secret in it",
                loaded.clone(),
                dynamic_user(&secret),
                true,
            ),
            (
                "a loaded secret in a literal beside it",
                loaded.clone(),
                literal_beside,
                true,
            ),
            (
                "one name, a path below it",
                paths("args.user.password"),
                dynamic_user("name"),
                false,
            ),
            ("no secret in it", loaded, dynamic_user("name + 'x'"), false),
        ] {
            for (name, fixture) in fixtures_with(config).await {
                let pending = fixture
                    .engine
                    .request_plan("run_1", vec![item.clone()], SUMMARY, "code", NOW_MS)
                    .await
                    .expect("requested");
                let id = &pending.approval_id;
                let answered = fixture
                    .engine
                    .answer(id, Answer::Deny, "local", "terminal", NOW_MS + 1_000)
                    .await;
                assert_eq!(answered, Ok(()), "{case} ({name})");
                journal_decided(&fixture, id, NOW_MS + 1_000).await;
                let records = fixture.records("run_1").await;
                let (_, approval) = records
                    .iter()
                    .find(|(kind, _)| *kind == EntryKind::Approval)
                    .unwrap_or_else(|| panic!("{case} ({name}): no record: {records:?}"));
                let item = &approval["items"][0];
                assert!(!item.to_string().contains(LITERAL_571), "{case}: {item}");
                if item.get("redacted") != hidden.then_some(&json!(true)) {
                    wrong.push(format!("{case} ({name}): {item}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// #571's rule for a position the stub names (#512): it is redacted as
    /// that property's keyword, so a path below the property reaches below
    /// it too.
    #[tokio::test]
    async fn app_001_a_dynamic_named_position_a_path_reaches_below_is_redacted() {
        let config = JournalConfig::default()
            .redact(["args.user.password"])
            .mac_key([5; 32]);
        let mut item = plan_item(1, json!({}), "once", false, &[]);
        item.literal = false;
        item.position_names = vec![Some("user".to_owned())];
        item.site.positional = vec![Unnamed {
            value: json!(format!("dynamic({})", a_dict())),
            dynamic: true,
        }];
        for (name, pending) in planned(config, &item).await {
            let detail = &pending.row.items[0].detail;
            assert_eq!(
                detail["positional"][0]["value"], REDACTED,
                "{name}: {detail}"
            );
            assert_eq!(detail["unkeyed_redacted"], true, "{name}: {detail}");
        }
    }

    /// Criteria 2 and 5 of #571: what a dynamic keyword shows by the paths
    /// configured. A name holds no literal, so a path below it leaves its
    /// text; a path that names the argument redacts it, a name included; a
    /// path to another argument, or none, leaves any text.
    #[tokio::test]
    async fn app_001_a_dynamic_keyword_shows_by_the_paths_configured() {
        let dict = "{'id': n, 'password': 'x'}";
        let as_text = format!("dynamic({dict})");
        let cases: [(&str, &str, &[&str], &str); 6] = [
            (
                "a name under a path below",
                "u",
                &["args.user.password"],
                "dynamic(u)",
            ),
            ("no path", dict, &[], &as_text),
            ("a path naming it", dict, &["args.user"], REDACTED),
            ("a path naming a name", "u", &["args.user"], REDACTED),
            ("a path to another", dict, &["args.password"], &as_text),
            (
                "a path below another",
                dict,
                &["args.order.password"],
                &as_text,
            ),
        ];
        for (case, text, paths, shown) in cases {
            let config = JournalConfig::default()
                .redact(paths.iter().copied())
                .mac_key([5; 32]);
            for (name, pending) in planned(config, &dynamic_user(text)).await {
                let detail = &pending.row.items[0].detail;
                assert_eq!(
                    detail["arguments"]["user"], shown,
                    "{case}, {name}: {detail}"
                );
            }
        }
    }

    /// Criterion 2 of #571 for a `**` mapping: one that is a name keeps its
    /// text under any path (#512's criterion 3).
    #[tokio::test]
    async fn app_001_a_dynamic_mapping_that_is_a_name_keeps_its_text() {
        let config = JournalConfig::default()
            .redact(["args.password"])
            .mac_key([5; 32]);
        let mut item = plan_item(1, json!({}), "once", false, &[]);
        item.literal = false;
        item.site.mapping = vec![Unnamed {
            value: json!("dynamic(m)"),
            dynamic: true,
        }];
        for (name, pending) in planned(config, &item).await {
            let detail = &pending.row.items[0].detail;
            assert_eq!(
                detail["mapping"][0]["value"], "dynamic(m)",
                "{name}: {detail}"
            );
        }
    }

    /// The rule reads the site's own list of dynamic arguments, never the
    /// look of a string: a literal that reads `dynamic(…)` is a literal, so
    /// a path below it finds a string and redacts nothing.
    #[tokio::test]
    async fn app_001_a_literal_that_reads_dynamic_is_a_literal() {
        let config = JournalConfig::default()
            .redact(["args.user.password"])
            .mac_key([5; 32]);
        let item = plan_item(1, json!({"user": "dynamic({'a': 1})"}), "once", false, &[]);
        for (name, pending) in planned(config, &item).await {
            let detail = &pending.row.items[0].detail;
            assert_eq!(
                detail["arguments"]["user"], "dynamic({'a': 1})",
                "{name}: {detail}"
            );
        }
    }

    /// The decision reads the extractor's whole text, never the shown cut:
    /// a name longer than the shown cut, then a literal, is not one name.
    #[tokio::test]
    async fn app_001_a_long_name_and_a_literal_is_not_one_name() {
        let config = JournalConfig::default()
            .redact(["args.user.password"])
            .mac_key([5; 32]);
        let long = "n".repeat(MAX_DYNAMIC_CHARS + 50);
        let text = format!("{{'id': {long}, 'password': '{LITERAL_571}'}}");
        for (name, pending) in planned(config, &dynamic_user(&text)).await {
            let detail = &pending.row.items[0].detail;
            assert_eq!(detail["arguments"]["user"], REDACTED, "{name}: {detail}");
        }
    }

    /// An extractor's cut text ends with `…`, so it is never one name, even
    /// when what is left of it reads as one.
    #[tokio::test]
    async fn app_001_a_cut_text_is_never_one_name() {
        let config = JournalConfig::default()
            .redact(["args.user.password"])
            .mac_key([5; 32]);
        let text = format!("{}{}", "n".repeat(40), callgate_catalog::plan::CUT_MARK);
        for (name, pending) in planned(config, &dynamic_user(&text)).await {
            let detail = &pending.row.items[0].detail;
            assert_eq!(detail["arguments"]["user"], REDACTED, "{name}: {detail}");
        }
    }

    /// A site whose keyword `key` is dynamic, with `text` as its expression,
    /// beside a literal `order`.
    fn dynamic_keyword(key: &str, text: &str) -> PlanItem {
        let mut arguments = serde_json::Map::new();
        arguments.insert("order".to_owned(), json!("o-1"));
        arguments.insert(key.to_owned(), json!(format!("dynamic({text})")));
        plan_item(1, Value::Object(arguments), "once", false, &[key])
    }

    /// A site whose first position, which the stub names `user`, is
    /// dynamic, with `text` as its expression.
    fn named_position(text: &str) -> PlanItem {
        let mut item = plan_item(1, json!({}), "once", false, &[]);
        item.literal = false;
        item.position_names = vec![Some("user".to_owned())];
        item.site.positional = vec![Unnamed {
            value: json!(format!("dynamic({text})")),
            dynamic: true,
        }];
        item
    }

    /// A site with one dynamic `**` mapping, with `text` as its expression.
    fn dynamic_mapping(text: &str) -> PlanItem {
        let mut item = plan_item(1, json!({}), "once", false, &[]);
        item.literal = false;
        item.site.mapping = vec![Unnamed {
            value: json!(format!("dynamic({text})")),
            dynamic: true,
        }];
        item
    }

    /// What a request's detail shows for the dynamic argument of `item`,
    /// built by [`dynamic_keyword`] (`key`), [`named_position`] or
    /// [`dynamic_mapping`].
    fn shown_of<'a>(detail: &'a Value, place: &str, key: &str) -> &'a Value {
        match place {
            "a keyword" => &detail["arguments"][key],
            "a named position" => &detail["positional"][0]["value"],
            _ => &detail["mapping"][0]["value"],
        }
    }

    /// Condition 3 of the design check on #571 (the tester's ask 1): a text
    /// is one name only when it is wholly `[A-Za-z_][A-Za-z0-9_]*`, with
    /// nothing trimmed. Condition 1: one decision holds for a keyword, a
    /// position the stub names and a `**` mapping, so each text is tried in
    /// all three.
    #[tokio::test]
    async fn app_001_only_a_whole_ascii_name_keeps_a_dynamic_arguments_text() {
        let hidden = ["(u)", "u.v", "u[0]", "*u", "ü", " u", "u "];
        let kept = ["u", "_u", "u2"];
        let cases = hidden.iter().map(|text| (*text, json!(REDACTED))).chain(
            kept.iter()
                .map(|text| (*text, json!(format!("dynamic({text})")))),
        );
        for (text, shown) in cases {
            for (place, item) in [
                ("a keyword", dynamic_user(text)),
                ("a named position", named_position(text)),
                ("a mapping", dynamic_mapping(text)),
            ] {
                let config = JournalConfig::default()
                    .redact(["args.user.password"])
                    .mac_key([5; 32]);
                for (name, pending) in planned(config, &item).await {
                    let detail = &pending.row.items[0].detail;
                    assert_eq!(
                        shown_of(detail, place, "user"),
                        &shown,
                        "{text:?} as {place}, {name}: {detail}"
                    );
                }
            }
        }
    }

    /// Condition 2 of the design check on #571 (the tester's ask 2): a
    /// path's first part is compared with the property whole, part to
    /// part, so `username` does not reach `user`, nor `user` reach
    /// `username`. A string prefix check would.
    #[tokio::test]
    async fn app_001_a_path_reaches_a_dynamic_argument_by_its_whole_property() {
        let dict = a_dict();
        let as_text = json!(format!("dynamic({dict})"));
        for (place, key, item, path) in [
            (
                "a keyword",
                "user",
                dynamic_keyword("user", &dict),
                "args.username.password",
            ),
            (
                "a keyword",
                "username",
                dynamic_keyword("username", &dict),
                "args.user.password",
            ),
            (
                "a named position",
                "user",
                named_position(&dict),
                "args.username.password",
            ),
            (
                "a named position",
                "user",
                named_position(&dict),
                "args.use.password",
            ),
        ] {
            let config = JournalConfig::default().redact([path]).mac_key([5; 32]);
            for (name, pending) in planned(config, &item).await {
                let detail = &pending.row.items[0].detail;
                assert_eq!(
                    shown_of(detail, place, key),
                    &as_text,
                    "{place} `{key}` under {path}, {name}: {detail}"
                );
            }
        }
    }

    /// Condition 3 of the design check on #571: a hidden keyword binds by a
    /// MAC over the raw arguments, so a plan whose hidden text holds another
    /// literal does not match, though both show `[redacted]`; the same plan
    /// does. A MAC over the shown arguments passed every other #571 test
    /// (mutant M11).
    #[tokio::test]
    async fn app_001_a_plan_whose_hidden_keyword_differs_does_not_match() {
        let config = JournalConfig::default()
            .redact(["args.user.password"])
            .mac_key([5; 32]);
        let asked = dynamic_user(&a_dict());
        let other = dynamic_user("{'id': n, 'password': 'another-571'}");
        for (name, fixture) in fixtures_with(config).await {
            let pending = fixture
                .engine
                .request_plan(
                    "run_1",
                    vec![asked.clone()],
                    SUMMARY,
                    "auth.login()\n",
                    NOW_MS,
                )
                .await
                .expect("requested");
            let engine = &fixture.engine;
            assert!(
                engine.plan_matches(&pending.row, std::slice::from_ref(&asked), &SUMMARY),
                "{name}: the same plan does not match"
            );
            assert!(
                !engine.plan_matches(&pending.row, std::slice::from_ref(&other), &SUMMARY),
                "{name}: a plan whose hidden text differs matches"
            );
        }
    }
}
