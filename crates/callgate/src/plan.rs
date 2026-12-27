//! Plan preview in `serve` (APP-001; gate.md, "Plan preview"; the rulings
//! on #213 and on its testability review). Before a script runs:
//!
//! 1. **Extract.** Its call sites are read from its text
//!    ([`callgate_catalog::plan`]), under the names the worker binds. A
//!    script the parser refuses, or that passes a bound, is a
//!    `script_error`. A site of a tool that is not offered (quarantined) is
//!    left out: its call is refused when it runs.
//! 2. **Simulate taint.** Every source site counts as run before every sink
//!    site: the run's taint for each site is the source labels of all of
//!    them. A `when` that reads a dynamic argument counts as holding.
//! 3. **Evaluate.** The gate previews each site
//!    ([`Gate::preview_call`](callgate_gate::Gate::preview_call)): first
//!    the protected paths its known arguments name, then the policy. A
//!    rule that reads a dynamic argument, a label only such a `when` adds,
//!    a label only the script's own calls may add, or the run's call count
//!    is "depends on runtime value".
//! 4. **Decide.** A certain deny at any site, in any context, rejects the
//!    script, naming the site's line (and the rule and its reason, or that
//!    it names a protected path). Otherwise, any `ask` makes one request
//!    for every site by line, which the request bounds
//!    ([`Approvals::request_plan`](crate::approvals::Approvals::request_plan)):
//!    at most 64 bind, and the others are listed on one line each, or
//!    counted. Otherwise the script runs with no request.
//!
//! Nothing here runs the script, records a decision or allows a call. The
//! sites that reject a script are journaled by the run's caller, one
//! `site_refused` record each (#510;
//! [`refused_sites`](crate::approvals::refused_sites)).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use callgate_catalog::plan::{Argument, Context, Kind, Plan, PlanError, Site, Tools, extract};
use callgate_gate::approvals::{PlanSite, PlanSummary, Source, Taint, Unnamed};
use callgate_gate::{Call, Previewed, RunState};
use callgate_policy::labels::{LabelUse, split};
use callgate_policy::{Caller, Unknowns, Verdict};
use callgate_proto::errors::{ErrorCode, ModelError};
use serde_json::{Value, json};

use crate::approvals::{Asked, PlanItem};
use crate::calls::Calls;
use crate::listing::Lookup;

/// What the preview decided for a script.
#[derive(Debug)]
pub(crate) enum Decided {
    /// No `ask` and no certain deny: it runs, with no request.
    Run,
    /// It is rejected before it runs: for each certain deny in `sites`,
    /// by line, or, with none, for a reason of callgate's own.
    Rejected {
        error: ModelError,
        sites: Vec<RefusingSite>,
    },
    /// One request for its plan.
    Ask {
        items: Vec<PlanItem>,
        summary: PlanSummary,
    },
}

/// A site whose certain deny rejects its script (#510).
#[derive(Debug)]
pub(crate) struct RefusingSite {
    pub(crate) item: PlanItem,
    /// Its known arguments name a protected path: no rule was asked.
    pub(crate) protected: bool,
}

/// One site, as the preview decided it.
struct Decision {
    site: Site,
    /// The tool, as `server.tool`.
    tool: String,
    arguments: Value,
    dynamic: Vec<String>,
    labels: Vec<String>,
    verdict: Verdict,
    depends: bool,
    /// Its known arguments name a protected path (#297): a certain deny.
    protected: bool,
    rules: Vec<String>,
    /// Those of `rules` whose verdict is `ask` (APP-004). The item records
    /// them, though a plan's site offers no grant.
    asking: Vec<String>,
    rule: Option<String>,
    reason: Option<String>,
    /// The pinned definition hash of its tool as its server lists it at
    /// analysis (R2 of the re-check of #289).
    tool_hash: String,
}

/// The plan of script `code`, run `run_id`, decided: what happens before it
/// runs. `Err` for a script with no plan, which is a `script_error`.
pub(crate) async fn analyze(calls: &Calls, run_id: &str, code: &str) -> Result<Decided, PlanError> {
    let named = calls.script_tools_named().await;
    let (names, parameters, positions) = (named.names, named.parameters, named.positions);
    // The worker's names, `module.function`, and the tool each is.
    let mut tools = Tools::new();
    let mut real: HashMap<String, String> = HashMap::new();
    for (stub, tool) in names {
        if let Some((module, function)) = stub.split_once('.') {
            tools
                .entry(module.to_owned())
                .or_default()
                .insert(function.to_owned());
        }
        real.insert(stub, tool);
    }
    let source = code.to_owned();
    // Parsing is CPU work, off the async threads; it runs on a thread of
    // its own with a large stack, inside `extract`.
    let plan: Plan = match tokio::task::spawn_blocking(move || extract(&source, &tools)).await {
        Ok(plan) => plan?,
        Err(error) => {
            // A panic in the extractor is a bug; the script does not run
            // without its plan.
            tracing::error!(run_id, error = %error, "a script's plan could not be extracted");
            return Ok(Decided::Rejected {
                error: unextracted(run_id),
                sites: Vec::new(),
            });
        }
    };
    let unresolved = plan.unresolved;
    // Each site's tool, as its server lists it now.
    let mut found: HashMap<String, Option<rmcp::model::Tool>> = HashMap::new();
    let mut kept = Vec::new();
    for mut site in plan.sites {
        let Some(name) = real.get(&site.tool).cloned() else {
            continue;
        };
        // Its keywords under the tool's property names, as the executor
        // maps the call's when it runs (#399): what the policy, the request
        // and the plan's binding read. A position or a `**mapping` is no
        // keyword, by its kind (#403), and a keyword the stub does not have
        // stays as written. The table is
        // the one this analysis read; the run reads the listing again, so
        // if it changed between the two, a site and its call may be mapped
        // with different tables: the call then does not match the site's
        // binding, and is decided when it runs (item 6 of the review of
        // `ca192107` on #401; the same holds of `names`).
        if let Some(table) = parameters.get(&site.tool) {
            for (kind, _) in &mut site.arguments {
                if let Kind::Keyword(name) = kind {
                    let property = callgate_proto::python::property_of(table, name).to_owned();
                    *name = property;
                }
            }
        }
        if !found.contains_key(&name) {
            let offered = match name.split_once('.') {
                Some((server, tool)) => match calls.lookup(server, tool).await {
                    Ok(Lookup::Offered(tool, _)) => Some(tool),
                    _ => None,
                },
                None => None,
            };
            found.insert(name.clone(), offered);
        }
        if let Some(Some(tool)) = found.get(&name) {
            kept.push((site, name, tool.clone()));
        }
    }
    // Pass 1: each site's labels, and the taint of the whole script.
    let mut labelled = Vec::with_capacity(kept.len());
    let mut why: Vec<Taint> = Vec::new();
    for (site, name, tool) in kept {
        let server = name.split_once('.').map_or("", |(server, _)| server);
        // Its keyword arguments: the call's arguments as the gate reads
        // them. A position or a `**mapping` is known under no name (#403).
        let arguments = site.keywords_json();
        // The keywords not known under their names: the dynamic ones, or
        // all of them at a site with a position, a `**mapping` or a
        // repeated keyword (findings 2 and 10 of the review of #288).
        let dynamic = site.unknown_keys();
        let (uses, unknown) =
            calls.preview_labels(server, &tool, &arguments, &dynamic, site.opaque());
        let tool_hash = callgate_catalog::lock::pin(&callgate_catalog::lock::definition(&tool));
        for label in split(&uses).0 {
            if !why.iter().any(|had| had.label == label) {
                why.push(Taint {
                    label,
                    source: Source::Call(name.clone()),
                    run_id: None,
                });
            }
        }
        labelled.push((site, name, arguments, dynamic, uses, unknown, tool_hash));
    }
    // The run's taint now, and the labels the script's own calls may add
    // to it. Every source site counts as run before every sink site, so a
    // site is decided with all of them. But the analysis does not know the
    // order calls run in: a deny is certain only if it is one with what is
    // true at analysis, so those labels can make a site "decided when it
    // runs", never a certain deny (finding 4 of the review of #288).
    let held: BTreeSet<String> = calls.run_taint(run_id).into_iter().collect();
    let added: Vec<String> = why
        .iter()
        .map(|t| t.label.clone())
        .filter(|label| !held.contains(label))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let taint: BTreeSet<String> = held
        .iter()
        .cloned()
        .chain(why.iter().map(|t| t.label.clone()))
        .collect();
    // The conversation's taint now (GAT-005), as each call would read it: a
    // site is decided with it too. A store that cannot return it rejects
    // the run before it runs, as it would refuse each call
    // (`taint_unavailable`, failing closed).
    let Ok(conversation) = calls.analysis_taint(run_id).await else {
        return Ok(Decided::Rejected {
            error: taint_unreadable(run_id),
            sites: Vec::new(),
        });
    };
    // Pass 2: each site, decided with that taint.
    let mut decided = Vec::with_capacity(labelled.len());
    for (site, name, arguments, dynamic, uses, unknown, tool_hash) in labelled {
        decided.push(
            decide(
                calls,
                run_id,
                (&taint, &added, &conversation),
                site,
                name,
                arguments,
                dynamic,
                uses,
                unknown,
                tool_hash,
            )
            .await,
        );
    }
    decided.sort_by_key(|d| (d.site.line, d.site.column));
    let policy_hash = calls.policy_hash();
    let certain = |d: &Decision| d.verdict == Verdict::Deny && !d.depends;
    if let Some(denied) = decided.iter().find(|d| certain(d)) {
        // The answer names the first; the journal, each of them (#510).
        let error = rejected(run_id, denied);
        let sites = decided
            .into_iter()
            .filter(certain)
            .map(|d| {
                // Its positions and mappings are redacted as a request's
                // are (#512).
                let names = position_names(&d.site, positions.get(&d.site.tool));
                let table = parameters.get(&d.site.tool).cloned().unwrap_or_default();
                RefusingSite {
                    protected: d.protected,
                    item: item(d, names, table, &why, &policy_hash, &[]),
                }
            })
            .collect();
        return Ok(Decided::Rejected { error, sites });
    }
    if !decided.iter().any(|d| d.verdict == Verdict::Ask) {
        return Ok(Decided::Run);
    }
    // Every site, by line: the request binds and lists within its bounds,
    // once each site's arguments are redacted as it shows them (ruling 9
    // of the review of #288).
    let summary = PlanSummary {
        sites_total: decided.len(),
        sites_shown: decided.len(),
        unresolved,
    };
    let scopes = calls.grant_scopes(run_id);
    let items = decided
        .into_iter()
        .map(|d| {
            let names = position_names(&d.site, positions.get(&d.site.tool));
            let table = parameters.get(&d.site.tool).cloned().unwrap_or_default();
            item(d, names, table, &why, &policy_hash, &scopes)
        })
        .collect();
    Ok(Decided::Ask { items, summary })
}

/// The property each of `site`'s positions is, by `table`, its tool's
/// properties in the stub's order (#512): the `n`th position is the `n`th
/// parameter, whose name the executor's lookup maps to that property
/// (#401). A position has none past the table's end, with no table, or at
/// or after a `*` position, which fills an unknown number of places. Only
/// the request's redaction reads them: the site records each as a
/// position (#403).
fn position_names(site: &Site, table: Option<&Vec<String>>) -> Vec<Option<String>> {
    let mut starred = false;
    site.arguments
        .iter()
        .filter_map(|(kind, argument)| match kind {
            Kind::Position(index) => Some((*index, argument)),
            Kind::Keyword(_) | Kind::Mapping => None,
        })
        .map(|(index, argument)| {
            // A `*` position's text starts with its `*`, which no other
            // expression's does.
            starred |= matches!(argument, Argument::Dynamic(text) if text.starts_with('*'));
            if starred {
                return None;
            }
            table?.get(index.checked_sub(1)?).cloned()
        })
        .collect()
}

/// The gate's preview of one site, in a run whose taint is `taint`, of
/// which `added` are labels only the script's own calls may add, and whose
/// conversation's is `conversation` (GAT-005). `unknown_keys` are its
/// arguments not known before it runs; `tool_hash` is its tool's pinned
/// definition hash.
#[allow(clippy::too_many_arguments)]
async fn decide(
    calls: &Calls,
    run_id: &str,
    (taint, added, conversation): (&BTreeSet<String>, &[String], &[String]),
    site: Site,
    tool: String,
    arguments: Value,
    unknown_keys: Vec<String>,
    uses: Vec<LabelUse>,
    unknown: Vec<String>,
    tool_hash: String,
) -> Decision {
    let mut labels: Vec<String> = uses.iter().map(|used| used.label.clone()).collect();
    labels.sort();
    labels.dedup();
    let call = Call::new(&tool, arguments.clone())
        .caller(Caller::Code)
        .labels(uses);
    let run = RunState::new(run_id)
        .taint(taint.iter().cloned())
        .conversation_taint(conversation.iter().cloned());
    let mut unknowns = Unknowns {
        arguments: unknown_keys,
        opaque: site.opaque(),
        labels: unknown,
        // How many calls run before it is known only when the script runs.
        run_calls: true,
        run_taint: Vec::new(),
    };
    let dynamic = site.dynamic_keys();
    let mut previewed = calls.preview(&call, &run, &unknowns).await;
    // A certain deny on the simulated taint is certain only if it is one
    // without the labels the script's own calls may add: else it is
    // decided when it runs (finding 4 of the review of #288).
    if let Previewed::Policy(preview) = &mut previewed
        && preview.evaluation.verdict == Verdict::Deny
        && !preview.depends
        && !added.is_empty()
    {
        unknowns.run_taint = added.to_vec();
        if let Previewed::Policy(known) = calls.preview(&call, &run, &unknowns).await {
            if known.evaluation.verdict != Verdict::Deny || known.depends {
                preview.depends = true;
            } else {
                // Still certain: the rule that makes it so is this
                // evaluation's, true without the script's own taint, and the
                // refusal names it (R5 of the re-check of #288).
                preview.evaluation = known.evaluation;
            }
        }
    }
    match previewed {
        // Refused at runtime before the policy runs, whatever the rest of
        // its arguments are (the ruling of 9 Dec on #288).
        Previewed::Protected => Decision {
            site,
            tool,
            arguments,
            dynamic,
            labels,
            verdict: Verdict::Deny,
            depends: false,
            protected: true,
            rules: Vec::new(),
            asking: Vec::new(),
            rule: None,
            reason: None,
            tool_hash,
        },
        Previewed::Policy(preview) => {
            let evaluation = preview.evaluation;
            Decision {
                site,
                tool,
                arguments,
                dynamic,
                labels,
                verdict: evaluation.verdict,
                depends: preview.depends,
                protected: false,
                asking: calls.asking_of(&evaluation.matched),
                rules: evaluation.matched,
                rule: evaluation.rule,
                reason: evaluation.reason,
                tool_hash,
            }
        }
    }
}

/// A site's item in the plan's request, decided under the policy whose
/// hash is `policy_hash`, with the property each of its positions is
/// ([`position_names`]) and its tool's stub table (`parameters`, the one
/// the executor maps keywords by). A site that asks offers a grant in the run's
/// `scopes` (APP-004, criterion 8 of #216; ruling 2 of 22 Dec on #289);
/// one that does not, none.
fn item(
    decision: Decision,
    position_names: Vec<Option<String>>,
    parameters: Vec<(String, String)>,
    why: &[Taint],
    policy_hash: &str,
    scopes: &[String],
) -> PlanItem {
    let verdict = verdict_text(decision.verdict);
    let literal = decision.site.literal;
    // Approving binds a literal `ask` site outside a loop to its arguments;
    // a loop's site would cover one iteration only (ruling 1 on #213).
    let bound =
        literal && decision.verdict == Verdict::Ask && decision.site.context != Context::InLoop;
    PlanItem {
        asked: Asked {
            tool: decision.tool,
            arguments: decision.arguments,
            labels: decision.labels,
            verdict: verdict.to_owned(),
            rules: decision.rules,
            scopes: if decision.verdict == Verdict::Ask {
                scopes.to_vec()
            } else {
                Vec::new()
            },
            asking: decision.asking,
            policy_hash: policy_hash.to_owned(),
            tool_hash: decision.tool_hash,
            rule: decision.rule,
            reason: decision.reason,
            why: why.to_vec(),
            sequence: None,
        },
        site: PlanSite {
            line: decision.site.line,
            column: decision.site.column,
            context: decision.site.context.as_str().to_owned(),
            verdict: verdict.to_owned(),
            depends: decision.depends,
            bound,
            dynamic: decision.dynamic.clone(),
            positional: unnamed(decision.site.positional()),
            mapping: unnamed(decision.site.mappings()),
        },
        literal,
        dynamic: decision.dynamic,
        position_names,
        parameters,
    }
}

/// A site's arguments that have no name, as the request holds them before
/// it redacts them (#403).
fn unnamed(arguments: Vec<(Value, bool)>) -> Vec<Unnamed> {
    arguments
        .into_iter()
        .map(|(value, dynamic)| Unnamed { value, dynamic })
        .collect()
}

fn verdict_text(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Allow => "allow",
        Verdict::Ask => "ask",
        Verdict::Deny => "deny",
    }
}

/// The error of a script rejected for a certain deny at `site` (criterion
/// 6): the site's line, the deciding rule and its reason, so the model can
/// rewrite the script.
fn rejected(run_id: &str, denied: &Decision) -> ModelError {
    let line = denied.site.line;
    let tool = &denied.tool;
    if denied.protected {
        // #297: no rule is named; the path is not either (errors.md).
        return ModelError::new(
            ErrorCode::ProtectedPath,
            format!(
                "The script was not run: its call to `{tool}` on line {line} names a path \
                 callgate protects."
            ),
            "Its arguments name a path callgate keeps for itself: its config, policy, lock, \
             journal, keys or state. No call may name one, whatever the policy says.",
            "Rewrite the script without that path; ask the user if the task needs callgate's \
             own files.",
        )
        .details(json!({
            "run_id": run_id,
            "line": line,
            "column": denied.site.column,
            "tool": tool,
        }));
    }
    let (message, reason) = match &denied.rule {
        Some(rule) => (
            format!(
                "The script was not run: its call to `{tool}` on line {line} is not allowed by \
                 rule `{rule}`."
            ),
            denied
                .reason
                .clone()
                .unwrap_or_else(|| "The policy denies this call.".to_owned()),
        ),
        None => (
            format!("The script was not run: its call to `{tool}` on line {line} is not allowed."),
            "No rule in the policy allows this tool, and callgate denies what no rule allows."
                .to_owned(),
        ),
    };
    let mut details = BTreeMap::new();
    details.insert("run_id", json!(run_id));
    details.insert("line", json!(line));
    details.insert("column", json!(denied.site.column));
    details.insert("tool", json!(tool));
    if let Some(rule) = &denied.rule {
        details.insert("rule", json!(rule));
    }
    ModelError::new(
        ErrorCode::Denied,
        message,
        reason,
        "Rewrite the script without that call, or ask the user.",
    )
    .details(json!(details))
}

/// The `taint_unavailable` of a script whose plan cannot be decided,
/// because the store cannot return its conversation's taint (GAT-005,
/// ruling 2 on #209: fail closed).
fn taint_unreadable(run_id: &str) -> ModelError {
    ModelError::new(
        ErrorCode::TaintUnavailable,
        "callgate could not read what this conversation has read, so it could not decide the \
         script's calls, and did not run it.",
        "Every script's calls are decided before it runs, with what its conversation has read.",
        "Do not run the script again now; tell the user the store is unavailable.",
    )
    .details(json!({"run_id": run_id}))
}

/// The error of a script whose plan could not be extracted for a reason of
/// callgate's own.
fn unextracted(run_id: &str) -> ModelError {
    ModelError::new(
        ErrorCode::InternalError,
        "callgate could not read the script's tool calls before running it, so it did not run it.",
        "Every script's calls are read and decided before it runs.",
        format!("Run the script again; if it keeps failing, tell the user (run `{run_id}`)."),
    )
    .details(json!({"run_id": run_id}))
}

/// The `script_error` of a script with no plan (criterion 10, ruling 8):
/// the parser refused it, or it passed a bound.
pub(crate) fn script_error(run_id: &str, error: &PlanError) -> ModelError {
    let mut details = json!({"run_id": run_id});
    if let PlanError::Syntax { line, column, .. } = error {
        details["line"] = json!(line);
        details["column"] = json!(column);
    }
    let next = match error {
        PlanError::Syntax { .. } => "Fix the syntax error and run the script again.",
        _ => "Split the work into smaller, simpler scripts.",
    };
    ModelError::new(
        ErrorCode::ScriptError,
        format!("The script was not run: {error}."),
        "Every script's tool calls are read before it runs, and this one cannot be read.",
        next,
    )
    .details(details)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use callgate_catalog::plan::{Tools, extract};
    use callgate_gate::{Call, Gate, MemoryDecisionLog, Outcome, RunState};
    use callgate_policy::labels::split;
    use callgate_policy::{Caller, Unknowns, Verdict};
    use rmcp::model::Tool;
    use serde_json::{Map, json};

    use crate::tool_labels::ToolLabels;

    const TOOLS: &[&str] = &[
        "list_orders",
        "get_order",
        "refund",
        "email_customer",
        "delete_customer",
        "read_message",
        "reply",
        "export",
    ];

    /// Every kind of condition a rule or a label can have: by tool, by
    /// argument (comparisons, `has`, `in`, `matches`), by label, by the
    /// run's taint, by the caller and by the run's call count, with every
    /// verdict, and a tool no rule allows.
    const POLICY: &str = r#"
[[label]]
tools = ["shop.list_orders", "shop.get_order"]
add   = ["private"]

[[label]]
tools = ["shop.read_message"]
add   = ["untrusted"]

[[label]]
tools = ["shop.reply", "shop.email_customer"]
add   = ["egress"]

[[label]]
tools = ["shop.reply"]
when  = 'has(args.to) && args.to == "everyone"'
add   = ["public"]

[[label]]
tools = ["shop.refund", "shop.delete_customer"]
add   = ["write"]

[[label]]
tools = ["shop.delete_customer"]
when  = 'has(args.hard) && args.hard'
add   = ["destructive"]

[[rule]]
id      = "reads"
tools   = ["shop.list_orders", "shop.get_order", "shop.read_message"]
verdict = "allow"

[[rule]]
id      = "replies"
tools   = ["shop.reply", "shop.email_customer"]
verdict = "allow"

[[rule]]
id      = "refunds"
tools   = ["shop.refund"]
verdict = "ask"
reason  = "Refunds need a person."

[[rule]]
id      = "small-refunds"
tools   = ["shop.refund"]
when    = "args.amount <= 20 && caller == 'code'"
verdict = "allow"

[[rule]]
id      = "big-refunds"
tools   = ["shop.refund"]
when    = "args.amount > 1000"
verdict = "deny"
reason  = "Refunds over 1000 are never made."

[[rule]]
id      = "vip-orders"
tools   = ["shop.refund", "shop.get_order"]
when    = 'has(args.order) && args.order.matches("^vip-")'
verdict = "ask"

[[rule]]
id      = "no-broadcast"
when    = '"public" in tool.sinks'
verdict = "deny"
reason  = "Replies go to one customer."

[[rule]]
id      = "no-hard-deletes"
when    = '"destructive" in tool.sinks'
verdict = "deny"

[[rule]]
id      = "soft-deletes"
tools   = ["shop.delete_customer"]
verdict = "ask"

[[rule]]
id      = "tainted-egress"
when    = 'run.seen("untrusted") && "egress" in tool.sinks'
verdict = "ask"
reason  = "This run read untrusted content."

[[rule]]
id      = "private-out"
when    = 'run.seen("private") && "egress" in tool.sinks && args.to in ["everyone", "press@example.com"]'
verdict = "deny"

[[rule]]
id      = "busy-runs"
tools   = ["shop.get_order"]
when    = "run.calls > 5"
verdict = "ask"
"#;

    /// Scripts with literal sites, each reaching other rules.
    const CORPUS: &[&str] = &[
        "orders = shop.list_orders()\n\
         order = shop.get_order(order='o-1')\n\
         shop.refund(order='o-1', amount=5)\n\
         shop.email_customer(to='c@example.com', body='Refunded.')\n",
        "shop.refund(order='o-2', amount=500)\n\
         shop.refund(order='o-3', amount=5000)\n\
         shop.refund(order='vip-4', amount=5)\n\
         shop.get_order(order='vip-9')\n",
        "shop.reply(to='c-1', text='Hello')\n\
         print(shop.read_message(id='m-1'))\n",
        "shop.reply(to='everyone', text='Sale!')\n\
         shop.reply(text='no recipient')\n",
        "for i in range(3):\n\
         \x20   shop.delete_customer(id='c-1')\n\
         if True:\n\
         \x20   shop.delete_customer(id='c-2', hard=True)\n\
         shop.delete_customer(id='c-3', hard=False)\n",
        "order = shop.get_order(order='o-1')\n\
         shop.email_customer(to='press@example.com', body='Order o-1')\n\
         shop.email_customer(to='c@example.com', body='Order o-1')\n",
        "import tools\n\
         tools.shop.export(table='orders')\n\
         import shop as s\n\
         s.refund(order='o-5', amount=20, note=None, tags=['a', 1, 2.5, True])\n",
    ];

    fn tool(name: &str) -> Tool {
        let mut schema = Map::new();
        schema.insert("type".into(), json!("object"));
        Tool::new(
            name.to_owned(),
            format!("The {name} tool."),
            Arc::new(schema),
        )
    }

    /// Note 2 on #288: the preview is the gate's own evaluation, so for
    /// every literal site of the corpus, with the same facts, it gives what
    /// `check` gives at runtime: the verdict, the rules that matched and the
    /// reason, and it never "depends" when nothing is unknown.
    #[tokio::test]
    async fn app_001_a_literal_sites_preview_is_its_check() {
        let dir = tempfile::tempdir().expect("a directory");
        let path = dir.path().join("callgate.toml");
        let text = format!("version = 1\n\n[server.shop]\ncommand = \"true\"\n{POLICY}");
        let loaded = crate::config::load(&path, text.as_bytes())
            .unwrap_or_else(|problems| panic!("the config: {problems:?}"));
        let log = Arc::new(MemoryDecisionLog::new());
        let gate = Gate::new(loaded.policy, log.clone()).approvals(true);
        let labels = ToolLabels::new(loaded.labels, loaded.trusted_servers);
        let tools: Tools = [(
            "shop".to_owned(),
            TOOLS.iter().map(|name| (*name).to_owned()).collect(),
        )]
        .into();
        let mut compared = 0;
        let mut verdicts = BTreeSet::new();
        for script in CORPUS {
            let plan = extract(script, &tools).expect("a plan");
            // The taint the preview simulates: every source site's labels.
            let mut sites = Vec::new();
            let mut taint = BTreeSet::new();
            for site in plan.sites {
                let name = site.tool.split_once('.').map_or("", |(_, name)| name);
                let shown = tool(name);
                let arguments = site.keywords_json();
                let (uses, unknown) = labels.resolve("shop", &shown).preview_uses(
                    &arguments,
                    Caller::Code,
                    &site.dynamic_keys(),
                    site.opaque(),
                );
                taint.extend(split(&uses).0);
                sites.push((site, shown, arguments, uses, unknown));
            }
            for (site, shown, arguments, uses, unknown) in sites {
                if !site.literal {
                    continue;
                }
                let at = format!("{script:?}, line {}", site.line);
                // A literal site's labels are the call's.
                let runtime = labels
                    .resolve("shop", &shown)
                    .uses(&arguments, Caller::Code);
                assert_eq!(uses, runtime, "{at}");
                assert!(unknown.is_empty(), "{at}");
                let call = Call::new(&site.tool, arguments)
                    .caller(Caller::Code)
                    .labels(uses);
                for calls in [0, 9] {
                    let run = RunState::new("run_1")
                        .calls(calls)
                        .taint(taint.iter().cloned());
                    let preview = gate.preview(&call, &run, &Unknowns::default());
                    let outcome = gate.check(&call, &run).await;
                    let decided = log.records().pop().expect("a decision");
                    let verdict = match outcome {
                        Outcome::Allowed(_) => Verdict::Allow,
                        Outcome::NeedsApproval(_) => Verdict::Ask,
                        Outcome::Denied(decision) => decision.verdict,
                    };
                    let evaluation = preview.evaluation;
                    assert_eq!(evaluation.verdict, verdict, "{at}, {calls} calls");
                    assert_eq!(evaluation.matched, decided.rules, "{at}, {calls} calls");
                    assert_eq!(evaluation.reason, decided.reason, "{at}, {calls} calls");
                    assert!(!preview.depends, "{at}, {calls} calls");
                    verdicts.insert(format!("{verdict:?}"));
                    compared += 1;
                }
            }
        }
        // The corpus reaches every verdict, through every site.
        assert_eq!(
            verdicts.into_iter().collect::<Vec<_>>(),
            ["Allow", "Ask", "Deny"]
        );
        assert!(compared >= 40, "{compared} comparisons");
    }

    /// #512, criteria 1 and 2: the property each position of a site is.
    /// The `n`th position is the table's `n`th property; one past the
    /// table's end has none, nor has any position of a tool with no table,
    /// nor one at or after a `*` position, which fills an unknown number of
    /// places. Keywords and mappings are not positions and take no place.
    #[test]
    fn app_001_a_position_is_named_by_its_place_in_the_stubs_table() {
        let tools: Tools = [("auth".to_owned(), ["login".to_owned()].into())].into();
        let table = vec!["user".to_owned(), "pass-word".to_owned()];
        let named = |script: &str, table: Option<&Vec<String>>| {
            let plan = extract(script, &tools).expect("a plan");
            super::position_names(&plan.sites[0], table)
        };
        let some = |name: &str| Some(name.to_owned());
        for (script, expected) in [
            (
                "auth.login('a', 'b')\n",
                vec![some("user"), some("pass-word")],
            ),
            (
                "auth.login('a', 'b', 'c')\n",
                vec![some("user"), some("pass-word"), None],
            ),
            (
                "auth.login('a', x)\n",
                vec![some("user"), some("pass-word")],
            ),
            ("auth.login(*xs)\n", vec![None]),
            (
                "auth.login('a', *xs, 'c')\n",
                vec![some("user"), None, None],
            ),
            ("auth.login('a', note=1, **m)\n", vec![some("user")]),
            ("auth.login(note=1)\n", Vec::new()),
        ] {
            assert_eq!(named(script, Some(&table)), expected, "{script}");
        }
        assert_eq!(named("auth.login('a', 'b')\n", None), vec![None, None]);
    }
}
