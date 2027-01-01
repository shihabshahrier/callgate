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
//!
//! A read takes one of [`PlanReads`]' few slots, and gives up at the type
//! check's bound (#567).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use callgate_catalog::plan::{Argument, Context, Kind, Plan, PlanError, Site, Tools};
use callgate_gate::approvals::{PlanSite, PlanSummary, Source, Taint, Unnamed};
use callgate_gate::{Call, InForce, PathsRefusal, Previewed, RunState, SitePathsRead};
use callgate_policy::labels::split;
use callgate_policy::{Caller, Unknowns, Verdict};
use callgate_proto::errors::{ErrorCode, ModelError};
use serde_json::{Value, json};
use tokio::sync::{Semaphore, watch};

use crate::approvals::{Asked, PlanItem};
use crate::calls::Calls;
use crate::listing::Lookup;

/// The most plan reads at once in one `serve` (#567, the architect's ruling
/// on its reserve): each parses on a thread of its own with a
/// [`STACK_BYTES`](callgate_catalog::plan::STACK_BYTES) stack, which the
/// deepest script a read takes touches 180 MiB of in a release build
/// (runtime.md, "Parsing stacks").
pub(crate) const MOST_PLAN_READS: usize = 8;

/// The slots plan reads take (#567, the architect's ruling on its reserve):
/// as many as the type checker has (`[execute] pool_size`), at most one per
/// CPU and at most [`MOST_PLAN_READS`], fixed when `serve` starts. A read
/// holds its slot until its thread ends, even once its script was refused
/// at its bound, so no more threads than slots ever parse a script.
#[derive(Debug)]
pub(crate) struct PlanReads {
    slots: Arc<Semaphore>,
    /// Set when `serve`'s stop begins.
    stopping: watch::Sender<bool>,
}

impl PlanReads {
    /// The slots of a `serve` whose type checker has `checkers` slots.
    pub(crate) fn new(checkers: usize) -> Self {
        let cpus = std::thread::available_parallelism().map_or(1, usize::from);
        Self::with_slots(checkers.min(cpus).min(MOST_PLAN_READS))
    }

    /// `slots` slots, at least one.
    fn with_slots(slots: usize) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(slots.max(1))),
            stopping: watch::channel(false).0,
        }
    }

    /// `serve`'s stop has begun: a read that waits for a slot, or whose
    /// thread has not ended, gives up now, [`Unread::Stopping`]. A thread
    /// that has not ended keeps its slot until it ends.
    pub(crate) fn stop(&self) {
        self.stopping.send_replace(true);
    }

    /// Returns once [`stop`](Self::stop) was called, at once if it was.
    async fn stopped(&self) {
        let mut stopping = self.stopping.subscribe();
        let _ = stopping.wait_for(|stopping| *stopping).await;
    }

    /// The slots free now.
    #[cfg(test)]
    fn free(&self) -> usize {
        self.slots.available_permits()
    }

    /// `read` on a thread of its own, in a slot, within `bound`: the wait
    /// for a slot and the read together. `Err` once `bound` has passed or
    /// `serve`'s stop has begun, whichever comes first: nothing of the
    /// script runs. The thread keeps its slot until it ends, past either; a
    /// caller that stops waiting (its client gone) gives back a slot it
    /// waits for, and its thread, once it has one, keeps it only until it
    /// ends. `Ok(Err)` for a read that ended with no answer, [`Ended`]: no
    /// `JoinError` leaves here, since its text carries a panic's message
    /// (#43's rule; point 3 of the architect's read of #580).
    async fn read<T: Send + 'static>(
        &self,
        bound: Duration,
        read: impl FnOnce() -> T + Send + 'static,
    ) -> Result<Result<T, Ended>, Unread> {
        let deadline = tokio::time::Instant::now() + bound;
        let waited = tokio::select! {
            biased;
            () = self.stopped() => return Err(Unread::Stopping),
            slot = tokio::time::timeout_at(deadline, self.slots.clone().acquire_owned()) => slot,
        };
        let slot = match waited {
            Ok(Ok(slot)) => slot,
            // The slots are never closed.
            Ok(Err(_)) => return Err(Unread::Stopping),
            Err(_) => return Err(Unread::Busy),
        };
        let runtime = tokio::runtime::Handle::current();
        let thread = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            // Where a test holds a read in its slot (test-hooks builds).
            runtime.block_on(crate::script::hold_if_asked("plan_read"));
            read()
        });
        tokio::select! {
            biased;
            () = self.stopped() => Err(Unread::Stopping),
            read = tokio::time::timeout_at(deadline, thread) => match read {
                Ok(read) => Ok(read.map_err(|error| Ended {
                    panicked: error.is_panic(),
                })),
                Err(_) => Err(Unread::Late),
            },
        }
    }
}

/// A plan read whose thread ended with no answer: it panicked, or its task
/// was cancelled. What a log line may say of it is
/// [`callgate_proto::text::join_error_text`]'s, never the panic's message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ended {
    /// Whether the read panicked.
    pub(crate) panicked: bool,
}

/// Why a script's plan was not read, for a reason of `serve`'s and not of
/// the script's (#567): nothing of it ran, and the same call may be made
/// again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unread {
    /// No slot was free within the bound.
    Busy,
    /// Its read did not end within the bound.
    Late,
    /// `serve`'s stop has begun.
    Stopping,
    /// The plan thread could not start: the system refused its stack or
    /// the thread (finding 2 of the second read of #580, and the
    /// architect's ruling 8110750378 on it). Logged once, at error level,
    /// where it happens.
    Unstarted,
}

/// Why a script has no plan.
#[derive(Debug)]
pub(crate) enum NoPlan {
    /// The parser refused it, or it passed a bound: a `script_error`.
    Script(PlanError),
    /// It was not read ([`Unread`]).
    Unread(Unread),
}

impl From<PlanError> for NoPlan {
    fn from(error: PlanError) -> Self {
        NoPlan::Script(error)
    }
}

/// The answer to a new script whose plan was not read (the architect's
/// ruling 8102432248 on #567): `executor_unavailable`, as for a script
/// that cannot start, since nothing ran and the same script may be run
/// again. Once `serve` stops, #383's text.
pub(crate) fn unread_script(run_id: &str, unread: Unread) -> ModelError {
    let error = match unread {
        Unread::Stopping => crate::script::stopping(crate::script::Stopped::Script),
        Unread::Busy | Unread::Late => ModelError::new(
            ErrorCode::ExecutorUnavailable,
            "callgate is reading as many scripts as it reads at once, so the script did not start.",
            "Nothing ran and nothing was sent.",
            "Run the script again.",
        ),
        Unread::Unstarted => ModelError::new(
            ErrorCode::ExecutorUnavailable,
            "callgate could not start the thread that reads a script's tool calls, so the script \
             did not start.",
            "Nothing ran and nothing was sent.",
            "Run the script again.",
        ),
    };
    error.details(json!({"run_id": run_id}))
}

/// The answer to a plan taken up again (a `requestState` retry, or a stored
/// run continued) whose plan was not read again (the architect's ruling
/// 8102432248 on #567): `run_resuming`, as for a resume with no worker
/// free in time, with `retry_after_ms` and what to do `again`. Once
/// `serve` stops, #383's text for a resume.
pub(crate) fn unread_again(
    run_id: &str,
    unread: Unread,
    retry_after_ms: u64,
    again: &str,
) -> ModelError {
    match unread {
        Unread::Stopping => crate::script::stopping(crate::script::Stopped::Resume)
            .details(json!({"run_id": run_id})),
        Unread::Busy | Unread::Late => ModelError::new(
            ErrorCode::RunResuming,
            format!("Run {run_id} was not resumed: its script could not be read again in time."),
            "A run's plan is read again before it goes on, and callgate reads only a few \
             scripts at once; nothing was run or sent from here.",
            crate::suspend::again_in(again, retry_after_ms),
        )
        .details(json!({"run_id": run_id, "retry_after_ms": retry_after_ms})),
        Unread::Unstarted => ModelError::new(
            ErrorCode::RunResuming,
            format!("Run {run_id} was not resumed: its script could not be read again."),
            "A run's plan is read again before it goes on, and callgate could not start the \
             thread that reads it; nothing was run or sent from here.",
            crate::suspend::again_in(again, retry_after_ms),
        )
        .details(json!({"run_id": run_id, "retry_after_ms": retry_after_ms})),
    }
}

/// The bound of a plan read in a run whose `wall_ms` is `wall_ms`: the type
/// check's ([`CHECK_WALL`](crate::typecheck::CHECK_WALL), or `wall_ms` if
/// that is smaller).
fn bound(wall_ms: u64) -> Duration {
    Duration::from_millis(wall_ms).min(crate::typecheck::CHECK_WALL)
}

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
    /// Why its known arguments refuse it before the policy, if they do: then
    /// no rule was asked.
    pub(crate) refusal: Option<PathsRefusal>,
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
    /// Why its known arguments refuse it before the policy (#297, #846): a
    /// certain deny.
    refusal: Option<PathsRefusal>,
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
/// runs. `Err` for a script with no plan: [`NoPlan::Script`], which is a
/// `script_error`, or, as its read takes a slot of `reads` and the wait
/// for it and the read together stay within the type check's bound in a
/// run whose `wall_ms` is `wall_ms` (#567), [`NoPlan::Unread`] past it.
pub(crate) async fn analyze(
    calls: &Calls,
    run_id: &str,
    code: &str,
    reads: &PlanReads,
    wall_ms: u64,
) -> Result<Decided, NoPlan> {
    // One value for the whole analysis: every site's labels and decision,
    // and the plan's hash, are of the policy in force when it starts
    // (GAT-009; A1 of the ruling on #697).
    let in_force = calls.policy();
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
    // Parsing is CPU work, off the async threads, in a slot; it runs on a
    // thread of its own with a large stack, inside `read`.
    let read = reads.read(bound(wall_ms), move || {
        callgate_catalog::plan::read(&source, &tools)
    });
    let plan: Plan = match read.await.map_err(NoPlan::Unread)? {
        Ok(Ok(plan)) => plan?,
        // Not read, for a reason of `serve`'s (ruling 8110750378 on #580):
        // the same script may be read again.
        Ok(Err(unstarted)) => {
            tracing::error!(run_id, error = %unstarted, "a script's plan was not read");
            return Err(NoPlan::Unread(Unread::Unstarted));
        }
        Err(Ended { panicked }) => {
            // A panic in the extractor is a bug; the script does not run
            // without its plan.
            tracing::error!(
                run_id,
                error = callgate_proto::text::join_error_text(panicked),
                "a script's plan could not be extracted"
            );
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
        let (uses, unknown) = Calls::preview_labels(
            &in_force,
            server,
            &tool,
            &arguments,
            &dynamic,
            site.opaque(),
        );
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
        let mut labels: Vec<String> = uses.iter().map(|used| used.label.clone()).collect();
        labels.sort();
        labels.dedup();
        let call = Call::new(&name, arguments)
            .caller(Caller::Code)
            .labels(uses);
        let unknowns = Unknowns {
            arguments: dynamic,
            opaque: site.opaque(),
            labels: unknown,
            // How many calls run before it is known only when the script runs.
            run_calls: true,
            run_taint: Vec::new(),
        };
        labelled.push(Labelled {
            site,
            tool: name,
            labels,
            call,
            unknowns,
            tool_hash,
        });
    }
    // Their known arguments, read for protected paths before any taint is
    // read below (#823).
    let sites: Vec<(&Call, &Unknowns)> = labelled
        .iter()
        .map(|site| (&site.call, &site.unknowns))
        .collect();
    let reads = calls.read_sites(&in_force, &sites, run_id).await;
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
    for (labelled, paths) in labelled.into_iter().zip(&reads) {
        let taints = (&taint, &added[..], &conversation[..]);
        decided.push(decide(calls, &in_force, run_id, taints, labelled, paths));
    }
    decided.sort_by_key(|d| (d.site.line, d.site.column));
    let policy_hash = in_force.hash().to_string();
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
                    refusal: d.refusal,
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

/// One site with its labels, before any taint is read.
struct Labelled {
    site: Site,
    tool: String,
    /// The labels of `call`, in order, one of each.
    labels: Vec<String>,
    call: Call,
    /// What is not known of it before it runs.
    unknowns: Unknowns,
    /// Its tool's pinned definition hash.
    tool_hash: String,
}

/// The gate's preview of one site, in a run whose taint is `taint`, of
/// which `added` are labels only the script's own calls may add, and whose
/// conversation's is `conversation` (GAT-005).
fn decide(
    calls: &Calls,
    in_force: &InForce,
    run_id: &str,
    (taint, added, conversation): (&BTreeSet<String>, &[String], &[String]),
    labelled: Labelled,
    paths: &SitePathsRead,
) -> Decision {
    let Labelled {
        site,
        tool,
        labels,
        call,
        mut unknowns,
        tool_hash,
    } = labelled;
    let arguments = call.args().clone();
    let run = RunState::new(run_id)
        .taint(taint.iter().cloned())
        .conversation_taint(conversation.iter().cloned());
    let dynamic = site.dynamic_keys();
    let mut previewed = calls.preview(in_force, &call, paths, &run, &unknowns);
    // A certain deny on the simulated taint is certain only if it is one
    // without the labels the script's own calls may add: else it is
    // decided when it runs (finding 4 of the review of #288).
    if let Previewed::Policy(preview) = &mut previewed
        && preview.evaluation.verdict == Verdict::Deny
        && !preview.depends
        && !added.is_empty()
    {
        unknowns.run_taint = added.to_vec();
        if let Previewed::Policy(known) = calls.preview(in_force, &call, paths, &run, &unknowns) {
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
        Previewed::Refused(refusal) => Decision {
            site,
            tool,
            arguments,
            dynamic,
            labels,
            verdict: Verdict::Deny,
            depends: false,
            refusal: Some(refusal),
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
                refusal: None,
                asking: Calls::asking_of(in_force, &evaluation.matched),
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
    if let Some(refusal) = denied.refusal {
        // No rule is named; nothing of the arguments is either (errors.md).
        let (code, what, advice) = match refusal {
            PathsRefusal::Protected => (
                ErrorCode::ProtectedPath,
                "names a path callgate protects",
                "Rewrite the script without that path; ask the user if the task needs callgate's \
                 own files.",
            ),
            PathsRefusal::TooCostly => (
                ErrorCode::ArgumentsTooCostly,
                "has arguments that cost too much to check",
                "Rewrite the script to send the text in smaller parts, each in a call of its own.",
            ),
        };
        return ModelError::new(
            code,
            format!("The script was not run: its call to `{tool}` on line {line} {what}."),
            refusal.reason(),
            advice,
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
/// the parser refused it, or it passed a bound. A call with an argument no
/// tool can be sent is `invalid_arguments`, as it is when it is made (#588).
pub(crate) fn script_error(run_id: &str, error: &PlanError) -> ModelError {
    if let PlanError::PrivateKey { line, column, .. } = error {
        return ModelError::new(
            ErrorCode::InvalidArguments,
            format!("The script was not run: {error}."),
            "Every call's literal arguments are read before the script runs, and callgate cannot \
             send an object with that key.",
            "Rename or remove the key and run the script again.",
        )
        .details(json!({"run_id": run_id, "line": line, "column": column}));
    }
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
    use callgate_testkit::gate::FixedState as _;
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use callgate_catalog::plan::{Tools, extract};
    use callgate_gate::{Call, Gate, InForce, MemoryDecisionLog, Outcome, RunState};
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
        let in_force = InForce::of(loaded.policy);
        let gate = Gate::new(log.clone()).approvals(true);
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
                    let preview = gate.preview(&in_force, &call, &run, &Unknowns::default());
                    let outcome = gate.check_fixed(&in_force, &call, &run).await;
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

/// [`PlanReads`]' ways out (#567, the architect's ruling on its reserve): a
/// slot got at once or after a wait, the bound passed waiting or reading,
/// the caller gone, and `serve` stopping. Real time, with bounds of a few
/// hundred milliseconds and reads held by the test.
#[cfg(test)]
mod read_tests {
    use std::time::Duration;

    use tokio::sync::oneshot;

    use callgate_proto::errors::ErrorCode;
    use serde_json::json;

    use super::{Ended, MOST_PLAN_READS, PlanReads, Unread, bound, unread_again, unread_script};

    /// Longer than any wait here should take.
    const LONG: Duration = Duration::from_secs(30);

    /// A read of `value` that says when its thread starts, and ends once
    /// its sender is used or dropped.
    #[allow(clippy::type_complexity)]
    fn held(
        value: u32,
    ) -> (
        impl FnOnce() -> u32 + Send + 'static,
        oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (started, starts) = oneshot::channel();
        let (end, ends) = std::sync::mpsc::channel::<()>();
        let read = move || {
            let _ = started.send(());
            let _ = ends.recv();
            value
        };
        (read, starts, end)
    }

    /// Waits until `reads` has `free` slots free, at most [`LONG`].
    async fn until_free(reads: &PlanReads, free: usize) {
        let deadline = tokio::time::Instant::now() + LONG;
        while reads.free() != free {
            assert!(
                tokio::time::Instant::now() < deadline,
                "{} slots free, not {free}",
                reads.free()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[test]
    fn app_001_plan_reads_take_the_type_checkers_slots_at_most_one_per_cpu_and_eight() {
        let cpus = std::thread::available_parallelism().map_or(1, usize::from);
        assert_eq!(PlanReads::new(1).free(), 1);
        assert_eq!(PlanReads::new(0).free(), 1);
        assert_eq!(PlanReads::new(2).free(), 2.min(cpus));
        assert_eq!(PlanReads::new(256).free(), cpus.min(MOST_PLAN_READS));
        assert_eq!(MOST_PLAN_READS, 8);
        // The type check's bound: the smaller of 10 s and `wall_ms`.
        assert_eq!(bound(1_500), Duration::from_millis(1_500));
        assert_eq!(bound(10_000), Duration::from_secs(10));
        assert_eq!(bound(30_000), Duration::from_secs(10));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn app_001_a_plan_read_with_a_free_slot_reads_at_once_and_gives_it_back() {
        let reads = PlanReads::with_slots(2);
        let read = reads.read(LONG, || 7_u32).await;
        assert_eq!(read.expect("read").expect("no panic"), 7);
        until_free(&reads, 2).await;
        // A read that panics gives its slot back too, and says so: by a
        // flag, never by a `JoinError`, whose text carries the panic's
        // message (point 3 of the architect's read of #580).
        let read = reads.read(LONG, || -> u32 { panic!("a bug") }).await;
        assert_eq!(
            read.expect("not refused"),
            Err(Ended { panicked: true }),
            "the panic is told"
        );
        until_free(&reads, 2).await;
    }

    /// Finding 2 of the second read of #580, and the architect's ruling
    /// 8110750378: a plan thread that could not start is "not read", never
    /// a script error. A new script gets `executor_unavailable`, with only
    /// its run; a run taken up again gets `run_resuming`, with a retry.
    #[test]
    fn app_001_a_plan_thread_that_could_not_start_is_answered_as_not_read() {
        let new = unread_script("run_1", Unread::Unstarted);
        assert_eq!(new.code(), ErrorCode::ExecutorUnavailable);
        assert!(
            new.message().contains("could not start the thread"),
            "{}",
            new.message()
        );
        assert_eq!(new.details_value(), Some(&json!({"run_id": "run_1"})));
        let again = unread_again("run_1", Unread::Unstarted, 250, "Make the same call again");
        assert_eq!(again.code(), ErrorCode::RunResuming);
        assert!(
            again.message().contains("could not be read again"),
            "{}",
            again.message()
        );
        assert_eq!(
            again.details_value(),
            Some(&json!({"run_id": "run_1", "retry_after_ms": 250}))
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn app_001_a_plan_read_waits_for_a_slot_and_reads_once_one_frees() {
        let reads = std::sync::Arc::new(PlanReads::with_slots(1));
        let (read, starts, end) = held(1);
        let first = tokio::spawn({
            let reads = reads.clone();
            async move { reads.read(LONG, read).await }
        });
        starts.await.expect("the first read starts");
        assert_eq!(reads.free(), 0);
        let second = tokio::spawn({
            let reads = reads.clone();
            async move { reads.read(LONG, || 2_u32).await }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!second.is_finished(), "the second read waits for the slot");
        end.send(()).expect("end the first read");
        let first = first.await.expect("first");
        assert_eq!(first.expect("read").expect("no panic"), 1);
        let second = second.await.expect("second");
        assert_eq!(second.expect("read").expect("no panic"), 2);
        until_free(&reads, 1).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn app_001_a_plan_read_with_no_slot_within_its_bound_is_refused() {
        let reads = std::sync::Arc::new(PlanReads::with_slots(1));
        let (read, starts, end) = held(1);
        let first = tokio::spawn({
            let reads = reads.clone();
            async move { reads.read(LONG, read).await }
        });
        starts.await.expect("the first read starts");
        let ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let started = tokio::time::Instant::now();
        let second = reads
            .read(Duration::from_millis(300), {
                let ran = ran.clone();
                move || ran.store(true, std::sync::atomic::Ordering::SeqCst)
            })
            .await;
        let waited = started.elapsed();
        assert_eq!(second.expect_err("refused"), Unread::Busy);
        assert!(waited >= Duration::from_millis(300), "{waited:?}");
        assert!(waited < LONG, "{waited:?}");
        assert!(
            !ran.load(std::sync::atomic::Ordering::SeqCst),
            "nothing read"
        );
        end.send(()).expect("end the first read");
        assert_eq!(first.await.expect("first").expect("read").expect("ok"), 1);
        until_free(&reads, 1).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn app_001_a_plan_read_past_its_bound_is_refused_and_its_thread_keeps_its_slot_until_it_ends()
     {
        let reads = PlanReads::with_slots(1);
        let (read, _starts, end) = held(1);
        let started = tokio::time::Instant::now();
        let refused = reads.read(Duration::from_millis(300), read).await;
        let waited = started.elapsed();
        assert_eq!(refused.expect_err("refused"), Unread::Late);
        assert!(waited >= Duration::from_millis(300), "{waited:?}");
        // Its thread has not ended: it keeps its slot, so the next read
        // waits, and is refused at its own bound.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(reads.free(), 0);
        let next = reads.read(Duration::from_millis(200), || 2_u32).await;
        assert_eq!(next.expect_err("refused"), Unread::Busy);
        end.send(()).expect("end the held read");
        until_free(&reads, 1).await;
        let next = reads.read(LONG, || 3_u32).await;
        assert_eq!(next.expect("read").expect("no panic"), 3);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn app_001_a_plan_read_whose_caller_stops_waiting_leaks_no_slot() {
        let reads = std::sync::Arc::new(PlanReads::with_slots(1));
        let (read, starts, end) = held(1);
        let first = tokio::spawn({
            let reads = reads.clone();
            async move { reads.read(LONG, read).await }
        });
        starts.await.expect("the first read starts");
        // Gone while it waits for a slot: it never takes one.
        let waiting = tokio::spawn({
            let reads = reads.clone();
            async move { reads.read(LONG, || 2_u32).await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        waiting.abort();
        assert!(waiting.await.expect_err("aborted").is_cancelled());
        // Gone while its thread reads: the thread keeps the slot until it
        // ends, then gives it back.
        first.abort();
        assert!(first.await.expect_err("aborted").is_cancelled());
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(reads.free(), 0, "the thread still reads");
        end.send(()).expect("end the read");
        until_free(&reads, 1).await;
        let next = reads.read(LONG, || 3_u32).await;
        assert_eq!(next.expect("read").expect("no panic"), 3);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn app_001_a_plan_read_waiting_or_reading_when_serve_stops_is_refused_at_once() {
        let reads = std::sync::Arc::new(PlanReads::with_slots(1));
        let (read, starts, end) = held(1);
        let reading = tokio::spawn({
            let reads = reads.clone();
            async move { reads.read(LONG, read).await }
        });
        starts.await.expect("the first read starts");
        let waiting = tokio::spawn({
            let reads = reads.clone();
            async move { reads.read(LONG, || 2_u32).await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        let started = tokio::time::Instant::now();
        reads.stop();
        for (which, handle) in [("reading", reading), ("waiting", waiting)] {
            let refused = tokio::time::timeout(Duration::from_secs(5), handle)
                .await
                .unwrap_or_else(|_| panic!("{which}: not refused at once"))
                .expect(which);
            assert_eq!(refused.expect_err(which), Unread::Stopping, "{which}");
        }
        assert!(started.elapsed() < Duration::from_secs(5));
        // The reading thread keeps its slot until it ends.
        assert_eq!(reads.free(), 0);
        // Once stopped, a read is refused before it takes a slot.
        let ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let after = reads
            .read(LONG, {
                let ran = ran.clone();
                move || ran.store(true, std::sync::atomic::Ordering::SeqCst)
            })
            .await;
        assert_eq!(after.expect_err("refused"), Unread::Stopping);
        end.send(()).expect("end the read");
        until_free(&reads, 1).await;
        assert!(
            !ran.load(std::sync::atomic::Ordering::SeqCst),
            "nothing read"
        );
    }
}
