//! Recorded results (JRN-004; data.md, "Idempotency" and "Recorded
//! results"; rulings on #221). A code-mode run that records results keeps
//! each call's outcome, as the script saw it, sealed in the store's
//! `results` table ([`outcome_value`]). Before a resumed run's call is
//! dispatched, the run manager looks the call up by run and sequence
//! ([`Recorded::serve`]), in a journal whose chain verifies
//! ([`read_chain`]; a broken one refuses the resume with
//! `journal_error`):
//!
//! - **Recorded, and the same call.** The recorded outcome is the answer,
//!   byte for byte what the script saw the first time. Nothing is sent and
//!   nothing is decided (invariant I1 counts sent requests); one `replayed`
//!   record says it was served. The same call means the journal's call
//!   record at that sequence holds this call's idempotency key, or the
//!   key's MAC for a redacted call (ruling 2 on #221).
//! - **Recorded, another call.** The script did not repeat its calls: the
//!   run stops with `internal_error`, cause `replay_diverged` (#218).
//! - **Recorded, and the row does not open** (changed, moved from another
//!   call, or sealed under another key): the run stops with
//!   `journal_error`, naming the run and the sequence, and nothing is sent
//!   (ruling 3 on #221).
//! - **Its result in the chain, its payload not kept** (#493; the entry is
//!   stored before the payload, and a result past `run_results_mb` is never
//!   recorded): the run stops with `journal_error`, cause
//!   `result_not_kept`, naming the call. Nothing is sent, and the call gets
//!   no second result.
//! - **Sent, never recorded** (a crash in between): what the call did is
//!   unknown, and it is never sent again. The run stops with
//!   `unknown_outcome`, naming the call, and a `result` record with status
//!   `unknown` marks it for `callgate runs show`.
//! - **Allowed, and refused because callgate was stopping** (its result
//!   `failed`, `server_unavailable`, cause `stopping`): nothing was written
//!   to the server, since the dispatcher refuses with `stopping` before a
//!   request has a handle (`Connection::peer`). The `allow` is read as not
//!   sent, so a one-call run's next claimer decides the call again and
//!   sends it once (item 2 of the architect's read of #396 at `e838de3c`,
//!   answer (a)); a later `allow` is sent again. Only that cause: any other,
//!   no cause (an older journal), or no result reads as sent. A script's
//!   call there has its outcome recorded, which is served first.
//! - **Not recorded, not sent, and journaled** (the call that asked before
//!   the run was suspended): it is decided again only as that same call;
//!   another call there stops the run with `replay_diverged`, and nothing
//!   is sent (A1 of the review of #280).
//! - **Neither.** The call is made as any call is.
//!
//! `resume_run` (APP-006) serves a resumed run's calls through it.
//!
//! **Taint.** A run's taint (GAT-004) is kept in memory while the run runs,
//! and a served call is not decided, so a replay would start clean. The
//! journal holds what each result and read added (`labels_added`), so
//! [`Recorded::taint`] gives the run's taint back, from the chain that
//! [`read_chain`] verified, and the replay starts with it: the pending
//! call and every later one are decided with the taint the run had. A
//! pending call of a batch (EXE-006) was decided before the batch's
//! results came back (ruling 1 on #229), so what they added is held back
//! until its batch is decided again ([`Recorded::added_after_decision`]).

use std::collections::{BTreeMap, BTreeSet};

use callgate_exec::ToolOutcome;
use callgate_gate::approvals::Taint;
use callgate_journal::{
    Entry, EntryKind, Journal, Replayed, ResultRecord, RunEnd, RunFinished, Unreadable,
    verify_chain,
};
use callgate_proto::errors::{ErrorCode, ModelError};
use serde_json::{Value, json};

/// `outcome` as its recorded value: `{"result": <value>}` or `{"error":
/// <the error's structured form>}`. `None` for an outcome this build cannot
/// record; a resume then finds the call sent with no recorded result, and
/// never sends it again.
pub(crate) fn outcome_value(outcome: &ToolOutcome) -> Option<Value> {
    match outcome {
        ToolOutcome::Result(value) => Some(json!({"result": value})),
        // A call that ended its run (APP-008) is recorded with the error
        // that ended it, `too_many_denials`, which [`outcome_of`] reads
        // back as the end: a replay (JRN-005) ends at the same call.
        ToolOutcome::Error(error) | ToolOutcome::End(error) => {
            Some(json!({"error": error.structured()}))
        }
        _ => None,
    }
}

/// The recorded value of a call whose refusal ended a stored run (APP-006,
/// APP-008; F4 of the design review of #291): its error, marked as the end,
/// so a replay ([`outcome_of`]) ends the run at that call, as the resume
/// that found it refused did, and its script never sees it.
pub(crate) fn ending_value(error: &ModelError) -> Value {
    json!({"error": error.structured(), "ends": true})
}

/// The outcome `value` records ([`outcome_value`], [`ending_value`]), if it
/// is one.
pub(crate) fn outcome_of(value: &Value) -> Option<ToolOutcome> {
    if let Some(result) = value.get("result") {
        return Some(ToolOutcome::Result(result.clone()));
    }
    let error = value.get("error")?;
    let text = |key: &str| error[key].as_str();
    let code = text("code")?.parse::<ErrorCode>().ok()?;
    let mut shown = ModelError::new(code, text("message")?, text("reason")?, text("next")?);
    if let Some(details) = error.get("details") {
        shown = shown.details(details.clone());
    }
    // Only the host ends a run with `too_many_denials` (APP-008); no call
    // returns it. A stored run's refusal is marked as its end.
    if code == ErrorCode::TooManyDenials || value["ends"] == json!(true) {
        return Some(ToolOutcome::End(shown));
    }
    Some(ToolOutcome::Error(shown))
}

/// What the journal holds of a run being resumed: per sequence, its call
/// entry, and the sequences the gate allowed, which were or may have been
/// sent.
#[derive(Debug)]
pub(crate) struct Recorded {
    run_id: String,
    calls: BTreeMap<u64, Entry>,
    /// Per sequence, its `read_output` entry (A5 of the review of #280).
    reads: BTreeMap<u64, Entry>,
    /// The calls the run let out, each with how the chain answers it.
    sent: BTreeMap<u64, Answered>,
    /// Whether it is a one-call run (#390), which records no payload.
    one_call: bool,
    /// Per sequence, the size of a result the run's script got (`ok` or
    /// `tool_error`), as its record holds it: what a replay counts toward
    /// `run_results_mb` again (#311).
    sizes: BTreeMap<u64, u64>,
    /// What the run's results and reads added to its taint, in the order
    /// they added it: each label once, a result's with its call's tool, a
    /// read's with its source run (GAT-004). Each with the position in the
    /// journal of the entry that added it.
    taint: Vec<(usize, Taint)>,
    /// Per sequence, the position in the journal of its first decision.
    decided_at: BTreeMap<u64, usize>,
    /// The requests whose `approval` record the chain holds (H of the
    /// architect's read of #419's `c361954f`).
    approvals: BTreeSet<String>,
}

/// The function a script reads its kept outputs with.
const READ_OUTPUT: &str = "callgate.read_output";

/// The chain of a run a claimer holds: read once under its claim, verified,
/// with no end in it. Its entries are private, and [`read_chain`] is the
/// only one that makes one, which only `script::claimed_chain` calls (A of
/// the architect's delta read of #466 at `30ecad76`), and a plan's retry of
/// a run with no row, before it claims the plan (#435, part 4): a claimer that has
/// one knows its run has not ended, and one that has none has been answered.
/// So no code that replays, sends or ends a claimed run asks again.
#[derive(Debug)]
pub(crate) struct Chain {
    entries: Vec<Entry>,
}

impl Chain {
    /// The entries, in order.
    pub(crate) fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The requests whose `approval` record the chain holds (H of the
    /// architect's read of #419's `c361954f`): a claimer that stopped after
    /// it claimed a run may or may not have got its records stored.
    pub(crate) fn approvals(&self) -> BTreeSet<String> {
        requests_recorded(&self.entries)
    }
}

/// The requests whose decision or expiry chain `entries` holds, by id: the
/// one reader of it, for every claimer that asks whether a request's record
/// was written. It is the `approval` record, or, for a request whose row
/// could not be read, the `approval_invalid` one whose reason says that
/// (#588). An `approval_invalid` for any other reason is about a token or a
/// seal, and ends no request.
pub(crate) fn requests_recorded(entries: &[Entry]) -> BTreeSet<String> {
    entries
        .iter()
        .filter(|entry| match entry.kind {
            EntryKind::Approval => true,
            EntryKind::ApprovalInvalid => entry.data["reason"]
                .as_str()
                .is_some_and(|word| Unreadable::parse(word).is_some()),
            _ => false,
        })
        .filter_map(|entry| entry.data["approval_id"].as_str().map(str::to_owned))
        .collect()
}

/// What [`read_chain`] finds.
#[derive(Debug)]
pub(crate) enum ChainRead {
    /// The chain could not be read, for this reason: it says nothing.
    Unread(String),
    /// It was read and does not verify, for this reason. `ended`: the
    /// entries as read hold a `run_finished`.
    Broken { ended: bool, error: String },
    /// It verifies, and holds the run's end: its entries.
    Ended(Vec<Entry>),
    /// It verifies, and holds no end.
    Open(Chain),
}

/// Reads run `run_id`'s chain, once, and says which of the four it is.
/// Journals nothing. Only for the claimer of the run
/// (`script::claimed_chain`), or, for a run with no row to claim, the plan's
/// retry that goes on to claim its plan (`Scripts::run_planned`).
pub(crate) async fn read_chain(journal: &Journal, run_id: &str) -> ChainRead {
    let (entries, broken) = match verdict(journal, run_id).await {
        Ok(read) => read,
        Err(error) => return ChainRead::Unread(error),
    };
    let ended = has_end(&entries);
    match broken {
        Some(error) => ChainRead::Broken { ended, error },
        None if ended => ChainRead::Ended(entries),
        None => ChainRead::Open(Chain { entries }),
    }
}

/// What [`read_end`] finds.
#[derive(Debug)]
pub(crate) enum EndRead {
    /// The chain could not be read, for this reason: it says nothing.
    Unread(String),
    /// It was read and does not verify. `ended`: the entries as read hold
    /// a `run_finished`.
    Broken { ended: bool },
    /// It verifies, and holds the run's end: its entries.
    Ended(Vec<Entry>),
    /// It verifies, and holds no end.
    None,
}

/// How run `run_id` ended, by its chain, for a caller that holds no claim on
/// it (item 4 of the architect's read of #466 at `1564b28a`): what
/// [`read_chain`] says, with no [`Chain`] to go on from.
pub(crate) async fn read_end(journal: &Journal, run_id: &str) -> EndRead {
    match verdict(journal, run_id).await {
        Err(error) => EndRead::Unread(error),
        Ok((entries, Some(_))) => EndRead::Broken {
            ended: has_end(&entries),
        },
        Ok((entries, None)) if has_end(&entries) => EndRead::Ended(entries),
        Ok((_, None)) => EndRead::None,
    }
}

/// Run `run_id`'s entries as read, with why they do not verify; or why they
/// cannot be read. An entry that was read and does not decode (an unknown
/// `kind`, `data` that is not JSON) is a chain that cannot be trusted, not
/// one that cannot be read: the entries that do decode are what it holds,
/// and they say whether the run ended (#498).
async fn verdict(journal: &Journal, run_id: &str) -> Result<(Vec<Entry>, Option<String>), String> {
    let read = journal
        .entries_decoded(run_id)
        .await
        .map_err(|error| error.to_string())?;
    if read.undecodable > 0 {
        let error = format!(
            "{} of run {run_id}'s journal entries do not decode",
            read.undecodable
        );
        return Ok((read.entries, Some(error)));
    }
    let broken = verify_chain(&read.entries)
        .err()
        .map(|error| error.to_string());
    Ok((read.entries, broken))
}

/// Whether `entries` hold a run's end.
fn has_end(entries: &[Entry]) -> bool {
    entries
        .iter()
        .any(|entry| entry.kind == EntryKind::RunFinished)
}

/// How [`Recorded::serve`] answers a call.
#[derive(Debug)]
pub(crate) enum Served {
    /// Nothing is recorded and nothing was sent: make the call.
    Send,
    /// The recorded outcome: the call's answer.
    Answer(ToolOutcome),
    /// The run stops with this error; the call is not sent.
    Stop(ModelError),
}

impl Recorded {
    /// What `chain`, run `run_id`'s, holds (ruling (b) on the review of
    /// #242): what was sent is decided from verified entries, so whoever can
    /// write the store must not be able to delete or edit an allow and have
    /// the call sent again. (A chain cut at its end still verifies;
    /// threat-model B5 records it, and APP-007's receipts close it.)
    pub(crate) fn of(run_id: &str, chain: Chain) -> Self {
        let entries = chain.entries;
        // What was sent, by the one rule a claimer of a run with no
        // approval row asks too ([`first_unsettled`]), so the two cannot
        // differ (item 2 of the architect's delta read of #466 at
        // `b757a8dd`).
        let sent = let_out(&entries);
        let one_call = is_one_call(&entries);
        let mut calls: BTreeMap<u64, Entry> = BTreeMap::new();
        let mut reads = BTreeMap::new();
        let mut sizes = BTreeMap::new();
        let mut decided_at = BTreeMap::new();
        let mut taint: Vec<(usize, Taint)> = Vec::new();
        let approvals = requests_recorded(&entries);
        let mut add = |at: usize, label: &str, tool: &str, run_id: Option<&str>| {
            if !taint.iter().any(|(_, had)| had.label == label) {
                taint.push((at, Taint::call(label, tool, run_id.map(str::to_owned))));
            }
        };
        for (at, entry) in entries.iter().enumerate() {
            let Some(seq) = entry.data["sequence"].as_u64() else {
                continue;
            };
            let added: Vec<String> = entry.data["labels_added"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
            match entry.kind {
                EntryKind::Call => {
                    calls.entry(seq).or_insert_with(|| entry.clone());
                }
                EntryKind::ReadOutput => {
                    let source = entry.data["source_run_id"].as_str().map(str::to_owned);
                    for label in &added {
                        add(at, label, READ_OUTPUT, source.as_deref());
                    }
                    reads.entry(seq).or_insert_with(|| entry.clone());
                }
                EntryKind::Decision => {
                    decided_at.entry(seq).or_insert(at);
                }
                EntryKind::Result => {
                    // A result the script got counts toward the run's
                    // results (DAT-002); a failure, an abandoned or unknown
                    // call does not, as in the live run.
                    if matches!(entry.data["status"].as_str(), Some("ok" | "tool_error"))
                        && let Some(size) = entry.data["size"].as_u64()
                    {
                        sizes.entry(seq).or_insert(size);
                    }
                    let tool = calls
                        .get(&seq)
                        .and_then(|call| call.data["tool"].as_str())
                        .unwrap_or_default()
                        .to_owned();
                    for label in &added {
                        add(at, label, &tool, None);
                    }
                }
                _ => {}
            }
        }
        Self {
            run_id: run_id.to_owned(),
            calls,
            reads,
            sent,
            one_call,
            sizes,
            taint,
            decided_at,
            approvals,
        }
    }

    /// [`of`](Self::of) what `journal` holds of run `run_id` now; a chain
    /// that is not whole and open is `journal_error`, and nothing is
    /// journaled.
    #[cfg(test)]
    pub(crate) async fn read(journal: &Journal, run_id: &str) -> Result<Self, ModelError> {
        match read_chain(journal, run_id).await {
            ChainRead::Open(chain) => Ok(Self::of(run_id, chain)),
            _ => Err(unresumable(run_id)),
        }
    }

    /// Whether the run's chain holds the record of request `approval_id`
    /// ([`requests_recorded`]) (H of the architect's read of #419's `c361954f`).
    pub(crate) fn holds_approval(&self, approval_id: &str) -> bool {
        self.approvals.contains(approval_id)
    }

    /// The size of call `seq`'s result as its record holds it, when the
    /// run's script got one (#311): a replay counts it toward
    /// `run_results_mb` as the live run did, in the same order.
    pub(crate) fn result_size(&self, seq: u64) -> Option<u64> {
        self.sizes.get(&seq).copied()
    }

    /// The run's taint as its journal holds it, each label attributed as
    /// `why` (the request the run waits on, sealed with it) names it when it
    /// does: a read's label then names the call in the source run that
    /// added it. A label the journal holds is never dropped, whatever `why`
    /// says.
    pub(crate) fn taint(&self, why: &[Taint]) -> Vec<Taint> {
        self.taint
            .iter()
            .map(|(_, taint)| {
                why.iter()
                    .find(|named| named.label == taint.label)
                    .cloned()
                    .unwrap_or_else(|| taint.clone())
            })
            .collect()
    }

    /// The labels of [`taint`](Self::taint) first added after call `seq`
    /// was first decided: by the other calls of its batch (EXE-006), whose
    /// results came back while it asked. The run decided it without them
    /// (ruling 1 on #229), so a replay decides it again without them, and
    /// adds them once its batch is decided; none is dropped. None for a
    /// call the journal holds no decision of.
    pub(crate) fn added_after_decision(&self, seq: u64) -> Vec<String> {
        let Some(&decided) = self.decided_at.get(&seq) else {
            return Vec::new();
        };
        self.taint
            .iter()
            .filter(|(at, _)| *at > decided)
            .map(|(_, taint)| taint.label.clone())
            .collect()
    }

    /// The answer to read `seq` of the run, of `read`, from what the run
    /// recorded (A5 of the review of #280): a replay never reads the output
    /// store, which another `serve`, a restart or the 30-minute idle would
    /// answer differently. A read the run made is served as it was the
    /// first time; one whose outcome was not recorded, or that is not the
    /// same read, stops the run, and a sequence that was a call is a
    /// divergence. `Send` for a read the run had not made yet.
    pub(crate) async fn serve_read(
        &self,
        journal: &Journal,
        seq: u64,
        read: &callgate_exec::OutputRead,
    ) -> Served {
        let run_id = &self.run_id;
        let Some(entry) = self.reads.get(&seq) else {
            if self.calls.contains_key(&seq) {
                return Served::Stop(diverged(run_id, seq, READ_OUTPUT));
            }
            return Served::Send;
        };
        if !journal.records_read(entry, run_id, seq, &read.handle, read.offset, read.limit) {
            return Served::Stop(diverged(run_id, seq, READ_OUTPUT));
        }
        let recorded = match journal.recorded_outcome(run_id, seq).await {
            Ok(Some(recorded)) => recorded,
            Ok(None) => return Served::Stop(unreadable(run_id, seq)),
            Err(error) => {
                tracing::warn!(run_id = %run_id, seq, error = %error, "a recorded read does not open");
                return Served::Stop(unreadable(run_id, seq));
            }
        };
        let Some(answer) = outcome_of(&recorded) else {
            return Served::Stop(unreadable(run_id, seq));
        };
        let arguments = json!({"handle": read.handle, "offset": read.offset, "limit": read.limit});
        journal
            .replayed(Replayed::new(run_id, seq, READ_OUTPUT, arguments, recorded))
            .await;
        Served::Answer(answer)
    }

    /// The answer to call `seq` of the run, to `tool` (`server.tool`) with
    /// `arguments`, before it is dispatched (see the module's docs).
    pub(crate) async fn serve(
        &self,
        journal: &Journal,
        seq: u64,
        tool: &str,
        arguments: &Value,
    ) -> Served {
        let run_id = &self.run_id;
        let recorded = match journal.recorded_outcome(run_id, seq).await {
            Ok(recorded) => recorded,
            Err(error) => {
                tracing::warn!(run_id = %run_id, seq, error = %error, "a recorded result does not open");
                return Served::Stop(unreadable(run_id, seq));
            }
        };
        let Some(recorded) = recorded else {
            match self.sent.get(&seq) {
                // Its result is in the chain, and its payload is not kept
                // (#493): the call is known to have ended, so it is neither
                // `unknown_outcome` nor given a second result. A one-call
                // run never keeps a payload, so there it is no news.
                Some(Answered::Known) if !self.one_call => {
                    let same_call = self.calls.get(&seq).is_some_and(|entry| {
                        journal.records_call(entry, run_id, seq, tool, arguments)
                    });
                    return Served::Stop(if same_call {
                        result_not_kept(run_id, seq, tool)
                    } else {
                        diverged(run_id, seq, tool)
                    });
                }
                Some(answered) => {
                    // Unless the chain holds its result already: an
                    // `unknown` one an earlier claimer journaled, or a
                    // one-call run's.
                    if *answered == Answered::No {
                        journal
                            .result(ResultRecord::unknown_outcome(run_id, seq))
                            .await;
                    }
                    return Served::Stop(unknown_outcome(run_id, seq, tool));
                }
                None => {}
            }
            // A call the journal holds with no outcome (the call that asked)
            // is decided again only as that same call: a script that now
            // calls something else there has diverged, and nothing is sent
            // (A1 of the review of #280).
            if let Some(entry) = self.calls.get(&seq)
                && !journal.records_call(entry, run_id, seq, tool, arguments)
            {
                return Served::Stop(diverged(run_id, seq, tool));
            }
            // The run read an output there; now it calls a tool.
            if self.reads.contains_key(&seq) {
                return Served::Stop(diverged(run_id, seq, tool));
            }
            return Served::Send;
        };
        let same_call = self
            .calls
            .get(&seq)
            .is_some_and(|entry| journal.records_call(entry, run_id, seq, tool, arguments));
        if !same_call {
            return Served::Stop(diverged(run_id, seq, tool));
        }
        let Some(answer) = outcome_of(&recorded) else {
            tracing::warn!(run_id = %run_id, seq, "a recorded result is not an outcome");
            return Served::Stop(unreadable(run_id, seq));
        };
        journal
            .replayed(Replayed::new(
                run_id,
                seq,
                tool,
                arguments.clone(),
                recorded,
            ))
            .await;
        Served::Answer(answer)
    }
}

/// How a run's chain answers a call it let out ([`let_out`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answered {
    /// No result after the `allow` that let it out.
    No,
    /// A result that says nothing of what the call did: `unknown` (a
    /// resume found it sent with no result) or `abandoned` (the run ended
    /// while it was in flight).
    Unknown,
    /// A result the call came back with: `ok`, `tool_error` or `failed`;
    /// or the outcome a replay served from the record (`replayed`).
    Known,
}

/// The calls run chain `entries` let out, by sequence, each with how the
/// chain answers it, from the entries alone (data.md, "Idempotency"). A
/// call is let out by an `allow`, and stays out unless a result after it
/// says callgate refused it because it was stopping, which wrote nothing
/// to the server (answer (a) on item 2 of #396); only that cause, and a
/// later `allow` lets it out again, its answer from none. What was sent is
/// this, for [`read_chain`] and for [`first_unsettled`] alike (item 2
/// of the architect's delta read of #466 at `b757a8dd`).
pub(crate) fn let_out(entries: &[Entry]) -> BTreeMap<u64, Answered> {
    let mut out = BTreeMap::new();
    for entry in entries {
        let Some(seq) = entry.data["sequence"].as_u64() else {
            continue;
        };
        match entry.kind {
            EntryKind::Decision if entry.data["verdict"] == "allow" => {
                out.insert(seq, Answered::No);
            }
            EntryKind::Result if refused_stopping(&entry.data) => {
                out.remove(&seq);
            }
            EntryKind::Result => {
                if let Some(answered) = out.get_mut(&seq) {
                    *answered = match entry.data["status"].as_str() {
                        Some("ok" | "tool_error" | "failed") => Answered::Known,
                        _ => Answered::Unknown,
                    };
                }
            }
            EntryKind::Replayed => {
                if let Some(answered) = out.get_mut(&seq) {
                    *answered = Answered::Known;
                }
            }
            _ => {}
        }
    }
    out
}

/// The first call of run chain `entries` that is not settled, by
/// sequence, with how the chain answers it; `None` when the run is
/// settled (item 2 of the architect's delta read of #466 at `b757a8dd`).
/// A run is settled when every call it let out ([`let_out`]) has a known
/// answer and, for a one-call run (#390), when it let out no call at all:
/// a one-call run records no result to serve, so [`Recorded::serve`]
/// answers its call `unknown_outcome` once it was let out, whatever came
/// back. Pure, over the whole chain, every sequence: a claimer that ends a
/// run whose request has no approval row ends it `request_missing` only
/// when this proves nothing is out, and `unknown_outcome` at this call
/// otherwise, as a resume ends a run with a call sent and no recorded
/// result.
pub(crate) fn first_unsettled(entries: &[Entry]) -> Option<(u64, Answered)> {
    let one_call = is_one_call(entries);
    let_out(entries)
        .into_iter()
        .find(|(_, answered)| one_call || *answered != Answered::Known)
}

/// Whether run chain `entries` is a one-call run's (#390): one that started
/// as a direct or passthrough call.
fn is_one_call(entries: &[Entry]) -> bool {
    entries
        .iter()
        .find(|entry| entry.kind == EntryKind::RunStarted)
        .is_some_and(|entry| matches!(entry.data["mode"].as_str(), Some("direct" | "passthrough")))
}

/// The first call of script run `run_id`, by sequence, whose result its
/// chain `entries` holds and the store keeps no payload of (#493), before
/// call `before` when that is given: where a replay of the run would stop
/// ([`Recorded::serve`]), so a claimer that ends the run without one ends
/// it there too. A payload that cannot be read now is not said to be
/// missing: the read may only have failed.
pub(crate) async fn first_not_kept(
    journal: &Journal,
    run_id: &str,
    entries: &[Entry],
    before: Option<u64>,
) -> Option<u64> {
    if is_one_call(entries) {
        return None;
    }
    for (seq, answered) in let_out(entries) {
        if before.is_some_and(|before| seq >= before) {
            break;
        }
        if answered != Answered::Known {
            continue;
        }
        match journal.recorded_outcome(run_id, seq).await {
            Ok(Some(_)) => {}
            Ok(None) => return Some(seq),
            Err(error) => {
                tracing::warn!(run_id, seq, error = %error, "a recorded result cannot be read");
            }
        }
    }
    None
}

/// Whether result entry `data` is a call refused because callgate was
/// stopping: `failed`, `server_unavailable`, cause `stopping` (data.md,
/// "Idempotency"). Nothing was written to the server.
fn refused_stopping(data: &Value) -> bool {
    data["status"] == "failed"
        && data["error_code"] == "server_unavailable"
        && data["cause"] == "stopping"
}

/// `unknown_outcome`: call `seq` to `tool` was sent and its result never
/// recorded.
pub(crate) fn unknown_outcome(run_id: &str, seq: u64, tool: &str) -> ModelError {
    ModelError::new(
        ErrorCode::UnknownOutcome,
        format!(
            "`{tool}` (call #{seq}) was sent before callgate stopped, and its result was never \
             recorded, so the run stopped."
        ),
        "callgate never sends a call twice: the server may already have done what it asked.",
        format!(
            "Ask the user to check whether `{tool}` took effect before you run the script again."
        ),
    )
    .details(json!({"run_id": run_id, "seq": seq, "tool": tool}))
}

/// `journal_error`: the recorded result of call `seq` does not open.
fn unreadable(run_id: &str, seq: u64) -> ModelError {
    ModelError::new(
        ErrorCode::JournalError,
        format!("callgate could not read the recorded result of call #{seq}, so the run stopped."),
        "A recorded result that does not open is never served, and its call is not sent again.",
        "Tell the user the recorded results of this run cannot be read.",
    )
    .details(json!({"run_id": run_id, "seq": seq}))
}

/// The cause a run ends with at a call whose result its chain holds and
/// whose payload the store does not (#493), in its `run_finished` and in its
/// answer's `details`.
pub(crate) const RESULT_NOT_KEPT: &str = "result_not_kept";

/// `journal_error`, cause `result_not_kept`: call `seq` to `tool` has its
/// result in the chain, and its payload is not kept. Why it is not is not
/// known here, so the text does not say. Nor does it say the call
/// succeeded, or that it was sent: its result may be a failure, and some
/// failures were refused before they were sent.
pub(crate) fn result_not_kept(run_id: &str, seq: u64, tool: &str) -> ModelError {
    ModelError::new(
        ErrorCode::JournalError,
        format!(
            "`{tool}` (call #{seq}) ended, but what it returned was not kept, so the run stopped."
        ),
        "callgate never sends a call twice, and it cannot go on without what this one returned.",
        format!(
            "Ask the user to check what `{tool}` did before you run the script again: that would \
             make the call again."
        ),
    )
    .details(json!({"run_id": run_id, "seq": seq, "tool": tool, "cause": RESULT_NOT_KEPT}))
}

/// `journal_error`: run `run_id`'s journal cannot be read, or does not
/// verify, so nothing in it is trusted.
pub(crate) fn unresumable(run_id: &str) -> ModelError {
    ModelError::new(
        ErrorCode::JournalError,
        "callgate could not resume the run: its journal cannot be read or does not verify.",
        "A resume decides what was sent from the journal, so it trusts only an intact one, and sends nothing.",
        "Tell the user the journal of this run is damaged.",
    )
    .details(json!({"run_id": run_id}))
}

impl Recorded {
    /// Ends run `run_id`, whose chain does not verify and shows no end, with
    /// `journal_error`. Its caller journals it once it checked that its
    /// claim still holds the row, as every claimer checks right before it
    /// journals an end (N8 of the architect's review of #396 at
    /// `7f02e192`).
    pub(crate) async fn refuse(journal: &Journal, run_id: &str) {
        journal
            .run_finished(RunFinished::new(run_id, RunEnd::Failed).code("journal_error"))
            .await;
    }

    /// The run stopped at call `seq`, the call that asked, which the
    /// replay ended before it reached (E2 of the re-review of #280): a
    /// divergence, never a success, since the approved call was never made.
    pub(crate) fn ended_before(&self, seq: u64) -> ModelError {
        let tool = self
            .calls
            .get(&seq)
            .and_then(|entry| entry.data["tool"].as_str())
            .unwrap_or("the call that asked");
        ended_early(&self.run_id, seq, tool)
    }
}

/// `internal_error`, cause `replay_diverged`, at call `seq`, which the
/// resumed run ended without making.
fn ended_early(run_id: &str, seq: u64, tool: &str) -> ModelError {
    ModelError::new(
        ErrorCode::InternalError,
        format!("The resumed run ended before its call #{seq} (`{tool}`), which it made the first time, so the run stopped."),
        "A resumed script must make the same calls, with the same arguments, in the same order.",
        "Tell the user; submitting the script again starts a new run.",
    )
    .details(json!({"run_id": run_id, "seq": seq, "cause": "replay_diverged"}))
}

/// `internal_error`, cause `replay_diverged`: call `seq` is not the call
/// recorded at that sequence.
fn diverged(run_id: &str, seq: u64, tool: &str) -> ModelError {
    ModelError::new(
        ErrorCode::InternalError,
        format!("The resumed run's call #{seq} (`{tool}`) is not the call it made the first time, so the run stopped."),
        "A resumed script must make the same calls, with the same arguments, in the same order.",
        "Tell the user; submitting the script again starts a new run.",
    )
    .details(json!({"run_id": run_id, "seq": seq, "cause": "replay_diverged"}))
}

#[cfg(test)]
mod tests {
    use callgate_testkit::gate::FixedState as _;
    use std::sync::Arc;

    use callgate_gate::{Call, Gate, InForce, Outcome, RunState, args_hash, canonical_json};
    use callgate_journal::{
        CallRecord, CallStatus, JournalConfig, MemoryStore, RejectedCall, ResultKey, RunRecord,
        idempotency_key,
    };
    use callgate_policy::{Policy, Rule, Verdict};
    use sha2::{Digest, Sha256};

    use super::*;

    const RUN: &str = "run_jrn004";
    const TOOL: &str = "repo.list_issues";

    /// A journal over `store` with the result key `key` and a MAC key,
    /// `[journal] redact` set to `args.password`.
    fn journal_over(store: Arc<MemoryStore>, key: [u8; 32]) -> Arc<Journal> {
        Arc::new(Journal::new(
            store,
            JournalConfig::default()
                .redact(["args.password"])
                .mac_key([3; 32])
                .result_key(ResultKey::new(key)),
        ))
    }

    /// A journal over a new store, and a gate on it that allows every call.
    fn journal() -> (Arc<Journal>, Gate) {
        let journal = journal_over(Arc::new(MemoryStore::new()), [5; 32]);
        (journal.clone(), allowing(&journal))
    }

    fn allowing(journal: &Arc<Journal>) -> Gate {
        Gate::new(journal.clone())
    }

    /// The policy an [`allowing`] gate decides under: every call allowed.
    fn all() -> InForce {
        let policy = Policy::new(vec![Rule::new("all", Verdict::Allow)]).expect("policy");
        InForce::of(policy)
    }

    /// Call `seq` to `tool` with `arguments`, journaled and allowed; its
    /// result journaled and its outcome recorded when `outcome` is given.
    async fn sent(
        journal: &Journal,
        gate: &Gate,
        seq: u64,
        tool: &str,
        arguments: &Value,
        outcome: Option<&ToolOutcome>,
    ) {
        journal
            .call(CallRecord::new(RUN, seq, tool, arguments.clone()))
            .await;
        let state = RunState::new(RUN).calls(seq - 1);
        let in_force = all();
        let decided = gate
            .check_fixed(
                &in_force,
                &Call::new(tool, arguments.clone()).sequence(seq),
                &state,
            )
            .await;
        assert!(matches!(decided, Outcome::Allowed(_)));
        if let Some(outcome) = outcome {
            journal
                .result(ResultRecord::new(RUN, seq, CallStatus::Ok, json!({})))
                .await;
            journal
                .record_outcome(RUN, seq, outcome_value(outcome).expect("recordable"))
                .await;
        }
    }

    async fn recorded(journal: &Journal) -> Recorded {
        journal.flush().await.expect("stored");
        Recorded::read(journal, RUN).await.expect("read")
    }

    async fn entries_of(journal: &Journal, kind: EntryKind) -> Vec<Value> {
        journal.flush().await.expect("stored");
        let entries = journal.entries(RUN).await.expect("entries");
        entries
            .into_iter()
            .filter(|e| e.kind == kind)
            .map(|e| e.data)
            .collect()
    }

    fn hex_sha256(text: &str) -> String {
        Sha256::digest(text.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    #[track_caller]
    fn stopped(served: Served, code: ErrorCode) -> ModelError {
        match served {
            Served::Stop(error) if error.code() == code => error,
            other => panic!("expected a stop with {code}: {other:?}"),
        }
    }

    /// Criteria 4 and 7 at the run-manager level: a recorded call is
    /// answered with what the script saw, byte for byte, and gets one
    /// `replayed` record with its key and the result's hash; nothing is
    /// decided.
    #[tokio::test]
    async fn jrn_004_a_recorded_call_is_served_with_what_the_script_saw() {
        let (journal, gate) = journal();
        let args = json!({"owner": "acme", "n": 12_345_678_901_234_567_u64});
        let outcome = ToolOutcome::Result(json!({"issues": [{"title": "Crash", "n": 1.5}]}));
        sent(&journal, &gate, 1, TOOL, &args, Some(&outcome)).await;
        let decisions = entries_of(&journal, EntryKind::Decision).await.len();

        let served = recorded(&journal)
            .await
            .serve(&journal, 1, TOOL, &args)
            .await;
        let Served::Answer(answer) = served else {
            panic!("served: {served:?}")
        };
        assert_eq!(answer, outcome);
        let replayed = entries_of(&journal, EntryKind::Replayed).await;
        assert_eq!(replayed.len(), 1, "{replayed:?}");
        let key = idempotency_key(RUN, 1, TOOL, &args_hash(&args));
        assert_eq!(replayed[0]["sequence"], 1);
        assert_eq!(replayed[0]["idempotency_key"], key.as_str());
        let value = outcome_value(&outcome).expect("recordable");
        assert_eq!(
            replayed[0]["result_hash"],
            hex_sha256(&canonical_json(&value)).as_str()
        );
        assert_eq!(
            entries_of(&journal, EntryKind::Decision).await.len(),
            decisions,
            "a served call is not decided"
        );
    }

    /// A recorded error, a call refused before the gate included, is served
    /// as the script saw it, not decided again.
    #[tokio::test]
    async fn jrn_004_a_recorded_refusal_is_served_again() {
        let (journal, _) = journal();
        let args = json!({"q": 1});
        let error = ModelError::new(
            ErrorCode::UnknownTool,
            "`repo.nope` is not a tool.",
            "No connected server offers it now.",
            "Use `search_tools`.",
        );
        journal
            .rejected(RejectedCall::new(
                RUN,
                1,
                "repo.nope",
                args.clone(),
                "unknown_tool",
            ))
            .await;
        let outcome = ToolOutcome::Error(error);
        journal
            .record_outcome(RUN, 1, outcome_value(&outcome).expect("recordable"))
            .await;

        let recorded = recorded(&journal).await;
        let served = recorded.serve(&journal, 1, "repo.nope", &args).await;
        assert!(
            matches!(&served, Served::Answer(answer) if *answer == outcome),
            "{served:?}"
        );
        let other = recorded
            .serve(&journal, 1, "repo.nope", &json!({"q": 2}))
            .await;
        stopped(other, ErrorCode::InternalError);
    }

    /// Criterion 5: a redacted call is verified by `idempotency_key_mac`,
    /// and its `replayed` record keeps the MAC, never the plain key.
    #[tokio::test]
    async fn jrn_004_a_redacted_call_is_verified_by_its_key_mac() {
        let (journal, gate) = journal();
        let args = json!({"user": "a", "password": "hunter2"});
        let outcome = ToolOutcome::Result(json!("ok"));
        sent(&journal, &gate, 1, "admin.login", &args, Some(&outcome)).await;

        let served = recorded(&journal)
            .await
            .serve(&journal, 1, "admin.login", &args)
            .await;
        assert!(matches!(served, Served::Answer(_)), "{served:?}");
        let replayed = entries_of(&journal, EntryKind::Replayed).await;
        let plain = idempotency_key(RUN, 1, "admin.login", &args_hash(&args));
        assert!(
            replayed[0]["idempotency_key_mac"].is_string(),
            "{replayed:?}"
        );
        assert!(!format!("{replayed:?}").contains(&plain));

        let other = json!({"user": "a", "password": "hunter3"});
        let served = recorded(&journal)
            .await
            .serve(&journal, 1, "admin.login", &other)
            .await;
        stopped(served, ErrorCode::InternalError);
    }

    /// Criterion 6 at the run-manager level: a call the gate allowed whose
    /// outcome was never recorded is not sent again. The run stops with
    /// `unknown_outcome`, naming the call, and a `result` record with
    /// status `unknown` marks it.
    #[tokio::test]
    async fn jrn_004_a_sent_call_with_no_recorded_result_stops_the_run() {
        let (journal, gate) = journal();
        let args = json!({"owner": "acme"});
        sent(&journal, &gate, 1, TOOL, &args, None).await;

        let served = recorded(&journal)
            .await
            .serve(&journal, 1, TOOL, &args)
            .await;
        let error = stopped(served, ErrorCode::UnknownOutcome);
        assert_eq!(
            error.text(),
            "unknown_outcome: `repo.list_issues` (call #1) was sent before callgate stopped, \
             and its result was never recorded, so the run stopped. callgate never sends a call \
             twice: the server may already have done what it asked. Ask the user to check \
             whether `repo.list_issues` took effect before you run the script again."
        );
        assert_eq!(
            error.details_value(),
            Some(&json!({"run_id": RUN, "seq": 1, "tool": TOOL}))
        );
        let results = entries_of(&journal, EntryKind::Result).await;
        assert_eq!(results.len(), 1, "{results:?}");
        assert_eq!(results[0]["status"], "unknown");
        assert_eq!(results[0]["error_code"], "unknown_outcome");
        assert!(results[0].get("size").is_none() && results[0].get("result_hash").is_none());
    }

    /// Call `seq` to `tool` with `arguments`, journaled and allowed, its
    /// result journaled as `failed` with `code` and `cause`, as
    /// `Calls::call` writes a refused send; no outcome recorded, as for a
    /// one-call run.
    async fn refused(
        journal: &Journal,
        gate: &Gate,
        seq: u64,
        arguments: &Value,
        code: &str,
        cause: Option<&str>,
    ) {
        sent(journal, gate, seq, TOOL, arguments, None).await;
        let mut record =
            ResultRecord::new(RUN, seq, CallStatus::Failed, json!({})).error_code(code);
        if let Some(cause) = cause {
            record = record.cause(cause);
        }
        journal.result(record).await;
    }

    /// Condition 2 of the architect's answer (a) on item 2 of #396: an
    /// `allow` whose result is `failed`, `server_unavailable`, cause
    /// `stopping` reads as not sent, so the call is decided again and sent.
    /// Any other cause, no cause (an older journal) and no result read as
    /// sent, as before: the run stops with `unknown_outcome`.
    #[tokio::test]
    async fn app_002_i2_only_a_stopping_refusal_reads_as_not_sent() {
        let args = json!({"owner": "acme"});
        // Each case: its name, its result's code and cause (none: no
        // result), and whether the call is sent again.
        type Case<'a> = (&'a str, Option<(&'a str, Option<&'a str>)>, bool);
        let cases: [Case; 5] = [
            (
                "stopping",
                Some(("server_unavailable", Some("stopping"))),
                true,
            ),
            (
                "not_sent_in_time",
                Some(("server_unavailable", Some("not_sent_in_time"))),
                false,
            ),
            ("no cause", Some(("server_unavailable", None)), false),
            ("timeout", Some(("timeout", Some("stopping"))), false),
            ("no result", None, false),
        ];
        for (name, result, resent) in cases {
            let (journal, gate) = journal();
            journal
                .run_started(RunRecord::without_script(RUN).mode("direct"))
                .await;
            match result {
                Some((code, cause)) => refused(&journal, &gate, 1, &args, code, cause).await,
                None => sent(&journal, &gate, 1, TOOL, &args, None).await,
            }
            let served = recorded(&journal)
                .await
                .serve(&journal, 1, TOOL, &args)
                .await;
            if resent {
                assert!(matches!(served, Served::Send), "{name}: {served:?}");
            } else {
                stopped(served, ErrorCode::UnknownOutcome);
            }
        }
    }

    /// #493: a call the chain holds a result of, and the store no payload,
    /// stops the run with `journal_error`, cause `result_not_kept`: a
    /// script's call that came back (`ok`, `tool_error` or `failed`) is not
    /// `unknown_outcome`. Its text is errors.md's, and it gets no second
    /// result.
    #[tokio::test]
    async fn jrn_004_a_result_with_no_payload_is_not_an_unknown_outcome() {
        let args = json!({"owner": "acme"});
        for status in [CallStatus::Ok, CallStatus::ToolError, CallStatus::Failed] {
            let (journal, gate) = journal();
            sent(&journal, &gate, 1, TOOL, &args, None).await;
            journal
                .result(ResultRecord::new(RUN, 1, status, json!({})))
                .await;
            let served = recorded(&journal)
                .await
                .serve(&journal, 1, TOOL, &args)
                .await;
            let error = stopped(served, ErrorCode::JournalError);
            assert_eq!(
                error.details_value(),
                Some(&json!({
                    "run_id": RUN, "seq": 1, "tool": TOOL, "cause": "result_not_kept"
                }))
            );
            let catalog = std::fs::read_to_string(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../docs/reference/errors.md"),
            )
            .expect("docs/reference/errors.md");
            let shown = error
                .text()
                .replace(TOOL, "shop.refunds_issue")
                .replace("#1", "#4");
            assert!(
                catalog.lines().any(|line| line == shown),
                "errors.md does not show {shown}"
            );
            let results = entries_of(&journal, EntryKind::Result).await;
            assert_eq!(results.len(), 1, "{status:?}: {results:?}");
        }
    }

    /// #493, D3 of the architect's read of #566, and script mode of
    /// `app_002_i2_only_a_stopping_refusal_reads_as_not_sent`: a script's
    /// call that ended `failed` for any reason but callgate stopping is not
    /// made again, and with no payload the run stops `result_not_kept`. Some
    /// of these were refused before they were sent, so the text does not
    /// say that the call was.
    #[tokio::test]
    async fn jrn_004_a_scripts_failed_call_with_no_payload_is_not_said_to_be_sent() {
        let args = json!({"owner": "acme"});
        for (code, cause) in [
            ("server_unavailable", Some("listing_changed")),
            ("server_unavailable", Some("not_sent_in_time")),
            ("server_unavailable", None),
            ("timeout", Some("stopping")),
        ] {
            let what = format!("{code}, {cause:?}");
            let (journal, gate) = journal();
            refused(&journal, &gate, 1, &args, code, cause).await;
            let served = recorded(&journal)
                .await
                .serve(&journal, 1, TOOL, &args)
                .await;
            let error = stopped(served, ErrorCode::JournalError);
            let details = error.details_value().expect("details");
            assert_eq!(details["cause"], "result_not_kept", "{what}: {details}");
            assert!(
                error
                    .text()
                    .contains("(call #1) ended, but what it returned was not kept"),
                "{what}: {}",
                error.text()
            );
            let results = entries_of(&journal, EntryKind::Result).await;
            assert_eq!(results.len(), 1, "{what}: {results:?}");
        }
    }

    /// #493: the same chain with a script that now calls something else
    /// there has diverged; the call it did not make is not named as ended.
    #[tokio::test]
    async fn jrn_004_a_result_with_no_payload_is_only_its_own_calls() {
        let (journal, gate) = journal();
        let args = json!({"owner": "acme"});
        sent(&journal, &gate, 1, TOOL, &args, None).await;
        journal
            .result(ResultRecord::new(RUN, 1, CallStatus::Ok, json!({})))
            .await;
        let served = recorded(&journal)
            .await
            .serve(&journal, 1, "repo.close_issue", &args)
            .await;
        stopped(served, ErrorCode::InternalError);
        assert_eq!(entries_of(&journal, EntryKind::Result).await.len(), 1);
    }

    /// #493: a chain that holds a result for a call never gets a second
    /// from a replay, whatever stops it. An `unknown` one an earlier
    /// claimer wrote before it stopped stays the only one; a one-call run
    /// records no payload, so its answered call is still
    /// `unknown_outcome`, and its `ok` stays the only one too.
    #[tokio::test]
    async fn jrn_004_an_unknown_outcome_adds_no_second_result() {
        let args = json!({"owner": "acme"});
        for (mode, status) in [
            ("code", CallStatus::Unknown),
            ("direct", CallStatus::Ok),
            ("passthrough", CallStatus::Failed),
        ] {
            let (journal, gate) = journal();
            journal
                .run_started(RunRecord::without_script(RUN).mode(mode))
                .await;
            sent(&journal, &gate, 1, TOOL, &args, None).await;
            journal
                .result(ResultRecord::new(RUN, 1, status, json!({})))
                .await;
            let served = recorded(&journal)
                .await
                .serve(&journal, 1, TOOL, &args)
                .await;
            stopped(served, ErrorCode::UnknownOutcome);
            let results = entries_of(&journal, EntryKind::Result).await;
            assert_eq!(results.len(), 1, "{mode}: {results:?}");
        }
    }

    /// #493: where a claimer that replays nothing finds the first call with
    /// a result and no payload: the lowest, only before the call it is told
    /// of, never in a one-call run, and never at a payload it cannot read.
    #[tokio::test]
    async fn jrn_004_the_first_payload_not_kept_is_the_lowest_before_a_call_out() {
        let args = json!({"owner": "acme"});
        let store = Arc::new(MemoryStore::new());
        let journal = journal_over(store.clone(), [5; 32]);
        let gate = allowing(&journal);
        let kept = ToolOutcome::Result(json!(1));
        sent(&journal, &gate, 1, TOOL, &args, Some(&kept)).await;
        for seq in [2, 3] {
            sent(&journal, &gate, seq, TOOL, &args, None).await;
            journal
                .result(ResultRecord::new(RUN, seq, CallStatus::Ok, json!({})))
                .await;
        }
        sent(&journal, &gate, 4, TOOL, &args, None).await;
        journal.flush().await.expect("stored");
        let mut entries = journal.entries(RUN).await.expect("entries");
        for (before, want) in [
            (None, Some(2)),
            (Some(4), Some(2)),
            (Some(3), Some(2)),
            (Some(2), None),
        ] {
            let found = first_not_kept(&journal, RUN, &entries, before).await;
            assert_eq!(found, want, "before {before:?}");
        }
        // Call 1's payload is there and does not open under this key.
        let rekeyed = journal_over(store, [6; 32]);
        let found = first_not_kept(&rekeyed, RUN, &entries, Some(2)).await;
        assert_eq!(found, None);
        entries.insert(0, entry(EntryKind::RunStarted, json!({"mode": "direct"})));
        assert_eq!(first_not_kept(&journal, RUN, &entries, None).await, None);
    }

    /// Condition 4 of the same answer: once the call refused with
    /// `stopping` is decided again and allowed, that `allow` is sent: a
    /// third claimer that finds no outcome after it never sends it again.
    #[tokio::test]
    async fn app_002_i2_an_allow_after_a_stopping_refusal_is_sent() {
        let (journal, gate) = journal();
        let args = json!({"owner": "acme"});
        refused(
            &journal,
            &gate,
            1,
            &args,
            "server_unavailable",
            Some("stopping"),
        )
        .await;
        // Decided again, as a resume decides it (its call record re-admitted,
        // not written again), allowed, and sent: its result never recorded.
        journal
            .readmit(CallRecord::new(RUN, 1, TOOL, args.clone()))
            .await;
        let state = RunState::new(RUN);
        let in_force = all();
        let decided = gate
            .check_fixed(
                &in_force,
                &Call::new(TOOL, args.clone()).sequence(1),
                &state,
            )
            .await;
        assert!(matches!(decided, Outcome::Allowed(_)), "{decided:?}");
        let served = recorded(&journal)
            .await
            .serve(&journal, 1, TOOL, &args)
            .await;
        stopped(served, ErrorCode::UnknownOutcome);
    }

    /// Condition 5 of the same answer: a script is unchanged. Its call over
    /// the same pair (an `allow`, then `failed` with cause `stopping`) has
    /// its outcome recorded, the refusal the script saw, which is served
    /// byte for byte; nothing is sent again.
    #[tokio::test]
    async fn app_002_i2_a_scripts_stopping_refusal_is_served_as_recorded() {
        let (journal, gate) = journal();
        let args = json!({"owner": "acme"});
        refused(
            &journal,
            &gate,
            1,
            &args,
            "server_unavailable",
            Some("stopping"),
        )
        .await;
        let error = ModelError::new(
            ErrorCode::ServerUnavailable,
            "The call to `repo.list_issues` was not made: callgate is stopping.",
            "Its servers are stopped, so nothing was sent.",
            "Try again once callgate is running again.",
        )
        .details(json!({"server": "repo", "cause": "stopping"}));
        let outcome = ToolOutcome::Error(error.clone());
        journal
            .record_outcome(RUN, 1, outcome_value(&outcome).expect("recordable"))
            .await;
        let served = recorded(&journal)
            .await
            .serve(&journal, 1, TOOL, &args)
            .await;
        match served {
            Served::Answer(ToolOutcome::Error(served)) => {
                assert_eq!(served.text(), error.text());
                assert_eq!(served.details_value(), error.details_value());
            }
            other => panic!("the script's refusal was not served: {other:?}"),
        }
        assert_eq!(entries_of(&journal, EntryKind::Replayed).await.len(), 1);
    }

    /// Finding 1 of the review of #242: two identical calls in flight (as
    /// EXE-006's `asyncio.gather` makes them) whose verdicts differ. Each
    /// decision is written at its own call's sequence, so the call that
    /// was allowed, and may have gone out, is the one a resume never sends
    /// again, and the one that was denied is decided again.
    #[tokio::test]
    async fn jrn_004_racing_identical_calls_record_their_own_decisions() {
        let journal = journal_over(Arc::new(MemoryStore::new()), [5; 32]);
        let policy = Policy::new(vec![
            Rule::new("first", Verdict::Allow).when("run.calls < 1"),
        ])
        .expect("policy");
        let in_force = InForce::of(policy);
        let gate = Gate::new(journal.clone());
        let args = json!({"owner": "acme"});
        for seq in [1, 2] {
            journal
                .call(CallRecord::new(RUN, seq, TOOL, args.clone()))
                .await;
        }
        // #2 is decided first, with one call before it: denied. Then #1.
        let second = gate
            .check_fixed(
                &in_force,
                &Call::new(TOOL, args.clone()).sequence(2),
                &RunState::new(RUN).calls(1),
            )
            .await;
        assert!(matches!(second, Outcome::Denied(_)), "{second:?}");
        let first = gate
            .check_fixed(
                &in_force,
                &Call::new(TOOL, args.clone()).sequence(1),
                &RunState::new(RUN).calls(0),
            )
            .await;
        assert!(matches!(first, Outcome::Allowed(_)), "{first:?}");

        let decisions = entries_of(&journal, EntryKind::Decision).await;
        let verdict_at = |seq: u64| {
            decisions
                .iter()
                .find(|decision| decision["sequence"] == seq)
                .map(|decision| decision["verdict"].clone())
        };
        assert_eq!(verdict_at(1), Some(json!("allow")), "{decisions:?}");
        assert_eq!(verdict_at(2), Some(json!("deny")), "{decisions:?}");
        let recorded = recorded(&journal).await;
        stopped(
            recorded.serve(&journal, 1, TOOL, &args).await,
            ErrorCode::UnknownOutcome,
        );
        assert!(matches!(
            recorded.serve(&journal, 2, TOOL, &args).await,
            Served::Send
        ));
    }

    /// A call with nothing recorded and nothing sent is made; so is one
    /// past the run's last call.
    #[tokio::test]
    async fn jrn_004_a_call_never_sent_is_made() {
        let (journal, gate) = journal();
        let args = json!({"owner": "acme"});
        sent(
            &journal,
            &gate,
            1,
            TOOL,
            &args,
            Some(&ToolOutcome::Result(json!(1))),
        )
        .await;
        journal
            .rejected(RejectedCall::new(
                RUN,
                2,
                TOOL,
                json!({}),
                "invalid_arguments",
            ))
            .await;
        let recorded = recorded(&journal).await;
        assert!(matches!(
            recorded.serve(&journal, 2, TOOL, &json!({})).await,
            Served::Send
        ));
        assert!(matches!(
            recorded.serve(&journal, 3, TOOL, &args).await,
            Served::Send
        ));
    }

    /// Ruling 3 on #221: a row that does not open, here sealed under
    /// another key (the erase path), stops the run with `journal_error`
    /// naming the sequence, and nothing is served.
    #[tokio::test]
    async fn jrn_004_a_row_that_does_not_open_stops_the_run() {
        let store = Arc::new(MemoryStore::new());
        let first = journal_over(store.clone(), [5; 32]);
        let args = json!({"owner": "acme"});
        let outcome = ToolOutcome::Result(json!(1));
        sent(&first, &allowing(&first), 1, TOOL, &args, Some(&outcome)).await;
        first.flush().await.expect("stored");

        let rekeyed = journal_over(store, [6; 32]);
        let served = Recorded::read(&rekeyed, RUN)
            .await
            .expect("read")
            .serve(&rekeyed, 1, TOOL, &args)
            .await;
        let error = stopped(served, ErrorCode::JournalError);
        assert!(error.message().contains("call #1"), "{error}");
        assert!(entries_of(&rekeyed, EntryKind::Replayed).await.is_empty());
    }

    /// The errors the lookup stops a run with are the ones errors.md shows,
    /// word for word: its examples are their golden texts until a resume
    /// can return them end to end (#218).
    #[test]
    fn jrn_004_errors_md_shows_the_errors_a_lookup_stops_with() {
        let catalog = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/errors.md"),
        )
        .expect("docs/reference/errors.md");
        for error in [
            unknown_outcome(RUN, 4, "shop.refunds_issue"),
            unreadable(RUN, 3),
        ] {
            let text = error.text();
            assert!(
                catalog.lines().any(|line| line == text),
                "errors.md does not show {text}"
            );
        }
    }

    /// A store that shows a run's entries as `tamper` leaves them: what
    /// whoever can write the store could make of them.
    struct Tampered {
        inner: MemoryStore,
        tamper: fn(&mut Vec<callgate_journal::Entry>),
    }

    #[async_trait::async_trait]
    impl callgate_journal::Store for Tampered {
        /// It keeps no suspended runs.
        async fn append_held(
            &self,
            _run_id: &str,
            _entries: &[callgate_journal::Entry],
            _results: &[callgate_journal::SealedResult],
            _own: &callgate_journal::OwnRow,
        ) -> Result<bool, callgate_journal::StoreError> {
            Err(callgate_journal::StoreError::new(
                "this store keeps no suspended runs",
            ))
        }

        async fn append(
            &self,
            entries: &[callgate_journal::Entry],
        ) -> Result<(), callgate_journal::StoreError> {
            self.inner.append(entries).await
        }

        async fn entries(
            &self,
            run_id: &str,
        ) -> Result<Vec<callgate_journal::Entry>, callgate_journal::StoreError> {
            let mut entries = self.inner.entries(run_id).await?;
            (self.tamper)(&mut entries);
            Ok(entries)
        }
    }

    /// Ruling (b) on the review of #242: a resume decides what was sent
    /// from the journal, so it reads only an intact chain. A deleted
    /// decision, or an edited one, would make an allowed call look never
    /// sent; the chain no longer verifies, so the resume is refused with
    /// `journal_error`, the run's end says so, and nothing is served.
    #[tokio::test]
    async fn jrn_004_a_broken_chain_refuses_the_resume() {
        use callgate_journal::Store as _;

        // Call #1's allow, which a later entry follows. (Cutting the tail
        // of the chain leaves it intact: threat-model B5 records that.)
        let first =
            |e: &callgate_journal::Entry| e.kind == EntryKind::Decision && e.data["sequence"] == 1;
        type Tamper = fn(&mut Vec<callgate_journal::Entry>);
        let deleted: Tamper = |entries| {
            entries.retain(|e| !(e.kind == EntryKind::Decision && e.data["sequence"] == 1));
        };
        let edited: Tamper = |entries| {
            for entry in entries.iter_mut() {
                if entry.kind == EntryKind::Decision && entry.data["sequence"] == 1 {
                    entry.data["verdict"] = json!("deny");
                }
            }
        };
        for (what, tamper) in [
            ("a deleted decision", deleted),
            ("an edited decision", edited),
        ] {
            let store = Arc::new(Tampered {
                inner: MemoryStore::new(),
                tamper,
            });
            let journal = Arc::new(Journal::new(
                store.clone(),
                JournalConfig::default().result_key(ResultKey::new([5; 32])),
            ));
            let args = json!({"owner": "acme"});
            let gate = allowing(&journal);
            sent(&journal, &gate, 1, TOOL, &args, None).await;
            sent(&journal, &gate, 2, TOOL, &args, None).await;
            journal.flush().await.expect("stored");
            let stored = store.inner.entries(RUN).await.expect("entries");
            assert!(stored.iter().position(first) < Some(stored.len() - 1));

            let before = store.inner.entries(RUN).await.expect("entries").len();
            let refused = Recorded::read(&journal, RUN)
                .await
                .expect_err("a broken chain is not resumed");
            assert_eq!(refused.code(), ErrorCode::JournalError, "{what}");
            // `read` alone journals nothing: a claimer whose claim no longer
            // holds must leave the run as it is (N8 of the architect's review
            // of #396 at `7f02e192`; the tester's part (a), 7991748260).
            journal.flush().await.expect("stored");
            let read_only = store.inner.entries(RUN).await.expect("entries");
            assert_eq!(
                read_only.len(),
                before,
                "{what}: `read` journaled something"
            );
            assert!(
                !read_only.iter().any(|e| e.kind == EntryKind::RunFinished),
                "{what}: `read` journaled the end"
            );
            // Its claimer journals the end, once its claim holds.
            Recorded::refuse(&journal, RUN).await;
            journal.flush().await.expect("stored");
            let entries = store.inner.entries(RUN).await.expect("entries");
            let ends: Vec<_> = entries
                .iter()
                .filter(|e| e.kind == EntryKind::RunFinished)
                .collect();
            assert_eq!(ends.len(), 1, "{what}: {ends:?}");
            let end = entries.last().expect("an entry");
            assert_eq!(end.kind, EntryKind::RunFinished, "{what}");
            assert_eq!(end.data["code"], "journal_error", "{what}");
        }
    }

    #[test]
    fn jrn_004_an_outcome_reads_back_as_it_was_recorded() {
        let error = ModelError::new(ErrorCode::Denied, "a.", "b.", "c.").details(json!({"x": 1}));
        for outcome in [
            ToolOutcome::Result(json!({"a": [1, "two", null]})),
            ToolOutcome::Result(Value::Null),
            ToolOutcome::Error(error),
        ] {
            let value = outcome_value(&outcome).expect("recordable");
            assert_eq!(outcome_of(&value), Some(outcome));
        }
        for broken in [
            json!(null),
            json!({}),
            json!({"error": {"code": "no_such_code", "message": "", "reason": "", "next": ""}}),
            json!({"error": {"code": "denied"}}),
        ] {
            assert_eq!(outcome_of(&broken), None, "{broken}");
        }
    }

    /// A1 of the review of #280: the call that asked before the run was
    /// suspended has a call record and no outcome. A replay decides it
    /// again only as that same call; another tool, or other arguments,
    /// there is a divergence, and nothing is sent.
    #[tokio::test]
    async fn app_006_the_call_that_asked_is_decided_again_only_as_itself() {
        let (journal, gate) = journal();
        let args = json!({"repo": "acme"});
        sent(
            &journal,
            &gate,
            1,
            TOOL,
            &args,
            Some(&ToolOutcome::Result(json!("ok"))),
        )
        .await;
        // Seq 2 asked: its call record, and no decision past the ask.
        journal
            .call(CallRecord::new(
                RUN,
                2,
                "repo.refund",
                json!({"order": "o-1"}),
            ))
            .await;
        let recorded = recorded(&journal).await;
        assert!(matches!(
            recorded
                .serve(&journal, 2, "repo.refund", &json!({"order": "o-1"}))
                .await,
            Served::Send
        ));
        for (tool, other) in [
            ("repo.refund", json!({"order": "o-2"})),
            ("repo.fetch", json!({"order": "o-1"})),
        ] {
            let error = stopped(
                recorded.serve(&journal, 2, tool, &other).await,
                ErrorCode::InternalError,
            );
            assert_eq!(
                error.details_value().expect("details")["cause"],
                "replay_diverged"
            );
        }
        // Past what the run journaled, a call is made as any call is.
        assert!(matches!(
            recorded.serve(&journal, 3, "repo.fetch", &json!({})).await,
            Served::Send
        ));
    }

    /// A5 of the review of #280: a replayed read is served from what the
    /// run recorded, never from the output store. Another handle, offset or
    /// limit (E3 of its re-review) at that sequence, a read where the run
    /// called a tool, a call where it read, and a read whose outcome was not
    /// recorded all stop the run.
    #[tokio::test]
    async fn app_006_a_replayed_read_is_served_from_its_record() {
        use callgate_exec::OutputRead as Read;
        use callgate_journal::OutputRead;

        let (journal, gate) = journal();
        let args = json!({"repo": "acme"});
        sent(
            &journal,
            &gate,
            1,
            TOOL,
            &args,
            Some(&ToolOutcome::Result(json!("ok"))),
        )
        .await;
        journal
            .read_output(OutputRead::read(RUN, 2, "out_1", "run_source", 0, 5).limit(5))
            .await;
        journal
            .record_outcome(RUN, 2, json!({"result": "hello"}))
            .await;
        journal
            .read_output(OutputRead::read(RUN, 3, "out_1", "run_source", 5, 5).limit(5))
            .await;
        let recorded = recorded(&journal).await;
        let read = |handle: &str, offset: u64| Read::new(handle, offset, 5);

        let Served::Answer(answer) = recorded.serve_read(&journal, 2, &read("out_1", 0)).await
        else {
            panic!("not served");
        };
        assert_eq!(answer, ToolOutcome::Result(json!("hello")));
        let replayed = entries_of(&journal, EntryKind::Replayed).await;
        assert_eq!(replayed.len(), 1);
        assert_eq!(replayed[0]["sequence"], 2);

        for (seq, handle, offset, code) in [
            (2, "out_2", 0, ErrorCode::InternalError),
            (2, "out_1", 1, ErrorCode::InternalError),
            (1, "out_1", 0, ErrorCode::InternalError),
            (3, "out_1", 5, ErrorCode::JournalError),
        ] {
            stopped(
                recorded
                    .serve_read(&journal, seq, &read(handle, offset))
                    .await,
                code,
            );
        }
        // The same handle and offset, with another limit.
        stopped(
            recorded
                .serve_read(&journal, 2, &Read::new("out_1", 0, 100))
                .await,
            ErrorCode::InternalError,
        );
        // A tool call where the run read an output.
        stopped(
            recorded.serve(&journal, 2, "repo.fetch", &json!({})).await,
            ErrorCode::InternalError,
        );
        // A read past what the run journaled reads the store.
        assert!(matches!(
            recorded.serve_read(&journal, 4, &read("out_1", 0)).await,
            Served::Send
        ));
    }

    /// GAT-004 with APP-006 (#280): the taint a replay starts from is what
    /// the run's results and reads added, in the journal's order, each
    /// label once. The request's `why` names a label's call where it names
    /// the label; a label it leaves out is kept all the same.
    #[tokio::test]
    async fn app_006_a_resumed_runs_taint_is_its_journals() {
        use callgate_journal::OutputRead;

        let (journal, gate) = journal();
        let args = json!({"repo": "acme"});
        sent(&journal, &gate, 1, "repo.get_issue", &args, None).await;
        journal
            .result(
                ResultRecord::new(RUN, 1, CallStatus::Ok, json!({})).labels_added(["untrusted"]),
            )
            .await;
        journal
            .read_output(
                OutputRead::read(RUN, 2, "out_1", "run_source", 0, 10)
                    .limit(10)
                    .labels_added(["private", "untrusted"]),
            )
            .await;
        sent(&journal, &gate, 3, "repo.get_file", &args, None).await;
        journal
            .result(
                ResultRecord::new(RUN, 3, CallStatus::Ok, json!({}))
                    .labels_added(["private", "finance"]),
            )
            .await;
        let recorded = recorded(&journal).await;

        let taint = |label: &str, tool: &str, run_id: Option<&str>| {
            Taint::call(label.to_owned(), tool.to_owned(), run_id.map(str::to_owned))
        };
        // No `why`: a read's label names the function and its source run.
        assert_eq!(
            recorded.taint(&[]),
            [
                taint("untrusted", "repo.get_issue", None),
                taint("private", READ_OUTPUT, Some("run_source")),
                taint("finance", "repo.get_file", None),
            ]
        );
        // The request names the call in the source run that added `private`,
        // and leaves `finance` out: it is kept.
        let why = [
            taint("untrusted", "repo.get_issue", None),
            taint("private", "repo.read_file", Some("run_source")),
        ];
        assert_eq!(
            recorded.taint(&why),
            [
                taint("untrusted", "repo.get_issue", None),
                taint("private", "repo.read_file", Some("run_source")),
                taint("finance", "repo.get_file", None),
            ]
        );
    }

    /// EXE-006 with APP-006: a gather's calls are decided before any of
    /// their results comes back (ruling 1 on #229), so the labels its other
    /// calls added after the asking call was decided are the ones a replay
    /// holds back from it, in the journal's order; a label the run had
    /// before is not among them, nor one added again.
    #[tokio::test]
    async fn exe_006_the_labels_a_gather_added_after_its_ask_was_decided() {
        let (journal, gate) = journal();
        let args = json!({"repo": "acme"});
        sent(&journal, &gate, 1, "repo.get_issue", &args, None).await;
        journal
            .result(
                ResultRecord::new(RUN, 1, CallStatus::Ok, json!({})).labels_added(["untrusted"]),
            )
            .await;
        // The gather: 2 and 4 allowed, 3 asked about, each decided in turn
        // before any goes out.
        sent(&journal, &gate, 2, "repo.get_file", &args, None).await;
        journal
            .call(CallRecord::new(RUN, 3, "repo.refund", args.clone()))
            .await;
        let in_force =
            InForce::of(Policy::new(vec![Rule::new("refunds", Verdict::Ask)]).expect("policy"));
        let asking = Gate::new(journal.clone()).approvals(true);
        let decided = asking
            .check_fixed(
                &in_force,
                &Call::new("repo.refund", args.clone()).sequence(3),
                &RunState::new(RUN).calls(2),
            )
            .await;
        assert!(matches!(decided, Outcome::NeedsApproval(_)));
        sent(&journal, &gate, 4, "repo.fetch", &args, None).await;
        // Their results, back while 3 waits.
        journal
            .result(
                ResultRecord::new(RUN, 4, CallStatus::Ok, json!({}))
                    .labels_added(["finance", "untrusted"]),
            )
            .await;
        journal
            .result(ResultRecord::new(RUN, 2, CallStatus::Ok, json!({})).labels_added(["private"]))
            .await;
        let recorded = recorded(&journal).await;

        assert_eq!(recorded.added_after_decision(3), ["finance", "private"]);
        // 4 was decided after 3, and before any result of the gather.
        assert_eq!(recorded.added_after_decision(4), ["finance", "private"]);
        assert_eq!(
            recorded.added_after_decision(1),
            ["untrusted", "finance", "private"]
        );
        // A sequence with no decision holds nothing back.
        assert!(recorded.added_after_decision(9).is_empty());
    }

    /// Items 2 and 3 of the design read of #588: an `approval_invalid`
    /// record ends a request only when its reason is one of the two words
    /// for a row that cannot be read, and no reason of a token's is one of
    /// them, so the two are told apart by the word.
    #[test]
    fn app_005_only_an_unreadable_rows_record_ends_its_request() {
        use callgate_gate::approvals::Invalid;
        // Matched exhaustively: a new reason is added here, and checked.
        let next = |reason: Invalid| match reason {
            Invalid::Malformed => Some(Invalid::UnknownKey),
            Invalid::UnknownKey => Some(Invalid::ExpiredKey),
            Invalid::ExpiredKey => Some(Invalid::WrongBinding),
            Invalid::WrongBinding => Some(Invalid::Expired),
            Invalid::Expired => Some(Invalid::AlreadyUsed),
            Invalid::AlreadyUsed => Some(Invalid::Tampered),
            Invalid::Tampered => None,
        };
        let tokens: Vec<Invalid> =
            std::iter::successors(Some(Invalid::Malformed), |reason| next(*reason)).collect();
        assert_eq!(tokens.len(), 7);
        let record =
            |kind, reason: &str| entry(kind, json!({"approval_id": "apr_1", "reason": reason}));
        for reason in tokens {
            let entries = [record(EntryKind::ApprovalInvalid, reason.as_str())];
            assert!(requests_recorded(&entries).is_empty(), "{reason}");
        }
        for word in Unreadable::ALL {
            let entries = [record(EntryKind::ApprovalInvalid, word.as_str())];
            assert!(requests_recorded(&entries).contains("apr_1"), "{word:?}");
            // Of that kind alone.
            let entries = [record(EntryKind::Decision, word.as_str())];
            assert!(requests_recorded(&entries).is_empty(), "{word:?}");
        }
        let entries = [record(EntryKind::Approval, "")];
        assert!(requests_recorded(&entries).contains("apr_1"));
    }

    /// An entry of `kind` holding `data`: all [`let_out`] reads of it.
    fn entry(kind: EntryKind, data: Value) -> Entry {
        Entry {
            run_id: RUN.to_owned(),
            index: 0,
            kind,
            data,
            prev_hash: None,
            hash: String::new(),
        }
    }

    /// Item 2 of the architect's delta read of #466 at `b757a8dd`: whether
    /// a chain is settled, over the kinds of entry that touch a call. A
    /// call is let out by an `allow` (an ask approved later lets it out by
    /// the `allow` it is decided with then) and not by a deny or an ask; a
    /// result refused because callgate was stopping means it was not sent,
    /// until a later `allow`. A script's call let out is settled by a known
    /// result (`ok`, `tool_error`, `failed`) or a `replayed` record, and
    /// not by an `unknown` or `abandoned` one; a one-call run is settled
    /// only if it let out no call. The first call not settled is the
    /// lowest, whatever order the entries came in.
    #[test]
    fn app_006_a_run_is_settled_only_when_its_chain_proves_nothing_is_out() {
        let started = |mode: &str| entry(EntryKind::RunStarted, json!({"mode": mode}));
        let call = |seq: u64| entry(EntryKind::Call, json!({"sequence": seq, "tool": TOOL}));
        let decided = |seq: u64, verdict: &str| {
            entry(
                EntryKind::Decision,
                json!({"sequence": seq, "verdict": verdict}),
            )
        };
        let result = |seq: u64, status: &str| {
            entry(
                EntryKind::Result,
                json!({"sequence": seq, "status": status}),
            )
        };
        let unavailable = |seq: u64, cause: &str| {
            entry(
                EntryKind::Result,
                json!({"sequence": seq, "status": "failed", "error_code": "server_unavailable", "cause": cause}),
            )
        };
        let replayed =
            |seq: u64| entry(EntryKind::Replayed, json!({"sequence": seq, "tool": TOOL}));
        let script = || vec![started("code"), call(1)];
        let one_call = |mode: &str| vec![started(mode), call(1)];
        let with = |mut head: Vec<Entry>, tail: Vec<Entry>| {
            head.extend(tail);
            head
        };
        /// What is read, the chain, and its first call not settled.
        type Case = (&'static str, Vec<Entry>, Option<(u64, Answered)>);
        let cases: Vec<Case> = vec![
            ("a script that let out nothing", script(), None),
            ("a deny", with(script(), vec![decided(1, "deny")]), None),
            (
                "an ask with no answer yet",
                with(script(), vec![decided(1, "ask")]),
                None,
            ),
            (
                "an allow with no result",
                with(script(), vec![decided(1, "allow")]),
                Some((1, Answered::No)),
            ),
            (
                "an ask approved later, its allow with no result",
                with(script(), vec![decided(1, "ask"), decided(1, "allow")]),
                Some((1, Answered::No)),
            ),
            (
                "an ask approved later, answered",
                with(
                    script(),
                    vec![decided(1, "ask"), decided(1, "allow"), result(1, "ok")],
                ),
                None,
            ),
            (
                "ok",
                with(script(), vec![decided(1, "allow"), result(1, "ok")]),
                None,
            ),
            (
                "tool_error",
                with(script(), vec![decided(1, "allow"), result(1, "tool_error")]),
                None,
            ),
            (
                "failed",
                with(script(), vec![decided(1, "allow"), result(1, "failed")]),
                None,
            ),
            (
                "failed, server_unavailable for another cause than stopping",
                with(
                    script(),
                    vec![decided(1, "allow"), unavailable(1, "not_sent_in_time")],
                ),
                None,
            ),
            (
                "abandoned",
                with(script(), vec![decided(1, "allow"), result(1, "abandoned")]),
                Some((1, Answered::Unknown)),
            ),
            (
                "unknown",
                with(script(), vec![decided(1, "allow"), result(1, "unknown")]),
                Some((1, Answered::Unknown)),
            ),
            (
                "a known result, then an unknown one",
                with(
                    script(),
                    vec![decided(1, "allow"), result(1, "ok"), result(1, "unknown")],
                ),
                Some((1, Answered::Unknown)),
            ),
            (
                "refused because callgate was stopping",
                with(
                    script(),
                    vec![decided(1, "allow"), unavailable(1, "stopping")],
                ),
                None,
            ),
            (
                "refused because callgate was stopping, then allowed again",
                with(
                    script(),
                    vec![
                        decided(1, "allow"),
                        unavailable(1, "stopping"),
                        decided(1, "allow"),
                    ],
                ),
                Some((1, Answered::No)),
            ),
            (
                "replayed",
                with(
                    script(),
                    vec![decided(1, "allow"), result(1, "ok"), replayed(1)],
                ),
                None,
            ),
            (
                "replayed, the result before it not in the chain",
                with(script(), vec![decided(1, "allow"), replayed(1)]),
                None,
            ),
            (
                "a replayed record for a call not let out",
                with(script(), vec![replayed(1)]),
                None,
            ),
            (
                "a result for a call not let out",
                with(script(), vec![decided(1, "deny"), result(1, "failed")]),
                None,
            ),
            (
                "the call it waited on answered, a later one out",
                with(
                    script(),
                    vec![
                        decided(1, "ask"),
                        decided(1, "allow"),
                        result(1, "ok"),
                        call(2),
                        decided(2, "allow"),
                    ],
                ),
                Some((2, Answered::No)),
            ),
            (
                "the lowest call not settled, whatever the order",
                with(
                    script(),
                    vec![
                        call(3),
                        decided(3, "allow"),
                        result(3, "unknown"),
                        call(2),
                        decided(2, "allow"),
                    ],
                ),
                Some((2, Answered::No)),
            ),
            (
                "a script with no run_started",
                vec![call(1), decided(1, "allow"), result(1, "ok")],
                None,
            ),
            (
                "a one-call run that let out nothing",
                one_call("direct"),
                None,
            ),
            (
                "a one-call run's deny",
                with(one_call("direct"), vec![decided(1, "deny")]),
                None,
            ),
            (
                "a one-call run's call let out and answered",
                with(
                    one_call("direct"),
                    vec![decided(1, "allow"), result(1, "ok")],
                ),
                Some((1, Answered::Known)),
            ),
            (
                "a one-call run's call let out with no result",
                with(one_call("passthrough"), vec![decided(1, "allow")]),
                Some((1, Answered::No)),
            ),
            (
                "a one-call run's call refused because callgate was stopping",
                with(
                    one_call("direct"),
                    vec![decided(1, "allow"), unavailable(1, "stopping")],
                ),
                None,
            ),
            // C of the architect's delta read of #466 at `30ecad76`.
            (
                "an unknown result, then a known one: the last result stands",
                with(
                    script(),
                    vec![decided(1, "allow"), result(1, "unknown"), result(1, "ok")],
                ),
                None,
            ),
            (
                "allowed twice, one result after both",
                with(
                    script(),
                    vec![decided(1, "allow"), decided(1, "allow"), result(1, "ok")],
                ),
                None,
            ),
            (
                "allowed again after its result: out again",
                with(
                    script(),
                    vec![decided(1, "allow"), result(1, "ok"), decided(1, "allow")],
                ),
                Some((1, Answered::No)),
            ),
            (
                "a call let out after a run_finished still counts",
                with(
                    script(),
                    vec![
                        decided(1, "allow"),
                        result(1, "ok"),
                        entry(EntryKind::RunFinished, json!({"state": "done"})),
                        call(2),
                        decided(2, "allow"),
                    ],
                ),
                Some((2, Answered::No)),
            ),
            (
                "a result after a run_finished still settles its call",
                with(
                    script(),
                    vec![
                        decided(1, "allow"),
                        entry(EntryKind::RunFinished, json!({"state": "failed"})),
                        result(1, "ok"),
                    ],
                ),
                None,
            ),
            (
                "sequence 0 is a sequence like any other",
                with(script(), vec![call(0), decided(0, "allow")]),
                Some((0, Answered::No)),
            ),
            (
                "a one-call run's call let out, its result unknown",
                with(
                    one_call("direct"),
                    vec![decided(1, "allow"), result(1, "unknown")],
                ),
                Some((1, Answered::Unknown)),
            ),
        ];
        for (name, entries, want) in cases {
            assert_eq!(first_unsettled(&entries), want, "{name}");
        }
    }
}
