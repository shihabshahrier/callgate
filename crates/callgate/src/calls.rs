//! What every exposure mode shares (EXP-002, EXP-003): the tools each
//! server offers, and calls made as runs of their own through the gate and
//! the journal.
//!
//! A direct call (`call_tool`) or a passthrough call is a run of its own
//! (#36): the run and the call are journaled, the gate decides (and journals
//! its decision), and only an allowed call goes to the dispatcher, with the
//! gate's permit. A refusal reaches the model as a DX-002 error. A name that
//! is no offered tool is refused before the gate, since there is no call to
//! decide on, and the attempt is journaled as a run with a rejected call
//! (#74).

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use callgate_catalog::{ArgumentsError, Catalog, InputSchemas, Note, ObservedType};
use callgate_exec::ToolOutcome;
use callgate_gate::approvals::Taint;
use callgate_gate::{Answered, Call, Decision, Gate, Outcome, Permit, RunState, args_hash};
use callgate_journal::{
    CallRecord, CallStatus, Journal, OutputRead, RejectedCall, ResultRecord, RunEnd, RunFinished,
    RunRecord, RunStateKind, idempotency_key,
};
use callgate_mcp::{CallContext, DispatchError, Dispatcher, ProgressSink, error_result};
use callgate_policy::Caller;
use callgate_proto::errors::{ErrorCode, ModelError};
use rmcp::model::{CallToolResult, Tool};
use serde_json::{Value, json};

use crate::approvals::{Approver, Ask, PauseClock, Waited};
use crate::calling::{CallingMode, CallingModes};
use crate::clock::Clock;
use crate::listing::{Listings, Lookup, RunListing};
use crate::observed::{MAX_SAMPLE_BYTES, Observations};
use crate::pins::Pins;
use crate::redaction::LoadedSecrets;
use crate::sizes::{Shaped, SizeLimits};
use crate::suspend::Suspend;
use crate::telemetry::{CallEnd as SpanEnd, OpenCall, Telemetry};
use crate::tool_labels::ToolLabels;

/// A direct or passthrough call is the only call of its run.
const SEQUENCE: u64 = 1;

/// The user every run acts for until callers authenticate (Phase 4): the
/// one local principal, a constant, never the operating system's user
/// name (ruling 4 on #215). Runs and approval bindings name it.
pub(crate) const LOCAL_USER: &str = "local";

/// The downstream servers' tools, and the calls to them.
pub(crate) struct Calls {
    dispatcher: Arc<Dispatcher>,
    gate: Gate,
    journal: Arc<Journal>,
    /// The servers and the tools each offers.
    listings: Listings,
    run_ids: RunIds,
    /// What is redacted from every answer, tool list and catalog (CRD-003).
    secrets: Arc<LoadedSecrets>,
    /// The tools' input schemas, compiled, that every call is checked
    /// against before the gate (#113).
    schemas: InputSchemas,
    /// The spans of runs and calls, when telemetry is on (JRN-006).
    telemetry: Telemetry,
    /// The configured servers `[servers]` excludes, with why (CON-006):
    /// never started, and a call to one is refused with `not_allowed`.
    excluded: BTreeMap<String, String>,
    /// Each tool's calling mode (EXP-004).
    modes: Arc<CallingModes>,
    /// Whether the surface offers scripts (`execute_code`): not in
    /// passthrough. A refusal's next step depends on it.
    scripts: bool,
    /// What gives each call its labels (GAT-003).
    labels: ToolLabels,
    /// Who an ask goes to when approvals are in use (APP-005).
    approver: Option<Arc<Approver>>,
    /// Whether scripts' outcomes are recorded, sealed (JRN-004).
    recording: bool,
    /// Where results of tools without an `outputSchema` are learned from
    /// (TYP-004); none, and no type is observed.
    observations: Option<Arc<Observations>>,
    /// `[limits] result_kb` and `run_results_mb` (DAT-002).
    sizes: SizeLimits,
    /// Each running run's taint (GAT-004; ruling 3 on #208): the source
    /// labels of the results it has received, kept in memory until the run
    /// ends. The gate decides each call with its run's taint, and never
    /// reads taint from the journal.
    /// Each label once, with the call that first added it, in the order
    /// the run read them.
    taints: Mutex<HashMap<String, Vec<Taint>>>,
}

impl fmt::Debug for Calls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Calls")
            .field("servers", &self.listings.servers())
            .finish_non_exhaustive()
    }
}

impl Calls {
    pub(crate) fn new(
        dispatcher: Arc<Dispatcher>,
        gate: Gate,
        journal: Arc<Journal>,
        servers: Vec<String>,
        run_ids: RunIds,
        secrets: Arc<LoadedSecrets>,
        pins: Arc<Pins>,
    ) -> Self {
        Self {
            listings: Listings::new(dispatcher.clone(), servers, secrets.clone(), pins),
            dispatcher,
            gate,
            journal,
            run_ids,
            secrets,
            schemas: InputSchemas::new(),
            telemetry: Telemetry::off(),
            excluded: BTreeMap::new(),
            modes: Arc::new(CallingModes::default()),
            scripts: true,
            labels: ToolLabels::default(),
            approver: None,
            recording: false,
            observations: None,
            sizes: SizeLimits::default(),
            taints: Mutex::default(),
        }
    }

    /// Calls whose successful results of tools without an `outputSchema`
    /// are samples for `observations` (TYP-004).
    pub(crate) fn observing(mut self, observations: Arc<Observations>) -> Self {
        self.observations = Some(observations);
        self
    }

    /// `tool`'s (`server.tool`) observed return type, when it has no
    /// `outputSchema` and its results have been sampled (TYP-004).
    pub(crate) async fn observed(&self, tool: &Tool, full: &str) -> Option<ObservedType> {
        if tool.output_schema.is_some() {
            return None;
        }
        let observations = self.observations.as_ref()?;
        let pin = self.listings.pins().lock().get(full)?.pin.clone();
        let mut observed = observations.observed(full, &pin).await?;
        // Its keys were redacted when sampled; a secret loaded since is
        // redacted too (CRD-003).
        observed.schema =
            callgate_journal::SecretValues::redact(self.secrets.as_ref(), &observed.schema);
        Some(observed)
    }

    /// The calls, their results bounded by `sizes` (DAT-002).
    pub(crate) fn sizes(mut self, sizes: SizeLimits) -> Self {
        self.sizes = sizes;
        self
    }

    /// `[limits] result_kb` and `run_results_mb` (DAT-002).
    pub(crate) fn size_limits(&self) -> SizeLimits {
        self.sizes
    }

    /// The calls, their runs and calls exported as spans by `telemetry`
    /// (JRN-006).
    pub(crate) fn telemetry(mut self, telemetry: Telemetry) -> Self {
        self.telemetry = telemetry;
        self
    }

    /// The calls, with `excluded` (server, why) refused (CON-006).
    pub(crate) fn excluding(mut self, excluded: Vec<(String, String)>) -> Self {
        self.excluded = excluded.into_iter().collect();
        self
    }

    /// Why `[servers]` excludes `server`, if it does.
    pub(crate) fn excluded(&self, server: &str) -> Option<&str> {
        self.excluded.get(server).map(String::as_str)
    }

    /// Calls whose labels come from `labels`; without, every tool has the
    /// pessimistic default.
    pub(crate) fn labels(mut self, labels: ToolLabels) -> Self {
        self.labels = labels;
        self
    }

    /// Calls whose asks go to `approver` (APP-005); without, an ask the
    /// gate waits on is refused with `approval_unavailable`.
    pub(crate) fn with_approver(mut self, approver: Arc<Approver>) -> Self {
        self.approver = Some(approver);
        self
    }

    /// Who asks go to, when approvals are in use.
    pub(crate) fn approver(&self) -> Option<&Arc<Approver>> {
        self.approver.as_ref()
    }

    /// Calls that record each script call's outcome when `recording`
    /// (JRN-004; [`Loaded::records_results`](crate::config::Loaded::records_results)).
    /// The journal needs the result key then.
    pub(crate) fn recording(mut self, recording: bool) -> Self {
        self.recording = recording;
        self
    }

    /// Records `outcome`, what call `seq` of script run `run_id` gave the
    /// script, when this records results (data.md, "Recorded results"):
    /// a value or an error, as the script saw it. Direct and passthrough
    /// calls record none.
    pub(crate) async fn record_outcome(&self, run_id: &str, seq: u64, outcome: &ToolOutcome) {
        if !self.recording {
            return;
        }
        let Some(recorded) = crate::recorded::outcome_value(outcome) else {
            // Not recorded: a resume finds the call with no recorded result
            // and stops with `unknown_outcome`; it never sends it again.
            tracing::warn!(outcome = ?outcome, "a script call's outcome cannot be recorded");
            return;
        };
        self.journal.record_outcome(run_id, seq, recorded).await;
    }

    /// Tool listings kept until they expire by `clock`, each at most `cap`
    /// (`[limits] listing_ttl_max`; CON-005).
    pub(crate) fn listing_cache(
        mut self,
        clock: Arc<dyn crate::clock::Clock>,
        cap: Duration,
    ) -> Self {
        self.listings = self.listings.expiring(clock, cap);
        self
    }

    /// The calls of a surface that offers scripts, or not (passthrough).
    pub(crate) fn offering_scripts(mut self, scripts: bool) -> Self {
        self.scripts = scripts;
        self
    }

    /// The calls, with each tool's calling mode from `modes` (EXP-004).
    pub(crate) fn calling_modes(mut self, modes: CallingModes) -> Self {
        let modes = Arc::new(modes);
        self.listings.set_modes(modes.clone());
        self.modes = modes;
        self
    }

    /// The calling mode of `tool` (`server.tool`).
    pub(crate) fn mode(&self, tool: &str) -> CallingMode {
        self.modes.mode(tool)
    }

    /// The calling modes.
    pub(crate) fn modes(&self) -> &CallingModes {
        &self.modes
    }

    /// What the stub of `server`'s tool `tool` says of its calling mode
    /// ([`Listings::note`]).
    pub(crate) fn note(&self, server: &str, tool: &str) -> Option<Note> {
        self.listings.note(server, tool)
    }

    /// The server names, in config order.
    pub(crate) fn servers(&self) -> &[String] {
        self.listings.servers()
    }

    /// The secrets loaded so far: what no answer to the model may hold.
    pub(crate) fn secrets(&self) -> &LoadedSecrets {
        &self.secrets
    }

    /// The same secrets, shared: they grow as servers start.
    pub(crate) fn shared_secrets(&self) -> Arc<LoadedSecrets> {
        self.secrets.clone()
    }

    /// Every server's usable tools, in config order: from its kept listing
    /// while that is fresh, else listed now ([`Listings::current`];
    /// passthrough's `tools/list`, ruling 2 on #225).
    pub(crate) async fn list_all(&self) -> Vec<(String, Result<Vec<Tool>, DispatchError>)> {
        self.listings.current().await
    }

    /// `server`'s tool `tool` ([`Listings::lookup`]).
    pub(crate) async fn lookup(&self, server: &str, tool: &str) -> Result<Lookup, DispatchError> {
        self.listings.lookup(server, tool).await
    }

    /// The hash of the `callgate.lock` in force, for stub headers (CON-004).
    pub(crate) fn lock_hash(&self) -> Option<String> {
        self.listings.pins().hash()
    }

    /// The catalog of every server's tools, redacted ([`Listings::catalog`]).
    pub(crate) async fn catalog(&self) -> Arc<Catalog> {
        self.listings.catalog().await
    }

    /// What a script may call ([`Listings::script_tools`]).
    pub(crate) async fn script_tools(&self) -> (String, Vec<(String, String)>, RunListing) {
        self.listings.script_tools().await
    }

    /// `server`'s tool `tool` for a script's call, from `run`, the listing
    /// its run started with ([`Listings::lookup_in`]; Q2 on #275).
    pub(crate) async fn lookup_in(
        &self,
        run: &RunListing,
        server: &str,
        tool: &str,
    ) -> Result<Lookup, DispatchError> {
        self.listings.lookup_in(run, server, tool).await
    }

    /// Now on `serve`'s clock, in milliseconds since 1970: what a run's
    /// worker is given as its clock (#266).
    pub(crate) fn now_ms(&self) -> u64 {
        self.run_ids.now_ms()
    }

    /// Starts the run of one call; `mode` is `direct` or `passthrough`, and
    /// `wall` the longest it may take (its server's timeout), when known.
    pub(crate) async fn start(
        &self,
        mode: &str,
        from: &CallContext,
        wall: Option<Duration>,
    ) -> String {
        let run_id = self.run_ids.next();
        let mut run = RunRecord::without_script(&run_id)
            .mode(mode)
            .user(LOCAL_USER);
        if let Some(wall) = wall {
            run = run.wall_ms(u64::try_from(wall.as_millis()).unwrap_or(u64::MAX));
        }
        if let Some(client) = from.client() {
            run = run.client(client_name(client, from.client_was_cut(), &self.secrets));
        }
        self.journal.run_started(run).await;
        self.telemetry
            .run_started(&run_id, mode, None, from.trace());
        run_id
    }

    /// Starts the run of the Python script `code` (`execute_code`, mode
    /// `code`), in Tier 0, with `wall_ms` to run. The journal stores the
    /// script redacted.
    pub(crate) async fn start_script(
        &self,
        code: &str,
        wall_ms: u64,
        conversation: Option<&str>,
        from: &CallContext,
    ) -> String {
        let run_id = self.run_ids.next();
        let mut run = RunRecord::new(&run_id, "python")
            .user(LOCAL_USER)
            .mode("code")
            .script(code)
            .tier(0)
            .wall_ms(wall_ms);
        if let Some(client) = from.client() {
            run = run.client(client_name(client, from.client_was_cut(), &self.secrets));
        }
        if let Some(conversation) = conversation {
            run = run.conversation(conversation_id(conversation, &self.secrets));
        }
        self.journal.run_started(run).await;
        self.telemetry
            .run_started(&run_id, "code", Some(0), from.trace());
        run_id
    }

    /// A call refused before the gate, because its name is no tool that is
    /// offered (or the tool could not be looked up): nothing is decided or
    /// dispatched, but the attempt is journaled as a run with a rejected
    /// call (#74; threat model A3, probing for tools).
    pub(crate) async fn reject(
        &self,
        mode: &str,
        name: &str,
        arguments: Value,
        error: &ModelError,
        from: &CallContext,
    ) -> CallToolResult {
        // Refused at once: no server, so no timeout, to record.
        let run_id = self.start(mode, from, None).await;
        self.reject_in(&run_id, SEQUENCE, name, arguments, error, Caller::Direct)
            .await;
        let answer = error_result(error);
        self.finish(&run_id, RunEnd::Rejected, &answer).await;
        // Stored before the model hears of it, as a decision is (GAT-001):
        // a refused call is in the journal by the time its answer is read.
        if let Err(error) = self.journal.flush().await {
            tracing::warn!(error = %error, "a rejected call could not be stored");
        }
        answer
    }

    /// Call `seq` of run `run_id` refused before the gate (see
    /// [`reject`](Self::reject)).
    pub(crate) async fn reject_in(
        &self,
        run_id: &str,
        seq: u64,
        name: &str,
        arguments: Value,
        error: &ModelError,
        caller: Caller,
    ) {
        let begun = Instant::now();
        let span = self.telemetry.call_started(run_id, seq, name);
        let call =
            RejectedCall::new(run_id, seq, name, arguments, error.code().as_str()).caller(caller);
        self.journal.rejected(call).await;
        log_call(run_id, name, "rejected", &[], begun, error.code().as_str());
        span.end(SpanEnd {
            error_code: Some(error.code().as_str()),
            ..SpanEnd::default()
        });
    }

    /// The error for a call to `name` (of `server`) that its tool's input
    /// schema refused.
    fn schema_error(&self, name: &str, server: &str, refusal: ArgumentsError) -> ModelError {
        match refusal {
            ArgumentsError::Invalid {
                pointer,
                message,
                value,
            } => {
                // The pointer is made of the caller's keys: quoted whole or
                // not at all (#146).
                let place = if pointer.is_empty() {
                    "the top level".to_owned()
                } else if quotable(&pointer) {
                    format!("`{pointer}`")
                } else {
                    format!("a pointer of {} characters", pointer.chars().count())
                };
                // Redacted and cut by `check_redacted` (#146); fitted here so
                // the rendering cuts it no more.
                ModelError::with_outside_reason(
                    ErrorCode::InvalidArguments,
                    format!(
                        "`{name}` was not called: its arguments do not match its input schema at {place}."
                    ),
                    &sentence(&format!("{message} (the value: {value})")),
                    "Fix the arguments to match the tool's schema (`get_tool` shows it) and call \
                     it again.",
                    Some(self.secrets.as_ref()),
                )
            }
            // Redacted and cut by `check_redacted` (#146); fitted here so the
            // rendering cuts it no more.
            ArgumentsError::SchemaInvalid { reason } => ModelError::with_outside_reason(
                ErrorCode::ToolSchemaInvalid,
                format!("`{name}` cannot be called: its input schema does not compile."),
                &format!(
                    "callgate checks every call against its tool's schema and never skips a broken \
                     one: {}.",
                    reason.trim_end_matches('.')
                ),
                format!(
                    "Use another tool, or tell the user that the server `{server}` must fix the tool's schema."
                ),
                Some(self.secrets.as_ref()),
            ),
        }
    }

    /// Call `seq` of run `run_id` refused because the script's worker broke
    /// the sandbox protocol (threat model A3): journaled as rejected, with
    /// code `protocol_violation`, the name it asked for (already escaped and
    /// cut) and the kind of violation.
    /// `outside` says when it came outside the run's exchange
    /// (`after_end`, `before_start`; #135).
    pub(crate) async fn violation(
        &self,
        run_id: &str,
        seq: u64,
        name: &str,
        kind: &str,
        outside: Option<&str>,
    ) {
        // A call span too, as for any call refused before the gate: a
        // sandbox violation is what an operator most needs to see (finding
        // 7 of the review of #252). The span redacts, cuts and escapes the
        // name again. A message after the run's end finds no run span, and
        // has none.
        let span = self.telemetry.call_started(run_id, seq, name);
        let mut call = RejectedCall::new(
            run_id,
            seq,
            name,
            Value::Object(serde_json::Map::new()),
            "protocol_violation",
        )
        .caller(Caller::Code)
        .violation(kind);
        if let Some(outside) = outside {
            call = call.reason(outside);
        }
        self.journal.rejected(call).await;
        span.end(SpanEnd {
            error_code: Some("protocol_violation"),
            ..SpanEnd::default()
        });
    }

    /// A script's `callgate.read_output` (EXE-004): a host function, so
    /// only this record, no call, decision or result.
    pub(crate) async fn read_output(&self, read: OutputRead) {
        self.journal.read_output(read).await;
    }

    /// One call to `server`'s `tool`, as a run of its own. `name` is how the
    /// model named it, for messages; the server's progress for it goes to
    /// `progress`, if any; `answer` turns the tool's result into what the
    /// model gets, given the run's id, and says how it cut it (DAT-002),
    /// before the result is journaled.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn run(
        &self,
        mode: &str,
        name: &str,
        server: &str,
        (tool, listed_at): (&Tool, Option<u64>),
        arguments: Value,
        from: &CallContext,
        progress: Option<&dyn ProgressSink>,
        answer: impl FnOnce(&str, CallToolResult) -> Shaped + Send,
    ) -> CallToolResult {
        let run_id = self
            .start(mode, from, self.dispatcher.timeout(server))
            .await;
        let call = Dispatch {
            run_id: &run_id,
            seq: SEQUENCE,
            name,
            server,
            tool,
            listed_at,
            caller: Caller::Direct,
            progress,
            pause: None,
            client: Some(from),
            suspend: None,
            resume: None,
            recorded: None,
        };
        let shape = |result| answer(&run_id, result);
        let (shown, end) = match self.call(call, arguments, shape).await {
            CallEnd::Answered(result) => (result, RunEnd::Done),
            CallEnd::Rejected(error) => (error_result(&error), RunEnd::Rejected),
            CallEnd::Denied(error) => (error_result(&error), RunEnd::Denied),
            CallEnd::Failed(error) | CallEnd::Stopped(error) => {
                (error_result(&error), RunEnd::Failed)
            }
            // A direct call waits live: it has no run to store.
            CallEnd::Suspended { .. } => {
                (error_result(&direct_call_suspended(name)), RunEnd::Failed)
            }
        };
        let rejected = end == RunEnd::Rejected;
        self.finish(&run_id, end, &shown).await;
        if rejected {
            // A call refused before the gate is stored before the model
            // hears of it, as in `reject`: it has no decision record that
            // the gate would have written first.
            if let Err(error) = self.journal.flush().await {
                tracing::warn!(error = %error, "a rejected call could not be stored");
            }
        }
        shown
    }

    /// Run `run_id`'s taint so far, sorted (GAT-004).
    pub(crate) fn run_taint(&self, run_id: &str) -> Vec<String> {
        let mut labels: Vec<String> = lock(&self.taints)
            .get(run_id)
            .map(|taint| taint.iter().map(|t| t.label.clone()).collect())
            .unwrap_or_default();
        labels.sort();
        labels
    }

    /// Each label of run `run_id`'s taint with the call that first added
    /// it, in the order the run read them: what an approval request names
    /// as its `why` (ruling 5 on #215; gate.md, "Approvals"), and what a
    /// kept output carries to a run that reads it.
    pub(crate) fn run_why(&self, run_id: &str) -> Vec<Taint> {
        lock(&self.taints).get(run_id).cloned().unwrap_or_default()
    }

    /// Adds `added` to run `run_id`'s taint, in order: a result's source
    /// labels, or a read output's run's taint, which comes in when the read
    /// happens. A label keeps the call that first added it and its place,
    /// and taint never shrinks within a run.
    pub(crate) fn taint(&self, run_id: &str, added: impl IntoIterator<Item = Taint>) {
        let mut taints = lock(&self.taints);
        for taint in added {
            let run = taints.entry(run_id.to_owned()).or_default();
            if !run.iter().any(|had| had.label == taint.label) {
                run.push(taint);
            }
        }
    }

    /// Forgets run `run_id`'s taint: the run has ended, or is suspended and
    /// its taint is rebuilt from its journal when it resumes (APP-006).
    pub(crate) fn forget_taint(&self, run_id: &str) {
        lock(&self.taints).remove(run_id);
    }

    /// One call of a run: checked against its tool's input schema,
    /// journaled, decided by the gate, made with the gate's permit (the only
    /// way to the dispatcher), and its result journaled. Arguments the
    /// schema refuses, or a schema that does not compile, end it before the
    /// gate: a rejected call with reason `schema` (#113). `shape` turns
    /// the tool's result into what the caller gets before the result is
    /// journaled, so the record says how it was cut (DAT-002;
    /// [`Shaped::whole`] for all of it). The record's size and hash are of
    /// the server's own result.
    pub(crate) async fn call(
        &self,
        call: Dispatch<'_>,
        arguments: Value,
        shape: impl FnOnce(CallToolResult) -> Shaped + Send,
    ) -> CallEnd {
        match self.begin(call, arguments).await {
            Started::Ended(end) => end,
            Started::Begun(begun) => self.complete_shaped(*begun, None, shape).await,
        }
    }

    /// The first half of [`call`](Self::call): the call's checks, its call
    /// record and the gate's first decision, nothing sent. A batch decides
    /// every call this way before it finishes any (EXE-006, ruling 1 on
    /// #229). A call refused before the gate ends here.
    pub(crate) async fn begin<'a>(&self, call: Dispatch<'a>, arguments: Value) -> Started<'a> {
        let Dispatch {
            run_id,
            seq,
            name,
            server,
            tool,
            listed_at,
            caller,
            progress,
            pause,
            client,
            suspend,
            resume,
            recorded,
        } = call;
        let namespaced = format!("{server}.{}", tool.name);
        let begun = Instant::now();
        // Ended by whatever the call ends with; dropped, as a call cut off
        // when its run ended, it ends with the run.
        let span = self.telemetry.call_started(run_id, seq, &namespaced);
        // EXP-004: the calling mode, in the one place every call passes,
        // after the lookup and before the gate (ruling 3 of the review of
        // #248). A code-only tool is refused to any caller but a script,
        // and a direct-only one to a script. Refused like a schema
        // refusal: journaled under the tool's own name, nothing sent.
        let refused = match self.mode(&namespaced) {
            CallingMode::CodeOnly if caller != Caller::Code => {
                Some(not_callable_directly(&namespaced, self.scripts))
            }
            CallingMode::DirectOnly if caller == Caller::Code => {
                Some(not_callable_from_code(&namespaced))
            }
            _ => None,
        };
        if let Some(error) = refused {
            let call =
                RejectedCall::new(run_id, seq, &namespaced, arguments, error.code().as_str())
                    .caller(caller);
            self.journal.rejected(call).await;
            log_call(
                run_id,
                &namespaced,
                "rejected",
                &[],
                begun,
                error.code().as_str(),
            );
            span.end(SpanEnd {
                error_code: Some(error.code().as_str()),
                ..SpanEnd::default()
            });
            return Started::Ended(CallEnd::Rejected(error));
        }
        // C2 of the review of #275: the tool was looked up at a listing
        // epoch. When the server's epoch moved since (a reconnect, a server
        // updated on restart, or `list_changed`), it is listed again,
        // through the pin check, before the call is decided: a changed
        // tool is refused as quarantined, and nothing is sent.
        let relisted;
        let mut checked_at = None;
        let tool = match listed_at {
            None => tool,
            Some(listed_at) => match self.listing_now(name, server, &tool.name, listed_at).await {
                Ok((None, epoch)) => {
                    checked_at = Some(epoch);
                    tool
                }
                Ok((Some(fresh), epoch)) => {
                    checked_at = Some(epoch);
                    relisted = fresh;
                    &relisted
                }
                Err(error) => {
                    let call = RejectedCall::new(
                        run_id,
                        seq,
                        &namespaced,
                        arguments,
                        error.code().as_str(),
                    )
                    .caller(caller);
                    self.journal.rejected(call).await;
                    log_call(
                        run_id,
                        &namespaced,
                        "rejected",
                        &[],
                        begun,
                        error.code().as_str(),
                    );
                    span.end(SpanEnd {
                        error_code: Some(error.code().as_str()),
                        ..SpanEnd::default()
                    });
                    return Started::Ended(CallEnd::Rejected(error));
                }
            },
        };
        // The error quotes the server's schema and the caller's value:
        // redacted before it is cut (#146).
        if let Err(refusal) =
            self.schemas
                .check_redacted(&tool.input_schema, &arguments, Some(self.secrets.as_ref()))
        {
            let error = self.schema_error(name, server, refusal);
            let call =
                RejectedCall::new(run_id, seq, &namespaced, arguments, error.code().as_str())
                    .caller(caller)
                    .reason("schema");
            self.journal.rejected(call).await;
            log_call(
                run_id,
                &namespaced,
                "rejected",
                &[],
                begun,
                error.code().as_str(),
            );
            span.end(SpanEnd {
                error_code: Some(error.code().as_str()),
                ..SpanEnd::default()
            });
            return Started::Ended(CallEnd::Rejected(error));
        }
        let argument_bytes = serde_json::to_vec(&arguments).map_or(0, |bytes| bytes.len());
        // The call record goes first: it admits the gate's decision. A
        // resumed run's call that asked has its record from before the run
        // was suspended, checked to be this call (A1 of the review of #280):
        // it admits this decision too, and no second record is written (A6).
        let record = CallRecord::new(run_id, seq, &namespaced, arguments.clone()).caller(caller);
        if resume.is_some() {
            self.journal.readmit(record).await;
        } else {
            self.journal.call(record).await;
        }
        if let Some(recorded) = recorded {
            recorded.recorded(seq, name);
        }
        // JRN-004: the plain key of the plain arguments, also for a call
        // whose arguments the journal keeps redacted.
        let key = idempotency_key(run_id, seq, &namespaced, &args_hash(&arguments));
        let labels = self.labels.resolve(server, tool).uses(&arguments, caller);
        // What this call's result adds to the run's taint: its source
        // labels, as resolved for these arguments (a `when` holds or not).
        let mut sources = callgate_policy::labels::split(&labels).0;
        sources.sort();
        sources.dedup();
        let mut call = Call::new(&namespaced, arguments)
            .sequence(seq)
            .caller(caller)
            .labels(labels)
            .idempotency_key(key);
        if let Some(traceparent) = span.traceparent() {
            call = call.traceparent(traceparent);
        }
        // The dispatcher sends it only while the server's listing epoch is
        // the one it was checked at (C2).
        if let Some(epoch) = checked_at {
            call = call.listed_at(epoch);
        }
        // A person's refusal of the call before its run was suspended is
        // final: the policy now can make it stricter, never looser (A3 of
        // the review of #280).
        if let (Some(approval_id), Some(approver)) = (resume, &self.approver)
            && let Some(refused) = approver.refused_before(approval_id).await
        {
            call = call.refused_before(refused);
        }
        let state = RunState::new(run_id)
            .calls(seq.saturating_sub(1))
            .taint(self.run_taint(run_id));
        let outcome = self.gate.check(&call, &state).await;
        // An ask names the call that first added each label of the taint
        // the gate decided with (ruling 5 on #215).
        let why = match &outcome {
            Outcome::NeedsApproval(_) => self.run_why(run_id),
            _ => Vec::new(),
        };
        Started::Begun(Box::new(Begun {
            run_id,
            seq,
            name,
            namespaced,
            call,
            span,
            begun,
            argument_bytes,
            progress,
            pause,
            client,
            sources,
            sampled: tool.output_schema.is_none(),
            why,
            suspend,
            resume,
            outcome,
        }))
    }

    /// The second half of [`call`](Self::call), with `shape` as it takes it
    /// (DAT-002): [`resolve`](Self::resolve), then, for an allowed call,
    /// [`send_shaped`](Self::send_shaped).
    pub(crate) async fn complete_shaped(
        &self,
        begun: Begun<'_>,
        answered: Option<Waited>,
        shape: impl FnOnce(CallToolResult) -> Shaped + Send,
    ) -> CallEnd {
        match self.resolve(begun, answered).await {
            Resolved::Ended(end) => end,
            Resolved::Ready(ready) => self.send_shaped(*ready, shape, None).await,
        }
    }

    /// The first part of [`complete_shaped`](Self::complete_shaped): a begun call's final
    /// decision, its ask answered (by `answered`, when its batch asked
    /// already, else by asking now), and the journal's check. It ends here,
    /// unsent, or is ready to send ([`send_shaped`](Self::send_shaped)).
    /// A script's batch sends each of its ready calls before it delivers
    /// any call that ended here (F1 of the re-check of #285).
    pub(crate) async fn resolve<'a>(
        &self,
        begun: Begun<'a>,
        answered: Option<Waited>,
    ) -> Resolved<'a> {
        let Begun {
            run_id,
            seq,
            name,
            namespaced,
            call,
            mut span,
            begun,
            argument_bytes,
            progress,
            pause,
            client,
            sources,
            sampled,
            why,
            suspend,
            resume,
            outcome,
        } = begun;
        let ended = Resolved::Ended;
        let permit = match outcome {
            Outcome::Allowed(permit) => permit,
            Outcome::Denied(decision) => {
                return ended(denied_end(
                    run_id,
                    &namespaced,
                    name,
                    &decision,
                    begun,
                    span,
                ));
            }
            Outcome::NeedsApproval(ticket) => {
                // APP-005: a person decides, and the gate decides again
                // with the answer.
                // A batch's asking calls each asked a request of their own
                // already (EXE-006, `Approver::ask_each`); a lone one asks
                // here, and its run can suspend.
                let waited = match (answered, &self.approver) {
                    (Some(waited), _) => waited,
                    (None, Some(approver)) => {
                        approver
                            .ask(Ask {
                                run_id,
                                seq,
                                tool: &namespaced,
                                arguments: call.args(),
                                decision: ticket.decision(),
                                why,
                                pause,
                                client,
                                suspend,
                                resume,
                            })
                            .await
                    }
                    (None, None) => Waited::Answered(Answered::Unavailable),
                };
                let answered = match waited {
                    Waited::Answered(answered) => answered,
                    // APP-006: the run is stored and stops here; the call
                    // is decided again when it resumes.
                    Waited::Suspended {
                        approval_id,
                        expires_at_ms,
                    } => {
                        log_call(
                            run_id,
                            &namespaced,
                            "ask",
                            &ticket.decision().rules,
                            begun,
                            "suspended",
                        );
                        span.end(SpanEnd {
                            verdict: Some("ask"),
                            rules: ticket.decision().rules.clone(),
                            ..SpanEnd::default()
                        });
                        return ended(CallEnd::Suspended {
                            approval_id,
                            expires_at_ms,
                        });
                    }
                    Waited::Failed(error) => {
                        log_call(
                            run_id,
                            &namespaced,
                            "ask",
                            &ticket.decision().rules,
                            begun,
                            error.code().as_str(),
                        );
                        span.end(SpanEnd {
                            verdict: Some("ask"),
                            rules: ticket.decision().rules.clone(),
                            error_code: Some(error.code().as_str()),
                            ..SpanEnd::default()
                        });
                        return ended(CallEnd::Stopped(error));
                    }
                };
                match self.gate.answer(ticket, answered).await {
                    Outcome::Allowed(permit) => permit,
                    Outcome::Denied(decision) => {
                        return ended(denied_end(
                            run_id,
                            &namespaced,
                            name,
                            &decision,
                            begun,
                            span,
                        ));
                    }
                    // `answer` decides once: it never asks again.
                    Outcome::NeedsApproval(ticket) => {
                        let decision = ticket.decision();
                        let error = denial(name, decision);
                        span.end(SpanEnd {
                            verdict: Some(decision.verdict.as_str()),
                            rules: decision.rules.clone(),
                            error_code: Some(error.code().as_str()),
                            ..SpanEnd::default()
                        });
                        return ended(CallEnd::Denied(error));
                    }
                }
            }
        };
        let rules = permit.rules().to_vec();
        span.allowed(&rules);
        // data.md, "Journal": no audit, no action.
        if self.journal.ensure_writable(run_id).is_err() {
            log_call(run_id, &namespaced, "allow", &rules, begun, "journal_error");
            span.end(SpanEnd {
                verdict: Some("allow"),
                rules: rules.clone(),
                error_code: Some(ErrorCode::JournalError.as_str()),
                ..SpanEnd::default()
            });
            return ended(CallEnd::Failed(ModelError::new(
                ErrorCode::JournalError,
                format!("callgate could not record the call to `{name}`, so it did not make it."),
                "No call is made without its record in the journal.",
                "Try again later; if it keeps failing, tell the user the journal is unavailable.",
            )));
        }
        Resolved::Ready(Box::new(Ready {
            run_id,
            seq,
            name,
            namespaced,
            call,
            span,
            begun,
            argument_bytes,
            progress,
            sources,
            sampled,
            permit,
            rules,
        }))
    }

    /// [`send_shaped`](Self::send_shaped), the whole result kept.
    pub(crate) async fn send(
        &self,
        ready: Ready<'_>,
        sent: tokio::sync::oneshot::Sender<()>,
    ) -> CallEnd {
        self.send_shaped(ready, Shaped::whole, Some(sent)).await
    }

    /// The second part of [`complete_shaped`](Self::complete_shaped): a call
    /// [`resolve`](Self::resolve) left ready, made with the gate's permit
    /// (the only way to the dispatcher), and its result journaled, with
    /// `shape` as [`call`](Self::call) takes it (DAT-002). `sent` is told
    /// once the request is out ([`Dispatcher::call_sending`]).
    pub(crate) async fn send_shaped(
        &self,
        ready: Ready<'_>,
        shape: impl FnOnce(CallToolResult) -> Shaped + Send,
        sent: Option<tokio::sync::oneshot::Sender<()>>,
    ) -> CallEnd {
        let Ready {
            run_id,
            seq,
            name,
            namespaced,
            call,
            span,
            begun,
            argument_bytes,
            progress,
            sources,
            sampled,
            permit,
            rules,
        } = ready;
        let started = Instant::now();
        let outcome = self
            .dispatcher
            .call_sending(permit, call, progress, sent)
            .await;
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        // GAT-004 criterion 4: a result carries the server's content, as an
        // answer, an `isError` result or a JSON-RPC error with the server's
        // text (`protocol_error`), and taints the run before the worker sees
        // it. callgate's own failures (a timeout, an unavailable server, a
        // refusal of its own) carry none of the server's content, and add
        // nothing.
        let from_server = match &outcome {
            Ok(_) => true,
            Err(error) => error.code() == "protocol_error",
        };
        let labels_added = if from_server { sources } else { Vec::new() };
        self.taint(
            run_id,
            labels_added.iter().map(|label| Taint {
                label: label.clone(),
                tool: namespaced.clone(),
                run_id: None,
            }),
        );
        let (status, recorded, code, end, truncated) = match outcome {
            Ok(result) => {
                let (status, code) = if result.is_error == Some(true) {
                    (CallStatus::ToolError, Some(ErrorCode::ToolError))
                } else {
                    (CallStatus::Ok, None)
                };
                let recorded = serde_json::to_value(&result).unwrap_or(Value::Null);
                let shaped = shape(result);
                (
                    status,
                    recorded,
                    code,
                    CallEnd::Answered(shaped.result),
                    shaped.truncated,
                )
            }
            Err(error) => {
                tracing::warn!(tool = %namespaced, error = %error, "a call failed");
                let error = dispatch_error(name, &error);
                (
                    CallStatus::Failed,
                    error.structured(),
                    Some(error.code()),
                    CallEnd::Failed(error),
                    None,
                )
            }
        };
        let result_bytes = serde_json::to_vec(&recorded).map_or(0, |bytes| bytes.len());
        // The size the journal records: of the result's canonical JSON. It
        // is computed once, and only when the span records: the journal
        // takes it, and computes it itself otherwise (finding 3 of the
        // review of #252).
        let canonical = recorded_canonical(&span, &recorded);
        span.end(SpanEnd {
            verdict: Some("allow"),
            rules: rules.clone(),
            result_bytes: canonical.as_ref().map(String::len),
            error_code: code.map(ErrorCode::as_str),
        });
        let mut record = ResultRecord::new(run_id, seq, status, recorded)
            .duration_ms(duration_ms)
            .labels_added(labels_added);
        if let Some(code) = code {
            record = record.error_code(code.as_str());
        }
        if let Some(canonical) = canonical {
            record = record.canonical(canonical);
        }
        let was_cut = truncated.is_some();
        if let Some(truncated) = truncated {
            record = record.truncated(truncated);
        }
        self.journal.result(record).await;
        // TYP-004: a successful result of a tool without an `outputSchema`
        // is a sample; queued, never waited for. One that DAT-002 cut is
        // not what the tool returns, so it is none.
        if let (Some(observations), CallEnd::Answered(result)) = (&self.observations, &end)
            && status == CallStatus::Ok
            && !was_cut
            && sampled
            && result_bytes <= MAX_SAMPLE_BYTES
            && let Some(pinned) = self.listings.pins().lock().get(&namespaced)
        {
            observations.sample(&namespaced, &pinned.pin, result, result_bytes);
        }
        log_call(run_id, &namespaced, "allow", &rules, begun, status.as_str());
        // Sizes only, never values (data.md, "Telemetry").
        tracing::debug!(
            run_id = %run_id,
            tool = %namespaced,
            argument_bytes,
            result_bytes,
            "call sizes",
        );
        end
    }

    /// Call `seq` of run `run_id` was in flight when the run ended for
    /// `reason`: its end, with no result (decision on #107).
    pub(crate) async fn abandoned(&self, run_id: &str, seq: u64, reason: &str) {
        self.journal
            .result(ResultRecord::abandoned(run_id, seq, reason))
            .await;
    }

    /// Whether `server`'s listing epoch is still `listed_at`, the one tool
    /// `tool_name` was looked up at, once connected (C2 of the review of
    /// #275): the epoch now and `None` when it is; otherwise the tool as
    /// the server lists it now, through the pin check, and the new
    /// listing's epoch. A tool the new listing quarantines, or no longer
    /// lists, is an error, and nothing is sent.
    async fn listing_now(
        &self,
        name: &str,
        server: &str,
        tool_name: &str,
        listed_at: u64,
    ) -> Result<(Option<Tool>, u64), ModelError> {
        let now = self
            .dispatcher
            .connected_epoch(server)
            .await
            .map_err(|error| dispatch_error(name, &error))?;
        if now == listed_at {
            return Ok((None, now));
        }
        match self.listings.relisted(server, tool_name).await {
            Ok(Lookup::Offered(tool, epoch)) => Ok((Some(tool), epoch)),
            Ok(Lookup::Quarantined(changed)) => Err(quarantined_tool(server, tool_name, &changed)),
            Ok(Lookup::NotListed) => Err(unknown_tool(
                name,
                "Its server no longer lists it: the server reconnected or said its tools changed.",
                "Call a tool its server lists now; `search_tools` finds them.",
            )),
            Err(error) => Err(dispatch_error(name, &error)),
        }
    }

    /// Ends the run; its output is `answer`, as the client receives it.
    pub(crate) async fn finish(&self, run_id: &str, end: RunEnd, answer: &CallToolResult) {
        self.forget_taint(run_id);
        self.journal
            .run_finished(finished(run_id, end, answer))
            .await;
        self.telemetry.run_finished(run_id, answer_code(answer));
    }

    /// The journal the calls are recorded in.
    pub(crate) fn journal(&self) -> &Arc<Journal> {
        &self.journal
    }

    /// Continues script run `run_id`, suspended for approval, as `from`
    /// resumed it (APP-006): the resume is the `run_state` that leaves
    /// `suspended`.
    pub(crate) async fn resume_script(&self, run_id: &str, from: &CallContext) {
        self.journal.run_state(run_id, RunStateKind::Running).await;
        self.telemetry
            .run_started(run_id, "code", Some(0), from.trace());
    }

    /// Ends a script's run stopped at a call (APP-006): failed, with `code`,
    /// and when it stopped at call `seq`, that sequence and why (`cause`,
    /// such as `replay_diverged`).
    pub(crate) async fn stop_script(
        &self,
        run_id: &str,
        answer: &CallToolResult,
        code: &str,
        at: Option<(u64, Option<String>)>,
    ) {
        let mut record = finished(run_id, RunEnd::Failed, answer).code(code);
        if let Some((seq, cause)) = at {
            record = record.sequence(seq);
            if let Some(cause) = cause {
                record = record.cause(cause);
            }
        }
        self.journal.run_finished(record).await;
        self.telemetry.run_finished(run_id, answer_code(answer));
    }

    /// Ends a script's run: its answer, what the script printed as the
    /// client was shown it (`None` when the worker failed), and the limit
    /// that stopped it (EXE-003).
    pub(crate) async fn finish_script(
        &self,
        run_id: &str,
        end: RunEnd,
        answer: &CallToolResult,
        output: Option<&str>,
        limit: Option<&str>,
    ) {
        self.forget_taint(run_id);
        let mut record = finished(run_id, end, answer);
        if let Some(output) = output {
            record = record.output(output);
        }
        if let Some(limit) = limit {
            record = record.limit(limit);
        }
        self.journal.run_finished(record).await;
        self.telemetry.run_finished(run_id, answer_code(answer));
    }
}

/// The model-facing code (DX-002) of `answer`, when it is an error.
fn answer_code(answer: &CallToolResult) -> Option<&str> {
    if answer.is_error != Some(true) {
        return None;
    }
    answer.structured_content.as_ref()?.get("code")?.as_str()
}

/// The record that ends run `run_id`, with the size of `answer`.
/// The canonical JSON of a call's `recorded` result, when its `span`
/// records: the one serialization of it the call makes, for the span's
/// size and the journal's record. `None` with telemetry off, and the
/// journal makes its own (finding 3 of the review of #252).
fn recorded_canonical(span: &OpenCall, recorded: &Value) -> Option<String> {
    span.recording()
        .then(|| callgate_gate::canonical_json(recorded))
}

fn finished(run_id: &str, end: RunEnd, answer: &CallToolResult) -> RunFinished {
    let size = serde_json::to_vec(answer).map_or(0, |bytes| bytes.len());
    RunFinished::new(run_id, end).output_size(u64::try_from(size).unwrap_or(u64::MAX))
}

/// The one `info` line of a call (#103): its run, tool, verdict, the rules
/// that matched, how long it took and how it ended. Never its arguments or
/// result (data.md, "Telemetry").
fn log_call(
    run_id: &str,
    tool: &str,
    verdict: &str,
    rules: &[String],
    begun: Instant,
    outcome: &str,
) {
    let duration_ms = u64::try_from(begun.elapsed().as_millis()).unwrap_or(u64::MAX);
    tracing::info!(
        run_id = %run_id,
        tool = %tool,
        verdict = %verdict,
        rule_ids = ?rules,
        duration_ms,
        outcome = %outcome,
        "call",
    );
}

/// A call past its checks and the gate's first decision ([`Calls::begin`]),
/// to finish with [`Calls::complete_shaped`], or [`Calls::resolve`] and
/// [`Calls::send`].
pub(crate) struct Begun<'a> {
    run_id: &'a str,
    seq: u64,
    name: &'a str,
    namespaced: String,
    call: Call,
    span: OpenCall,
    begun: Instant,
    argument_bytes: usize,
    progress: Option<&'a dyn ProgressSink>,
    pause: Option<&'a PauseClock>,
    client: Option<&'a CallContext>,
    /// The source labels this call's result adds to the run's taint.
    sources: Vec<String>,
    /// Whether its tool has no `outputSchema`, so a successful result is a
    /// sample of its observed type (TYP-004).
    sampled: bool,
    /// For an ask, the call that first added each label of the run's taint
    /// when the gate decided.
    why: Vec<Taint>,
    /// How the run is stored if this call's ask suspends it (APP-006).
    suspend: Option<Suspend<'a>>,
    /// The request a resumed run's pending call asked before.
    resume: Option<&'a str>,
    outcome: Outcome,
}

impl Begun<'_> {
    /// The approval request item this call needs, when the gate asked.
    /// Whether it is a resumed run's call that asked before the run was
    /// suspended: it answers from the request it asked (APP-006).
    pub(crate) fn resumes(&self) -> bool {
        self.resume.is_some()
    }

    pub(crate) fn ask(&self) -> Option<Ask<'_>> {
        match &self.outcome {
            Outcome::NeedsApproval(ticket) => Some(Ask {
                run_id: self.run_id,
                seq: self.seq,
                tool: &self.namespaced,
                arguments: self.call.args(),
                decision: ticket.decision(),
                why: self.why.clone(),
                pause: self.pause,
                client: self.client,
                // A batch's asking calls each ask a request of their own, and
                // their run is stored and suspended once for all of them
                // (`Approver::ask_each`): none suspends it on its own.
                suspend: None,
                resume: None,
            }),
            _ => None,
        }
    }
}

/// How [`Calls::resolve`] left a begun call.
pub(crate) enum Resolved<'a> {
    /// It ends unsent: denied, suspended, stopped, or refused by the
    /// journal's check.
    Ended(CallEnd),
    /// Allowed, by the policy or by its approval: to send.
    Ready(Box<Ready<'a>>),
}

/// A call allowed and checked, to send ([`Calls::send_shaped`]).
pub(crate) struct Ready<'a> {
    run_id: &'a str,
    seq: u64,
    name: &'a str,
    namespaced: String,
    call: Call,
    span: OpenCall,
    begun: Instant,
    argument_bytes: usize,
    progress: Option<&'a dyn ProgressSink>,
    sources: Vec<String>,
    sampled: bool,
    permit: Permit,
    rules: Vec<String>,
}

/// How [`Calls::begin`] left a call.
pub(crate) enum Started<'a> {
    /// Refused before the gate: nothing to finish.
    Ended(CallEnd),
    /// Decided by the gate, to finish.
    Begun(Box<Begun<'a>>),
}

/// The end of a call the gate denied: its log line, its span, and the error
/// the caller gets.
fn denied_end(
    run_id: &str,
    namespaced: &str,
    name: &str,
    decision: &Decision,
    begun: Instant,
    span: OpenCall,
) -> CallEnd {
    let verdict = decision.verdict.as_str();
    log_call(
        run_id,
        namespaced,
        verdict,
        &decision.rules,
        begun,
        "denied",
    );
    let error = denial(name, decision);
    span.end(SpanEnd {
        verdict: Some(verdict),
        rules: decision.rules.clone(),
        error_code: Some(error.code().as_str()),
        ..SpanEnd::default()
    });
    CallEnd::Denied(error)
}

/// A call to make: which run it belongs to and where, and to what.
#[derive(Clone, Copy)]
pub(crate) struct Dispatch<'a> {
    pub(crate) run_id: &'a str,
    /// Its number in the run, from 1.
    pub(crate) seq: u64,
    /// How the model or script named it, for messages.
    pub(crate) name: &'a str,
    pub(crate) server: &'a str,
    pub(crate) tool: &'a Tool,
    /// The listing epoch `tool` was looked up at: a call whose server's
    /// epoch moved since (a reconnect, or `list_changed`) is checked again
    /// before it is decided or sent (C2 of the review of #275). `None`
    /// takes `tool` as it is.
    pub(crate) listed_at: Option<u64>,
    pub(crate) caller: Caller,
    /// Where the server's progress for the call goes: the client's, for a
    /// passthrough call that asked for it; `None` otherwise (decision on
    /// #19).
    pub(crate) progress: Option<&'a dyn ProgressSink>,
    /// The run's clock, which a wait for an approval pauses (APP-005): a
    /// script's; `None` for a call that is a run of its own.
    pub(crate) pause: Option<&'a PauseClock>,
    /// The call that brought it, whose client an approval can ask
    /// (APP-005's MCP channel): the direct call's, or the script's.
    pub(crate) client: Option<&'a CallContext>,
    /// A script's run, stored before an ask's request goes out and
    /// suspended past the short wait (APP-006); `None` for a call that
    /// waits live.
    pub(crate) suspend: Option<Suspend<'a>>,
    /// The request this call asked before its run was suspended: a resumed
    /// run's pending call answers from it.
    pub(crate) resume: Option<&'a str>,
    /// Told once the call's record is queued, before its decision: from
    /// then on, a call cut off with its run is abandoned (K3 of the review
    /// of #285). A call refused before the gate is never told.
    pub(crate) recorded: Option<&'a dyn OnRecord>,
}

/// What [`Dispatch::recorded`] tells: that call `seq`, as its caller named
/// it, has its record queued.
pub(crate) trait OnRecord: Sync {
    fn recorded(&self, seq: u64, name: &str);
}

/// How one call ended.
#[derive(Debug)]
pub(crate) enum CallEnd {
    /// The tool answered (perhaps with `isError`).
    Answered(CallToolResult),
    /// Refused before the gate: its arguments do not match its tool's
    /// input schema, or the schema does not compile.
    Rejected(ModelError),
    /// The gate did not allow it.
    Denied(ModelError),
    /// It could not be made, or failed on the way.
    Failed(ModelError),
    /// It waits for a person past the short wait (APP-006): its run is
    /// stored, and stops here until request `approval_id` is answered.
    Suspended {
        /// The request the run waits for.
        approval_id: String,
        /// When that request expires, in ms since the Unix epoch.
        expires_at_ms: u64,
    },
    /// Its run stops here with this error, the call not made: the run could
    /// not be stored before its request (`journal_error`).
    Stopped(ModelError),
}

/// `internal_error`: a direct call came back suspended, which only a
/// script's run can be (APP-006).
fn direct_call_suspended(name: &str) -> ModelError {
    ModelError::new(
        ErrorCode::InternalError,
        format!("The call to `{name}` failed inside callgate. This is not caused by the call."),
        "A direct call waits for its approval live; it was stopped as a script's run is.",
        "Tell the user; callgate's log has the details.",
    )
}

/// The model named no tool that is offered: `reason` says why, `next`
/// what to do instead.
pub(crate) fn unknown_tool(name: &str, reason: &str, next: &str) -> ModelError {
    // The model's text, quoted whole or not at all: the answer is redacted
    // only after, and a cut before that could split a secret (#146).
    let what = if quotable(name) {
        format!("There is no tool `{name}`.")
    } else {
        format!(
            "There is no tool by that name ({} characters).",
            name.chars().count()
        )
    };
    ModelError::new(ErrorCode::UnknownTool, what, reason, next)
}

/// A direct call to `tool` (`server.tool`), which is code only (EXP-004).
/// The name is a listed tool's, not the model's text. The next step names
/// `execute_code` only where the surface offers `scripts` (finding 1 of the
/// review of #248).
fn not_callable_directly(tool: &str, scripts: bool) -> ModelError {
    let next = if scripts {
        "Call it in a script with `execute_code`."
    } else {
        "Scripts are not offered in this mode, so this tool cannot be called here; tell the \
         user it needs a mode with scripts (`code` or `hybrid`)."
    };
    ModelError::new(
        ErrorCode::NotCallableDirectly,
        format!("`{tool}` can be called only from a script."),
        "The operator made it code only, so a direct call is refused and nothing was sent.",
        next,
    )
}

/// A script's call to `tool` (`server.tool`), which is direct only
/// (EXP-004). The script sees `PermissionError`.
fn not_callable_from_code(tool: &str) -> ModelError {
    ModelError::new(
        ErrorCode::NotCallableFromCode,
        format!("`{tool}` cannot be called from a script."),
        "The operator made it direct only, so a script's call is refused and nothing was sent.",
        "Call it directly with `call_tool`.",
    )
}

/// A call to `server`'s `tool`, which is quarantined (CON-004): `changed`
/// says what changed ([`Pinning::summary`](callgate_catalog::lock::Pinning)),
/// never the new values. The name is a listed tool's, not the model's text.
pub(crate) fn quarantined_tool(server: &str, tool: &str, changed: &str) -> ModelError {
    ModelError::new(
        ErrorCode::ToolQuarantined,
        format!("`{server}.{tool}` is quarantined: {changed}."),
        "callgate offers a tool that is new, or changed since an operator pinned it, only after \
         an operator reviews it, so the call was not made.",
        "Use another tool, or tell the user that an operator must review the change \
         (`callgate tools diff`) and accept it (`callgate tools accept`).",
    )
}

/// The longest text of the model's own (a tool or server name, a JSON
/// pointer of its keys) an error quotes, in bytes; tool names are far
/// shorter. In bytes, because each sentence of an error, and its text
/// rendering, is cut at 1,024 bytes (`ModelError::new`) before the answer
/// is redacted: three quoted names this long, and the rest of the error,
/// fit, so no cut can split one (#146).
const MAX_QUOTED_NAME_BYTES: usize = 256;

/// Whether an error quotes `text`, the model's own, whole. Text that is
/// longer is described by its length, never cut.
pub(crate) fn quotable(text: &str) -> bool {
    text.len() <= MAX_QUOTED_NAME_BYTES
}

/// Why `name`, a call to `server`'s `tool`, names no tool: `server` lists
/// none by that name. The tool part is quoted when the model's whole name
/// is (#147 review).
pub(crate) fn not_listed(name: &str, server: &str, tool: &str) -> String {
    if quotable(name) {
        format!("Server `{server}` does not list a tool `{tool}`.")
    } else {
        format!("Server `{server}` does not list a tool by that name.")
    }
}

/// What the model is told about a call the gate did not allow. A denial
/// names the rule that decided and its reason, and nothing else of the
/// policy (DX-002).
fn denial(name: &str, decision: &Decision) -> ModelError {
    let rule = decision.rule.as_deref();
    let error = match decision.code.as_deref() {
        Some("decision_log_unavailable") => {
            return ModelError::new(
                ErrorCode::DecisionLogUnavailable,
                format!(
                    "callgate could not record its decision about `{name}`, so it did not make \
                     the call."
                ),
                "No call is made without its decision in the journal.",
                "Try again later; if it keeps failing, tell the user the journal is unavailable.",
            );
        }
        Some("approval_unavailable") => ModelError::new(
            ErrorCode::ApprovalUnavailable,
            match rule {
                Some(rule) => format!("`{name}` needs a person's approval (rule `{rule}`)."),
                None => format!("`{name}` needs a person's approval."),
            },
            decision.reason.clone().unwrap_or_else(|| {
                "No approval channel can take the request (`[approvals] channels`), so the call \
                 was not made."
                    .to_owned()
            }),
            "Do not retry this call; ask the user to make it, or to change the policy.",
        ),
        Some("approval_denied") => ModelError::new(
            ErrorCode::ApprovalDenied,
            match rule {
                Some(rule) => format!(
                    "`{name}` was refused by the person asked to approve it (rule `{rule}`)."
                ),
                None => format!("`{name}` was refused by the person asked to approve it."),
            },
            "The approver denied the call, so it was not made.",
            "Do not retry this call; ask the user.",
        ),
        Some("approval_expired") => ModelError::new(
            ErrorCode::ApprovalExpired,
            match rule {
                Some(rule) => format!("`{name}` was not approved in time (rule `{rule}`)."),
                None => format!("`{name}` was not approved in time."),
            },
            "Nobody answered the approval request before it expired, so the call was not made.",
            "Do not retry this call on your own; ask the user to approve it or to make it.",
        ),
        Some("budget_exceeded") => {
            // GAT-007: the reason names the first spent budget and, for a
            // rate, when its window resets.
            let windowed = decision
                .budgets
                .iter()
                .any(|b| b.spent() && b.resets_at.is_some());
            ModelError::new(
                ErrorCode::BudgetExceeded,
                format!("`{name}` is over a budget."),
                decision
                    .reason
                    .clone()
                    .unwrap_or_else(|| "A budget in the policy is spent.".to_owned()),
                if windowed {
                    "Do not retry this call before the window resets; tell the user if the task \
                     cannot wait."
                } else {
                    "Do not retry this call in this run; finish the task with the calls already \
                     made, or tell the user."
                },
            )
        }
        Some("no_matching_rule") => ModelError::new(
            ErrorCode::Denied,
            format!("`{name}` is not allowed."),
            "No rule in the policy allows this tool, and callgate denies what no rule allows.",
            "Do not retry this call; ask the user.",
        ),
        _ => ModelError::new(
            ErrorCode::Denied,
            match rule {
                Some(rule) => format!("`{name}` is not allowed by rule `{rule}`."),
                None => format!("`{name}` is not allowed."),
            },
            decision
                .reason
                .clone()
                .unwrap_or_else(|| "The policy denies this call.".to_owned()),
            "Do not retry this call; ask the user.",
        ),
    };
    match rule {
        Some(rule) => error.details(json!({"rule": rule})),
        None => error,
    }
}

/// What the model is told about a call that did not produce a result. The
/// dispatcher's own message can name host paths or secret names, so only a
/// server's protocol error, which the server wrote for its client, is passed
/// on; the rest goes to the log.
pub(crate) fn dispatch_error(name: &str, error: &DispatchError) -> ModelError {
    if error.code() == "listing_changed" {
        let server = error.server().unwrap_or("?");
        return ModelError::new(
            ErrorCode::ServerUnavailable,
            format!(
                "{} was not made: server `{server}`'s tools changed as it was about to be sent.",
                the_call(name)
            ),
            "callgate sends a call only to tools it checked against their pins, and the server \
             reconnected or said its tools changed.",
            "Call it again; callgate checks the server's new tools first.",
        )
        .details(json!({"server": server, "cause": "listing_changed"}));
    }
    if error.code() == "not_allowed" {
        // The URL is the server's, so it is not quoted to the model.
        return not_allowed(
            name,
            error.server().unwrap_or("?"),
            "it redirected to a URL that the lists do not allow",
        );
    }
    if error.code() == "listing_too_large" {
        return listing_too_large(
            name,
            error.server().unwrap_or("?"),
            error.limit().unwrap_or("message"),
        );
    }
    if error.code() == "message_too_large" {
        return message_too_large(name, error.server().unwrap_or("?"));
    }
    shown_error(name, error.code(), error.server(), error.message())
}

/// A call to a tool of `server`, which `[servers]` in the config excludes
/// (CON-006): to the model, the server is unavailable, with the cause
/// `not_allowed` (ruling OQ3 on #226). Nothing was sent.
pub(crate) fn not_allowed(name: &str, server: &str, why: &str) -> ModelError {
    ModelError::new(
        ErrorCode::ServerUnavailable,
        format!(
            "{} was not made: server `{server}` is not allowed.",
            the_call(name)
        ),
        format!("The config's [servers] lists exclude it: {why}. callgate never starts it."),
        "Use another tool; only an operator can change [servers] in the config.",
    )
    .details(json!({"server": server, "cause": "not_allowed"}))
}

/// A call whose answer was over the bound on one message (#170): an answer
/// callgate cannot pass on, which it dropped without reading the rest.
fn message_too_large(name: &str, server: &str) -> ModelError {
    ModelError::new(
        ErrorCode::UnsupportedResponse,
        format!("{} got an answer callgate cannot pass on.", the_call(name)),
        format!(
            "The answer is over the {} MiB bound on one message.",
            callgate_mcp::MAX_MESSAGE_BYTES / 1_048_576
        ),
        "Use another tool, or ask for less (a narrower query or a smaller page).",
    )
    .details(json!({"server": server, "cause": "message_too_large"}))
}

/// The call `name`, as an error's first sentence starts: the model's name,
/// quoted whole or not at all, since the answer is redacted only after and
/// `ModelError::new` cuts each sentence (#147 review).
fn the_call(name: &str) -> String {
    if quotable(name) {
        format!("The call to `{name}`")
    } else {
        format!(
            "The call to the tool named in {} characters",
            name.chars().count()
        )
    }
}

/// A call to a tool of `server`, whose tool listing went over `limit`
/// (#162): to the model, the server is unavailable, with no code of its own
/// (the architect's ruling on #168). The call was never sent, so it cannot
/// have taken effect.
fn listing_too_large(name: &str, server: &str, limit: &str) -> ModelError {
    let call = the_call(name);
    let (reason, next) = if limit == "message" {
        (
            format!(
                "A message of its tool listing is over the MCP transport's {} MiB bound on one \
                 message (listing_too_large), so callgate does not offer its tools.",
                callgate_mcp::MAX_MESSAGE_BYTES / 1_048_576
            ),
            "The call was not sent. Ask the user to check the server.",
        )
    } else {
        (
            format!(
                "Its tool listing is over callgate's `{limit}` limit (listing_too_large), so \
                 callgate does not offer its tools."
            ),
            "The call was not sent. Ask the user to raise the limit under [limits] or to check \
             the server.",
        )
    };
    ModelError::new(
        ErrorCode::ServerUnavailable,
        format!("{call} failed: server `{server}` is unavailable."),
        reason,
        next,
    )
    .details(json!({"server": server, "cause": "listing_too_large", "limit": limit}))
}

/// [`dispatch_error`], from the error's code, server and message.
fn shown_error(name: &str, code: &str, server: Option<&str>, message: &str) -> ModelError {
    let server = server.unwrap_or("?");
    let call = the_call(name);
    let may_have_run = "The call may or may not have taken effect; check before you repeat it.";
    match code {
        "server_unavailable" => ModelError::new(
            ErrorCode::ServerUnavailable,
            format!("{call} failed: server `{server}` is unavailable."),
            "callgate could not start or reach the server, or the connection closed.",
            may_have_run,
        ),
        "timeout" => ModelError::new(
            ErrorCode::Timeout,
            format!("{call} failed: server `{server}` did not answer in time."),
            "Each request to a server has a time limit (`timeout` in its config).",
            may_have_run,
        ),
        // The server's message, redacted and cut where callgate-mcp made the
        // error (#133, #146): fitted here so the rendering cuts it no more.
        "protocol_error" => ModelError::with_outside_reason(
            ErrorCode::ProtocolError,
            format!("{call} failed with a protocol error."),
            &sentence(message),
            "Check the arguments against the tool's input schema, then try again.",
            None,
        ),
        "unsupported_response" => ModelError::with_outside_reason(
            ErrorCode::UnsupportedResponse,
            format!("{call} got an answer callgate cannot pass on."),
            &sentence(message),
            "Use another tool, or ask the user to make this call without callgate.",
            None,
        ),
        "invalid_name"
        | "secret_missing"
        | "value_too_short"
        | "read_only"
        | "insecure_file"
        | "invalid_file"
        | "unreadable_file"
        | "invalid_entry"
        | "backend_unavailable" => ModelError::new(
            ErrorCode::CredentialsUnavailable,
            format!("{call} failed: server `{server}` has no usable credentials."),
            "callgate could not read the secret this server's settings refer to.",
            "Ask the user to set up the server's secret (`callgate secrets set`).",
        ),
        _ => ModelError::new(
            ErrorCode::InternalError,
            format!("{call} failed inside callgate."),
            "This is not caused by the call.",
            "Tell the user; callgate's log has the details.",
        ),
    }
}

/// `text` as a sentence: a capital first letter and a final stop.
fn sentence(text: &str) -> String {
    let text = text.trim();
    let mut chars = text.chars();
    let mut out: String = match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => return String::new(),
    };
    if !out.ends_with(['.', '!', '?']) {
        out.push('.');
    }
    out
}

/// Run ids: `run_` and a ULID, 48 bits of milliseconds and 80 bits that
/// start random per process and count up, in Crockford base32. Ids differ
/// within a process, and across processes but for a 1 in 2^80 chance.
/// The milliseconds are the host's clock's (#266).
#[derive(Debug)]
pub(crate) struct RunIds {
    start: u128,
    counter: AtomicU64,
    clock: Arc<dyn Clock>,
}

impl RunIds {
    /// Ids from a random start, from the operating system, dated by
    /// `clock`.
    pub(crate) fn new(clock: Arc<dyn Clock>) -> Result<Self, getrandom::Error> {
        let mut seed = [0u8; 16];
        getrandom::fill(&mut seed)?;
        Ok(Self::from_seed(u128::from_be_bytes(seed), clock))
    }

    fn from_seed(seed: u128, clock: Arc<dyn Clock>) -> Self {
        Self {
            start: seed & LOW_80,
            counter: AtomicU64::new(0),
            clock,
        }
    }

    /// Now on the host's clock, in milliseconds since 1970 (#266).
    pub(crate) fn now_ms(&self) -> u64 {
        crate::clock::now_ms(self.clock.as_ref())
    }

    pub(crate) fn next(&self) -> String {
        let millis = self
            .clock
            .now()
            .ok()
            .and_then(|at| at.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |since| since.as_millis())
            & ((1 << 48) - 1);
        let count = u128::from(self.counter.fetch_add(1, Ordering::Relaxed));
        let value = (millis << 80) | (self.start.wrapping_add(count) & LOW_80);
        let mut id = String::with_capacity(4 + 26);
        id.push_str("run_");
        // 26 digits of 5 bits each; the first holds the top 3 bits.
        for digit in (0..26).rev() {
            let index = ((value >> (digit * 5)) & 0x1f) as usize;
            id.push(char::from(CROCKFORD[index]));
        }
        id
    }
}

const LOW_80: u128 = (1 << 80) - 1;
pub(crate) const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Characters of a client's name a run records.
const MAX_RECORDED_CLIENT_CHARS: usize = 128;

/// Characters of a conversation id a run records, as of the other ids the
/// journal records from outside (a refused tool's name).
const MAX_RECORDED_CONVERSATION_CHARS: usize = 256;

/// A conversation id, the client's or the model's own text, as a run
/// records it (#147 review): redacted, then cut at
/// [`MAX_RECORDED_CONVERSATION_CHARS`] characters, the start of a secret at
/// the cut dropped. Ids that long are not real ones; one cut short still
/// names the same conversation for every run that sends it.
fn conversation_id(id: &str, secrets: &LoadedSecrets) -> String {
    callgate_proto::text::redact_and_cut_chars(
        id,
        MAX_RECORDED_CONVERSATION_CHARS,
        "…",
        Some(secrets),
    )
}

/// A client's name as a run records it (#146): redacted, then cut at
/// [`MAX_RECORDED_CLIENT_CHARS`] characters, the start of a secret at the
/// cut dropped. A name the front end `cut` at
/// [`MAX_CLIENT_NAME_CHARS`](callgate_mcp::MAX_CLIENT_NAME_CHARS), before
/// anything could redact it, loses the start of a secret at that cut too.
fn client_name(name: &str, cut: bool, secrets: &LoadedSecrets) -> String {
    let mut redacted = secrets.text(name);
    if cut {
        let partial = crate::redaction::partial_suffix(secrets, &redacted);
        let mut end = redacted.len().saturating_sub(partial);
        while !redacted.is_char_boundary(end) {
            end -= 1;
        }
        redacted.truncate(end);
    }
    callgate_proto::text::redact_and_cut_chars(
        &redacted,
        MAX_RECORDED_CLIENT_CHARS,
        "…",
        Some(secrets),
    )
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Finding 3 of the review of #252: with telemetry off, a call's path
    /// serializes no result canonically (the journal's writer does, once);
    /// with it on, the path serializes it once, and hands that text on.
    #[tokio::test]
    async fn jrn_006_a_call_serializes_its_result_canonically_only_for_a_span() {
        let recorded = json!({"rows": [{"b": 2, "a": 1}], "isError": false});
        let off = Telemetry::off();
        off.run_started("run_1", "direct", None, None);
        let span = off.call_started("run_1", 1, "svc.echo");
        assert_eq!(recorded_canonical(&span, &recorded), None);
        span.end(SpanEnd::default());

        #[cfg(feature = "telemetry")]
        {
            let on = Telemetry::start(
                "http://127.0.0.1:9",
                reqwest::header::HeaderMap::new(),
                Arc::new(LoadedSecrets::default()),
                Arc::new(crate::clock::SystemClock),
            )
            .expect("start");
            on.run_started("run_1", "direct", None, None);
            let span = on.call_started("run_1", 1, "svc.echo");
            assert_eq!(
                recorded_canonical(&span, &recorded),
                Some(callgate_gate::canonical_json(&recorded))
            );
            span.end(SpanEnd::default());
            on.stop().await;
        }
    }

    /// #146: a client's name is redacted before it is cut, at the front
    /// end's cut and at the run's.
    #[test]
    fn crd_003_a_client_name_is_redacted_before_it_is_cut() {
        const SECRET: &str = "tok-CANARY-rvstraddle-0123456789";
        let secrets = LoadedSecrets::default();
        secrets.add(
            &callgate_secrets::SecretName::parse("tok").expect("name"),
            &callgate_secrets::SecretString::from(SECRET),
        );
        for n in 100..130 {
            let name = format!("{} {SECRET}", "c".repeat(n));
            let shown = client_name(&name, false, &secrets);
            assert!(!shown.contains("tok-CANA"), "{n}: {shown}");
            assert!(
                shown.chars().count() <= MAX_RECORDED_CLIENT_CHARS,
                "{n}: {shown}"
            );
        }
    }

    /// #147 review: a name the front end cut and then trimmed (a leading
    /// space) is shorter than the cut, and still loses the start of a
    /// secret at the cut. Redacting the first secret shrinks the name, so
    /// the run's own cut is not reached.
    #[test]
    fn crd_003_a_cut_then_trimmed_client_name_drops_a_partial_secret() {
        let first = format!("tok-LONG-{}", "q".repeat(4011));
        const SECOND: &str = "tok-CANARY-trimmed-0123456789abc";
        let secrets = LoadedSecrets::default();
        for (name, value) in [("long", first.as_str()), ("tok", SECOND)] {
            secrets.add(
                &callgate_secrets::SecretName::parse(name).expect("name"),
                &callgate_secrets::SecretString::from(value),
            );
        }
        for n in 42..=72 {
            let from =
                CallContext::new().with_client(&format!(" {first} {} {SECOND}", "d".repeat(n)));
            assert!(from.client_was_cut(), "{n}");
            let client = from.client().expect("a name");
            let shown = client_name(client, from.client_was_cut(), &secrets);
            let leaked = (0..=SECOND.len() - 8).find(|at| shown.contains(&SECOND[*at..at + 8]));
            assert_eq!(leaked, None, "{n}: {shown}");
        }
    }

    /// #147 review: an unknown-tool error quotes the model's own names whole
    /// or not at all, whatever their characters, so no cut of the error
    /// (each sentence and the text at 1,024 bytes, before redaction) splits
    /// a secret in them.
    #[test]
    fn crd_003_unknown_tool_errors_quote_names_whole_or_not_at_all() {
        const SECRET: &str = "tok-CANARY-unknown-0123456789";
        for fill in ["x", "é", "😀"] {
            for n in 0..1100 {
                let tool = format!("{}{SECRET}", fill.repeat(n));
                let name = format!("echo.{tool}");
                let error = unknown_tool(&name, &not_listed(&name, "echo", &tool), "Search.");
                for text in [error.text(), error.structured().to_string()] {
                    // What redaction, which matches whole values, leaves.
                    let redacted = text.replace(SECRET, "[REDACTED:tok]");
                    let partial =
                        (0..=SECRET.len() - 8).any(|at| redacted.contains(&SECRET[at..at + 8]));
                    assert!(!partial, "{fill} × {n}: part of the secret: {redacted}");
                }
            }
        }
    }

    /// #147 review: every error for a call whose server failed quotes the
    /// model's name whole or not at all, so no cut splits a secret in it.
    #[test]
    fn crd_003_dispatch_errors_quote_the_name_whole_or_not_at_all() {
        const SECRET: &str = "tok-CANARY-dispatch-0123456789ab";
        let codes = [
            "server_unavailable",
            "timeout",
            "protocol_error",
            "unsupported_response",
            "secret_missing",
            "backend_unavailable",
            "something_else",
        ];
        for code in codes {
            for fill in ["x", "é", "😀"] {
                for n in 0..1100 {
                    let name = format!("broken.{}{SECRET}", fill.repeat(n));
                    let error = shown_error(&name, code, Some("broken"), "it broke");
                    for text in [error.text(), error.structured().to_string()] {
                        let redacted = text.replace(SECRET, "[REDACTED:tok]");
                        let partial =
                            (0..=SECRET.len() - 8).any(|at| redacted.contains(&SECRET[at..at + 8]));
                        assert!(!partial, "{code}, {fill} × {n}: {redacted}");
                    }
                }
            }
        }
    }

    /// #147 review: a conversation id is bounded, redacted before it is
    /// cut, and loses the start of a secret at the cut, at every offset.
    #[test]
    fn crd_003_a_conversation_id_is_bounded_and_redacted_before_it_is_cut() {
        const SECRET: &str = "tok-CANARY-conversation-0123456789";
        let secrets = LoadedSecrets::default();
        secrets.add(
            &callgate_secrets::SecretName::parse("tok").expect("name"),
            &callgate_secrets::SecretString::from(SECRET),
        );
        assert_eq!(conversation_id("conv-7", &secrets), "conv-7");
        let long = conversation_id(&"c".repeat(100_000), &secrets);
        assert_eq!(long.chars().count(), MAX_RECORDED_CONVERSATION_CHARS);
        for n in 200..260 {
            let shown = conversation_id(&format!("{} {SECRET}", "c".repeat(n)), &secrets);
            let leaked = (0..=SECRET.len() - 8).find(|at| shown.contains(&SECRET[*at..at + 8]));
            assert_eq!(leaked, None, "{n}: {shown}");
            assert!(
                shown.chars().count() <= MAX_RECORDED_CONVERSATION_CHARS,
                "{n}"
            );
        }
    }

    #[test]
    fn exp_003_run_ids_are_ulids_and_differ() {
        let ids = RunIds::from_seed(LOW_80, Arc::new(crate::clock::SystemClock));
        let first = ids.next();
        let second = ids.next();
        assert_ne!(first, second);
        for id in [&first, &second] {
            let ulid = id.strip_prefix("run_").expect("prefix");
            assert_eq!(ulid.len(), 26);
            assert!(ulid.bytes().all(|b| CROCKFORD.contains(&b)), "{id}");
            assert!(
                ulid.as_bytes()[0] <= b'7',
                "the top digit holds 3 bits: {id}"
            );
        }
        // The random part wrapped from all ones to zero.
        assert!(second.ends_with(&"0".repeat(16)), "{second}");
    }

    /// The decision `policy` makes about `tool`.
    async fn decided(policy: Vec<callgate_policy::Rule>, tool: &str) -> Decision {
        let policy = callgate_policy::Policy::new(policy).expect("policy");
        let gate = Gate::new(policy, Arc::new(callgate_gate::MemoryDecisionLog::new()));
        match gate
            .check(&Call::new(tool, json!({})), &RunState::new("run_1"))
            .await
        {
            Outcome::Denied(decision) => decision,
            other => panic!("not denied: {other:?}"),
        }
    }

    /// A denial names the deciding rule and its reason, and no other rule
    /// that matched; a default deny names no rule.
    #[tokio::test]
    async fn exp_003_a_denial_names_only_the_deciding_rule() {
        use callgate_policy::{Rule, Verdict};

        let decision = decided(
            vec![
                Rule::new("allow-repo", Verdict::Allow).tools(["repo.*"]),
                Rule::new("no-pull-requests", Verdict::Deny)
                    .tools(["repo.create_pull_request"])
                    .reason("Pull requests need a person."),
            ],
            "repo.create_pull_request",
        )
        .await;
        let error = denial("repo__create_pull_request", &decision);
        assert_eq!(error.code(), ErrorCode::Denied);
        assert_eq!(
            error.text(),
            "denied: `repo__create_pull_request` is not allowed by rule `no-pull-requests`. \
             Pull requests need a person. Do not retry this call; ask the user."
        );
        assert!(!error.structured().to_string().contains("allow-repo"));
        assert!(
            !error
                .structured()
                .to_string()
                .contains(&decision.policy_hash.to_string())
        );

        let unmatched = decided(Vec::new(), "crm.update_customer").await;
        let error = denial("crm__update_customer", &unmatched);
        assert_eq!(error.code(), ErrorCode::Denied);
        assert_eq!(error.details_value(), None);
        assert!(error.message().contains("`crm__update_customer`"));
    }

    #[test]
    fn exp_003_a_server_protocol_error_is_passed_on_as_a_sentence() {
        let shown = shown_error(
            "repo__list_issues",
            "protocol_error",
            Some("repo"),
            "the server answered with error -32602: missing field `owner`",
        );
        assert_eq!(shown.code(), ErrorCode::ProtocolError);
        assert_eq!(
            shown.reason(),
            "The server answered with error -32602: missing field `owner`."
        );
    }

    #[test]
    fn exp_003_dispatch_errors_keep_host_details_out() {
        let shown = shown_error(
            "repo__list_issues",
            "server_unavailable",
            Some("repo"),
            "could not start `/home/someone/bin/repo-server`: No such file or directory",
        );
        assert_eq!(shown.code(), ErrorCode::ServerUnavailable);
        assert!(
            !shown.structured().to_string().contains("/home/"),
            "{shown}"
        );

        let shown = shown_error(
            "repo__list_issues",
            "secret_missing",
            Some("repo"),
            "it needs a secret that is not available: `github-token` in /home/someone/.config",
        );
        assert_eq!(shown.code(), ErrorCode::CredentialsUnavailable);
        assert!(
            !shown.structured().to_string().contains("/home/"),
            "{shown}"
        );
    }
}
