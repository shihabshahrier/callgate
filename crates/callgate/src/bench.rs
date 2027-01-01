//! Entry points for the G7 benchmarks in `benches/` (#119), behind the
//! `bench` feature: not callgate's API, with no stability promise, and not
//! in any build without the feature.
//!
//! - [`Bench::call`] times `Calls::call` for one allowed call: the call
//!   record, the gate, the permit, the dispatcher's own work and the result
//!   record. The run it belongs to is started and finished outside the
//!   timing.
//! - [`Bench::passthrough`] and [`Bench::execute_code`] go through the real
//!   surfaces, as a client's `tools/call` does, so their difference is what
//!   a script adds to the same call (Tier 0 latency).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use callgate_journal::RunEnd;
use callgate_mcp::{CallContext, Surface};
use callgate_policy::Caller;
use rmcp::model::{CallToolRequestParams, CallToolResult, Tool};
use serde_json::{Map, Value};

use crate::calls::{CallEnd, Calls, Dispatch};
use crate::code::CodeMode;
use crate::config::Loaded;
use crate::outputs::Outputs;
use crate::passthrough::Passthrough;
use crate::script::Scripts;
use crate::serve::{Parts, Redaction, open};
use crate::sizes::Shaped;

/// The calls of a loaded config, as `serve` makes them, without a front end.
pub struct Bench {
    calls: Arc<Calls>,
    parts: Parts,
    passthrough: Passthrough,
    code: CodeMode,
    /// The paths its gate protects, as `serve` sets them.
    protected: callgate_gate::ProtectedPaths,
    /// The type checker each script is checked with (#661).
    checks: Arc<crate::typecheck::TypeChecks>,
}

impl std::fmt::Debug for Bench {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bench").finish_non_exhaustive()
    }
}

impl Bench {
    /// Opens `loaded` as `serve` does (journal, dispatcher, gate, and the
    /// schema workers of `schema_worker`, #347); scripts run in one `worker`
    /// process, each checked first by the type checker `typecheck` (EXE-005),
    /// as `serve` checks it, so a script's timed latency is the one a user
    /// gets (#661).
    pub async fn open(
        loaded: Loaded,
        worker: PathBuf,
        schema_worker: PathBuf,
        typecheck: PathBuf,
    ) -> Result<Self, String> {
        let resolved = crate::config::resolve(&loaded);
        let limits = resolved.script;
        let outputs = Outputs::from_mb(resolved.output_store_mb);
        let steps = crate::start::Steps::new();
        // As `open` reads them, and before it makes a file of its own.
        let (cwd, home) = (
            std::env::current_dir().unwrap_or_default(),
            crate::config::home(),
        );
        let protected =
            crate::protected::Protected::of(&loaded, &cwd, home.as_deref()).gate_paths(&cwd, home);
        let (calls, parts) = open(loaded, Redaction::default(), schema_worker, &steps)
            .await
            .map_err(|error| error.to_string())?;
        // Each call reads a conversation with a row in the store, so the
        // lookup is part of what is timed (criterion 14 of #209; F4 of the
        // review of #281). The label is one no rule reads.
        calls
            .seed_conversation(&bench_conversation(), &["bench-seed".to_owned()])
            .await
            .map_err(|error| format!("cannot seed the bench's conversation: {error}"))?;
        // One checker, started now as `serve` starts its first, so no timed
        // script pays the checker's start.
        let checks = Arc::new(crate::typecheck::TypeChecks::new(typecheck, 1));
        checks.warm().await;
        // The bench loads its catalog as `serve` does (CON-001, #485), and
        // its open waits for the load to end (8251936045 on #786): a bench
        // has no client to answer meanwhile, so no timed call pays the
        // servers' cold start or waits for the load, and nothing of it is
        // in flight while calls are timed.
        parts.load_now().await;
        Ok(Self {
            passthrough: Passthrough::new(calls.clone()),
            code: CodeMode::new(
                calls.clone(),
                Arc::new(
                    Scripts::new(worker, 1, limits, outputs)
                        .redacting(calls.shared_secrets())
                        .type_checking(Arc::clone(&checks)),
                ),
                crate::prompts::Prompt::Default,
            ),
            calls,
            parts,
            protected,
            checks,
        })
    }

    /// `server`'s tool `tool`, listing the server when needed.
    pub async fn tool(&self, server: &str, tool: &str) -> Result<Tool, String> {
        match self
            .calls
            .lookup(server, tool)
            .await
            .map_err(|error| error.to_string())?
        {
            crate::listing::Lookup::Offered(found, _) => Ok(found),
            _ => Err(format!("`{server}` offers no tool `{tool}`")),
        }
    }

    /// The units the check of `arguments` for protected paths adds to its
    /// end (#815), and whether it ends at the first count, on the async
    /// thread, rather than stop there and be made again in a slot.
    pub fn path_check(&self, arguments: &Value) -> (u64, bool) {
        use callgate_gate::protected::{FIRST_COUNT, Units};
        let whole = Units::up_to(u64::MAX);
        let named = self.protected.named_within(arguments, &whole);
        assert_eq!(named, Some(false), "a bench's call names no protected path");
        let first = Units::up_to(FIRST_COUNT);
        let ends = self.protected.named_within(arguments, &first).is_some();
        (whole.done(), ends)
    }

    /// One allowed call to `server`'s `tool` through `Calls::call`, in a
    /// run of its own, and how long the run's start and `Calls::call` took.
    /// The start is timed because a direct call's conversation is read
    /// there (#373; S2 of the design review of #376). A call that is not
    /// answered, or answered with an error, is an `Err`.
    pub async fn call(
        &self,
        server: &str,
        tool: &Tool,
        arguments: Value,
    ) -> Result<Duration, String> {
        self.call_with(bench_conversation(), server, tool, arguments)
            .await
    }

    /// [`call`](Self::call) in conversation `conversation`, a client's id,
    /// in place of the bench's own (the counted bench's `new` mode, #373).
    pub async fn call_in(
        &self,
        conversation: &str,
        server: &str,
        tool: &Tool,
        arguments: Value,
    ) -> Result<Duration, String> {
        let conversation = callgate_mcp::Conversation::named(conversation)
            .ok_or_else(|| format!("{conversation:?} is not a conversation id"))?;
        self.call_with(conversation, server, tool, arguments).await
    }

    async fn call_with(
        &self,
        conversation: callgate_mcp::Conversation,
        server: &str,
        tool: &Tool,
        arguments: Value,
    ) -> Result<Duration, String> {
        let from = CallContext::new().with_conversation(conversation);
        let begun = Instant::now();
        let arguments = Arc::new(arguments);
        let paths = Some(self.calls.read_paths_here(&arguments));
        let run_id = self.calls.start("direct", &from, None).await;
        let name = format!("{server}.{}", tool.name);
        let dispatch = Dispatch {
            run_id: &run_id,
            seq: 1,
            name: &name,
            server,
            tool,
            listed_at: None,
            caller: Caller::Direct,
            progress: None,
            pause: None,
            client: None,
            suspend: None,
            resume: None,
            recorded: None,
            paths,
        };
        let end = self.calls.call(dispatch, arguments, Shaped::whole).await;
        let took = begun.elapsed();
        let (answer, end) = match end {
            CallEnd::Answered(result, _) => (result, RunEnd::Done),
            CallEnd::Rejected(error) => (callgate_mcp::error_result(&error), RunEnd::Rejected),
            CallEnd::Denied(error) => (callgate_mcp::error_result(&error), RunEnd::Denied),
            CallEnd::Failed(error) | CallEnd::Stopped(error) => {
                (callgate_mcp::error_result(&error), RunEnd::Failed)
            }
            // A direct call waits live: it never suspends, and holds no
            // stored run's claim.
            CallEnd::Suspended { approval_id, .. } => {
                return Err(format!("{name}: suspended waiting for {approval_id}"));
            }
            CallEnd::Unheld { .. } => return Err(format!("{name}: its claim ran out of time")),
            CallEnd::Lost => return Err(format!("{name}: another claim took its run")),
        };
        let claim = self.calls.claim_of(&run_id);
        let answer = self.calls.finish(&run_id, claim, end, &answer).await;
        answered(&name, &answer)?;
        Ok(took)
    }

    /// The call to `server`'s `tool` as a passthrough client makes it
    /// (`server__tool`), from the request to the answer.
    pub async fn passthrough(
        &self,
        server: &str,
        tool: &str,
        arguments: Value,
    ) -> Result<(), String> {
        let name = format!("{server}__{tool}");
        let answer = call_tool(&self.passthrough, &name, arguments).await?;
        answered(&name, &answer)
    }

    /// `code` through `execute_code`, as a code-mode client runs it.
    pub async fn execute_code(&self, code: &str) -> Result<(), String> {
        let mut arguments = Map::new();
        arguments.insert("code".into(), Value::String(code.to_owned()));
        let answer = call_tool(&self.code, "execute_code", Value::Object(arguments)).await?;
        answered("execute_code", &answer)
    }

    /// Whether the type checker [`Bench::open`] was given starts and checks
    /// a trivial script, as `callgate doctor` asks it (EXE-005): the
    /// benches ask before their first row, so no `execute_code` row is timed
    /// with its script unchecked (#661). `Err` says why not.
    pub async fn type_check_runs(&self) -> Result<(), String> {
        self.checks.probe().await
    }

    /// Stops the downstream servers (the load ended in the open); sends the
    /// spans queued (with telemetry on), and waits for the journal.
    pub async fn close(self) -> Result<(), String> {
        self.parts.dispatcher.shutdown().await;
        self.parts.telemetry.stop().await;
        // Every run of the bench: a failure of any of them is told here.
        self.parts
            .journal
            .flush()
            .await
            .map_err(|error| error.to_string())
    }
}

async fn call_tool(
    surface: &dyn Surface,
    name: &str,
    arguments: Value,
) -> Result<CallToolResult, String> {
    let Value::Object(arguments) = arguments else {
        return Err("arguments must be an object".into());
    };
    let request = CallToolRequestParams::new(name.to_owned()).with_arguments(arguments);
    match surface
        .call_tool(request, &CallContext::new())
        .await
        .map_err(|error| error.message.to_string())?
    {
        rmcp::model::CallToolResponse::Complete(result) => Ok(result),
        // A bench's calls are allowed by rule: none waits for a person.
        _ => Err("the call waits for input".into()),
    }
}

/// `Ok` for an answer that is not an error.
fn answered(name: &str, answer: &CallToolResult) -> Result<(), String> {
    if answer.is_error == Some(true) {
        let text: Vec<&str> = answer
            .content
            .iter()
            .filter_map(|block| block.as_text().map(|t| t.text.as_str()))
            .collect();
        return Err(format!("`{name}` failed: {}", text.join("\n")));
    }
    Ok(())
}

/// The conversation every bench call is made in.
fn bench_conversation() -> callgate_mcp::Conversation {
    callgate_mcp::Conversation::named("bench").expect("a conversation id")
}

#[cfg(test)]
mod tests {
    use callgate_proto::errors::ErrorCode;
    use callgate_testkit::{MockServer, MockTool, Response};
    use serde_json::json;

    use super::*;

    /// Ruling 3 of the architect's review of #248: the calling mode is
    /// checked in `Calls::call`, after the lookup and before the gate, so a
    /// caller other than the three surfaces is refused by mode too.
    /// `Bench::call`, a direct call, is refused for a code-only tool, and a
    /// script's call (`Caller::Code`) to a direct-only tool through
    /// `Calls::call` is refused; the server receives neither.
    #[tokio::test(flavor = "multi_thread")]
    async fn exp_004_every_caller_of_calls_is_refused_by_mode() {
        let tool = |name: &str| {
            MockTool::new(name)
                .input_schema(json!({"type": "object", "properties": {}}))
                .respond(Response::text("ok"))
        };
        let mock = MockServer::builder("svc")
            .tool(tool("secret"))
            .tool(tool("ping"))
            .build();
        let http = mock.serve_http().await.expect("svc on loopback");
        let dir = tempfile::tempdir().expect("a directory");
        let config = format!(
            "version = 1\n\n[expose]\ncode_only = [\"svc.secret\"]\ndirect_only = [\"svc.ping\"]\n\n\
             [journal]\nstore = {store:?}\n\n[server.svc]\nurl = {url:?}\n\n\
             [[rule]]\nid      = \"all\"\nverdict = \"allow\"\n",
            store = format!("sqlite:{}", dir.path().join("journal.db").display()),
            url = http.url(),
        );
        let path = dir.path().join("callgate.toml");
        // With the lock that pins `svc`'s tools, so none is quarantined
        // (CON-004).
        callgate_testkit::home::write_config_with(&path, &config, &[("svc", &mock)]);
        let loaded = crate::config::load(&path, config.as_bytes())
            .unwrap_or_else(|problems| panic!("the config: {problems:?}"));
        // No script runs, so no worker is started; the schema worker is the
        // one the nextest setup script `worker` built beside this test.
        let schema_worker = std::env::current_exe()
            .expect("the test executable")
            .ancestors()
            .skip(1)
            .take(2)
            .map(|dir| {
                dir.join(format!(
                    "callgate-schema-worker{}",
                    std::env::consts::EXE_SUFFIX
                ))
            })
            .find(|path| path.is_file())
            .expect("callgate-schema-worker is built (cargo nextest run)");
        // No script runs, so no checker answers one either: there need be
        // no `callgate-typecheck` at this path.
        let bench = Bench::open(
            loaded,
            dir.path().join("no-worker"),
            schema_worker,
            dir.path().join("no-typecheck"),
        )
        .await
        .expect("callgate's calls");

        let secret = bench.tool("svc", "secret").await.expect("svc.secret");
        let refused = bench.call("svc", &secret, json!({})).await;
        assert!(
            refused
                .as_ref()
                .is_err_and(|error| error.contains("can be called only from a script")),
            "{refused:?}"
        );

        let ping = bench.tool("svc", "ping").await.expect("svc.ping");
        let run_id = bench.calls.start("code", &CallContext::new(), None).await;
        let dispatch = Dispatch {
            run_id: &run_id,
            seq: 1,
            name: "svc.ping",
            server: "svc",
            tool: &ping,
            listed_at: None,
            caller: Caller::Code,
            progress: None,
            pause: None,
            client: None,
            suspend: None,
            resume: None,
            recorded: None,
            paths: None,
        };
        match bench.calls.call(dispatch, json!({}), Shaped::whole).await {
            CallEnd::Rejected(error) => {
                assert_eq!(error.code(), ErrorCode::NotCallableFromCode, "{error}");
            }
            other => panic!("a script's call to a direct-only tool: {other:?}"),
        }
        mock.recorder().assert_never_called("secret");
        mock.recorder().assert_never_called("ping");
        bench.close().await.expect("closed");
    }

    /// `name`, one of the binaries the nextest setup script `worker` builds
    /// beside this test.
    fn built(name: &str) -> PathBuf {
        std::env::current_exe()
            .expect("the test executable")
            .ancestors()
            .skip(1)
            .take(2)
            .map(|dir| dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX)))
            .find(|path| path.is_file())
            .unwrap_or_else(|| panic!("{name} is built (cargo nextest run)"))
    }

    /// A bench in `dir` over one mock server `svc`, whose code-only tool
    /// `secret` takes no argument, with the built worker and `typecheck` as
    /// its type checker. The server's handle comes back with it, to keep
    /// the server up.
    async fn checked_bench(
        dir: &std::path::Path,
        typecheck: PathBuf,
    ) -> (Bench, callgate_testkit::HttpServer) {
        let mock = MockServer::builder("svc")
            .tool(
                MockTool::new("secret")
                    .input_schema(json!({"type": "object", "properties": {}}))
                    .respond(Response::text("ok")),
            )
            .build();
        let http = mock.serve_http().await.expect("svc on loopback");
        let config = format!(
            "version = 1\n\n[expose]\ncode_only = [\"svc.secret\"]\n\n\
             [journal]\nstore = {store:?}\n\n[server.svc]\nurl = {url:?}\n\n\
             [[rule]]\nid      = \"all\"\nverdict = \"allow\"\n",
            store = format!("sqlite:{}", dir.join("journal.db").display()),
            url = http.url(),
        );
        let path = dir.join("callgate.toml");
        callgate_testkit::home::write_config_with(&path, &config, &[("svc", &mock)]);
        let loaded = crate::config::load(&path, config.as_bytes())
            .unwrap_or_else(|problems| panic!("the config: {problems:?}"));
        let bench = Bench::open(
            loaded,
            built("callgate-worker"),
            built("callgate-schema-worker"),
            typecheck,
        )
        .await
        .expect("callgate's calls");
        (bench, http)
    }

    /// The `callgate-schema-worker` the nextest setup script `worker` built
    /// beside this test.
    fn built_schema_worker() -> std::path::PathBuf {
        std::env::current_exe()
            .expect("the test executable")
            .ancestors()
            .skip(1)
            .take(2)
            .map(|dir| {
                dir.join(format!(
                    "callgate-schema-worker{}",
                    std::env::consts::EXE_SUFFIX
                ))
            })
            .find(|path| path.is_file())
            .expect("callgate-schema-worker is built (cargo nextest run)")
    }

    /// CON-001 (point 2 of 8251936045 on #786): the bench's open waits
    /// for its load. A bench has no client to answer meanwhile, so a timed
    /// call must find the load ended, not wait for it. A server that holds
    /// its listing 2 s: `open` returns no sooner than the load's listing
    /// arrived plus the hold, by order (the server's record of the arrival
    /// against the wall clock at the return), and the load listed it once.
    ///
    /// The mutant: the load begun in the background, as `serve` begins it.
    #[tokio::test(flavor = "multi_thread")]
    async fn con_001_the_bench_opens_once_its_load_has_ended() {
        const HOLD_MS: u64 = 2_000;
        let unix_ms = || {
            let now = crate::clock::Clock::now(&crate::clock::SystemClock).expect("the clock");
            u64::try_from(crate::clock::unix_ms(now)).expect("after 1970")
        };
        let dir = tempfile::tempdir().expect("dir");
        let scenario = callgate_testkit::stdio::Scenario::from_json(&format!(
            r#"{{"name": "svc", "tools": [{{"name": "t", "inputSchema": {{"type": "object"}}}}],
                "list_delay_ms": {HOLD_MS}}}"#
        ))
        .expect("a scenario");
        let mock = callgate_testkit::stdio::StdioMock::new(&scenario);
        let config = format!(
            "version = 1\n\n[journal]\nstore = {store:?}\n\n\
             [server.svc]\ncommand = {command:?}\nargs = {args:?}\n\n\
             [[rule]]\nid      = \"all\"\nverdict = \"allow\"\n",
            store = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = mock.program().display().to_string(),
            args = mock.args(),
        );
        let path = dir.path().join("callgate.toml");
        callgate_testkit::home::write_config(&path, &config);
        let loaded = crate::config::load(&path, config.as_bytes())
            .unwrap_or_else(|problems| panic!("the config: {problems:?}"));
        let bench = Bench::open(
            loaded,
            dir.path().join("no-worker"),
            built_schema_worker(),
            dir.path().join("no-typecheck"),
        )
        .await
        .expect("callgate's calls");
        let opened = unix_ms();
        let listed = || -> Vec<u64> {
            mock.requests()
                .iter()
                .filter(|request| request.method == "tools/list")
                .map(|request| request.received_unix_ms.expect("its arrival"))
                .collect()
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while listed().is_empty() && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let arrived = listed();
        bench.close().await.expect("close");
        assert_eq!(arrived.len(), 1, "the load listed svc once: {arrived:?}");
        assert!(
            opened >= arrived[0] + HOLD_MS,
            "the bench opened {} ms after the load's listing arrived, before its \
             {HOLD_MS} ms hold could end: it did not wait for the load",
            i128::from(opened) - i128::from(arrived[0])
        );
    }

    /// #661, criterion 6: a script through [`Bench::execute_code`] is
    /// type-checked before it runs, as `serve` checks it, so each
    /// `execute_code` row of the benches times the check. A mistake at a
    /// call site is refused with the checker's diagnostic before the script
    /// runs (unchecked, it would run, and `svc` would answer), and
    /// [`Bench::type_check_runs`] says that the checker answers.
    #[tokio::test(flavor = "multi_thread")]
    async fn ben_001_661_a_bench_script_is_type_checked_before_it_runs() {
        let dir = tempfile::tempdir().expect("a directory");
        let (bench, _http) = checked_bench(dir.path(), built("callgate-typecheck")).await;
        bench.type_check_runs().await.expect("the checker answers");
        let refused = bench.execute_code("svc.secret(nope=1)\n").await;
        let error = refused.expect_err("the check refuses it");
        assert!(
            error.contains("svc.secret") && error.contains("nope"),
            "not the checker's diagnostic: {error}"
        );
        bench.close().await.expect("closed");
    }

    /// #661, criterion 6: a bench whose type checker does not start is told
    /// so before its first row, and the benches stop there, rather than
    /// time their scripts unchecked.
    #[tokio::test(flavor = "multi_thread")]
    async fn ben_001_661_a_bench_whose_checker_does_not_start_is_told_so() {
        let dir = tempfile::tempdir().expect("a directory");
        let missing = dir.path().join("no-typecheck");
        let (bench, _http) = checked_bench(dir.path(), missing).await;
        let error = bench.type_check_runs().await.expect_err("no checker");
        assert!(!error.is_empty(), "no reason given");
        bench.close().await.expect("closed");
    }
}
