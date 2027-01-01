//! One downstream server's connection (CON-003): started on first use,
//! replaced once it has closed, held back when a stdio server crashes in a
//! loop, and checked for health.

use std::ffi::OsString;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rmcp::model::{
    ClientCapabilities, ClientConfig, ClientRequest, Implementation, PingRequest, ProtocolVersion,
    RequestMetaObject,
};
use rmcp::service::{
    ClientCacheConfig, ClientLifecycleMode, ClientServiceExt, Peer, RoleClient, RunningService,
    ServiceError,
};
use rmcp::transport::StreamableHttpClientTransport;
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use tokio::sync::{Mutex, Semaphore, SemaphorePermit, watch};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use callgate_secrets::{ExposeSecret, SecretName, SecretStore, SecretString};

use crate::child::ChildTransport;
use crate::dispatcher::invalid_config;
use crate::error::{DispatchError, bounded, init_error, quoted, unavailable};
use crate::group::ProcessGroup;
use crate::http::{Session, met_ended_session};
use crate::line::Oversized;
use crate::probe::Probe;
use crate::progress::{Routes, Watched};
use crate::server::{ServerConfig, Transport};
use crate::stderr::LineRedactor;

/// The environment variables a stdio server inherits from callgate, when
/// they are set. Everything else is withheld, so one server never sees
/// another's credentials or callgate's own; a server gets more only through
/// [`ServerConfig::env`] and [`ServerConfig::env_inherit`]. The lists are the
/// MCP SDKs' defaults, which servers started with `npx` or `uvx` rely on,
/// and, outside Windows, `LANG` and `TMPDIR` (decision on #114).
pub const INHERITED_ENV: &[&str] = if cfg!(windows) {
    &[
        "APPDATA",
        "HOMEDRIVE",
        "HOMEPATH",
        "LOCALAPPDATA",
        "PATH",
        "PROCESSOR_ARCHITECTURE",
        "SYSTEMDRIVE",
        "SYSTEMROOT",
        "TEMP",
        "USERNAME",
        "USERPROFILE",
        "PROGRAMFILES",
    ]
} else {
    &[
        "HOME", "LANG", "LOGNAME", "PATH", "SHELL", "TERM", "TMPDIR", "USER",
    ]
};

/// A stdio process that ends this soon after it started (or fails to start)
/// counts toward a crash loop.
const QUICK_EXIT: Duration = Duration::from_secs(10);
/// Quick exits in a row that make a crash loop.
const CRASH_LOOP_EXITS: u32 = 3;
/// How long a crash loop holds starts back at first; it doubles with each
/// further quick exit, up to [`MAX_BACKOFF`].
const FIRST_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// Why a connection whose HTTP session ended is replaced (#787).
pub(crate) const SESSION_ENDED: &str = "the server ended its session (HTTP 404)";

/// A running MCP client for one server.
type Client = RunningService<RoleClient, ClientConfig>;

/// A server's health, as [`Dispatcher::health`](crate::Dispatcher::health)
/// reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Health {
    /// Nothing has needed the server yet, so it has not been started.
    NotStarted,
    /// The server answered a health check.
    Healthy,
    /// The server did not answer a health check in time, or is not running.
    /// The next request starts it again.
    Unhealthy {
        /// Why, for `callgate doctor` and logs.
        reason: String,
    },
}

/// One server, with its limits and its connection.
pub(crate) struct Server {
    config: ServerConfig,
    /// One permit per request in flight ([`ServerConfig::concurrency`]).
    slots: Semaphore,
    state: Mutex<State>,
    /// Moves on each time the server's tool list may have changed (CON-005):
    /// a new connection, or its `notifications/tools/list_changed`. A
    /// listing taken at an older epoch is listed again.
    epoch: Arc<AtomicU64>,
    /// Ends the wait of a connection whose session ended for the calls it
    /// still has out, once the dispatcher's shutdown takes the server.
    stopping: CancellationToken,
}

struct State {
    connection: Option<Connection>,
    /// Whether the server was ever started ([`Health::NotStarted`]).
    started: bool,
    /// Why the server last stopped, for health reports.
    stopped_because: Option<String>,
    /// stdio processes in a row that ended within [`QUICK_EXIT`] of starting,
    /// or failed to start.
    quick_exits: u32,
    /// The hold-back the next crash-loop exit sets.
    backoff: Duration,
    /// Starts are refused until then.
    held_until: Option<Instant>,
    /// Numbers connections, so a health check replaces only the one it checked.
    generation: u64,
    /// The dispatcher's shutdown has begun ([`Server::take_for_shutdown`]):
    /// from then on the server is never started and no request gets its
    /// connection (#383, criterion 7).
    shut_down: bool,
}

/// What starting a server needs: where its `secret:` references resolve,
/// and what redacts its stderr before it is logged.
#[derive(Clone, Copy)]
pub(crate) struct Start<'a> {
    pub(crate) secrets: Option<&'a dyn SecretStore>,
    pub(crate) stderr: Option<&'a Arc<dyn LineRedactor>>,
    /// The dispatcher, as the owner of a stdio server's process group.
    pub(crate) owner: u64,
    /// Where a stdio server's stderr drain runs, so shutdown can wait for it.
    pub(crate) drains: &'a TaskTracker,
}

pub(crate) struct Connection {
    client: Client,
    /// A stdio server's process group (#138), ended with the connection.
    group: Option<ProcessGroup>,
    /// Where this connection's progress notifications go (#19). Each
    /// connection numbers its requests' tokens afresh, so it has its own.
    routes: Arc<Routes>,
    /// The ids of this connection's answers over the bound on one message
    /// (#162), as the stdio reader saw them.
    oversized: Arc<Oversized>,
    /// Whether the server ended this connection's HTTP session (#787).
    session: Arc<Session>,
    /// Its receivers are the leases in use ([`Lease`]).
    in_use: watch::Sender<()>,
    started_at: Instant,
    generation: u64,
}

impl Connection {
    /// Closes the connection. A stdio server's input is closed, and its
    /// process group is ended if it has not exited within
    /// [`GRACE`](crate::SERVER_STOP_GRACE) (#138).
    pub(crate) async fn stop(self) {
        let closing = self.client.cancel();
        match self.group {
            Some(group) => group.stop(closing).await,
            None => drop(closing.await),
        }
    }

    /// Stops a connection whose session ended, once the requests it still
    /// has out ended, each within its own bound of `limit` at most: the
    /// server may have taken them before it ended the session. At once when
    /// `stopping`.
    async fn retire(self, limit: Duration, stopping: CancellationToken) {
        tokio::select! {
            () = self.in_use.closed() => {}
            () = tokio::time::sleep(limit) => {}
            () = stopping.cancelled() => {}
        }
        self.stop().await;
    }
}

/// What one request holds: a handle to the server, where its progress
/// notifications go, which of its answers were over the bound on one
/// message, and a concurrency slot.
pub(crate) struct Lease<'s> {
    pub(crate) peer: Peer<RoleClient>,
    pub(crate) routes: Arc<Routes>,
    pub(crate) oversized: Arc<Oversized>,
    _in_use: watch::Receiver<()>,
    _slot: SemaphorePermit<'s>,
}

/// A running connection's handles, as [`Lease`] holds them.
type Handles = (
    Peer<RoleClient>,
    Arc<Routes>,
    Arc<Oversized>,
    watch::Receiver<()>,
);

impl Server {
    pub(crate) fn new(config: ServerConfig) -> Self {
        Self {
            slots: Semaphore::new(config.concurrency),
            epoch: Arc::new(AtomicU64::new(0)),
            stopping: CancellationToken::new(),
            config,
            state: Mutex::new(State {
                connection: None,
                started: false,
                stopped_because: None,
                quick_exits: 0,
                backoff: FIRST_BACKOFF,
                held_until: None,
                generation: 0,
                shut_down: false,
            }),
        }
    }

    pub(crate) fn name(&self) -> &str {
        &self.config.name
    }

    /// The server's listing epoch now (see [`Server::epoch`]'s field).
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }

    pub(crate) fn timeout(&self) -> Duration {
        self.config.timeout
    }

    pub(crate) fn is_stdio(&self) -> bool {
        matches!(self.config.transport, Transport::Stdio { .. })
    }

    /// Waits for a concurrency slot, then for the server to be running.
    pub(crate) async fn lease(&self, start: Start<'_>) -> Result<Lease<'_>, DispatchError> {
        let slot = self
            .slots
            .acquire()
            .await
            .map_err(|_| unavailable(self.name(), "the dispatcher is shutting down"))?;
        let (peer, routes, oversized, in_use) = self.peer(start).await?;
        Ok(Lease {
            peer,
            routes,
            oversized,
            _in_use: in_use,
            _slot: slot,
        })
    }

    /// A handle for requests and the connection's progress routes and
    /// oversized answers, starting the server first if it is not running.
    async fn peer(&self, start: Start<'_>) -> Result<Handles, DispatchError> {
        let mut state = self.state.lock().await;
        // Set under this lock before the shutdown takes the connection, so
        // no start slips in between (A of the review of #388).
        if state.shut_down {
            return Err(DispatchError::stopping(self.name()));
        }
        if let Some(connection) = &state.connection
            && !is_closed(&connection.client)
            && !connection.session.ended()
        {
            return Ok((
                connection.client.peer().clone(),
                Arc::clone(&connection.routes),
                Arc::clone(&connection.oversized),
                connection.in_use.subscribe(),
            ));
        }
        if let Some(ended) = state
            .connection
            .take_if(|connection| !is_closed(&connection.client))
        {
            state.stopped_because = Some(SESSION_ENDED.into());
            tracing::info!(server = %self.name(), "{SESSION_ENDED}; callgate starts a new one");
            start
                .drains
                .spawn(ended.retire(self.config.timeout, self.stopping.clone()));
        }
        if let Some(closed) = state.connection.take() {
            let lived = closed.started_at.elapsed();
            state.ended(self.is_stdio(), lived);
            state.stopped_because = Some("the connection closed".into());
            tracing::info!(server = %self.name(), "the server stopped: its connection closed");
            // Its transport is gone; stopping reaps a stdio child and ends
            // what is left of its group.
            tokio::spawn(closed.stop());
        }
        state.may_start(self.name())?;

        state.started = true;
        let started_at = Instant::now();
        // The timeout bounds the start too: a server that never answers its
        // handshake must not hold this caller, or the callers queued behind
        // it on the state lock, for longer.
        let limit = self.config.timeout;
        let routes = Arc::new(Routes::default());
        let oversized = Arc::new(Oversized::default());
        oversized.redacting(start.stderr);
        let session = Arc::new(Session::new(Arc::clone(&self.epoch)));
        // Boxed in a frame of its own (#783): every call's lease holds
        // this start's future otherwise, a server's start being the largest
        // future a call awaits.
        let connecting = crate::boxed(|| {
            connect(
                &self.config,
                start,
                Arc::clone(&routes),
                Arc::clone(&oversized),
                Arc::clone(&self.epoch),
                Arc::clone(&session),
            )
        });
        // Past it, the server is unavailable (#477): it did not answer within
        // its `timeout`. The code `timeout` is a call's.
        let started = match tokio::time::timeout(limit, connecting).await {
            Ok(started) => started,
            Err(_) => {
                // An SSE event held for the start's request did not come
                // again in its time (#453).
                oversized.count_held();
                Err(DispatchError::start_timed_out(
                    self.name(),
                    limit,
                    oversized.unreadable_lines(),
                ))
            }
        };
        match started {
            Ok((client, group)) => {
                let peer = client.peer().clone();
                state.generation += 1;
                // A new process, or a new session, may offer other tools.
                self.epoch.fetch_add(1, Ordering::SeqCst);
                let (users, in_use) = watch::channel(());
                state.connection = Some(Connection {
                    client,
                    group,
                    routes: Arc::clone(&routes),
                    oversized: Arc::clone(&oversized),
                    session,
                    in_use: users,
                    started_at,
                    generation: state.generation,
                });
                state.stopped_because = None;
                tracing::info!(server = %self.name(), "the server started");
                Ok((peer, routes, oversized, in_use))
            }
            Err(error) => {
                state.ended(self.is_stdio(), Duration::ZERO);
                state.stopped_because = Some(error.to_string());
                // Started for the load at `serve`'s start (CON-001), it is
                // reported at the first call that needs it: `debug` only here.
                if quiet() {
                    tracing::debug!(server = %self.name(), error = %error, "the server did not start");
                } else {
                    tracing::warn!(server = %self.name(), error = %error, "the server did not start");
                }
                Err(error)
            }
        }
    }

    /// The server's listing epoch now, when it has a connection the next
    /// request would use. Waits for a start under way; starts nothing.
    pub(crate) async fn live_epoch(&self) -> Option<u64> {
        let state = self.state.lock().await;
        state
            .connection
            .as_ref()
            .filter(|connection| !is_closed(&connection.client) && !connection.session.ended())
            .map(|_| self.epoch())
    }

    /// Whether the server has a connection now.
    pub(crate) async fn is_running(&self) -> bool {
        self.state.lock().await.connection.is_some()
    }

    /// One health check. A server that does not answer in time has its
    /// connection closed (a stdio process is stopped), so the next request
    /// starts it again. A server that was never started is not started.
    pub(crate) async fn health(&self, redactor: Option<&dyn LineRedactor>) -> Health {
        let (peer, generation) = {
            let state = self.state.lock().await;
            match &state.connection {
                None if !state.started => return Health::NotStarted,
                None => {
                    return Health::Unhealthy {
                        reason: state
                            .stopped_because
                            .clone()
                            .unwrap_or_else(|| "it is not running".into()),
                    };
                }
                Some(connection) if is_closed(&connection.client) => {
                    return Health::Unhealthy {
                        reason: "the connection closed".into(),
                    };
                }
                Some(connection) => (connection.client.peer().clone(), connection.generation),
            }
        };
        let reason = match tokio::time::timeout(self.config.timeout, probe(&peer)).await {
            Ok(Ok(())) => return Health::Healthy,
            // A JSON-RPC error is an answer: the server reads and replies.
            Ok(Err(ServiceError::McpError(_))) => return Health::Healthy,
            // The server reads and replies, and a request it took before may
            // still be out: the next request leaves the connection (#787).
            Ok(Err(ServiceError::TransportSend(error)))
                if met_ended_session(error.error.as_ref()) =>
            {
                return Health::Unhealthy {
                    reason: SESSION_ENDED.into(),
                };
            }
            Ok(Err(error)) => format!(
                "the health check failed: {}",
                bounded(&error.to_string(), redactor)
            ),
            Err(_) => format!(
                "no answer to a health check within {} ms",
                self.config.timeout.as_millis()
            ),
        };
        self.stop_if(generation, &reason).await;
        Health::Unhealthy { reason }
    }

    /// A health check that did not end with an answer (it panicked, #385
    /// row 10b) counts as failed: the current connection stops, and the
    /// next lease starts the server again.
    pub(crate) async fn check_failed(&self, reason: &str) {
        let generation = {
            let state = self.state.lock().await;
            state
                .connection
                .as_ref()
                .map(|connection| connection.generation)
        };
        if let Some(generation) = generation {
            self.stop_if(generation, reason).await;
        }
    }

    /// Closes connection `generation`, if it is still the current one.
    async fn stop_if(&self, generation: u64, reason: &str) {
        let mut state = self.state.lock().await;
        if state
            .connection
            .as_ref()
            .is_some_and(|connection| connection.generation == generation)
            && let Some(connection) = state.connection.take()
        {
            tokio::spawn(connection.stop());
            state.stopped_because = Some(reason.to_owned());
            tracing::info!(server = %self.name(), reason, "the server stopped");
        }
    }

    /// Takes the connection out, for [`Dispatcher::shutdown`](crate::Dispatcher::shutdown),
    /// and marks the server shut down first, under the same lock a start
    /// takes: a start under way finishes before this, and its connection is
    /// taken here; any later one is refused with `stopping`.
    pub(crate) async fn take_for_shutdown(&self) -> Option<Connection> {
        let mut state = self.state.lock().await;
        state.shut_down = true;
        self.stopping.cancel();
        let connection = state.connection.take()?;
        state.stopped_because = Some("callgate shut it down".into());
        tracing::info!(server = %self.name(), "the server stopped: callgate shut it down");
        Some(connection)
    }
}

impl State {
    /// Notes that a connection (or a start) ended after `lived`. For stdio,
    /// quick ends in a row hold starts back with a doubling backoff; one that
    /// ran long enough clears it.
    fn ended(&mut self, stdio: bool, lived: Duration) {
        if !stdio {
            return;
        }
        if lived >= QUICK_EXIT {
            self.quick_exits = 0;
            self.backoff = FIRST_BACKOFF;
            self.held_until = None;
            return;
        }
        self.quick_exits += 1;
        if self.quick_exits >= CRASH_LOOP_EXITS {
            self.held_until = Some(Instant::now() + self.backoff);
            self.backoff = (self.backoff * 2).min(MAX_BACKOFF);
        }
    }

    /// `Err(server_unavailable)` while a crash loop holds starts back.
    fn may_start(&self, name: &str) -> Result<(), DispatchError> {
        let Some(until) = self.held_until else {
            return Ok(());
        };
        let now = Instant::now();
        if now >= until {
            return Ok(());
        }
        let wait = (until - now).as_millis().div_ceil(1000);
        Err(unavailable(
            name,
            format!(
                "it ended {} times in a row within {} s of starting; callgate starts it \
                 again in {wait} s",
                self.quick_exits,
                QUICK_EXIT.as_secs()
            ),
        ))
    }
}

/// Whether `client` can no longer send: cancelled, or its service loop
/// ended because the transport closed (a stdio process exited).
fn is_closed(client: &Client) -> bool {
    client.is_closed() || client.peer().is_transport_closed()
}

/// `ping` on a 2025-era connection; `server/discover` on a 2026-07-28 one,
/// which has no `ping`.
async fn probe(peer: &Peer<RoleClient>) -> Result<(), ServiceError> {
    let stateless = peer
        .peer_info()
        .is_some_and(|info| info.protocol_version == ProtocolVersion::V_2026_07_28);
    if stateless {
        peer.discover(RequestMetaObject::default()).await.map(drop)
    } else {
        peer.send_request(ClientRequest::PingRequest(PingRequest::default()))
            .await
            .map(drop)
    }
}

/// Starts `config`'s server and sets up the MCP lifecycle; the server's
/// progress notifications go to `routes`, and a stdio server's answers over
/// the bound on one message are recorded in `oversized` (#162). `secret:`
/// references are resolved here, in this process only (#16). A stdio server
/// comes with its process group, which ends if the start fails or is
/// dropped (#138).
async fn connect(
    config: &ServerConfig,
    start: Start<'_>,
    routes: Arc<Routes>,
    oversized: Arc<Oversized>,
    epoch: Arc<AtomicU64>,
    session: Arc<Session>,
) -> Result<(Client, Option<ProcessGroup>), DispatchError> {
    let Start {
        secrets,
        stderr,
        owner,
        drains,
    } = start;
    let name = config.name.as_str();
    let mut group = None;
    let started = match &config.transport {
        Transport::Stdio {
            command,
            arg0,
            args,
            env,
            inherit,
        } => {
            let mut process = tokio::process::Command::new(command);
            #[cfg(unix)]
            if let Some(arg0) = arg0 {
                process.arg0(arg0);
            }
            #[cfg(not(unix))]
            let _ = arg0;
            process
                .args(args)
                .env_clear()
                .envs(inherited_env())
                .envs(set_env(inherit.iter().map(String::as_str)))
                .kill_on_drop(true);
            // A group of its own (#138): its children end with it, and a
            // terminal's Ctrl-C reaches callgate only, which ends the group.
            #[cfg(unix)]
            process.process_group(0);
            for (key, value) in env {
                match value.strip_prefix(SECRET_PREFIX) {
                    Some(reference) => {
                        let secret = resolve(name, reference, secrets).await?;
                        process.env(key, secret.expose_secret());
                    }
                    None => {
                        process.env(key, value);
                    }
                }
            }
            // Its stderr is read and logged, redacted and bounded (#103).
            // Counted until its group is registered, and refused once an
            // exit with no stop has begun (#850).
            let starting = crate::group::starting();
            let spawned = if starting.is_some() {
                ChildTransport::spawn(name, process, oversized)
            } else {
                Err(std::io::Error::other("callgate is exiting"))
            };
            let (transport, pipe) = spawned.map_err(|error| {
                unavailable(
                    name,
                    format!("could not start `{}`: {error}", command.display()),
                )
            })?;
            // The group holds the server's process, and reaps it only after
            // the group's last signal (#152).
            let leader = transport.leader();
            let started = leader.clone();
            // #850 (test-hooks builds only): a test can hold the spawn here,
            // its server running and its group not yet registered.
            #[cfg(feature = "test-hooks")]
            callgate_proto::test_exit::hold_before_entry(&format!("server:{name}"), leader.pid());
            group = ProcessGroup::of(leader.pid(), owner).map(|group| group.holding(leader));
            drop(starting);
            if let Some(pipe) = pipe {
                drains.spawn(crate::stderr::drain(name.to_owned(), pipe, stderr.cloned()));
            }
            // #295: the server answers a `server/discover` of callgate's
            // before rmcp's 10 s probe starts, so a server slow to start is
            // not lost to it. The patience leaves a server that ignores the
            // probe its fallback within the timeout, which bounds the whole
            // start (#300).
            // Boxed (#783), as the HTTP handshake below.
            crate::boxed(|| {
                crate::probe::start(transport, config.timeout, |probe| Watched {
                    inner: probe,
                    routes: Arc::clone(&routes),
                    epoch: Arc::clone(&epoch),
                })
            })
            .await
            .map_err(|error| *error)
            .inspect(|_| started.started())
        }
        Transport::Http { url, auth, headers } => {
            // An ended session is a new connection by callgate's own rules
            // (#787): the library starts none itself and sends nothing again.
            let mut transport_config = StreamableHttpClientTransportConfig::with_uri(url.as_str())
                .reinit_on_expired_session(false);
            // `[server] headers` (#17): each `secret:` resolved before any request,
            // so a missing secret sends nothing.
            for (header, reference) in headers {
                let reference = reference.strip_prefix(SECRET_PREFIX).unwrap_or(reference);
                let value = resolve(name, reference, secrets).await?;
                transport_config.custom_headers.insert(
                    header_name(name, header)?,
                    header_value(name, header, reference, &value)?,
                );
            }
            if let Some(reference) = auth.as_deref().and_then(|a| a.strip_prefix(SECRET_PREFIX)) {
                let token = resolve(name, reference, secrets).await?;
                // reqwest drops `Authorization` when a redirect goes to another
                // host, so a redirecting server cannot pass the token on. Keep
                // that in mind before swapping in another HTTP client.
                transport_config = transport_config.auth_header(token.expose_secret().to_owned());
            }
            // callgate's own client, which bounds every body and SSE event
            // at 16 MiB (#170).
            let refused = Arc::new(crate::http::Refused::default());
            let client = crate::http::BoundedHttp::new(
                name,
                Arc::clone(&oversized),
                config.lists.clone(),
                Arc::clone(&refused),
                session,
                Arc::clone(&transport_config.retry_config),
            )
            .map_err(|error| {
                unavailable(name, format!("could not set up the HTTP client: {error}"))
            })?;
            if let Some(why) = client.no_roots_for(url) {
                return Err(unavailable(name, why.to_owned()));
            }
            let transport = StreamableHttpClientTransport::with_client(client, transport_config);
            // TRU-003 (#742): each message is checked once rmcp has parsed
            // it, the JSON bodies and the SSE events alike.
            let transport = crate::line::CheckedAfterParse::new(transport, name, oversized);
            // A slow server's late answer to the `server/discover` probe
            // is dropped once rmcp falls back to `initialize` (#295).
            // A late answer to a given-up probe is dropped (#295).
            let transport = Watched {
                inner: Probe::new(transport),
                routes,
                epoch,
            };
            // Boxed (#783): a start inside a call holds it otherwise.
            let served =
                crate::boxed(|| client_config().serve_with_lifecycle(transport, lifecycle())).await;
            // A redirect outside `[servers]` (CON-006) says so.
            if served.is_err()
                && let Some(url) = refused.take()
            {
                return Err(DispatchError::not_allowed(name, &url));
            }
            served
        }
    };
    let running = started.map_err(|error| init_error(name, error, stderr.map(|r| r.as_ref())))?;
    // #139: the revision must be one callgate accepts: 2026-07-28, or any
    // 2025-era revision a server answers a 2025-11-25 `initialize` with
    // (#269). A server that answers with another is disconnected, as the
    // MCP lifecycle says.
    let negotiated = running
        .peer()
        .peer_info()
        .map(|info| info.protocol_version.clone());
    if negotiated.as_ref().and_then(Revision::of).is_none() {
        let redactor = stderr.map(|r| r.as_ref());
        let shown = negotiated.map_or_else(|| "none".to_owned(), |v| quoted(v.as_str(), redactor));
        // Ended as any stopped server is: input closed, then its process
        // group after the grace (#138).
        match group {
            Some(group) => {
                tokio::spawn(group.stop(running.cancel()));
            }
            None => {
                tokio::spawn(running.cancel());
            }
        }
        return Err(DispatchError::new(
            "protocol_error",
            Some(name),
            format!(
                "it answered with protocol version `{shown}`, which callgate does not support \
                 (it supports {}), so callgate disconnected",
                Revision::all_shown()
            ),
        ));
    }
    // rmcp caches listings and serves stale ones on error; the catalog has
    // its own cache (CON-005), so the dispatcher always asks the server.
    running
        .peer()
        .set_response_cache_config(ClientCacheConfig::disabled())
        .await;
    Ok((running, group))
}

/// A protocol revision callgate's client speaks with a server: one of those
/// it accepts (#139; every 2025-era revision since #269). A connection's
/// revision is kept as this, never as the server's own string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Revision {
    /// 2025-03-26, with an `initialize` session: no structured output.
    V2025_03_26,
    /// 2025-06-18, with an `initialize` session.
    V2025_06_18,
    /// 2025-11-25, with an `initialize` session.
    V2025_11_25,
    /// 2026-07-28, stateless.
    V2026_07_28,
}

impl Revision {
    /// Every revision callgate's client accepts, oldest first.
    pub const ALL: [Revision; 4] = [
        Revision::V2025_03_26,
        Revision::V2025_06_18,
        Revision::V2025_11_25,
        Revision::V2026_07_28,
    ];

    /// The revision as MCP names it, such as `2025-06-18`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V2025_03_26 => "2025-03-26",
            Self::V2025_06_18 => "2025-06-18",
            Self::V2025_11_25 => "2025-11-25",
            Self::V2026_07_28 => "2026-07-28",
        }
    }

    /// The revision `version` names, if callgate accepts it.
    pub(crate) fn of(version: &ProtocolVersion) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|revision| version.as_str() == revision.as_str())
    }

    /// Whether the revision has structured output, a tool's `outputSchema`
    /// and a result's `structuredContent`: from 2025-06-18 (#269). Before
    /// it, a server's listing and results are read without them, even when
    /// the server sends them.
    pub fn has_structured_output(self) -> bool {
        self >= Self::V2025_06_18
    }

    /// Every accepted revision, for a message: `2025-03-26, 2025-06-18,
    /// 2025-11-25 and 2026-07-28`.
    pub(crate) fn all_shown() -> String {
        let names = Self::ALL.map(Self::as_str);
        match names.split_last() {
            Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
            _ => names.concat(),
        }
    }
}

/// Probe with `server/discover` (2026-07-28); a server that refuses it gets
/// a 2025-11-25 `initialize` session (data.md, "Downstream connections").
pub(crate) fn lifecycle() -> ClientLifecycleMode {
    ClientLifecycleMode::Auto {
        preferred_versions: vec![ProtocolVersion::V_2026_07_28],
        legacy_version: Some(ProtocolVersion::V_2025_11_25),
    }
}

/// callgate as an MCP client: no client capabilities (no sampling, roots or
/// elicitation are offered to downstream servers).
pub(crate) fn client_config() -> ClientConfig {
    ClientConfig::new(
        ClientCapabilities::default(),
        Implementation::new("callgate", env!("CARGO_PKG_VERSION")),
    )
}

/// The [`INHERITED_ENV`] variables that are set, without shell functions
/// (values starting with `()`).
fn inherited_env() -> impl Iterator<Item = (&'static str, OsString)> {
    set_env(INHERITED_ENV.iter().copied())
}

/// The variables of `names` that are set in callgate's environment, without
/// shell functions (values starting with `()`).
fn set_env<'n>(names: impl Iterator<Item = &'n str>) -> impl Iterator<Item = (&'n str, OsString)> {
    names.filter_map(|name| {
        let value = std::env::var_os(name)?;
        (!value.as_encoded_bytes().starts_with(b"()")).then_some((name, value))
    })
}

/// The prefix of a reference to a secret in a server setting.
pub(crate) const SECRET_PREFIX: &str = "secret:";

/// The value of secret `reference` from `secrets`. The error names the secret
/// and the store's backend, never a value; its code is the store's
/// (`secret_missing`, `value_too_short`, ...).
async fn resolve(
    server: &str,
    reference: &str,
    secrets: Option<&dyn SecretStore>,
) -> Result<SecretString, DispatchError> {
    let Some(store) = secrets else {
        return Err(DispatchError::new(
            "secret_missing",
            Some(server),
            format!(
                "it needs secret `{reference}`, and no secret store is configured to resolve it"
            ),
        ));
    };
    let name = SecretName::parse(reference).map_err(|error| {
        DispatchError::new(
            "invalid_config",
            Some(server),
            format!("`secret:{reference}`: {error}"),
        )
    })?;
    store.get(&name, None).await.map_err(|error| {
        DispatchError::new(
            error.code(),
            Some(server),
            format!("it needs a secret that is not available: {error}"),
        )
    })
}

fn header_name(server: &str, header: &str) -> Result<http::HeaderName, DispatchError> {
    http::HeaderName::from_bytes(header.as_bytes())
        .map_err(|_| invalid_config(server, format!("{header:?} is not an HTTP header name")))
}

/// The resolved secret as a header value, marked sensitive so it is never
/// shown in logs or `Debug`.
fn header_value(
    server: &str,
    header: &str,
    reference: &str,
    value: &SecretString,
) -> Result<http::HeaderValue, DispatchError> {
    let mut value = http::HeaderValue::from_str(value.expose_secret()).map_err(|_| {
        invalid_config(
            server,
            format!(
                "the value of `secret:{reference}` cannot be sent as the header `{header}`: it \
                 holds a character HTTP headers do not allow, such as a line break"
            ),
        )
    })?;
    value.set_sensitive(true);
    Ok(value)
}

tokio::task_local! {
    /// Set inside [`quietly`]: a server that does not start is logged at
    /// `debug`.
    static QUIET: bool;
}

/// Runs `future`, in which a server that does not start is logged at
/// `debug` only (CON-001, #485): `serve`'s load at its start, whose
/// failures are reported at the first call that needs the server, as
/// before.
pub async fn quietly<F: std::future::Future>(future: F) -> F::Output {
    QUIET.scope(true, future).await
}

/// Whether this runs inside [`quietly`].
pub(crate) fn quiet() -> bool {
    QUIET.try_with(|quiet| *quiet).unwrap_or(false)
}
