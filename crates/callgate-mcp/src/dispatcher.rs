//! The dispatcher: the only path from callgate to a downstream server
//! (data.md, "Dispatcher"; overview.md, "The central invariant").

use std::collections::HashMap;
use std::convert::Infallible;
use std::fmt;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use callgate_gate::{Call, Permit, args_hash};
use callgate_secrets::{SecretName, SecretStore};
use rmcp::model::{
    CallToolRequest, CallToolRequestParams, CallToolResponse, CallToolResult,
    CancelledNotificationParam, ClientRequest, ListToolsRequest, ListToolsResult,
    PaginatedRequestParams, RequestId, RequestMetaObject, ServerResult, Tool,
};
use rmcp::service::{PeerRequestOptions, ServiceError};
use rmcp::{Peer, RoleClient};
use serde_json::Value;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::task::TaskTracker;

use crate::connection::SECRET_PREFIX;
use crate::connection::{Health, Lease, Revision, SESSION_ENDED, Server, Start};
use crate::error::{DispatchError, service_error, timed_out_after};
use crate::line::{Ended, Oversized};
use crate::listing::{ListingLimits, Over, Tally};
use crate::progress::{Forward, ProgressSink, Routes};
use crate::server::{ServerConfig, Transport, is_server_name};
use crate::stderr::LineRedactor;

/// The `_meta` key a call's idempotency key goes downstream under (JRN-004).
pub const IDEMPOTENCY_KEY_META: &str = "io.callgate/idempotency-key";

/// How often started stdio servers are health-checked, unless
/// [`Dispatcher::with_health_interval`] says otherwise.
const DEFAULT_HEALTH_INTERVAL: Duration = Duration::from_secs(30);
/// The shortest health-check interval, so a check loop never spins.
const MIN_HEALTH_INTERVAL: Duration = Duration::from_millis(10);
/// Most `tools/list` pages read from one server; a server that keeps
/// returning a cursor is cut off instead of read for ever.
const MAX_TOOL_PAGES: usize = 100;

/// What a server answered [`Dispatcher::probe`].
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Answer {
    /// The protocol revision the connection negotiated (#139).
    pub revision: Option<Revision>,
    /// The tools it lists.
    pub tools: usize,
    /// How long listing them took.
    pub round_trip: Duration,
    /// The tools, as listed (for `callgate doctor`'s pin check, CON-004).
    pub listed: Vec<rmcp::model::Tool>,
    /// How long the server says the listing may be kept (CON-005).
    pub ttl: TtlHint,
    /// What it declares that callgate does not pass on, among
    /// [`NOT_PASSED_ON`], in that order (#381): `serve` answers no
    /// resource, prompt or completion method, and drops a server's
    /// notifications of them.
    pub not_passed_on: Vec<&'static str>,
    /// How many lines the server wrote that callgate could not read and
    /// tied to no request, from its start to the end of the listing (#453).
    pub unreadable_lines: u64,
}

/// The capabilities a server can declare that callgate does not pass on to
/// its clients, in the order `callgate doctor` names them (#381, the
/// architect's ruling 8110163100): every byte a server sends the model
/// passes the gate as a tool result, and these would not.
pub const NOT_PASSED_ON: [&str; 3] = ["resources", "prompts", "completions"];

/// The ones of [`NOT_PASSED_ON`] that `capabilities` declares, in order.
fn not_passed_on(capabilities: &rmcp::model::ServerCapabilities) -> Vec<&'static str> {
    let declared = [
        capabilities.resources.is_some(),
        capabilities.prompts.is_some(),
        capabilities.completions.is_some(),
    ];
    NOT_PASSED_ON
        .into_iter()
        .zip(declared)
        .filter_map(|(name, declared)| declared.then_some(name))
        .collect()
}

/// Sends permitted tool calls to downstream servers, and lists their tools.
///
/// Servers start on first use: a stdio server's process is spawned, an HTTP
/// server's connection opened, and the protocol generation found by probing
/// with `server/discover` and falling back to a 2025-era `initialize`
/// session. A connection that has closed is replaced on its next use; a stdio
/// server that keeps exiting soon after it starts is held back for a while
/// instead. Each server has its own request timeout and concurrency limit,
/// and started stdio servers are health-checked in the background.
pub struct Dispatcher {
    inner: Arc<Inner>,
}

struct Inner {
    /// Where `secret:<name>` references in server settings are resolved.
    secrets: std::sync::RwLock<Option<Arc<dyn SecretStore>>>,
    /// What redacts a stdio server's stderr before it is logged.
    stderr: std::sync::RwLock<Option<Arc<dyn LineRedactor>>>,
    /// What one server's tool listing may hold (#162).
    listing: std::sync::RwLock<ListingLimits>,
    servers: HashMap<String, Server>,
    health_interval_ms: AtomicU64,
    health_checks_started: AtomicBool,
    /// The health checks' loop's end, once it has started and ended: `true`
    /// when it panicked (#385, row 10a).
    health_checks_ended: Arc<tokio::sync::watch::Sender<Option<bool>>>,
    /// Progress notifications dropped over the rate or a full queue (#19).
    progress_dropped: AtomicU64,
    /// This dispatcher, as the owner of its stdio servers' process groups.
    owner: u64,
    /// The stdio servers' stderr drains (#140).
    drains: TaskTracker,
}

impl Inner {
    /// What redacts a server's stderr and the messages it sends back.
    fn redactor(&self) -> Option<Arc<dyn LineRedactor>> {
        self.stderr
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

impl fmt::Debug for Dispatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut names: Vec<&str> = self.inner.servers.keys().map(String::as_str).collect();
        names.sort_unstable();
        f.debug_struct("Dispatcher")
            .field("servers", &names)
            .finish_non_exhaustive()
    }
}

impl Dispatcher {
    /// A dispatcher for `servers`. Starts nothing. Refuses (`invalid_config`)
    /// a server name that is not letters, digits, `_` and `-`, a name used
    /// twice, an HTTP URL that is not `http://` or `https://`, an empty
    /// command, `args` or `env` on an HTTP server, `auth` on a stdio one, an
    /// `auth` that is not `secret:<name>`, `auth` over `http://` to a host
    /// that is not loopback (the token would travel in cleartext), a
    /// `secret:` reference whose name is not a valid secret name, a zero
    /// timeout, and a concurrency of zero.
    pub fn new(servers: Vec<ServerConfig>) -> Result<Self, DispatchError> {
        let mut map = HashMap::with_capacity(servers.len());
        for config in servers {
            validate(&config)?;
            if map.contains_key(&config.name) {
                return Err(invalid_config(&config.name, "two servers have this name"));
            }
            map.insert(config.name.clone(), Server::new(config));
        }
        Ok(Self {
            inner: Arc::new(Inner {
                servers: map,
                health_interval_ms: AtomicU64::new(millis(DEFAULT_HEALTH_INTERVAL)),
                health_checks_started: AtomicBool::new(false),
                health_checks_ended: Arc::new(tokio::sync::watch::channel(None).0),
                progress_dropped: AtomicU64::new(0),
                owner: crate::group::owner(),
                drains: TaskTracker::new(),
                secrets: std::sync::RwLock::new(None),
                stderr: std::sync::RwLock::new(None),
                listing: std::sync::RwLock::new(ListingLimits::DEFAULT),
            }),
        })
    }

    /// The store that resolves `secret:<name>` references in servers' `env`
    /// and `auth` (CRD-001), when a server starts. Without one, a server with
    /// such a reference fails to start.
    pub fn with_secrets(self, store: Arc<dyn SecretStore>) -> Self {
        *self
            .inner
            .secrets
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(store);
        self
    }

    /// What redacts each line a stdio server writes on its stderr before
    /// callgate logs it (#103, CRD-003), each progress message before a
    /// client sees it (#19), and each message a server sends back in an
    /// error before it is cut and shown (#133). Without one, they go on as
    /// they are.
    pub fn with_stderr_redactor(self, redactor: Arc<dyn LineRedactor>) -> Self {
        *self
            .inner
            .stderr
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(redactor);
        self
    }

    /// What one server's tool listing may hold (#162); without this, each
    /// limit's default ([`ListingLimits::DEFAULT`]).
    pub fn with_listing_limits(self, limits: ListingLimits) -> Self {
        *self
            .inner
            .listing
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = limits;
        self
    }

    /// How often started stdio servers are health-checked (default 30 s, at
    /// least 10 ms). A server that does not answer is stopped, and the next
    /// request starts it again.
    pub fn with_health_interval(self, interval: Duration) -> Self {
        let interval = interval.max(MIN_HEALTH_INTERVAL);
        self.inner
            .health_interval_ms
            .store(millis(interval), Ordering::Relaxed);
        self
    }

    /// Every tool `server` offers, following pagination. Listing is not a
    /// tool call, so it needs no permit. Each page is one request, bounded by
    /// the server's timeout. Each page is checked against the listing limits
    /// as it arrives (#162): one that passes a limit, or an answer over the
    /// bound on one message, fails the listing (`listing_too_large`) and no
    /// further page is requested.
    pub async fn list_tools(&self, server: &str) -> Result<Vec<Tool>, DispatchError> {
        Ok(self.listing(server).await?.tools)
    }

    /// The server's listing epoch now (CON-005): it moves on with each new
    /// connection, each HTTP session the server ends (#787) and each
    /// `notifications/tools/list_changed` it sends, so a listing taken at an older epoch ([`Listed::epoch`]) is
    /// out of date.
    pub fn list_epoch(&self, server: &str) -> Result<u64, DispatchError> {
        Ok(self.server(server)?.epoch())
    }

    /// `server`'s listing epoch now, when it has a connection the next
    /// request would use: `None` when that request would connect anew, which
    /// moves the epoch. Nothing is started or sent.
    pub async fn live_epoch(&self, server: &str) -> Option<u64> {
        self.server(server).ok()?.live_epoch().await
    }

    /// `server`'s listing epoch once it is connected: connecting, which
    /// moves the epoch when a new connection is made (C2 of the review of
    /// #275). Nothing is sent to the server but the connection's own.
    pub async fn connected_epoch(&self, server: &str) -> Result<u64, DispatchError> {
        let server = self.server(server)?;
        let _lease = self.lease(server).await?;
        Ok(server.epoch())
    }

    /// [`list_tools`](Self::list_tools), with what the server said of how
    /// long the listing may be kept (`ttlMs`, SEP-2549; CON-005). rmcp's
    /// own cache stays off: every call lists the server. A listing that
    /// finds the server's HTTP session ended is asked for once more, from
    /// its first page, on a new connection (#787): a listing changes nothing
    /// on the server. A second ended session fails it (`listing_changed`).
    pub async fn listing(&self, server: &str) -> Result<Listed, DispatchError> {
        let server = self.server(server)?;
        // The first one's lease is gone once it returns, so a server of one
        // slot has it free for the second.
        // Boxed (#783), as every step of a call below: the caller holds the
        // two futures otherwise.
        match crate::boxed(|| self.listed_once(server)).await {
            Err(error) if error.session_ended() => crate::boxed(|| self.listed_once(server)).await,
            listed => listed,
        }
    }

    /// One listing of `server`, on one connection.
    async fn listed_once(&self, server: &Server) -> Result<Listed, DispatchError> {
        let lease = self.lease(server).await?;
        // Once connected, before the first page is asked for: a change
        // while the listing runs makes it out of date at once.
        let epoch = server.epoch();
        let redactor = self.inner.redactor();
        let limits = *self
            .inner
            .listing
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let too_large = |over: Over| {
            DispatchError::too_large(server.name(), &over, &limits, redactor.as_deref())
        };
        let mut tally = Tally::new(limits);
        let mut tools = Vec::new();
        let mut ttl = TtlHint::Absent;
        let mut cache_scope_invalid = false;
        let mut cursor = None;
        for _ in 0..MAX_TOOL_PAGES {
            let params = cursor
                .take()
                .map(|cursor| PaginatedRequestParams::default().with_cursor(Some(cursor)));
            let out = Outgoing::new(&lease.oversized);
            let page = request(
                server,
                server.timeout(),
                redactor.as_deref(),
                &out,
                list_page(&lease.peer, &out, params),
            )
            .await?
            .map_err(|ended| match ended {
                Ended::TooLarge => too_large(Over::Message),
                Ended::NotAllowed(url) => DispatchError::not_allowed(server.name(), &url),
                Ended::Redirected(status) => DispatchError::redirected(server.name(), status),
                Ended::Refused(refusal) => {
                    refused_answer(server.name(), &refusal, redactor.as_deref())
                }
                Ended::Unreadable => DispatchError::unreadable(server.name()),
            })?;
            let Page {
                page,
                ttl: hint,
                cache_scope_invalid: bad_scope,
            } = page;
            ttl = ttl.and(hint);
            cache_scope_invalid |= bad_scope;
            tally.page(&page.tools).map_err(too_large)?;
            tools.extend(page.tools);
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                // #269: before 2025-06-18 a tool has no `outputSchema`,
                // whatever the server sends.
                None => {
                    return Ok(Listed {
                        tools: listed_tools(revision(&lease.peer), tools),
                        ttl,
                        epoch,
                        epoch_after: server.epoch(),
                        cache_scope_invalid,
                    });
                }
            }
        }
        Err(DispatchError::new(
            "protocol_error",
            Some(server.name()),
            format!("the tool list goes on past {MAX_TOOL_PAGES} pages"),
        ))
    }

    /// Sends `call` (`<server>.<tool>`) downstream. The permit is consumed:
    /// one permit, one call. A call for another tool than the permit's
    /// (`tool_mismatch`), or with other arguments (`args_mismatch`), is
    /// refused before anything leaves the process. A tool that reports an error (`isError: true`)
    /// is an `Ok` result. A call whose server dies under it fails
    /// (`server_unavailable`) and is not sent again: its outcome is unknown.
    pub async fn call(&self, permit: Permit, call: Call) -> Result<CallToolResult, DispatchError> {
        self.call_reporting(permit, call, None).await
    }

    /// [`call`](Self::call), with the server's `notifications/progress` for
    /// it sent to `progress` (decision on #19): at most
    /// [`MAX_PER_SECOND`](crate::MAX_PER_SECOND) a second, the excess
    /// dropped and counted, each message redacted by the stderr redactor,
    /// its control characters escaped, and cut at
    /// [`MAX_MESSAGE_CHARS`](crate::MAX_MESSAGE_CHARS) characters. Those
    /// that arrive before the answer are sent before it returns. Without
    /// `progress`, the server's notifications go nowhere.
    pub async fn call_reporting(
        &self,
        permit: Permit,
        call: Call,
        progress: Option<&dyn ProgressSink>,
    ) -> Result<CallToolResult, DispatchError> {
        self.call_sending::<Infallible>(permit, call, progress, None, None)
            .await
            .map_err(|error| match error {
                CallError::Dispatch(error) => error,
                CallError::Check(never) => match never {},
            })
    }

    /// [`call_reporting`](Self::call_reporting), telling `sent` once the
    /// request is handed to the server's connection: from then on it goes
    /// out even if this future is dropped (and its drop then sends
    /// `notifications/cancelled`). A call that ends before that, refused or
    /// failed on the way, drops `sent` untold. A script's batch delivers
    /// none of its refusals before each of its allowed calls is out (F1 of
    /// the re-check of #285).
    ///
    /// `recheck` checks the call's tool as its server lists it now, and gives
    /// the listing epoch it was checked at, or why the call is refused (#787;
    /// the rulings 8252908544 and 8253056035 on #791). It gets no permit and
    /// sends no call. It is asked:
    ///
    /// - before the first POST, when the server's listing epoch moved since
    ///   the call's tool was checked, whatever moved it: nothing was sent;
    /// - after the first POST, when that POST was answered 404 for its
    ///   session: the server did not take the call.
    ///
    /// The call then goes out at that epoch, or not at all. So it has two
    /// checks and two POSTs at most, and nothing but that 404 brings the
    /// second POST, which ends the call whatever it ends with. The server's
    /// timeout, counted from the first POST, bounds the whole. With no
    /// `recheck`, a call whose epoch moved is refused (`listing_changed`),
    /// and none is sent again.
    pub async fn call_sending<E>(
        &self,
        permit: Permit,
        call: Call,
        progress: Option<&dyn ProgressSink>,
        sent: Option<tokio::sync::oneshot::Sender<()>>,
        recheck: Option<Recheck<'_, E>>,
    ) -> Result<CallToolResult, CallError<E>> {
        // data.md, "Dispatcher", step 1: the call must be the permitted one,
        // the same tool (#30) with the same arguments.
        let server = call.tool().split_once('.').map(|(server, _)| server);
        if permit.tool() != call.tool() {
            return Err(DispatchError::new(
                "tool_mismatch",
                server,
                format!(
                    "the permit was issued for `{}`, not for `{}`",
                    permit.tool(),
                    call.tool()
                ),
            )
            .into());
        }
        if args_hash(call.args()) != *permit.args_hash() {
            return Err(DispatchError::new(
                "args_mismatch",
                server,
                format!(
                    "the arguments of `{}` are not the ones its permit was issued for",
                    call.tool()
                ),
            )
            .into());
        }
        let (server_name, tool) = split_tool(call.tool())?;
        let server = self.server(server_name)?;
        let arguments = match call.args() {
            Value::Object(arguments) => Some(arguments.clone()),
            Value::Null => None,
            other => {
                return Err(DispatchError::new(
                    "invalid_arguments",
                    Some(server_name),
                    format!(
                        "the arguments of `{}` must be a JSON object, not {}",
                        call.tool(),
                        json_kind(other)
                    ),
                )
                .into());
            }
        };

        // A stored one-call run's claim has this long left before its send
        // (B of the review of #396): past it, the call is not sent. With
        // none left, it is not sent even to a free server (N1 of the review
        // of `7f02e192`): a timeout polls its future once before its
        // deadline.
        // A call whose answer may be waited for no time at all (a zero bound
        // from N9's stored timeout) is not sent either: a send bounded by
        // zero could reach the server and still be reported `timeout` (Z of
        // the architect's review of #396 at `d3c445c1`).
        if call.timeout_bound().is_some_and(|bound| bound.is_zero())
            || call.send_wait().is_some_and(|wait| wait.is_zero())
        {
            return Err(DispatchError::not_sent_in_time(server_name).into());
        }
        // A resumed one-call run's send is bounded by the timeout its claim's
        // lease was measured by, when that is shorter (N9 of the review of
        // `34b9457c`).
        let timeout = call
            .timeout_bound()
            .map_or(server.timeout(), |bound| bound.min(server.timeout()));
        let send_by = call.send_wait().map(|wait| Instant::now() + wait);
        let mut lease = match send_by {
            Some(by) => tokio::time::timeout_at(by, crate::boxed(|| self.lease(server)))
                .await
                .map_err(|_| DispatchError::not_sent_in_time(server_name))??,
            None => crate::boxed(|| self.lease(server)).await?,
        };
        // C2 of the review of #275: its tool was checked at a listing epoch.
        // A reconnect in this lease, or a `list_changed` since, moved it,
        // and the call is not sent on a listing that is out of date.
        if let Some(expected) = call.listing_epoch()
            && server.epoch() != expected
        {
            let Some(recheck) = recheck else {
                return Err(DispatchError::listing_changed(
                    server_name,
                    "the server's tools may have changed since the call's tool was checked",
                )
                .into());
            };
            // The check lists the server, which takes a slot of its own.
            drop(lease);
            let by = send_by.unwrap_or_else(|| Instant::now() + timeout);
            lease = crate::boxed(|| self.lease_checked(server, recheck, by)).await?;
        }
        let mut params = CallToolRequestParams::new(tool.to_owned());
        if let Some(arguments) = arguments {
            params = params.with_arguments(arguments);
        }
        let mut meta = RequestMetaObject::new();
        // JRN-004: the key goes downstream on every call, so a server that
        // honours it can deduplicate a call callgate sent but never saw
        // complete.
        if let Some(key) = call.key() {
            meta.0.0.insert(
                IDEMPOTENCY_KEY_META.to_owned(),
                Value::String(key.to_owned()),
            );
        }
        // The call span's trace context (JRN-006), when telemetry is on.
        if let Some(traceparent) = call.trace_context() {
            meta.0.0.insert(
                "traceparent".to_owned(),
                Value::String(traceparent.to_owned()),
            );
        }
        if !meta.0.0.is_empty() {
            params.meta = Some(meta);
        }

        let deadline = Instant::now() + timeout;
        let again = params.clone();
        let first =
            crate::boxed(|| self.post(server, lease, params, timeout, progress, sent)).await;
        // The allow list of what is sent again, one entry long: the POST's
        // own 404 for its session says that the server did not take it.
        let recheck = match (&first, recheck) {
            (Err(error), Some(recheck)) if error.session_ended() => recheck,
            _ => return Ok(first?),
        };
        // `post` took the first lease, so its slot is free again.
        let lease = crate::boxed(|| self.lease_checked(server, recheck, deadline)).await?;
        tracing::info!(
            server = %server_name,
            tool,
            "the server ended its session; the call went out on a new one, once its tool was \
             checked there"
        );
        let left = deadline.saturating_duration_since(Instant::now());
        crate::boxed(|| self.post(server, lease, again, left, progress, None))
            .await
            .map_err(|error| match error.code() {
                "timeout" => timed_out_after(server_name, timeout, error.unreadable_lines()).into(),
                _ => error.into(),
            })
    }

    /// `recheck`'s answer, then a lease of `server` at the listing epoch it
    /// gave, both by `by`. Past it, the call is not sent. No lease of the
    /// caller's may be held: the check lists the server.
    async fn lease_checked<'s, E>(
        &self,
        server: &'s Server,
        recheck: Recheck<'_, E>,
        by: Instant,
    ) -> Result<Lease<'s>, CallError<E>> {
        let name = server.name();
        let checked = async {
            let epoch = recheck().await.map_err(CallError::Check)?;
            let lease =
                crate::boxed(|| self.lease(server))
                    .await
                    .map_err(|error| match error.code() {
                        "stopping" | "not_allowed" => error,
                        // Whatever kept it from connecting, the call was not sent.
                        _ => DispatchError::listing_changed(name, error.message()),
                    })?;
            if server.epoch() != epoch {
                return Err(DispatchError::listing_changed(
                    name,
                    "the server's tools may have changed again since they were checked",
                )
                .into());
            }
            Ok(lease)
        };
        match tokio::time::timeout_at(by, checked).await {
            // A timeout polls its future once more at its deadline.
            Ok(Ok(_)) if Instant::now() >= by => Err(DispatchError::check_too_long(name).into()),
            Ok(checked) => checked,
            Err(_) => Err(DispatchError::check_too_long(name).into()),
        }
    }

    /// One `tools/call` on `lease`, answered within `timeout`: one POST to an
    /// HTTP server. The lease ends with it.
    async fn post(
        &self,
        server: &Server,
        lease: Lease<'_>,
        params: CallToolRequestParams,
        timeout: Duration,
        progress: Option<&dyn ProgressSink>,
        sent: Option<tokio::sync::oneshot::Sender<()>>,
    ) -> Result<CallToolResult, DispatchError> {
        let server_name = server.name();
        let tool = params.name.to_string();
        let redactor = self.inner.redactor();
        // Dropping the request on a timeout sends `notifications/cancelled`.
        // An answer over the bound on one message fails the call at once
        // (#170).
        // A POST redirected to a URL `[servers]` does not admit fails the call
        // the same way, and nothing is sent there (CON-006).
        let ended = |ended: Ended| match ended {
            Ended::TooLarge => DispatchError::new(
                "message_too_large",
                Some(server_name),
                format!(
                    "its answer is over the {} MiB bound on one message",
                    crate::MAX_MESSAGE_BYTES / 1_048_576
                ),
            ),
            Ended::NotAllowed(url) => DispatchError::not_allowed(server_name, &url),
            Ended::Redirected(status) => DispatchError::redirected(server_name, status),
            Ended::Refused(refusal) => refused_answer(server_name, &refusal, redactor.as_deref()),
            Ended::Unreadable => DispatchError::unreadable(server_name),
        };
        let out = Outgoing::new(&lease.oversized);
        let response = match progress {
            None => request(
                server,
                timeout,
                redactor.as_deref(),
                &out,
                call_once(&lease.peer, &out, params, sent),
            )
            .await?
            .map_err(ended)?,
            Some(sink) => {
                let redactor = self
                    .inner
                    .stderr
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone();
                let followed = call_followed(
                    &lease.peer,
                    &lease.routes,
                    &out,
                    params,
                    sink,
                    redactor.as_deref(),
                    sent,
                );
                // Boxed (#783): every call's future holds it otherwise.
                let (response, dropped) =
                    crate::boxed(|| request(server, timeout, redactor.as_deref(), &out, followed))
                        .await?
                        .map_err(ended)?;
                if dropped > 0 {
                    self.inner
                        .progress_dropped
                        .fetch_add(dropped, Ordering::Relaxed);
                    tracing::debug!(
                        server = %server_name,
                        tool,
                        dropped,
                        "progress notifications past 10 a second were dropped"
                    );
                }
                response
            }
        };
        match response {
            // #269: before 2025-06-18 a result is read from its `content`
            // only, whatever the server sends.
            CallToolResponse::Complete(result) => Ok(answered(revision(&lease.peer), result)),
            CallToolResponse::InputRequired(_) => Err(unsupported_response(
                server_name,
                "the server asked for input during the call",
            )),
            CallToolResponse::Task(_) => Err(unsupported_response(
                server_name,
                "the server answered with a task to poll",
            )),
            _ => Err(unsupported_response(
                server_name,
                "the server answered with a response kind callgate does not know",
            )),
        }
    }

    /// Starts `server` if it is not running and lists its tools, as
    /// `callgate doctor` checks it (DX-005): the protocol revision its
    /// connection negotiated, how many tools it offers, how long the
    /// listing took, and what it declares that callgate does not pass on
    /// (#381). Each step is bounded by the server's timeout.
    pub async fn probe(&self, name: &str) -> Result<Answer, DispatchError> {
        let server = self.server(name)?;
        let (revision, not_passed_on, oversized) = {
            let lease = self.lease(server).await?;
            let info = lease.peer.peer_info();
            (
                info.as_ref()
                    .and_then(|info| Revision::of(&info.protocol_version)),
                info.as_ref()
                    .map(|info| not_passed_on(&info.capabilities))
                    .unwrap_or_default(),
                Arc::clone(&lease.oversized),
            )
        };
        let began = std::time::Instant::now();
        let Listed { tools, ttl, .. } = self.listing(name).await?;
        Ok(Answer {
            revision,
            tools: tools.len(),
            round_trip: began.elapsed(),
            listed: tools,
            ttl,
            not_passed_on,
            unreadable_lines: oversized.unreadable_lines(),
        })
    }

    /// The request timeout of `server`, if there is such a server.
    pub fn timeout(&self, server: &str) -> Option<Duration> {
        self.inner.servers.get(server).map(Server::timeout)
    }

    /// How many of the servers' progress notifications were dropped so far:
    /// past [`MAX_PER_SECOND`](crate::MAX_PER_SECOND) a second for their
    /// call, or while its queue was full.
    pub fn progress_dropped(&self) -> u64 {
        self.inner.progress_dropped.load(Ordering::Relaxed)
    }

    /// Checks `server` now: `ping` on a 2025-era connection, `server/discover`
    /// on a 2026-07-28 one, bounded by the server's timeout. A server that
    /// does not answer is stopped, and the next request starts it again. A
    /// server that was never started is reported as such, and not started.
    pub async fn health(&self, server: &str) -> Result<Health, DispatchError> {
        let redactor = self.inner.redactor();
        let server = self.server(server)?;
        let health = server.health(redactor.as_deref()).await;
        // A server that ended its session answered. Whether it is healthy,
        // a new connection says (#787), once.
        if !matches!(&health, Health::Unhealthy { reason } if reason == SESSION_ENDED) {
            return Ok(health);
        }
        match self.lease(server).await {
            Ok(lease) => drop(lease),
            Err(error) => {
                return Ok(Health::Unhealthy {
                    reason: error.message().to_owned(),
                });
            }
        }
        Ok(server.health(redactor.as_deref()).await)
    }

    /// Stops every started server: closes connections and ends stdio
    /// servers' process groups (#138). A stdio server whose input closes
    /// has [`SERVER_STOP_GRACE`](crate::SERVER_STOP_GRACE) to exit; then its
    /// group gets SIGTERM, and SIGKILL after another grace. The groups of
    /// servers that failed to start are ended too. Returns once they are
    /// gone and what they wrote on stderr is logged.
    ///
    /// It is final (#383, criterion 7; A of the review of #388): from its
    /// start, the dispatcher gives no lease and starts no server, and every
    /// request is refused with `stopping` and sends nothing. A start under
    /// way when it begins finishes first, and its server is stopped here.
    pub async fn shutdown(&self) {
        let mut stopping = JoinSet::new();
        for server in self.inner.servers.values() {
            if let Some(connection) = server.take_for_shutdown().await {
                stopping.spawn(connection.stop());
            }
        }
        while stopping.join_next().await.is_some() {}
        crate::group::stop_owned(self.inner.owner).await;
        // Each stderr drain reaches end of file once its group is gone, and
        // logs the lines still in the pipe (#140). The grace bounds the wait
        // for a process that left its group and still holds the pipe.
        self.inner.drains.close();
        let _ = tokio::time::timeout(crate::SERVER_STOP_GRACE, self.inner.drains.wait()).await;
    }

    fn server(&self, name: &str) -> Result<&Server, DispatchError> {
        self.inner.servers.get(name).ok_or_else(|| {
            DispatchError::new("unknown_server", Some(name), "no server has this name")
        })
    }

    async fn lease<'s>(
        &self,
        server: &'s Server,
    ) -> Result<crate::connection::Lease<'s>, DispatchError> {
        let secrets = self
            .inner
            .secrets
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let stderr = self
            .inner
            .stderr
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let start = Start {
            secrets: secrets.as_deref(),
            stderr: stderr.as_ref(),
            owner: self.inner.owner,
            drains: &self.inner.drains,
        };
        let lease = server.lease(start).await?;
        self.start_health_checks();
        Ok(lease)
    }

    /// Starts the background health checks, once, when the first server
    /// starts (inside the runtime; `new` may run outside one).
    fn start_health_checks(&self) {
        if self
            .inner
            .health_checks_started
            .swap(true, Ordering::AcqRel)
        {
            return;
        }
        let checks = tokio::spawn(health_checks(Arc::downgrade(&self.inner)));
        let ended = Arc::clone(&self.inner.health_checks_ended);
        tokio::spawn(async move {
            let panicked = match checks.await {
                Ok(()) => false,
                Err(joined) => joined.is_panic(),
            };
            ended.send_replace(Some(panicked));
        });
    }

    /// The health checks' loop's end: pending until it has started (with
    /// the first server's lease) and ended; `true` when it panicked. A
    /// member of `serve`'s set (#385, row 10a). Once the dispatcher is gone
    /// it resolves as ended, not panicked.
    pub fn health_checks_ended(&self) -> impl Future<Output = bool> + Send + 'static {
        let mut ended = self.inner.health_checks_ended.subscribe();
        async move {
            match ended.wait_for(Option::is_some).await {
                Ok(ended) => ended.unwrap_or(false),
                Err(_) => false,
            }
        }
    }
}

/// Every interval, checks each running stdio server, until the dispatcher
/// is dropped.
async fn health_checks(inner: Weak<Inner>) {
    crate::test_hooks::panic_member_if_asked("health-checks");
    loop {
        let Some(interval) = inner
            .upgrade()
            .map(|inner| Duration::from_millis(inner.health_interval_ms.load(Ordering::Relaxed)))
        else {
            return;
        };
        let interval = crate::test_hooks::health_interval().unwrap_or(interval);
        tokio::time::sleep(interval).await;
        let Some(dispatcher) = inner.upgrade() else {
            return;
        };
        // In parallel, so one hung server does not delay the others' checks.
        let mut checks = JoinSet::new();
        let mut names = std::collections::HashMap::new();
        for (name, server) in &dispatcher.servers {
            if server.is_stdio() && server.is_running().await {
                let dispatcher = Arc::clone(&dispatcher);
                let name = name.clone();
                let checked = name.clone();
                let task = checks.spawn(async move {
                    crate::test_hooks::panic_first_check_if_asked();
                    if let Some(server) = dispatcher.servers.get(&checked) {
                        server.health(dispatcher.redactor().as_deref()).await;
                    }
                });
                names.insert(task.id(), name);
            }
        }
        drop(dispatcher);
        // A check that panicked is recovered on purpose, not silently
        // (#385, row 10b): logged with its server's name, only whether it
        // panicked (#43), and counted as failed, so its server stops and the
        // next lease starts it again.
        while let Some(joined) = checks.join_next_with_id().await {
            let Err(failed) = joined else {
                continue;
            };
            let Some(name) = names.get(&failed.id()) else {
                continue;
            };
            let reason = format!(
                "the health check: {}",
                callgate_proto::text::join_error_text(failed.is_panic())
            );
            tracing::warn!(server = %name, reason, "a health check ended");
            if let Some(inner) = inner.upgrade()
                && let Some(server) = inner.servers.get(name)
            {
                server.check_failed(&reason).await;
            }
        }
    }
}

/// The revision `peer`'s connection negotiated, if it is one callgate
/// accepts.
fn revision(peer: &Peer<RoleClient>) -> Option<Revision> {
    peer.peer_info()
        .and_then(|info| Revision::of(&info.protocol_version))
}

/// Whether a connection of `revision` has structured output (2025-06-18
/// on, #269). Fail-safe: a connection with no revision callgate knows has
/// none, though callgate never keeps such a connection.
fn structured(revision: Option<Revision>) -> bool {
    revision.is_some_and(Revision::has_structured_output)
}

/// `tools` as a server of `revision` lists them: without `outputSchema`
/// before structured output (#269), so a stub types the result as unknown.
fn listed_tools(revision: Option<Revision>, mut tools: Vec<Tool>) -> Vec<Tool> {
    if !structured(revision) {
        for tool in &mut tools {
            tool.output_schema = None;
        }
    }
    tools
}

/// `result` as a server of `revision` answers it: without
/// `structuredContent` before structured output (#269), so it is read from
/// its `content` only.
fn answered(revision: Option<Revision>, mut result: CallToolResult) -> CallToolResult {
    if !structured(revision) {
        result.structured_content = None;
    }
    result
}

/// One `tools/call` on `peer` whose progress notifications go to `sink`, as
/// [`Dispatcher::call_reporting`] says, and how many of them were dropped.
/// Dropped before its answer (the timeout), it sends
/// `notifications/cancelled`, as `call_tool_once` does.
async fn call_followed(
    peer: &Peer<RoleClient>,
    routes: &Arc<Routes>,
    out: &Outgoing<'_>,
    params: CallToolRequestParams,
    sink: &dyn ProgressSink,
    redactor: Option<&dyn LineRedactor>,
    sent: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<Result<(CallToolResponse, u64), Ended>, ServiceError> {
    // Before the send: a line that comes once it is out is counted for it
    // (#453; point 1 of the architect's 8245698866 on #782).
    out.sending();
    let handle = peer
        .send_request_with_option(
            ClientRequest::CallToolRequest(CallToolRequest::new(params)),
            PeerRequestOptions::no_options(),
        )
        .await?;
    if let Some(sent) = sent {
        let _ = sent.send(());
    }
    let mut route = routes.follow(handle.progress_token.clone());
    let mut abandoned = Abandoned {
        peer: peer.clone(),
        id: Some(handle.id.clone()),
    };
    let mut forward = Forward::new(sink, redactor);
    let id = handle.id.clone();
    let answer = handle.await_response();
    tokio::pin!(answer);
    let too_large = out.oversized.answered(&id);
    tokio::pin!(too_large);
    let answer = loop {
        tokio::select! {
            // What came before the answer goes before it; an answer over the
            // bound fails the call at once, as in `list_page`.
            biased;
            Some(notification) = route.updates.recv() => forward.pass(notification).await,
            why = &mut too_large => return Ok(Err(why)),
            answer = &mut answer => break answer,
        }
    };
    while let Ok(notification) = route.updates.try_recv() {
        forward.pass(notification).await;
    }
    abandoned.id = None;
    let dropped = forward.dropped + route.dropped();
    Ok(Ok((call_response(answer?)?, dropped)))
}

/// What a server's answer to `tools/call` is, as rmcp's `call_tool_once`
/// reads it.
fn call_response(answer: ServerResult) -> Result<CallToolResponse, ServiceError> {
    match answer {
        ServerResult::CallToolResult(result) => Ok(CallToolResponse::Complete(result)),
        ServerResult::InputRequiredResult(result) => Ok(CallToolResponse::InputRequired(result)),
        ServerResult::CreateTaskResult(result) => Ok(CallToolResponse::Task(result)),
        _ => Err(ServiceError::UnexpectedResponse),
    }
}

/// One `tools/call`, as rmcp's `call_tool_once` sends it, or why the
/// transport ended it: its answer over the bound on one message (#170), or
/// its redirect refused (CON-006).
async fn call_once(
    peer: &Peer<RoleClient>,
    out: &Outgoing<'_>,
    params: CallToolRequestParams,
    sent: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<Result<CallToolResponse, Ended>, ServiceError> {
    // Before the send: a line that comes once it is out is counted for it
    // (#453; point 1 of the architect's 8245698866 on #782).
    out.sending();
    let handle = peer
        .send_request_with_option(
            ClientRequest::CallToolRequest(CallToolRequest::new(params)),
            PeerRequestOptions::no_options(),
        )
        .await?;
    // Handed to the connection: it goes out (`call_sending`).
    if let Some(sent) = sent {
        let _ = sent.send(());
    }
    let mut abandoned = Abandoned {
        peer: peer.clone(),
        id: Some(handle.id.clone()),
    };
    let id = handle.id.clone();
    let answer = tokio::select! {
        biased;
        why = out.oversized.answered(&id) => return Ok(Err(why)),
        answer = handle.await_response() => answer,
    };
    abandoned.id = None;
    Ok(Ok(call_response(answer?)?))
}

/// The check of a call's tool that [`Dispatcher::call_sending`] asks for
/// before it sends the call to a server whose tools may have changed: the
/// server's tool as it is listed now, against its pin and against the
/// definition the call was decided with. It gives the listing epoch of that
/// listing, or why the call is refused.
pub type Recheck<'a, E> = &'a (dyn Fn() -> Checking<'a, E> + Send + Sync);

/// One [`Recheck`], under way.
pub type Checking<'a, E> = Pin<Box<dyn Future<Output = Result<u64, E>> + Send + 'a>>;

/// Why [`Dispatcher::call_sending`] has no tool result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError<E> {
    /// The dispatcher's own reason.
    Dispatch(DispatchError),
    /// The [`Recheck`]'s: the call was not made.
    Check(E),
}

impl<E> From<DispatchError> for CallError<E> {
    fn from(error: DispatchError) -> Self {
        CallError::Dispatch(error)
    }
}

/// What a server said of how long its listing may be kept: a page's
/// `ttlMs` (SEP-2549; CON-005).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TtlHint {
    /// No `ttlMs`.
    Absent,
    /// `ttlMs`, in milliseconds; 0 says not to keep it. A negative one is
    /// 0, as SEP-2549 says a client should read it, and one past `u64` is
    /// `u64::MAX`; the caller cuts it to its cap.
    Ms(u64),
    /// A `ttlMs` that is no integer (`1.5`, `60000.0`, `"60s"`): it counts
    /// as absent, and the caller warns of it.
    Invalid,
}

impl TtlHint {
    /// The hint of a listing whose pages said `self` and then `next`: one
    /// that is not a hint wins, so it is warned of, then the shortest.
    fn and(self, next: TtlHint) -> TtlHint {
        match (self, next) {
            (TtlHint::Invalid, _) | (_, TtlHint::Invalid) => TtlHint::Invalid,
            (TtlHint::Ms(a), TtlHint::Ms(b)) => TtlHint::Ms(a.min(b)),
            (TtlHint::Ms(ms), TtlHint::Absent) | (TtlHint::Absent, TtlHint::Ms(ms)) => {
                TtlHint::Ms(ms)
            }
            (TtlHint::Absent, TtlHint::Absent) => TtlHint::Absent,
        }
    }
}

/// One listing of a server: every tool it offers, and its `ttlMs`.
#[derive(Debug, Clone)]
pub struct Listed {
    /// The tools, as [`Dispatcher::list_tools`] gives them.
    pub tools: Vec<Tool>,
    /// What the server said of how long the listing may be kept.
    pub ttl: TtlHint,
    /// The server's listing epoch ([`Dispatcher::list_epoch`]) as the
    /// listing began, once connected.
    pub epoch: u64,
    /// The server's listing epoch as the listing ended: a call on a tool of
    /// this listing is sent only at it (C2 of the review of #275). It is
    /// later than [`epoch`](Self::epoch) when a `list_changed` came during
    /// the listing, which makes the listing out of date for later requests.
    pub epoch_after: u64,
    /// Whether a page's `cacheScope` was neither `public` nor `private`:
    /// it counts as absent, which is private, and the caller warns of it
    /// (C4 of the review of #275).
    pub cache_scope_invalid: bool,
}

/// One `tools/list` page as callgate takes it (CON-005): its tools, and its
/// hints.
#[derive(Debug, Clone)]
pub struct Page {
    /// The page, typed.
    pub page: ListToolsResult,
    /// Its `ttlMs`.
    pub ttl: TtlHint,
    /// Whether its `cacheScope` was neither `public` nor `private`.
    pub cache_scope_invalid: bool,
}

/// `result`, a server's answer to `tools/list`, as callgate takes it: rmcp's
/// typing, or, for a page whose hints rmcp cannot type, callgate's own
/// ([`untyped_page`]). `None` when it is no listing. The fuzz target
/// `tools_list_pages` reads pages through it (C7 of the review of #275).
pub fn page_of(result: ServerResult) -> Option<Page> {
    match result {
        ServerResult::ListToolsResult(page) => {
            let ttl = page.ttl_ms.map_or(TtlHint::Absent, TtlHint::Ms);
            Some(Page {
                page,
                ttl,
                cache_scope_invalid: false,
            })
        }
        ServerResult::CustomResult(custom) => untyped_page(&custom.0),
        _ => None,
    }
}

/// A `tools/list` answer rmcp could not type, read from its JSON: a `ttlMs`
/// or `cacheScope` that is not one makes rmcp give the whole result
/// untyped (its results are untagged), so the hints are taken out and read
/// here, and the page is typed without them. Each hint is read on its own
/// (C4 of the review of #275): an integer `ttlMs` is kept beside a bad
/// `cacheScope`, a negative one is 0, and only a `ttlMs` that is no integer
/// is invalid; a `cacheScope` that is neither `public` nor `private` (`""`
/// and `null` are absent, as rmcp reads them) counts as absent. `None` when
/// it is no listing even so.
fn untyped_page(value: &serde_json::Value) -> Option<Page> {
    use serde_json::Value;
    let mut value = value.clone();
    let fields = value.as_object_mut()?;
    let ttl = match fields.remove("ttlMs") {
        None | Some(Value::Null) => TtlHint::Absent,
        Some(Value::Number(n)) => match (n.as_i64(), n.as_u64()) {
            (Some(ms), _) => TtlHint::Ms(u64::try_from(ms).unwrap_or(0)),
            (None, Some(ms)) => TtlHint::Ms(ms),
            // An integer too large for either keeps its text (the workspace
            // builds serde_json with `arbitrary_precision`): one past `u64`
            // is kept as `u64::MAX`, for the caller to cut to its cap, and
            // one below `i64` is 0 (C4). `1e30` is no integer.
            (None, None) => match whole_number_sign(&n.to_string()) {
                Some(Sign::Negative) => TtlHint::Ms(0),
                Some(Sign::Positive) => TtlHint::Ms(u64::MAX),
                None => TtlHint::Invalid,
            },
        },
        Some(_) => TtlHint::Invalid,
    };
    let cache_scope_invalid = match fields.remove("cacheScope") {
        None | Some(Value::Null) => false,
        Some(Value::String(scope)) => !matches!(scope.as_str(), "" | "public" | "private"),
        Some(_) => true,
    };
    let page: ListToolsResult = serde_json::from_value(value).ok()?;
    Some(Page {
        page,
        ttl,
        cache_scope_invalid,
    })
}

/// The sign of a JSON number written as a whole number (`-?[0-9]+`); `None`
/// for one with a fraction or an exponent.
fn whole_number_sign(text: &str) -> Option<Sign> {
    let (sign, digits) = match text.strip_prefix('-') {
        Some(digits) => (Sign::Negative, digits),
        None => (Sign::Positive, text),
    };
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())).then_some(sign)
}

/// Whether a whole number is below zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sign {
    Negative,
    Positive,
}

/// One `tools/list` page, with its `ttlMs`, or why the transport ended it:
/// its answer over the bound on one message, which rmcp drops (#162), or
/// its redirect refused (CON-006).
async fn list_page(
    peer: &Peer<RoleClient>,
    out: &Outgoing<'_>,
    params: Option<PaginatedRequestParams>,
) -> Result<Result<Page, Ended>, ServiceError> {
    let request = ListToolsRequest {
        method: Default::default(),
        params,
        extensions: Default::default(),
    };
    // Before the send: a line that comes once it is out is counted for it
    // (#453; point 1 of the architect's 8245698866 on #782).
    out.sending();
    let handle = peer
        .send_request_with_option(
            ClientRequest::ListToolsRequest(request),
            PeerRequestOptions::no_options(),
        )
        .await?;
    let mut abandoned = Abandoned {
        peer: peer.clone(),
        id: Some(handle.id.clone()),
    };
    let id = handle.id.clone();
    let answer = tokio::select! {
        // First: an answer over the bound may also come as an error for
        // the request (HTTP), which must not pass for the server's own.
        biased;
        // The server answered over the bound, and the answer was dropped.
        // rmcp may still hold the request: `abandoned`'s cancellation lets
        // it go (the server, which answered, ignores it).
        why = out.oversized.answered(&id) => return Ok(Err(why)),
        answer = handle.await_response() => answer,
    };
    abandoned.id = None;
    // rmcp reads `cacheScope: ""` as none; the transport saw it (C4 (d) of
    // the review of #275), and it is warned of as any other bad scope.
    let empty_scope = out.oversized.take_empty_cache_scope(&id);
    page_of(answer?)
        .map(|mut page| {
            page.cache_scope_invalid |= empty_scope;
            Ok(page)
        })
        .ok_or(ServiceError::UnexpectedResponse)
}

/// A request given up before its answer: dropped with its `id` still set,
/// it tells the server with `notifications/cancelled`.
struct Abandoned {
    peer: Peer<RoleClient>,
    id: Option<RequestId>,
}

impl Drop for Abandoned {
    fn drop(&mut self) {
        let Some(id) = self.id.take() else {
            return;
        };
        let peer = self.peer.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let reason = "request abandoned by the caller".to_owned();
                let _ = peer
                    .notify_cancelled(CancelledNotificationParam::new(Some(id), Some(reason)))
                    .await;
            });
        }
    }
}

/// What one request the dispatcher sends to a server carries (#453): its
/// connection's record of the requests its transport ended, and the
/// connection's count of the lines it could not read just before the send,
/// so a `timeout` says how many came in the request's time. The request is
/// known to the line reader from when the transport takes it to send, before
/// its first byte is written (`Oversized::sending`), since its id is known
/// only once rmcp has numbered it (point 1 of the architect's 8245698866 on
/// #782).
#[derive(Debug)]
struct Outgoing<'o> {
    oversized: &'o Oversized,
    mark: std::sync::OnceLock<u64>,
}

impl<'o> Outgoing<'o> {
    fn new(oversized: &'o Oversized) -> Self {
        Self {
            oversized,
            mark: std::sync::OnceLock::new(),
        }
    }

    /// The request is about to be sent.
    fn sending(&self) {
        let _ = self.mark.set(self.oversized.unreadable_lines());
    }

    /// The lines that came since just before it was sent: none when it was
    /// not.
    fn lines_since(&self) -> u64 {
        self.mark.get().map_or(0, |at| {
            self.oversized.unreadable_lines().saturating_sub(*at)
        })
    }
}

/// One request to `server`, bounded by `timeout`: its own timeout, or a
/// shorter bound the call carries. A request that times out says how many
/// lines its connection could not read from just before its send to its end
/// (`out`; #453).
async fn request<T>(
    server: &Server,
    timeout: Duration,
    redactor: Option<&dyn LineRedactor>,
    out: &Outgoing<'_>,
    request: impl Future<Output = Result<T, ServiceError>>,
) -> Result<T, DispatchError> {
    match tokio::time::timeout(timeout, request).await {
        Ok(result) => result.map_err(|error| service_error(server.name(), error, redactor)),
        Err(_) => Err(timed_out_after(server.name(), timeout, out.lines_since())),
    }
}

/// Whether `name` may be passed through by `env_inherit`: an environment
/// variable name, `[A-Z_][A-Z0-9_]*`, that is not one of callgate's own
/// (`CALLGATE_*`, which hold its secrets and settings).
pub fn inheritable(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_uppercase() || first == '_')
        && chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && !name.starts_with("CALLGATE_")
}

fn validate(config: &ServerConfig) -> Result<(), DispatchError> {
    let name = config.name.as_str();
    if !is_server_name(name) {
        return Err(invalid_config(
            name,
            "a server name uses letters, digits, `_` and `-`",
        ));
    }
    if let Some(setting) = config.misplaced_setting {
        let applies = if matches!(setting, "auth" | "headers") {
            "HTTP servers, and this is a stdio server (give it the secret through `env`)"
        } else {
            "stdio servers, and this is an HTTP server"
        };
        return Err(invalid_config(
            name,
            format!("`{setting}` applies to {applies}"),
        ));
    }
    let references = match &config.transport {
        Transport::Stdio { env, inherit, .. } => {
            if let Some(bad) = inherit.iter().find(|n| !inheritable(n)) {
                return Err(invalid_config(
                    name,
                    format!(
                        "`env_inherit` names `{bad}`: only environment variable names \
                         (`[A-Z_][A-Z0-9_]*`) that are not `CALLGATE_*`"
                    ),
                ));
            }
            env.iter()
                .filter_map(|(_, value)| value.strip_prefix(SECRET_PREFIX))
                .collect::<Vec<_>>()
        }
        Transport::Http { url, auth, headers } => {
            check_headers(name, headers, auth.is_some())?;
            if let Some(auth) = auth
                && !auth.starts_with(SECRET_PREFIX)
            {
                return Err(invalid_config(
                    name,
                    "`auth` takes `secret:<name>` (a bearer token from the secret store); \
                     OAuth arrives with CRD-004",
                ));
            }
            if auth.is_some() && cleartext_to_another_host(url) {
                return Err(invalid_config(
                    name,
                    "`auth` sends a bearer token; use `https://`, or `http://` only to a \
                     loopback address",
                ));
            }
            if !headers.is_empty() && cleartext_to_another_host(url) {
                return Err(invalid_config(
                    name,
                    "`headers` sends secrets; use `https://`, or `http://` only to a loopback \
                     address",
                ));
            }
            auth.iter()
                .chain(headers.iter().map(|(_, reference)| reference))
                .filter_map(|a| a.strip_prefix(SECRET_PREFIX))
                .collect()
        }
    };
    for reference in references {
        if let Err(error) = SecretName::parse(reference) {
            return Err(invalid_config(
                name,
                format!("`secret:{reference}`: {error}"),
            ));
        }
    }
    if config.timeout.is_zero() {
        return Err(invalid_config(name, "the timeout is zero"));
    }
    if !(1..=Semaphore::MAX_PERMITS).contains(&config.concurrency) {
        return Err(invalid_config(
            name,
            format!(
                "the concurrency is {}; it must be at least 1",
                config.concurrency
            ),
        ));
    }
    match &config.transport {
        Transport::Stdio { command, .. } if command.as_os_str().is_empty() => {
            Err(invalid_config(name, "the command is empty"))
        }
        Transport::Http { url, .. }
            if !(url.starts_with("http://") || url.starts_with("https://")) =>
        {
            Err(invalid_config(
                name,
                format!("`{url}` is not an `http://` or `https://` URL"),
            ))
        }
        _ => Ok(()),
    }
}

/// Headers that callgate or the MCP transport sets itself (#17), in lower case.
const RESERVED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "connection",
    "mcp-session-id",
    "mcp-protocol-version",
    "origin",
];

/// An HTTP server's `headers` (#17): HTTP-token names, compared without
/// case and given once; none that callgate or the transport sets; no
/// `Authorization` next to `auth`; each value a `secret:` reference. No
/// message repeats a value.
fn check_headers(
    server: &str,
    headers: &[(String, String)],
    has_auth: bool,
) -> Result<(), DispatchError> {
    let mut seen = Vec::new();
    for (header, reference) in headers {
        let lower = header.to_ascii_lowercase();
        if !is_http_token(header) {
            return Err(invalid_config(
                server,
                format!("{header:?} is not an HTTP header name"),
            ));
        }
        if RESERVED_HEADERS.contains(&lower.as_str()) {
            return Err(invalid_config(
                server,
                format!("`headers` cannot set `{header}`: callgate or the MCP transport sets it"),
            ));
        }
        if lower == "authorization" && has_auth {
            return Err(invalid_config(
                server,
                format!("`headers` sets `{header}`, which `auth` already sets"),
            ));
        }
        if seen.contains(&lower) {
            return Err(invalid_config(
                server,
                format!("`headers` sets `{lower}` twice (header names are compared without case)"),
            ));
        }
        if !reference.starts_with(SECRET_PREFIX) {
            return Err(invalid_config(
                server,
                format!("the header `{header}` takes `secret:<name>` (its value is a secret)"),
            ));
        }
        seen.push(lower);
    }
    Ok(())
}

/// An HTTP header name: a non-empty token (RFC 9110, section 5.6.2).
fn is_http_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c))
}

/// Whether `url` is `http://` to a host other than `localhost`, 127.0.0.0/8
/// or `::1`: anything sent there crosses the network unencrypted.
fn cleartext_to_another_host(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority.rsplit('@').next().unwrap_or_default();
    let host = match host_port.strip_prefix('[') {
        Some(bracketed) => bracketed.split(']').next().unwrap_or_default(),
        None => host_port.split(':').next().unwrap_or_default(),
    };
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback());
    !loopback
}

/// `<server>.<tool>`, split at the first `.` (server names have none).
fn split_tool(tool: &str) -> Result<(&str, &str), DispatchError> {
    match tool.split_once('.') {
        Some((server, name)) if !server.is_empty() && !name.is_empty() => Ok((server, name)),
        _ => Err(DispatchError::new(
            "unknown_server",
            None,
            format!("`{tool}` names no server: tools are called as `<server>.<tool>`"),
        )),
    }
}

pub(crate) fn invalid_config(server: &str, message: impl Into<String>) -> DispatchError {
    DispatchError::new("invalid_config", Some(server), message)
}

/// A response callgate cannot pass on yet: input requests and tasks reach
/// the client with the MCP front end's passthrough (EXP-003).
fn unsupported_response(server: &str, what: &str) -> DispatchError {
    DispatchError::new(
        "unsupported_response",
        Some(server),
        format!("{what}, which callgate does not pass through yet"),
    )
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn json_kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object",
    }
}

/// `protocol_error`: `server`'s answer was refused before rmcp read it: it
/// repeats a key in one of its objects, so it reads two ways, or it nests
/// too deep (TRU-003, the ruling on #336; F4 of the review of #339). A key
/// is the server's text: named through `redactor`, escaped and cut at 64
/// characters, with no part of a secret at the cut (F3).
fn refused_answer(
    server: &str,
    refusal: &crate::keys::Refusal,
    redactor: Option<&dyn crate::LineRedactor>,
) -> DispatchError {
    DispatchError::new(
        "protocol_error",
        Some(server),
        format!("its answer was refused: {}", refusal.reason(redactor)),
    )
}

#[cfg(test)]
mod tests {
    use callgate_secrets::EnvStore;

    /// #269, fail-safe: a connection with no revision callgate knows has no
    /// structured output, so its results drop `structuredContent` and its
    /// tools `outputSchema`, as a 2025-03-26 server's do. 2025-06-18 on
    /// keep both.
    #[test]
    fn con_001_without_a_known_revision_there_is_no_structured_output() {
        use super::{Revision, answered, listed_tools, structured};

        let result: CallToolResult = serde_json::from_value(serde_json::json!({
            "content": [{"type": "text", "text": "seven"}],
            "structuredContent": {"n": 7}
        }))
        .expect("a result");
        let tool: Tool = serde_json::from_value(serde_json::json!({
            "name": "report", "inputSchema": {"type": "object"},
            "outputSchema": {"type": "object", "properties": {"n": {"type": "integer"}}}
        }))
        .expect("a tool");
        for revision in [None, Some(Revision::V2025_03_26)] {
            assert!(!structured(revision), "{revision:?}");
            assert_eq!(
                answered(revision, result.clone()).structured_content,
                None,
                "{revision:?}"
            );
            assert_eq!(
                listed_tools(revision, vec![tool.clone()])[0].output_schema,
                None,
                "{revision:?}"
            );
        }
        for revision in [
            Revision::V2025_06_18,
            Revision::V2025_11_25,
            Revision::V2026_07_28,
        ] {
            assert!(structured(Some(revision)), "{revision:?}");
            assert_eq!(
                answered(Some(revision), result.clone()).structured_content,
                result.structured_content,
                "{revision:?}"
            );
            assert!(
                listed_tools(Some(revision), vec![tool.clone()])[0]
                    .output_schema
                    .is_some(),
                "{revision:?}"
            );
        }
    }
    use callgate_testkit::stdio::{START_METHOD, Scenario, StdioMock, env_digest};
    use serde_json::json;

    use super::*;

    const TOKEN: &str = "ghp-CANARY-spawn-0123";

    fn store() -> Arc<dyn SecretStore> {
        Arc::new(EnvStore::from_vars([(
            "CALLGATE_SECRET_GITHUB_READONLY".to_owned(),
            TOKEN.to_owned(),
        )]))
    }

    /// A stdio mock that records the digests of `vars` when it starts.
    fn recording(vars: &[&str]) -> StdioMock {
        let scenario =
            Scenario::from_json(&json!({"name": "github", "record_env": vars}).to_string())
                .expect("a valid scenario");
        StdioMock::new(&scenario)
    }

    /// #16: `secret:` in `env` is resolved from the store when the process
    /// starts; the process gets the value, the config and errors never do.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn con_001_secret_references_in_env_are_resolved_at_spawn() {
        let mock = recording(&["GITHUB_TOKEN", "PLAIN"]);
        let config = ServerConfig::stdio("github", mock.program())
            .args(mock.args())
            .env("GITHUB_TOKEN", "secret:github-readonly")
            .env("PLAIN", "not-a-secret");
        assert!(!format!("{config:?}").contains("CANARY"));
        let dispatcher = Dispatcher::new(vec![config])
            .expect("valid")
            .with_secrets(store());

        dispatcher.list_tools("github").await.expect("started");
        dispatcher.shutdown().await;

        let start = mock
            .requests()
            .into_iter()
            .find(|r| r.method == START_METHOD)
            .expect("the start record");
        let env = &start.params.expect("params")["env"];
        assert_eq!(env["GITHUB_TOKEN"], json!(env_digest(TOKEN)));
        assert_eq!(env["PLAIN"], json!(env_digest("not-a-secret")));
        assert!(!format!("{dispatcher:?}").contains("CANARY"));
    }

    /// #114: `env_inherit` passes the variables it names, when set, and
    /// nothing it does not name.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn crd_002_env_inherit_passes_only_the_names_it_lists() {
        let named = "CARGO_MANIFEST_DIR";
        let unnamed = "CARGO_PKG_NAME";
        let value = std::env::var(named).expect("the test runner sets it");
        assert!(
            std::env::var_os(unnamed).is_some(),
            "the test runner sets it"
        );
        let mock = recording(&[named, unnamed, "NOT_SET_ANYWHERE_114"]);
        let config = ServerConfig::stdio("github", mock.program())
            .args(mock.args())
            .env_inherit([named, "NOT_SET_ANYWHERE_114"]);
        let dispatcher = Dispatcher::new(vec![config]).expect("valid");
        dispatcher.list_tools("github").await.expect("started");
        dispatcher.shutdown().await;

        let start = mock
            .requests()
            .into_iter()
            .find(|r| r.method == START_METHOD)
            .expect("the start record");
        let env = &start.params.expect("params")["env"];
        assert_eq!(env[named], json!(env_digest(&value)));
        assert!(env[unnamed].is_null(), "an unnamed variable passed: {env}");
        assert!(
            env["NOT_SET_ANYWHERE_114"].is_null(),
            "an unset name was set: {env}"
        );
    }

    #[test]
    fn crd_002_env_inherit_takes_variable_names_but_not_callgate_s() {
        for good in ["HTTPS_PROXY", "_X", "A1"] {
            assert!(inheritable(good), "{good}");
        }
        for bad in [
            "",
            "1A",
            "https_proxy",
            "A-B",
            "A B",
            "CALLGATE_SECRET_X",
            "CALLGATE_CONFIG",
        ] {
            assert!(!inheritable(bad), "{bad:?}");
            let config = ServerConfig::stdio("svc", "svc").env_inherit([bad]);
            let error = Dispatcher::new(vec![config]).expect_err("refused");
            assert!(error.to_string().contains("env_inherit"), "{error}");
        }
        let http = ServerConfig::http("web", "https://web.example").env_inherit(["HTTPS_PROXY"]);
        let error = Dispatcher::new(vec![http]).expect_err("refused");
        assert!(
            error
                .to_string()
                .contains("`env_inherit` applies to stdio servers"),
            "{error}"
        );
    }

    /// #16: a missing secret fails the connection, naming the secret and the
    /// backend, never a value; the process is not started.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn con_001_a_missing_secret_fails_the_connection_naming_it() {
        let mock = recording(&[]);
        let config = ServerConfig::stdio("github", mock.program())
            .args(mock.args())
            .env("LINEAR_TOKEN", "secret:linear-token");
        let dispatcher = Dispatcher::new(vec![config])
            .expect("valid")
            .with_secrets(store());

        let error = dispatcher.list_tools("github").await.expect_err("missing");
        let text = error.to_string();

        assert_eq!(error.code(), "secret_missing");
        assert_eq!(error.server(), Some("github"));
        for needle in ["linear-token", "env", "CALLGATE_SECRET_LINEAR_TOKEN"] {
            assert!(text.contains(needle), "names {needle}: {text}");
        }
        assert!(!text.contains("CANARY"), "{text}");
        assert!(mock.pids().is_empty(), "started without its secret");

        let without_store = Dispatcher::new(vec![
            ServerConfig::stdio("github", mock.program()).env("T", "secret:github-readonly"),
        ])
        .expect("valid");
        let error = without_store
            .list_tools("github")
            .await
            .expect_err("no store");
        assert_eq!(error.code(), "secret_missing");
        assert!(error.to_string().contains("github-readonly"), "{error}");
    }

    #[test]
    fn con_001_secret_references_and_auth_are_checked_at_new() {
        let refused = |config: ServerConfig| {
            Dispatcher::new(vec![config])
                .expect_err("refused")
                .to_string()
        };
        let bad_name = refused(ServerConfig::stdio("s", "x").env("T", "secret:GitHub"));
        assert!(bad_name.contains("a-z0-9"), "{bad_name}");
        let literal_auth =
            refused(ServerConfig::http("h", "https://h.example/mcp").auth("ghp-literal"));
        assert!(literal_auth.contains("secret:<name>"), "{literal_auth}");
        let stdio_auth = refused(ServerConfig::stdio("s", "x").auth("secret:a-b"));
        assert!(
            stdio_auth.contains("`auth` applies to HTTP servers"),
            "{stdio_auth}"
        );
        Dispatcher::new(vec![
            ServerConfig::http("h", "https://h.example/mcp").auth("secret:shop-token"),
        ])
        .expect("an auth reference is valid");
    }

    /// #16 review: a bearer token never travels in cleartext.
    #[test]
    fn con_001_auth_needs_https_except_to_a_loopback_address() {
        for url in [
            "http://shop.example.com/mcp",
            "http://10.0.0.5/mcp",
            "http://user@shop.example.com:8080/mcp",
            "http://127.0.0.1.example.com/mcp",
        ] {
            let error = Dispatcher::new(vec![
                ServerConfig::http("shop", url).auth("secret:shop-token"),
            ])
            .expect_err(url)
            .to_string();
            assert!(error.contains("use `https://`"), "{url}: {error}");
            assert!(
                !error.contains("example"),
                "the message repeats the URL: {error}"
            );
        }
        for url in [
            "http://127.0.0.1:8080/mcp",
            "http://127.9.9.9/mcp",
            "http://[::1]:8080/mcp",
            "http://localhost:8080/mcp",
            "http://LOCALHOST/mcp",
            "https://shop.example.com/mcp",
        ] {
            Dispatcher::new(vec![
                ServerConfig::http("shop", url).auth("secret:shop-token"),
            ])
            .unwrap_or_else(|error| panic!("{url}: {error}"));
        }
        // Without a token there is nothing to protect.
        Dispatcher::new(vec![ServerConfig::http(
            "shop",
            "http://shop.example.com/mcp",
        )])
        .expect("plain http without auth");
    }

    /// #16: an HTTP server's `auth` reference becomes its bearer token.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn con_001_an_auth_reference_is_sent_as_the_bearer_token() {
        let server = callgate_testkit::MockServer::builder("shop").build();
        let http = server.serve_http().await.expect("serve");
        let dispatcher = Dispatcher::new(vec![
            ServerConfig::http("shop", http.url()).auth("secret:github-readonly"),
        ])
        .expect("valid")
        .with_secrets(store());

        dispatcher.list_tools("shop").await.expect("listed");

        let requests = server.recorder().requests();
        let authorization = requests
            .iter()
            .find_map(|r| r.headers.get("authorization"))
            .expect("an Authorization header");
        assert_eq!(authorization, &format!("Bearer {TOKEN}"));
    }

    /// Condition 3 of the architect's answer (a) on item 2 of #396: a
    /// refusal with `stopping` writes nothing to the server. Its one site is
    /// `Connection::peer` (`DispatchError::stopping`), before the request
    /// has a handle to the server; the slot's own refusal at shutdown is
    /// another error. An HTTP server that stays up past the dispatcher's
    /// shutdown hears no request at all once the call is refused, and the
    /// tool was called once, before the shutdown.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn app_002_i2_a_stopping_refusal_writes_nothing_to_the_server() {
        use callgate_testkit::{MockServer, MockTool, Response};

        let server = MockServer::builder("shop")
            .tool(
                MockTool::new("refund")
                    .input_schema(json!({"type": "object"}))
                    .respond(Response::text("refunded")),
            )
            .build();
        let http = server.serve_http().await.expect("serve");
        let dispatcher =
            Dispatcher::new(vec![ServerConfig::http("shop", http.url())]).expect("valid");
        let call = Call::new("shop.refund", json!({"order": "o-1"}));
        let permit = allowed(&call).await;
        dispatcher
            .call(permit, call.clone())
            .await
            .expect("answered before the shutdown");
        assert_eq!(server.recorder().calls_to("refund").len(), 1);
        dispatcher.shutdown().await;
        let heard = server.recorder().requests().len();
        let permit = allowed(&call).await;
        let error = dispatcher
            .call(permit, call)
            .await
            .expect_err("answered after the shutdown");
        assert_eq!(error.code(), "stopping", "{error}");
        assert_eq!(
            server.recorder().requests().len(),
            heard,
            "a request reached the server once the call was refused with `stopping`"
        );
        assert_eq!(server.recorder().calls_to("refund").len(), 1);
    }

    /// What the sink got, in order.
    #[derive(Default)]
    struct Recorded(std::sync::Mutex<Vec<crate::Update>>);

    #[async_trait::async_trait]
    impl ProgressSink for Recorded {
        async fn progress(&self, update: crate::Update) {
            self.0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(update);
        }
    }

    async fn allowed(call: &Call) -> Permit {
        use callgate_testkit::gate::FixedState as _;

        let policy = callgate_policy::Policy::new(vec![callgate_policy::Rule::new(
            "allow-all",
            callgate_policy::Verdict::Allow,
        )])
        .expect("a valid policy");
        let in_force = callgate_gate::InForce::of(policy);
        let gate = callgate_gate::Gate::new(Arc::new(callgate_gate::MemoryDecisionLog::new()));
        match gate
            .check_fixed(
                &in_force,
                call,
                &callgate_gate::RunState::new("run_progress"),
            )
            .await
        {
            callgate_gate::Outcome::Allowed(permit) => permit,
            other => panic!("not allowed: {other:?}"),
        }
    }

    /// #19: a server's progress reaches the sink in the order the server
    /// sent it, all of it before the call returns, though rmcp handles each
    /// notification in a task of its own; and only for a call that has a
    /// sink.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn exp_001_progress_reaches_the_sink_in_order_before_the_answer() {
        let notices: Vec<serde_json::Value> = (1..=crate::MAX_PER_SECOND)
            .map(|n| json!({"progress": {"progress": n, "total": 10, "message": format!("n{n}")}}))
            .collect();
        let scenario = Scenario::from_json(
            &json!({
                "name": "svc",
                "tools": [{"name": "steps", "inputSchema": {"type": "object"}}],
                "responses": {"steps": {"notify": {"notices": notices, "then": {"text": "done"}}}}
            })
            .to_string(),
        )
        .expect("a valid scenario");
        let mock = StdioMock::new(&scenario);
        let dispatcher = Dispatcher::new(vec![
            ServerConfig::stdio("svc", mock.program()).args(mock.args()),
        ])
        .expect("dispatcher");
        let expected: Vec<f64> = (1..=crate::MAX_PER_SECOND)
            .map(|n| f64::from(u32::try_from(n).expect("small")))
            .collect();
        for round in 0..20 {
            let sink = Recorded::default();
            let call = Call::new("svc.steps", json!({}));
            let permit = allowed(&call).await;
            let result = dispatcher
                .call_reporting(permit, call, Some(&sink))
                .await
                .expect("answered");
            assert_ne!(result.is_error, Some(true), "{result:?}");
            let got = sink.0.lock().expect("lock").clone();
            let progress: Vec<f64> = got.iter().map(|u| u.progress).collect();
            assert_eq!(progress, expected, "round {round}: {got:?}");
            assert!(got.iter().all(|u| u.total == Some(10.0)), "{got:?}");
            assert_eq!(got[2].message.as_deref(), Some("n3"));
            // The next round must not see this one's notifications: tokens
            // are the connection's own, one per request.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(dispatcher.progress_dropped(), 0);
        // Without a sink, nothing is followed, and nothing waits for it.
        let call = Call::new("svc.steps", json!({}));
        let permit = allowed(&call).await;
        dispatcher.call(permit, call).await.expect("answered");
        dispatcher.shutdown().await;
    }

    /// C4 of the review of #275: a page's hints as callgate reads them,
    /// through rmcp's typing and callgate's own fallback (`page_of`), each
    /// on its own. An integer `ttlMs` is kept beside a `cacheScope` rmcp
    /// refuses, a negative one is 0, one past `u64` is `u64::MAX` for the
    /// caller to cut, and only one that is no integer is invalid; a bad
    /// `cacheScope` counts as absent and is flagged, `""` included (ruling
    /// (d)): rmcp reads it as none, and the transport's scan of the text
    /// sees it. Each page is read from a JSON-RPC response's text, as the
    /// transports read one and `list_page` takes it.
    #[test]
    fn con_005_a_pages_hints_are_read_each_on_their_own() {
        fn read(extra: serde_json::Value) -> (TtlHint, bool) {
            let mut page =
                serde_json::json!({"tools": [{"name": "t", "inputSchema": {"type": "object"}}]});
            page.as_object_mut()
                .expect("object")
                .extend(extra.as_object().expect("object").clone());
            let text = serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": page}).to_string();
            let message: rmcp::model::ServerJsonRpcMessage =
                serde_json::from_str(&text).expect("a response");
            let rmcp::model::JsonRpcMessage::Response(response) = message else {
                panic!("not a response: {text}");
            };
            let result = response.result;
            let page = page_of(result).expect("a listing");
            assert_eq!(page.page.tools.len(), 1);
            let mut scan = crate::line::Message::default();
            for &byte in text.as_bytes() {
                scan.byte(byte);
            }
            let empty_scope = scan.empty_cache_scope_answer().is_some();
            (page.ttl, page.cache_scope_invalid || empty_scope)
        }
        for (extra, expected) in [
            (
                serde_json::json!({"ttlMs": 60000}),
                (TtlHint::Ms(60_000), false),
            ),
            (serde_json::json!({"ttlMs": -5}), (TtlHint::Ms(0), false)),
            (serde_json::json!({"ttlMs": null}), (TtlHint::Absent, false)),
            (serde_json::json!({}), (TtlHint::Absent, false)),
            (serde_json::json!({"ttlMs": 1.5}), (TtlHint::Invalid, false)),
            (
                serde_json::json!({"ttlMs": 60000.0}),
                (TtlHint::Invalid, false),
            ),
            (
                serde_json::json!({"ttlMs": "60s"}),
                (TtlHint::Invalid, false),
            ),
            (
                serde_json::json!({"ttlMs": 1e30}),
                (TtlHint::Invalid, false),
            ),
            (
                serde_json::json!({"ttlMs": u64::MAX}),
                (TtlHint::Ms(u64::MAX), false),
            ),
            // Integers past `u64` and below `i64` (#275, (c) of the
            // tester's re-check), as JSON text: `json!` cannot write them.
            (
                serde_json::from_str(r#"{"ttlMs": 18446744073709551616}"#).expect("json"),
                (TtlHint::Ms(u64::MAX), false),
            ),
            (
                serde_json::from_str(r#"{"ttlMs": 100000000000000000000000000000}"#).expect("json"),
                (TtlHint::Ms(u64::MAX), false),
            ),
            (
                serde_json::from_str(r#"{"ttlMs": -9223372036854775809}"#).expect("json"),
                (TtlHint::Ms(0), false),
            ),
            (
                serde_json::json!({"ttlMs": 0, "cacheScope": "shared"}),
                (TtlHint::Ms(0), true),
            ),
            (
                serde_json::json!({"ttlMs": -5, "cacheScope": "shared"}),
                (TtlHint::Ms(0), true),
            ),
            (
                serde_json::json!({"ttlMs": 60000, "cacheScope": 7}),
                (TtlHint::Ms(60_000), true),
            ),
            (
                serde_json::json!({"ttlMs": 1.5, "cacheScope": "shared"}),
                (TtlHint::Invalid, true),
            ),
            (
                serde_json::json!({"ttlMs": 60000, "cacheScope": "public"}),
                (TtlHint::Ms(60_000), false),
            ),
            (
                serde_json::json!({"ttlMs": 60000, "cacheScope": ""}),
                (TtlHint::Ms(60_000), true),
            ),
        ] {
            assert_eq!(read(extra.clone()), expected, "{extra}");
        }
    }

    /// Whether process `pid` still runs: on Linux, from `/proc/<pid>/stat`,
    /// a zombie or a dead process not counted. Elsewhere it cannot tell,
    /// and says no.
    fn still_runs(pid: u32) -> bool {
        if !cfg!(target_os = "linux") {
            return false;
        }
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            return false;
        };
        let state = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.trim_start().chars().next());
        !matches!(state, None | Some('Z' | 'X'))
    }

    /// #383, criterion 7 (A of the architect's review of #388 at
    /// `52dd9d12`): once `shutdown` has begun, the dispatcher gives no
    /// lease and starts no server. A request after it is refused with
    /// `stopping`, and nothing is sent. A start that races the shutdown
    /// either finishes first, and the shutdown stops what it started, or
    /// is refused: once `shutdown` returns, no process of the server runs.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn app_006_no_server_starts_once_the_dispatcher_has_shut_down() {
        let scenario = Scenario::from_json(
            &json!({"name": "svc",
                    "tools": [{"name": "ping", "inputSchema": {"type": "object"}}]})
            .to_string(),
        )
        .expect("a valid scenario");
        let mock = StdioMock::new(&scenario);
        for round in 0..8 {
            let dispatcher = Arc::new(
                Dispatcher::new(vec![
                    ServerConfig::stdio("svc", mock.program()).args(mock.args()),
                ])
                .expect("valid"),
            );
            let before = mock.pids().len();
            let racing = {
                let dispatcher = Arc::clone(&dispatcher);
                tokio::spawn(async move { dispatcher.list_tools("svc").await.map(|_| ()) })
            };
            // Odd rounds: the racing start has started the server before
            // the shutdown begins, so it holds the server's state (its
            // handshake) or has finished, and the shutdown must stop what
            // it started. Even rounds stay the open race (the tester's read
            // of #388 at `5b14537c`, point 2).
            let won = round % 2 == 1;
            if won {
                let deadline = std::time::Instant::now() + Duration::from_secs(30);
                while mock.pids().len() == before {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "round {round}: the racing start did not start the server in 30 s"
                    );
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
            dispatcher.shutdown().await;
            let raced = racing.await.expect("the racing start");
            // A start that took the server's state before the shutdown did
            // finishes, and its request may fail as the shutdown stops the
            // server; one that came after is refused and starts nothing.
            if mock.pids().len() == before {
                let error = raced.expect_err("served with no server started");
                assert_eq!(error.code(), "stopping", "round {round}: {error}");
            }
            if won {
                let started: Vec<u32> = mock.pids().into_iter().skip(before).collect();
                assert!(
                    !started.is_empty() && started.iter().all(|pid| !still_runs(*pid)),
                    "round {round}: the server the racing start started runs after the \
                     shutdown: {started:?}"
                );
            }
            let running: Vec<u32> = mock
                .pids()
                .into_iter()
                .filter(|pid| still_runs(*pid))
                .collect();
            assert!(
                running.is_empty(),
                "round {round}: processes of the server run after the shutdown: {running:?}"
            );
            let started = mock.pids().len();
            let after = dispatcher.list_tools("svc").await;
            let error = after.expect_err("a request after the shutdown was served");
            assert_eq!(error.code(), "stopping", "round {round}: {error}");
            assert_eq!(
                mock.pids().len(),
                started,
                "round {round}: a request after the shutdown started the server"
            );
        }
    }
}
