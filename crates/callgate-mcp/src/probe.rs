//! A downstream stdio server's start, made safe for rmcp's `server/discover`
//! probe (#295).
//!
//! rmcp's `Auto` lifecycle sends `server/discover` (2026-07-28) and, when no
//! answer comes within its fixed 10 s, falls back to `initialize`
//! (2025-11-25) on the same transport, while the probe is still unanswered.
//! A server that is only slow to start, as on a loaded machine, is then lost
//! either way:
//! - it answers the probe after `initialize` went out, and rmcp, waiting for
//!   `initialize`'s answer, fails with "conflict initialized response id";
//! - or, with that answer dropped, a 2026-07-28 server refuses `initialize`,
//!   since its first message, the probe, fixed its connection's era.
//!
//! So before rmcp starts, [`Probe::warm`] sends the very `server/discover`
//! rmcp will send, and waits until the server sends anything, for at most
//! the [`patience`] its `timeout` allows. A 2026-07-28 server answers it,
//! and then answers rmcp's own probe at once; a 2025-era server rejects it,
//! and rejects rmcp's at once too, so rmcp falls back as it always has. A
//! server that ignores the probe still falls back after the patience and
//! rmcp's 10 s, within its `timeout`. The answer to a probe given up
//! (callgate's, past the patience; or rmcp's, once it sent `initialize`) is
//! dropped: nobody waits for it, and it would break the session.
//!
//! A 2026-07-28 server that starts later than the patience and rmcp's 10 s
//! still meets rmcp's `initialize`, and refuses it: its first message, a
//! probe, fixed its connection's era. That refusal is an answer (#477). When
//! its `data.supported` names 2026-07-28, read strictly and bounded
//! ([`serves_2026_07_28`]), [`start`] takes the transport back from rmcp,
//! which dropped it with the pipes still open ([`Lent`]), and starts once
//! more on it with `server/discover` only. At most once per start, so a
//! server cannot make callgate loop; the caller's `timeout` bounds both
//! starts, and rmcp's `Discover` mode adds no wait of its own. Any other
//! refusal fails as before.
//!
//! After that take-back, what can still arrive besides the second start's
//! answer:
//! - the late answer to callgate's own probe, whose id is a string: it is
//!   dropped, as before;
//! - the late answer to the first start's `server/discover`, id 0, if the
//!   server had not sent it before its refusal;
//! - the answer to the second start's `server/discover`, id 0 too, since a
//!   new rmcp start numbers its first request 0 again.
//!
//! Both id-0 requests are `server/discover` with the same parameters, so
//! whichever answer comes first answers the second start's probe: exactly
//! one answer to id 0 is let through, and any later one is dropped. The
//! first start's `initialize` (id 1) was answered by the refusal itself.

use std::collections::VecDeque;
use std::time::Duration;

use rmcp::RoleClient;
use rmcp::model::{
    ClientConfig, ClientJsonRpcMessage, ClientRequest, DiscoverRequest, DiscoverRequestParams,
    JsonRpcMessage, ProtocolVersion, RequestId, RequestMetaObject,
};
use rmcp::service::{RxJsonRpcMessage, TxJsonRpcMessage};
use rmcp::transport::Transport;

/// The id of callgate's own probe: a string, never one of rmcp's numbers.
const WARM_ID: &str = "callgate-warm";

/// How long rmcp's `Auto` lifecycle waits for its own `server/discover`
/// before it falls back to `initialize` (`DEFAULT_AUTO_DISCOVER_TIMEOUT`
/// in rmcp 3.9, which is not public).
const RMCP_DISCOVER: Duration = Duration::from_secs(10);

/// What the start keeps for rmcp's `initialize` handshake after its probe.
const HANDSHAKE: Duration = Duration::from_secs(2);

/// How long [`Probe::warm`] waits for a server whose start `timeout`
/// bounds: half of it, and never so long that a server which ignores
/// `server/discover` cannot finish rmcp's 10 s probe and its `initialize`
/// within the `timeout` (#300). Zero, so no warm-up, for a `timeout` of
/// 12 s or less.
pub(crate) fn patience(timeout: Duration) -> Duration {
    (timeout / 2).min(timeout.saturating_sub(RMCP_DISCOVER + HANDSHAKE))
}

/// Starts a stdio server's session on `transport`, whose start `timeout`
/// bounds (the caller holds that limit): callgate's warm-up ([`Probe::warm`],
/// for the [`patience`] the timeout allows), then rmcp's `Auto` lifecycle on
/// the transport `wrap` makes of the lent probe. A refusal of `initialize`
/// that names 2026-07-28 gets one more start on the same transport, with
/// `server/discover` only (#477, module docs). rmcp's error is boxed: it is
/// large, and the caller only maps it.
pub(crate) async fn start<T, W>(
    transport: T,
    timeout: Duration,
    wrap: impl Fn(Lent<T>) -> W,
) -> Result<
    rmcp::service::RunningService<RoleClient, ClientConfig>,
    Box<rmcp::service::ClientInitializeError>,
>
where
    T: Transport<RoleClient>,
    W: Transport<RoleClient> + 'static,
    W::Error: std::error::Error + Send + Sync + 'static,
{
    use rmcp::ClientServiceExt as _;
    use rmcp::service::ClientInitializeError;

    let config = crate::connection::client_config();
    let mut probe = Probe::new(transport);
    probe.warm(&config, patience(timeout)).await;
    let (lent, mut back) = Lent::new(probe);
    // Each handshake is boxed (#783): this start runs inside a call when
    // the call finds its server stopped, and its frame holds them otherwise.
    let first =
        crate::boxed(|| config.serve_with_lifecycle(wrap(lent), crate::connection::lifecycle()));
    let refusal = match first.await {
        Ok(running) => return Ok(running),
        Err(ClientInitializeError::JsonRpcError(refusal)) if serves_2026_07_28(&refusal) => refusal,
        Err(error) => return Err(Box::new(error)),
    };
    // rmcp owned the transport by value, and dropped it before it returned
    // its error, so the probe is back now; if it is not, no task of rmcp's
    // can still hold it either way, and the refusal stands (the architect's
    // condition 1 on #477).
    let Ok(mut probe) = back.try_recv() else {
        return Err(Box::new(ClientInitializeError::JsonRpcError(refusal)));
    };
    tracing::debug!(
        "a server refused `initialize`, naming 2026-07-28; it is started once more with \
         `server/discover`"
    );
    probe.restart();
    crate::boxed(|| {
        crate::connection::client_config().serve_with_lifecycle(
            wrap(Lent::last(probe)),
            rmcp::service::ClientLifecycleMode::Discover {
                preferred_versions: vec![ProtocolVersion::V_2026_07_28],
            },
        )
    })
    .await
    .map_err(Box::new)
}

/// Whether a refusal of `initialize` says the server serves 2026-07-28
/// (#477, criterion 5): only `data.supported` is read, and only when it is
/// an array of at most 8 strings of at most 32 bytes each. 2026-07-28 must
/// be one of them as it is.
fn serves_2026_07_28(refusal: &rmcp::model::ErrorData) -> bool {
    let Some(supported) = refusal
        .data
        .as_ref()
        .and_then(|data| data.get("supported"))
        .and_then(serde_json::Value::as_array)
    else {
        return false;
    };
    supported.len() <= 8
        && supported
            .iter()
            .all(|entry| entry.as_str().is_some_and(|revision| revision.len() <= 32))
        && supported
            .iter()
            .any(|entry| entry.as_str() == Some(ProtocolVersion::V_2026_07_28.as_str()))
}

/// The probe, lent to one rmcp start at a time (#477). When rmcp drops it
/// after a failed start, it is given back through `back`, with the server's
/// pipes still open, for one more start. One with nowhere to go back to (a
/// start that succeeded and later ended, the last start, or a caller that
/// has returned) is dropped, and the pipes close as they always did.
pub(crate) struct Lent<T> {
    /// `None` only once it has been given back, in `drop`.
    probe: Option<Probe<T>>,
    back: Option<tokio::sync::oneshot::Sender<Probe<T>>>,
}

impl<T> Lent<T> {
    fn new(probe: Probe<T>) -> (Self, tokio::sync::oneshot::Receiver<Probe<T>>) {
        let (back, given_back) = tokio::sync::oneshot::channel();
        (
            Self {
                probe: Some(probe),
                back: Some(back),
            },
            given_back,
        )
    }

    /// Lent for the last start: it is never given back.
    fn last(probe: Probe<T>) -> Self {
        Self {
            probe: Some(probe),
            back: None,
        }
    }
}

impl<T> Drop for Lent<T> {
    fn drop(&mut self) {
        if let (Some(probe), Some(back)) = (self.probe.take(), self.back.take()) {
            // No one waiting: the probe is dropped, and the pipes close.
            let _ = back.send(probe);
        }
    }
}

/// A [`Lent`] transport's error: its transport's own, or a use after it was
/// given back, which rmcp, having dropped it, cannot make.
#[derive(Debug)]
pub(crate) enum LentError<E> {
    Inner(E),
    GivenBack,
}

impl<E: std::fmt::Display> std::fmt::Display for LentError<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Inner(error) => error.fmt(f),
            Self::GivenBack => f.write_str("the transport was given back"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for LentError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Inner(error) => Some(error),
            Self::GivenBack => None,
        }
    }
}

impl<T: Transport<RoleClient>> Transport<RoleClient> for Lent<T> {
    type Error = LentError<T::Error>;

    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleClient>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        use futures_util::TryFutureExt as _;
        use futures_util::future::Either;

        match self.probe.as_mut() {
            Some(probe) => Either::Left(probe.send(item).map_err(LentError::Inner)),
            None => Either::Right(std::future::ready(Err(LentError::GivenBack))),
        }
    }

    async fn receive(&mut self) -> Option<RxJsonRpcMessage<RoleClient>> {
        self.probe.as_mut()?.receive().await
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        use futures_util::TryFutureExt as _;
        use futures_util::future::Either;

        match self.probe.as_mut() {
            Some(probe) => Either::Left(probe.close().map_err(LentError::Inner)),
            None => Either::Right(std::future::ready(Ok(()))),
        }
    }
}

/// Whether a response with id `answer` answers request `asked`, as rmcp
/// pairs them: the same id, or a number given back as its decimal string.
fn answers(asked: &RequestId, answer: &RequestId) -> bool {
    asked == answer
        || matches!(
            (asked, answer),
            (RequestId::Number(number), RequestId::String(text))
                if text.parse::<i64>().ok() == Some(*number)
        )
}

/// A transport that warms a server up with a `server/discover` of its own,
/// and drops the answer to any probe given up (module docs).
pub(crate) struct Probe<T> {
    inner: T,
    /// rmcp's `server/discover` request sent and not answered yet.
    asked: Option<RequestId>,
    /// The probes given up, whose answers are dropped.
    given_up: Vec<RequestId>,
    /// What arrived while [`warm`](Self::warm) waited, for rmcp.
    held: VecDeque<RxJsonRpcMessage<RoleClient>>,
    /// After a take-back (#477): the next answer to id 0 is let through,
    /// and id 0 is given up after it, so a later one is dropped.
    zero_once: bool,
}

impl<T> Probe<T> {
    pub(crate) fn new(inner: T) -> Self {
        Self {
            inner,
            asked: None,
            given_up: Vec::new(),
            held: VecDeque::new(),
            zero_once: false,
        }
    }

    /// Readies the probe for a second start (#477): the next answer to id
    /// 0 is let through, whichever start's `server/discover` it answers,
    /// and any later one dropped (module docs).
    fn restart(&mut self) {
        self.given_up
            .retain(|id| !answers(id, &RequestId::Number(0)));
        self.asked = None;
        self.zero_once = true;
    }

    /// Whether `message` answers a given-up probe; it is then forgotten.
    fn drops(&mut self, message: &RxJsonRpcMessage<RoleClient>) -> bool {
        let id = match message {
            JsonRpcMessage::Response(response) => Some(&response.id),
            JsonRpcMessage::Error(error) => error.id.as_ref(),
            _ => None,
        };
        let Some(id) = id else {
            return false;
        };
        if let Some(at) = self
            .given_up
            .iter()
            .position(|given_up| answers(given_up, id))
        {
            self.given_up.swap_remove(at);
            tracing::debug!(
                "a server answered a `server/discover` probe that was given up; the late \
                 answer is dropped"
            );
            return true;
        }
        if self.asked.as_ref().is_some_and(|asked| answers(asked, id)) {
            self.asked = None;
        }
        if self.zero_once && answers(&RequestId::Number(0), id) {
            self.zero_once = false;
            self.given_up.push(RequestId::Number(0));
        }
        false
    }
}

impl<T: Transport<RoleClient>> Probe<T> {
    /// Sends the `server/discover` rmcp's probe sends (2026-07-28, with
    /// `config`'s client info and capabilities), and waits up to `patience`
    /// for the server to send anything: then it has started. A message that
    /// is not the probe's answer is held for rmcp, and the probe, like one
    /// unanswered past `patience`, is given up, so its answer is dropped if
    /// it comes. A send that fails is left for rmcp's own send to report.
    /// With no patience, nothing is sent.
    pub(crate) async fn warm(&mut self, config: &ClientConfig, patience: Duration) {
        if patience.is_zero() {
            return;
        }
        let meta = RequestMetaObject::with_client_context(
            ProtocolVersion::V_2026_07_28,
            config.client_info.clone(),
            config.capabilities.clone(),
        );
        let mut discover = DiscoverRequest::new(DiscoverRequestParams {});
        discover.extensions.insert(meta);
        let id = RequestId::String(WARM_ID.into());
        let request =
            ClientJsonRpcMessage::request(ClientRequest::DiscoverRequest(discover), id.clone());
        if self.inner.send(request).await.is_err() {
            return;
        }
        let first = tokio::time::timeout(patience, self.inner.receive()).await;
        let answered = match first {
            Ok(Some(message)) => {
                let answered = match &message {
                    JsonRpcMessage::Response(response) => response.id == id,
                    JsonRpcMessage::Error(error) => error.id.as_ref() == Some(&id),
                    _ => false,
                };
                if !answered {
                    self.held.push_back(message);
                }
                answered
            }
            // Closed: rmcp's own start reports it.
            Ok(None) => false,
            Err(_) => {
                tracing::debug!(
                    patience_ms = patience.as_millis(),
                    "a server sent nothing in time; rmcp probes it next"
                );
                false
            }
        };
        if !answered {
            self.given_up.push(id);
        }
    }
}

impl<T: Transport<RoleClient>> Transport<RoleClient> for Probe<T> {
    type Error = T::Error;

    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleClient>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        if let JsonRpcMessage::Request(request) = &item {
            match &request.request {
                ClientRequest::DiscoverRequest(_) => self.asked = Some(request.id.clone()),
                ClientRequest::InitializeRequest(_) => {
                    if let Some(asked) = self.asked.take() {
                        self.given_up.push(asked);
                    }
                }
                _ => {}
            }
        }
        self.inner.send(item)
    }

    async fn receive(&mut self) -> Option<RxJsonRpcMessage<RoleClient>> {
        while let Some(message) = self.held.pop_front() {
            if !self.drops(&message) {
                return Some(message);
            }
        }
        loop {
            let message = self.inner.receive().await?;
            if !self.drops(&message) {
                return Some(message);
            }
        }
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.inner.close()
    }
}

#[cfg(test)]
mod tests {
    use rmcp::service::ClientInitializeError;
    use rmcp::transport::IntoTransport;
    use rmcp::transport::async_rw::TransportAdapterAsyncRW;
    use serde_json::{Value, json};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};

    use super::*;
    use crate::connection::{client_config, lifecycle};
    use rmcp::ClientServiceExt;

    /// How long a slow server takes to start in these tests: past rmcp's
    /// 10 s, within the patience.
    const START: Duration = Duration::from_secs(20);
    const PATIENCE: Duration = Duration::from_secs(30);
    /// The most any start in these tests may take, in paused time.
    const LIMIT: Duration = Duration::from_secs(300);

    /// A 2026-07-28 server like the dogfood fixture (mcp 2.3.0), slow to
    /// start: it reads nothing for [`START`], answers every
    /// `server/discover`, and refuses `initialize` once a discover fixed its
    /// connection's era. Returns the methods it received.
    async fn slow_modern_server(server: DuplexStream) -> Vec<String> {
        tokio::time::sleep(START).await;
        let (read, mut write) = tokio::io::split(server);
        let mut lines = BufReader::new(read).lines();
        let mut methods = Vec::new();
        while let Ok(Some(line)) = lines.next_line().await {
            let message: Value = serde_json::from_str(&line).expect("JSON");
            let method = message["method"].as_str().unwrap_or_default().to_owned();
            methods.push(method.clone());
            let answer = match method.as_str() {
                "server/discover" => json!({"jsonrpc": "2.0", "id": message["id"], "result": {
                    "cacheScope": "private", "capabilities": {"tools": {"listChanged": true}},
                    "resultType": "complete", "supportedVersions": ["2026-07-28"], "ttlMs": 0,
                    "_meta": {"io.modelcontextprotocol/serverInfo":
                              {"name": "slow", "version": "1"}}}}),
                "initialize" => json!({"jsonrpc": "2.0", "id": message["id"], "error": {
                    "code": -32022, "message": "connection is serving the 2026-07-28 \
                    protocol; the initialize handshake is not accepted"}}),
                _ => continue,
            };
            write
                .write_all(format!("{answer}\n").as_bytes())
                .await
                .expect("write");
            write.flush().await.expect("flush");
        }
        methods
    }

    /// A 2025-era server that ignores `server/discover` (rmcp's own test
    /// case) and answers `initialize`.
    async fn silent_legacy_server(server: DuplexStream) -> Vec<String> {
        let (read, mut write) = tokio::io::split(server);
        let mut lines = BufReader::new(read).lines();
        let mut methods = Vec::new();
        while let Ok(Some(line)) = lines.next_line().await {
            let message: Value = serde_json::from_str(&line).expect("JSON");
            let method = message["method"].as_str().unwrap_or_default().to_owned();
            methods.push(method.clone());
            if method == "initialize" {
                let answer = json!({"jsonrpc": "2.0", "id": message["id"], "result": {
                    "protocolVersion": "2025-11-25", "capabilities": {"tools": {}},
                    "serverInfo": {"name": "legacy", "version": "1"}}});
                write
                    .write_all(format!("{answer}\n").as_bytes())
                    .await
                    .expect("write");
                write.flush().await.expect("flush");
            }
        }
        methods
    }

    fn transport(client: DuplexStream) -> impl Transport<RoleClient> {
        IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport(
            tokio::io::split(client),
        )
    }

    /// #295: a 2026-07-28 server slower to start than rmcp's 10 s gets its
    /// 2026-07-28 session: callgate waited for it before rmcp probed.
    #[tokio::test(start_paused = true)]
    async fn bench_295_a_slow_server_is_waited_for_before_rmcp_probes() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(slow_modern_server(server));
        let mut probe = Probe::new(transport(client));
        probe.warm(&client_config(), PATIENCE).await;
        let running = client_config()
            .serve_with_lifecycle(probe, lifecycle())
            .await
            .expect("the session starts");
        let version = running
            .peer()
            .peer_info()
            .map(|info| info.protocol_version.to_string());
        assert_eq!(version.as_deref(), Some("2026-07-28"));
        drop(running);
        let methods = server.await.expect("the server");
        assert!(!methods.iter().any(|m| m == "initialize"), "{methods:?}");
    }

    /// The failure the wait prevents, as rmcp 3.9 has it: without it, the
    /// same server is lost to rmcp's 10 s probe.
    #[tokio::test(start_paused = true)]
    async fn bench_295_without_the_wait_rmcp_loses_the_slow_server() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let _server = tokio::spawn(slow_modern_server(server));
        let failed = client_config()
            .serve_with_lifecycle(transport(client), lifecycle())
            .await
            .expect_err("rmcp's probe gives up first");
        assert!(
            matches!(failed, ClientInitializeError::ConflictInitResponseId(..)),
            "{failed}"
        );
    }

    /// A server that ignores `server/discover` is still given its
    /// `initialize` session, after the patience and rmcp's 10 s.
    #[tokio::test(start_paused = true)]
    async fn bench_295_a_server_that_ignores_the_probe_still_falls_back() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(silent_legacy_server(server));
        let mut probe = Probe::new(transport(client));
        let began = tokio::time::Instant::now();
        // A bound, so a drop that swallows the live answer fails the test
        // rather than hanging it (M-b in the architect's review of #300).
        let running = tokio::time::timeout(LIMIT, async {
            probe.warm(&client_config(), PATIENCE).await;
            client_config()
                .serve_with_lifecycle(probe, lifecycle())
                .await
        })
        .await
        .expect("the session starts in time")
        .expect("the session starts");
        assert!(began.elapsed() >= PATIENCE + Duration::from_secs(10));
        let version = running
            .peer()
            .peer_info()
            .map(|info| info.protocol_version.to_string());
        assert_eq!(version.as_deref(), Some("2025-11-25"));
        drop(running);
        let methods = server.await.expect("the server");
        assert_eq!(
            &methods[..3],
            ["server/discover", "server/discover", "initialize"]
        );
    }

    /// #300 (D1): the patience leaves rmcp's 10 s probe and the handshake
    /// room within the `timeout`; none at all for a `timeout` of 12 s or
    /// less.
    #[test]
    fn bench_295_the_patience_fits_the_fallback_in_the_timeout() {
        let secs = Duration::from_secs;
        assert_eq!(patience(secs(60)), secs(30));
        assert_eq!(patience(secs(30)), secs(15));
        assert_eq!(patience(secs(20)), secs(8));
        assert_eq!(patience(secs(15)), secs(3));
        assert_eq!(patience(secs(12)), Duration::ZERO);
        assert_eq!(patience(secs(1)), Duration::ZERO);
    }

    /// #300 (D1): a server that ignores `server/discover` still starts
    /// within a short `timeout`, as it did with rmcp alone: the warm-up
    /// takes only what rmcp's 10 s probe leaves.
    #[tokio::test(start_paused = true)]
    async fn bench_295_a_server_that_ignores_the_probe_starts_within_a_short_timeout() {
        for limit in [13, 15, 20, 60].map(Duration::from_secs) {
            let (client, server) = tokio::io::duplex(64 * 1024);
            let _server = tokio::spawn(silent_legacy_server(server));
            let started = tokio::time::timeout(limit, async {
                let mut probe = Probe::new(transport(client));
                probe.warm(&client_config(), patience(limit)).await;
                client_config()
                    .serve_with_lifecycle(probe, lifecycle())
                    .await
            })
            .await;
            let running = match started {
                Ok(Ok(running)) => running,
                Ok(Err(error)) => panic!("timeout {limit:?}: {error}"),
                Err(_) => panic!("timeout {limit:?}: the server did not start within it"),
            };
            let version = running
                .peer()
                .peer_info()
                .map(|info| info.protocol_version.to_string());
            assert_eq!(version.as_deref(), Some("2025-11-25"), "timeout {limit:?}");
        }
    }

    // --- the architect's review of #300: the drop of a given-up probe's answer ---------------

    async fn send(write: &mut (impl AsyncWriteExt + Unpin), value: &Value) {
        write
            .write_all(format!("{value}\n").as_bytes())
            .await
            .expect("write");
        write.flush().await.expect("flush");
    }

    fn discover_ok(id: &Value) -> Value {
        json!({"jsonrpc": "2.0", "id": id, "result": {
            "cacheScope": "private", "capabilities": {"tools": {"listChanged": true}},
            "resultType": "complete", "supportedVersions": ["2026-07-28"], "ttlMs": 0,
            "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "s", "version": "1"}}}})
    }

    fn discover_refused(id: &Value) -> Value {
        json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": "Method not found"}})
    }

    fn init_ok(id: &Value) -> Value {
        json!({"jsonrpc": "2.0", "id": id, "result": {
            "protocolVersion": "2025-11-25", "capabilities": {"tools": {}},
            "serverInfo": {"name": "legacy", "version": "1"}}})
    }

    fn tools_ok(id: &Value) -> Value {
        json!({"jsonrpc": "2.0", "id": id, "result": {"tools": [
            {"name": "ping", "inputSchema": {"type": "object"}}]}})
    }

    /// A server that reads nothing for `start`, then answers what it
    /// read: `modern` answers `server/discover`, and refuses `initialize`
    /// once a discover fixed its era; otherwise it refuses
    /// `server/discover` (2025-era) and answers `initialize`. Both answer
    /// `tools/list`.
    async fn slow_server(server: DuplexStream, start: Duration, modern: bool) {
        tokio::time::sleep(start).await;
        let (read, mut write) = tokio::io::split(server);
        let mut lines = BufReader::new(read).lines();
        let mut era_fixed = false;
        while let Ok(Some(line)) = lines.next_line().await {
            let message: Value = serde_json::from_str(&line).expect("JSON");
            let id = &message["id"];
            let answer = match message["method"].as_str().unwrap_or_default() {
                "server/discover" if modern => {
                    era_fixed = true;
                    discover_ok(id)
                }
                "server/discover" => discover_refused(id),
                "initialize" if modern && era_fixed => json!({"jsonrpc": "2.0", "id": id,
                    "error": {"code": -32022, "message": "era fixed"}}),
                "initialize" => init_ok(id),
                "tools/list" => tools_ok(id),
                _ => continue,
            };
            send(&mut write, &answer).await;
        }
    }

    /// Starts a session on `client`, with the warm-up when `patience` is
    /// given, within [`LIMIT`]: its revision, and its tool count.
    async fn started(client: DuplexStream, patience: Option<Duration>) -> (String, usize) {
        tokio::time::timeout(LIMIT, async {
            let mut probe = Probe::new(transport(client));
            if let Some(patience) = patience {
                probe.warm(&client_config(), patience).await;
            }
            let running = client_config()
                .serve_with_lifecycle(probe, lifecycle())
                .await
                .expect("the session starts");
            let version = running
                .peer()
                .peer_info()
                .map(|info| info.protocol_version.to_string())
                .unwrap_or_default();
            let tools = running.peer().list_all_tools().await.expect("tools");
            (version, tools.len())
        })
        .await
        .expect("the session starts in time")
    }

    /// R1 of the architect's review of #300: a 2025-era server slower than
    /// the patience. The warm-up is given up at 30 s, and its late answer
    /// comes while rmcp waits for its own probe. It is dropped, so rmcp
    /// starts the session.
    #[tokio::test(start_paused = true)]
    async fn bench_295_a_legacy_server_slower_than_the_patience_gets_its_session() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let _server = tokio::spawn(slow_server(
            server,
            PATIENCE + Duration::from_secs(5),
            false,
        ));
        assert_eq!(
            started(client, Some(PATIENCE)).await,
            ("2025-11-25".to_owned(), 1)
        );
    }

    /// R2: the same for a 2026-07-28 server: its late answer to the
    /// warm-up is dropped, and rmcp's probe gets the modern session.
    #[tokio::test(start_paused = true)]
    async fn bench_295_a_modern_server_slower_than_the_patience_gets_its_session() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let _server = tokio::spawn(slow_server(server, PATIENCE + Duration::from_secs(5), true));
        assert_eq!(started(client, Some(PATIENCE)).await.0, "2026-07-28");
    }

    /// R6a: rmcp's own probe is given up, and the late answer to it is an
    /// error: a 2025-era server refusing `server/discover` late, as #306's
    /// cold start did. With no warm-up, as on the HTTP path, it is dropped;
    /// rmcp alone fails with "uncorrelated error response".
    #[tokio::test(start_paused = true)]
    async fn bench_295_a_late_error_to_rmcps_probe_is_dropped_without_the_warm_up() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let _server = tokio::spawn(slow_server(server, Duration::from_secs(15), false));
        assert_eq!(started(client, None).await, ("2025-11-25".to_owned(), 1));
    }

    /// R6b: with the warm-up, a 2025-era server slower than the patience
    /// and rmcp's 10 s together: the late errors to both probes are
    /// dropped.
    #[tokio::test(start_paused = true)]
    async fn bench_295_late_errors_to_both_probes_are_dropped() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let _server = tokio::spawn(slow_server(
            server,
            PATIENCE + Duration::from_secs(15),
            false,
        ));
        assert_eq!(
            started(client, Some(PATIENCE)).await,
            ("2025-11-25".to_owned(), 1)
        );
    }

    /// D3: rmcp pairs a response whose id is a request's number written as
    /// a string (`"0"`) with that request. A late answer to a given-up probe
    /// with such an id is dropped too, or it still breaks the start
    /// ("expected id 1, error response carried 0").
    #[tokio::test(start_paused = true)]
    async fn bench_295_a_late_answer_with_its_id_as_a_string_is_dropped() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let _server = tokio::spawn(async move {
            let (read, mut write) = tokio::io::split(server);
            let mut lines = BufReader::new(read).lines();
            let mut held = Vec::new();
            while let Ok(Some(line)) = lines.next_line().await {
                let message: Value = serde_json::from_str(&line).expect("JSON");
                let id = message["id"].clone();
                match message["method"].as_str() {
                    Some("server/discover") => held.push(id),
                    Some("initialize") => {
                        // The late answers come first, their ids as strings.
                        for id in &held {
                            let text = match id {
                                Value::String(text) => text.clone(),
                                other => other.to_string(),
                            };
                            send(&mut write, &discover_refused(&json!(text))).await;
                        }
                        send(&mut write, &init_ok(&id)).await;
                    }
                    Some("tools/list") => send(&mut write, &tools_ok(&id)).await,
                    _ => {}
                }
            }
        });
        assert_eq!(
            started(client, Some(Duration::from_secs(1))).await,
            ("2025-11-25".to_owned(), 1)
        );
    }

    #[test]
    fn bench_295_an_answer_pairs_with_its_request_as_rmcp_pairs_them() {
        let number = RequestId::Number(7);
        assert!(answers(&number, &RequestId::Number(7)));
        assert!(answers(&number, &RequestId::String("7".into())));
        assert!(!answers(&number, &RequestId::String("07x".into())));
        assert!(!answers(&number, &RequestId::Number(8)));
        let text = RequestId::String("7".into());
        assert!(answers(&text, &RequestId::String("7".into())));
        // rmcp pairs a string request id with that string only.
        assert!(!answers(&text, &RequestId::Number(7)));
    }

    // --- #477: a 2026-07-28 server that is slow to start --------------------------------------

    /// The start `timeout` of #477's tests: its patience is 30 s.
    const TIMEOUT: Duration = Duration::from_secs(60);
    /// Past the patience and rmcp's 10 s: rmcp has sent `initialize` before
    /// the server reads anything.
    const LATE: Duration = Duration::from_secs(45);

    /// A 2026-07-28 server that reads nothing for `start`, answers its first
    /// `answered` `server/discover` requests and rejects the rest, and
    /// refuses `initialize` with `refusal` as the error's `data` (none when
    /// it is `Value::Null`). Returns the methods it received.
    async fn modern_server(
        server: DuplexStream,
        start: Duration,
        answered: usize,
        refusal: Value,
    ) -> Vec<String> {
        tokio::time::sleep(start).await;
        let (read, mut write) = tokio::io::split(server);
        let mut lines = BufReader::new(read).lines();
        let mut methods = Vec::new();
        while let Ok(Some(line)) = lines.next_line().await {
            let message: Value = serde_json::from_str(&line).expect("JSON");
            let method = message["method"].as_str().unwrap_or_default().to_owned();
            methods.push(method.clone());
            let discovers = methods.iter().filter(|m| *m == "server/discover").count();
            let answer = match method.as_str() {
                "server/discover" if discovers <= answered => discover_ok(&message["id"]),
                "server/discover" => json!({"jsonrpc": "2.0", "id": message["id"], "error": {
                    "code": -32603, "message": "not now"}}),
                "initialize" => {
                    let mut error = json!({"code": -32022, "message": "connection is serving \
                        the 2026-07-28 protocol; the initialize handshake is not accepted"});
                    if !refusal.is_null() {
                        error["data"] = refusal.clone();
                    }
                    json!({"jsonrpc": "2.0", "id": message["id"], "error": error})
                }
                _ => continue,
            };
            send(&mut write, &answer).await;
        }
        methods
    }

    /// The refusal a 2026-07-28 server gives `initialize` (#477's report).
    fn names_2026_07_28() -> Value {
        json!({"requested": "2025-11-25", "supported": ["2026-07-28"]})
    }

    fn count(methods: &[String], method: &str) -> usize {
        methods.iter().filter(|m| *m == method).count()
    }

    /// #477, criteria 1 and 2: a 2026-07-28 server that starts later than
    /// the patience and rmcp's 10 s refuses rmcp's `initialize`, naming
    /// 2026-07-28. That is an answer: callgate starts once more with
    /// `server/discover`, the one extra probe, and the session is a
    /// 2026-07-28 one, within the start's `timeout`.
    #[tokio::test(start_paused = true)]
    async fn con_001_a_modern_server_slower_than_rmcps_probe_starts_within_its_timeout() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(modern_server(server, LATE, usize::MAX, names_2026_07_28()));
        let began = tokio::time::Instant::now();
        let running =
            tokio::time::timeout(TIMEOUT, start(transport(client), TIMEOUT, |inner| inner))
                .await
                .expect("the start ends within its timeout")
                .expect("the session starts");
        assert!(began.elapsed() < TIMEOUT, "{:?}", began.elapsed());
        let version = running
            .peer()
            .peer_info()
            .map(|info| info.protocol_version.to_string());
        assert_eq!(version.as_deref(), Some("2026-07-28"));
        drop(running);
        let methods = server.await.expect("the server");
        assert_eq!(count(&methods, "initialize"), 1, "{methods:?}");
        // callgate's warm-up, rmcp's probe, and the one more.
        assert_eq!(count(&methods, "server/discover"), 3, "{methods:?}");
    }

    /// #477, criterion 1: at most one such step per start, so a server
    /// cannot make callgate loop. This one names 2026-07-28 in its refusal,
    /// then rejects the next `server/discover`: the start fails, with no
    /// further probe.
    #[tokio::test(start_paused = true)]
    async fn con_001_a_server_that_names_2026_07_28_is_probed_once_more_at_most() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(modern_server(server, LATE, 2, names_2026_07_28()));
        let failed =
            tokio::time::timeout(TIMEOUT, start(transport(client), TIMEOUT, |inner| inner))
                .await
                .expect("the start ends within its timeout");
        assert!(failed.is_err(), "a server that rejects the probe started");
        drop(failed);
        let methods = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("the server's input closed")
            .expect("the server");
        assert_eq!(count(&methods, "initialize"), 1, "{methods:?}");
        assert_eq!(count(&methods, "server/discover"), 3, "{methods:?}");
    }

    /// #477, criterion 5 and the architect's condition 3: only `supported`
    /// is read from a refusal, strictly and bounded (an array of at most
    /// 8 strings, each at most 32 bytes), and 2026-07-28 must be in it as
    /// it is. Anything else is today's failure, with no further probe.
    #[tokio::test(start_paused = true)]
    async fn con_001_a_refusal_past_its_bounds_or_without_2026_07_28_is_a_failure() {
        let long = "2".repeat(33);
        let nine: Vec<String> = (0..8)
            .map(|n| format!("2025-0{n}-01"))
            .chain(std::iter::once("2026-07-28".to_owned()))
            .collect();
        for (case, refusal) in [
            ("nine entries", json!({"supported": nine})),
            (
                "a string of 33 bytes",
                json!({"supported": ["2026-07-28", long]}),
            ),
            (
                "a member that is not a string",
                json!({"supported": ["2026-07-28", 20_260_728]}),
            ),
            (
                "a value that is not an array",
                json!({"supported": "2026-07-28"}),
            ),
            ("no `supported`", json!({"requested": "2025-11-25"})),
            ("no data", Value::Null),
            (
                "not 2026-07-28 as it is",
                json!({"supported": ["2026-07-28 ", "2026-07-28-x"]}),
            ),
            (
                "only older revisions",
                json!({"supported": ["2025-11-25", "2025-06-18"]}),
            ),
        ] {
            let (client, server) = tokio::io::duplex(64 * 1024);
            let server = tokio::spawn(modern_server(server, LATE, usize::MAX, refusal));
            let failed =
                tokio::time::timeout(TIMEOUT, start(transport(client), TIMEOUT, |inner| inner))
                    .await
                    .expect("the start ends within its timeout");
            assert!(failed.is_err(), "{case}: the session started");
            drop(failed);
            let methods = tokio::time::timeout(Duration::from_secs(5), server)
                .await
                .expect("the server's input closed")
                .expect("the server");
            assert_eq!(count(&methods, "server/discover"), 2, "{case}: {methods:?}");
        }
    }

    /// #477, criterion 4 and the architect's condition 2: a server that
    /// refuses both (it rejects `server/discover`, and refuses `initialize`
    /// without naming 2026-07-28) fails as it does today, and callgate
    /// keeps nothing of it: its input closes once the start has failed.
    #[tokio::test(start_paused = true)]
    async fn con_001_a_server_that_refuses_both_fails_and_its_input_closes() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(modern_server(
            server,
            Duration::ZERO,
            0,
            json!({"supported": ["2025-06-18"]}),
        ));
        let failed =
            tokio::time::timeout(TIMEOUT, start(transport(client), TIMEOUT, |inner| inner))
                .await
                .expect("the start ends within its timeout");
        assert!(failed.is_err(), "a server that refuses both started");
        drop(failed);
        let methods = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("the server's input closed")
            .expect("the server");
        assert_eq!(count(&methods, "initialize"), 1, "{methods:?}");
        assert_eq!(count(&methods, "server/discover"), 2, "{methods:?}");
    }

    /// #477, criterion 4: a 2025-era server is unchanged. It ignores
    /// `server/discover` and takes `initialize` through `start`.
    #[tokio::test(start_paused = true)]
    async fn con_001_a_2025_era_server_still_falls_back_to_initialize() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(silent_legacy_server(server));
        let running =
            tokio::time::timeout(TIMEOUT, start(transport(client), TIMEOUT, |inner| inner))
                .await
                .expect("the start ends within its timeout")
                .expect("the session starts");
        let version = running
            .peer()
            .peer_info()
            .map(|info| info.protocol_version.to_string());
        assert_eq!(version.as_deref(), Some("2025-11-25"));
        drop(running);
        let methods = server.await.expect("the server");
        assert_eq!(count(&methods, "initialize"), 1, "{methods:?}");
        assert_eq!(count(&methods, "server/discover"), 2, "{methods:?}");
    }

    /// #477, the architect's condition 4: after a take-back, exactly one
    /// answer to id 0 is let through, whichever start's `server/discover`
    /// it answers, and a later one is dropped. Here the first start's probe
    /// (id 0) was given up when its `initialize` (id 1) went out, and its
    /// late answer comes after the take-back, before the second start's.
    #[tokio::test]
    async fn con_001_after_a_take_back_one_answer_to_id_0_is_let_through() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (_read, mut write) = tokio::io::split(server);
        let mut probe = Probe::new(transport(client));
        let discover = |id: i64| {
            ClientJsonRpcMessage::request(
                ClientRequest::DiscoverRequest(DiscoverRequest::new(DiscoverRequestParams {})),
                RequestId::Number(id),
            )
        };
        let initialize = ClientJsonRpcMessage::request(
            ClientRequest::InitializeRequest(rmcp::model::InitializeRequest::new(client_config())),
            RequestId::Number(1),
        );
        probe.send(discover(0)).await.expect("send");
        probe.send(initialize).await.expect("send");
        probe.restart();
        probe.send(discover(0)).await.expect("send");
        let answer = |marker: &str| {
            let mut answer = discover_ok(&json!(0));
            answer["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] = json!(marker);
            answer
        };
        send(&mut write, &answer("late")).await;
        send(&mut write, &answer("second")).await;
        send(&mut write, &tools_ok(&json!(5))).await;
        let shown = |message: Option<RxJsonRpcMessage<RoleClient>>| {
            serde_json::to_value(message.expect("a message")).expect("JSON")
        };
        let first = shown(probe.receive().await);
        assert_eq!(first["id"], 0, "{first}");
        assert_eq!(
            first["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"], "late",
            "the first answer to id 0 was not let through: {first}"
        );
        let next = shown(probe.receive().await);
        assert_eq!(
            next["id"], 5,
            "a second answer to id 0 was let through: {next}"
        );
    }
}
