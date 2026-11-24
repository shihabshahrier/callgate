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
//! dropped: nobody waits for it, and it would break the session. Nothing is
//! retried.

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
}

impl<T> Probe<T> {
    pub(crate) fn new(inner: T) -> Self {
        Self {
            inner,
            asked: None,
            given_up: Vec::new(),
            held: VecDeque::new(),
        }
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
        probe.warm(&client_config(), PATIENCE).await;
        let running = client_config()
            .serve_with_lifecycle(probe, lifecycle())
            .await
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

    /// #300 (D3): rmcp pairs a numeric request id with the same number sent
    /// back as a string, so a late answer to its probe with id `"0"` is
    /// dropped too.
    #[tokio::test(start_paused = true)]
    async fn bench_295_a_late_answer_with_the_id_as_a_string_is_dropped() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let _server = tokio::spawn(async move {
            let (read, mut write) = tokio::io::split(server);
            let mut lines = BufReader::new(read).lines();
            let mut held = Vec::new();
            while let Ok(Some(line)) = lines.next_line().await {
                let message: Value = serde_json::from_str(&line).expect("JSON");
                let id = message["id"].clone();
                let mut out = Vec::new();
                match message["method"].as_str() {
                    Some("server/discover") => held.push(id),
                    Some("initialize") => {
                        // The probes' late refusals first, each id a string.
                        for id in held.drain(..) {
                            let text = match id {
                                Value::String(text) => text,
                                other => other.to_string(),
                            };
                            out.push(json!({"jsonrpc": "2.0", "id": text,
                                "error": {"code": -32601, "message": "Method not found"}}));
                        }
                        out.push(json!({"jsonrpc": "2.0", "id": id, "result": {
                            "protocolVersion": "2025-11-25", "capabilities": {"tools": {}},
                            "serverInfo": {"name": "legacy", "version": "1"}}}));
                    }
                    _ => {}
                }
                for answer in out {
                    write
                        .write_all(format!("{answer}\n").as_bytes())
                        .await
                        .expect("write");
                }
                write.flush().await.expect("flush");
            }
        });
        let mut probe = Probe::new(transport(client));
        probe.warm(&client_config(), Duration::from_secs(1)).await;
        let running = client_config()
            .serve_with_lifecycle(probe, lifecycle())
            .await
            .expect("the session starts");
        let version = running
            .peer()
            .peer_info()
            .map(|info| info.protocol_version.to_string());
        assert_eq!(version.as_deref(), Some("2025-11-25"));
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
}
