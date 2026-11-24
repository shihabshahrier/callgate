//! A downstream connection's `server/discover` probe, given up (#295).
//!
//! rmcp's `Auto` lifecycle sends `server/discover` (2026-07-28) and, when no
//! answer comes within its fixed 10 s, falls back to `initialize`
//! (2025-11-25) on the same transport, while the probe is still unanswered.
//! A server that is only slow to start, as on a loaded machine, then answers
//! the probe first. rmcp waits for `initialize`'s answer, reads the probe's
//! instead, and fails the session with "conflict initialized response id:
//! expected 1, got 0". The server is lost for a late answer to a question
//! nobody waits for any more.
//!
//! [`Probe`] drops that answer. The probe was given up when `initialize`
//! went out, so its answer is no longer anyone's: dropping it hides nothing.
//! Nothing is retried, and no timeout changes. Every other message passes
//! as it is.

use rmcp::RoleClient;
use rmcp::model::{ClientRequest, JsonRpcMessage, RequestId};
use rmcp::service::{RxJsonRpcMessage, TxJsonRpcMessage};
use rmcp::transport::Transport;

/// A transport that drops the answer to a `server/discover` probe given up
/// for `initialize` (module docs).
pub(crate) struct Probe<T> {
    inner: T,
    /// The `server/discover` request sent and not answered yet.
    asked: Option<RequestId>,
    /// The probe given up: `initialize` was sent while it was unanswered.
    given_up: Option<RequestId>,
}

impl<T> Probe<T> {
    pub(crate) fn new(inner: T) -> Self {
        Self {
            inner,
            asked: None,
            given_up: None,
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
                ClientRequest::InitializeRequest(_) => self.given_up = self.asked.take(),
                _ => {}
            }
        }
        self.inner.send(item)
    }

    async fn receive(&mut self) -> Option<RxJsonRpcMessage<RoleClient>> {
        loop {
            let message = self.inner.receive().await?;
            let id = match &message {
                JsonRpcMessage::Response(response) => Some(&response.id),
                JsonRpcMessage::Error(error) => error.id.as_ref(),
                _ => None,
            };
            if id.is_some() && id == self.given_up.as_ref() {
                tracing::debug!(
                    "a server answered `server/discover` after callgate had fallen back to \
                     `initialize`; the late answer is dropped"
                );
                self.given_up = None;
                continue;
            }
            if id.is_some() && id == self.asked.as_ref() {
                self.asked = None;
            }
            return Some(message);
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
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    use super::*;
    use crate::connection::{client_config, lifecycle};
    use rmcp::ClientServiceExt;

    /// A server that reads the `server/discover` probe and answers nothing
    /// until `initialize` arrives (rmcp's 10 s pass, in paused time), then
    /// answers the probe and `initialize`, in that order: a server slow to
    /// start, as on a loaded machine (#295).
    async fn slow_server(server: tokio::io::DuplexStream) -> Vec<String> {
        let (read, mut write) = tokio::io::split(server);
        let mut lines = BufReader::new(read).lines();
        let mut methods = Vec::new();
        let discover: Value =
            serde_json::from_str(&lines.next_line().await.expect("read").expect("a probe"))
                .expect("JSON");
        methods.push(discover["method"].as_str().unwrap_or_default().to_owned());
        let initialize: Value =
            serde_json::from_str(&lines.next_line().await.expect("read").expect("initialize"))
                .expect("JSON");
        methods.push(initialize["method"].as_str().unwrap_or_default().to_owned());
        // The answer a 2026-07-28 server gives the probe (the dogfood
        // fixture's, as captured for #295), late.
        let late = json!({"jsonrpc": "2.0", "id": discover["id"], "result": {
            "cacheScope": "private", "capabilities": {"tools": {"listChanged": true}},
            "resultType": "complete", "supportedVersions": ["2026-07-28"], "ttlMs": 0,
            "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "slow", "version": "1"}}}});
        let initialized = json!({"jsonrpc": "2.0", "id": initialize["id"], "result": {
            "protocolVersion": "2025-11-25", "capabilities": {"tools": {}},
            "serverInfo": {"name": "slow", "version": "1"}}});
        for message in [late, initialized] {
            write
                .write_all(format!("{message}\n").as_bytes())
                .await
                .expect("write");
        }
        write.flush().await.expect("flush");
        if let Ok(Some(line)) = lines.next_line().await {
            let notification: Value = serde_json::from_str(&line).expect("JSON");
            methods.push(
                notification["method"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            );
        }
        methods
    }

    fn transport(client: tokio::io::DuplexStream) -> impl Transport<RoleClient> {
        IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport(
            tokio::io::split(client),
        )
    }

    /// #295: with the probe's late answer dropped, the server that was only
    /// slow gets its `initialize` session.
    #[tokio::test(start_paused = true)]
    async fn bench_295_a_late_answer_to_a_given_up_probe_is_dropped() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(slow_server(server));
        let running = client_config()
            .serve_with_lifecycle(Probe::new(transport(client)), lifecycle())
            .await
            .expect("the session starts");
        let version = running
            .peer()
            .peer_info()
            .map(|info| info.protocol_version.to_string());
        assert_eq!(version.as_deref(), Some("2025-11-25"));
        let methods = server.await.expect("the server");
        assert_eq!(
            methods,
            ["server/discover", "initialize", "notifications/initialized"]
        );
    }

    /// The failure [`Probe`] prevents, as rmcp 3.8 has it: without it the
    /// same server is lost. If rmcp ever drops the late answer itself, this
    /// fails, and [`Probe`] can go.
    #[tokio::test(start_paused = true)]
    async fn bench_295_without_it_the_late_answer_fails_the_session() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let _server = tokio::spawn(slow_server(server));
        let failed = client_config()
            .serve_with_lifecycle(transport(client), lifecycle())
            .await
            .expect_err("the late answer breaks the session");
        assert!(
            matches!(failed, ClientInitializeError::ConflictInitResponseId(..)),
            "{failed}"
        );
    }
}
