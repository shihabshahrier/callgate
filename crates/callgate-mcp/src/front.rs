//! The upstream MCP front end (EXP-001): callgate as an MCP server, over
//! stdio and Streamable HTTP. It serves 2026-07-28 clients (`server/discover`,
//! protocol metadata on every request, no session) and falls back for
//! 2025-11-25 clients (`initialize`, a session).

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use rmcp::model::{
    CallToolRequestParams, CallToolResponse, Implementation, ListToolsResult,
    PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::{RequestContext, ServerInitializeError};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData, RoleServer, ServerHandler, ServiceExt};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// The path of the Streamable HTTP endpoint.
pub const HTTP_PATH: &str = "/mcp";

/// What callgate shows an MCP client: its tools, and how it answers calls.
#[derive(Debug, Clone, Default)]
pub struct FrontEnd {
    tools: Arc<[Tool]>,
}

impl FrontEnd {
    /// A front end that exposes `tools`.
    pub fn new(tools: Vec<Tool>) -> Self {
        Self {
            tools: tools.into(),
        }
    }

    /// Serves one MCP client on this process's stdin and stdout until the
    /// client closes stdin. Nothing else may write to stdout meanwhile. A
    /// client that closes stdin without starting a session is not an error.
    pub async fn serve_stdio(self) -> Result<(), FrontEndError> {
        let running = match self.serve(rmcp::transport::stdio()).await {
            Ok(running) => running,
            Err(ServerInitializeError::ConnectionClosed(_)) => return Ok(()),
            Err(error) => return Err(FrontEndError(format!("stdio session: {error}"))),
        };
        running
            .waiting()
            .await
            .map_err(|error| FrontEndError(format!("stdio session: {error}")))?;
        Ok(())
    }

    /// Serves Streamable HTTP at `address`, which must be a loopback address
    /// (`127.0.0.1`, `::1`), until [`HttpFrontEnd::shutdown`]. Requests must
    /// name a loopback host and carry no `Origin` header, so neither a
    /// DNS-rebinding page nor any other web page can reach it.
    pub async fn serve_http(self, address: SocketAddr) -> Result<HttpFrontEnd, FrontEndError> {
        if !address.ip().is_loopback() {
            return Err(FrontEndError(format!(
                "{address} is not a loopback address: callgate serves HTTP on 127.0.0.1 or ::1 \
                 only, until it authenticates its clients"
            )));
        }
        let cancel = CancellationToken::new();
        let front = self;
        let service: StreamableHttpService<FrontEnd, LocalSessionManager> =
            StreamableHttpService::new(
                move || Ok(front.clone()),
                Arc::new(LocalSessionManager::default()),
                StreamableHttpServerConfig::default()
                    .with_json_response(true)
                    // A request with neither protocol metadata nor a session
                    // is refused, not served as an old revision.
                    .with_stateless_protocol_metadata_required(true)
                    // The Host allowlist stays rmcp's loopback default.
                    .enforce_origin_validation()
                    .with_cancellation_token(cancel.child_token()),
            );
        let router = axum::Router::new().nest_service(HTTP_PATH, service);
        let listener = tokio::net::TcpListener::bind(address)
            .await
            .map_err(|error| FrontEndError(format!("cannot listen on {address}: {error}")))?;
        let bound = listener
            .local_addr()
            .map_err(|error| FrontEndError(format!("cannot read the bound address: {error}")))?;
        let stop = cancel.clone();
        let task = tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(stop.cancelled_owned())
                .await
        });
        Ok(HttpFrontEnd {
            url: format!("http://{bound}{HTTP_PATH}"),
            cancel,
            task,
        })
    }
}

impl ServerHandler for FrontEnd {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("callgate", env!("CARGO_PKG_VERSION")))
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(self.tools.to_vec()))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.tools.iter().find(|tool| tool.name == name).cloned()
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        Err(ErrorData::invalid_params(
            format!("unknown tool `{}`", request.name),
            None,
        ))
    }
}

/// A running Streamable HTTP front end.
#[derive(Debug)]
pub struct HttpFrontEnd {
    url: String,
    cancel: CancellationToken,
    task: JoinHandle<io::Result<()>>,
}

impl HttpFrontEnd {
    /// The endpoint's URL, for example `http://127.0.0.1:41234/mcp`.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Stops accepting requests, ends every session and waits for the
    /// server to finish.
    pub async fn shutdown(self) -> Result<(), FrontEndError> {
        self.cancel.cancel();
        match self.task.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(FrontEndError(format!("HTTP server: {error}"))),
            Err(error) => Err(FrontEndError(format!("HTTP server task: {error}"))),
        }
    }
}

/// The front end could not start or stopped with an error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontEndError(String);

impl std::fmt::Display for FrontEndError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FrontEndError {}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#;

    /// The status code of one raw POST of `INITIALIZE` to `server`, with
    /// `extra` header lines.
    async fn post_status(server: &HttpFrontEnd, extra: &str) -> u16 {
        let authority = server
            .url()
            .strip_prefix("http://")
            .and_then(|rest| rest.strip_suffix(HTTP_PATH))
            .expect("an http URL ending in the endpoint path");
        let mut stream = tokio::net::TcpStream::connect(authority)
            .await
            .expect("connect");
        let request = format!(
            "POST {HTTP_PATH} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\n\
             Accept: application/json, text/event-stream\r\n{extra}Content-Length: {}\r\n\
             Connection: close\r\n\r\n{INITIALIZE}",
            INITIALIZE.len()
        );
        stream.write_all(request.as_bytes()).await.expect("send");
        let mut response = String::new();
        stream.read_to_string(&mut response).await.expect("read");
        response
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .expect("an HTTP status line")
    }

    #[tokio::test]
    async fn exp_001_http_binds_loopback_addresses_only() {
        for address in ["0.0.0.0:0", "[::]:0", "192.0.2.1:0"] {
            let error = FrontEnd::default()
                .serve_http(address.parse().expect("an address"))
                .await
                .expect_err(address);
            assert!(error.to_string().contains("loopback"), "{address}: {error}");
        }
        let server = FrontEnd::default()
            .serve_http("127.0.0.1:0".parse().expect("an address"))
            .await
            .expect("loopback");
        server.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn exp_001_http_refuses_requests_that_carry_an_origin() {
        // A web page (any Origin, even a loopback one) must not reach the
        // front end; MCP clients outside a browser send no Origin.
        let server = FrontEnd::default()
            .serve_http("127.0.0.1:0".parse().expect("an address"))
            .await
            .expect("serve");

        let plain = post_status(&server, "").await;
        let from_page = post_status(&server, "Origin: https://attacker.example\r\n").await;
        let from_local_page = post_status(&server, "Origin: http://127.0.0.1\r\n").await;

        assert_eq!(plain, 200);
        assert_eq!(from_page, 403);
        assert_eq!(from_local_page, 403);
        server.shutdown().await.expect("shutdown");
    }

    #[test]
    fn exp_001_the_front_end_is_callgate_and_exposes_only_its_tools() {
        let front = FrontEnd::default();
        assert_eq!(front.get_info().server_info.name, "callgate");
        assert!(front.get_tool("github.get_issue").is_none());
    }
}
