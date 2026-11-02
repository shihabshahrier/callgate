//! A round-robin HTTP load balancer for tests: each request goes to the next
//! upstream in turn, as a stateless deployment's balancer would send it
//! (EXP-001: replicas serve one client's requests interchangeably).
//!
//! ```no_run
//! # async fn demo() -> std::io::Result<()> {
//! use callgate_testkit::balancer::RoundRobin;
//!
//! let balancer = RoundRobin::start(vec![
//!     "http://127.0.0.1:41001".into(),
//!     "http://127.0.0.1:41002".into(),
//! ])
//! .await?;
//! // point a client at balancer.url_for("/mcp"), then check balancer.counts()
//! # Ok(()) }
//! ```

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderName, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use tokio_util::sync::CancellationToken;

/// Largest request body forwarded.
const MAX_BODY: usize = 16 * 1024 * 1024;

/// Headers that belong to one hop, not to the request.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "te",
    "trailer",
    "host",
    "content-length",
];

#[derive(Debug)]
struct Shared {
    upstreams: Vec<String>,
    next: AtomicUsize,
    counts: Mutex<Vec<usize>>,
    client: reqwest::Client,
}

/// A running balancer on `127.0.0.1`. Stops when dropped.
#[derive(Debug)]
pub struct RoundRobin {
    base: String,
    shared: Arc<Shared>,
    cancel: CancellationToken,
}

impl RoundRobin {
    /// Starts a balancer in front of `upstreams` (base URLs such as
    /// `http://127.0.0.1:41001`, no path). Panics if `upstreams` is empty.
    pub async fn start(upstreams: Vec<String>) -> std::io::Result<RoundRobin> {
        assert!(!upstreams.is_empty(), "a balancer needs an upstream");
        let shared = Arc::new(Shared {
            counts: Mutex::new(vec![0; upstreams.len()]),
            upstreams,
            next: AtomicUsize::new(0),
            client: reqwest::Client::builder()
                .no_proxy()
                .build()
                .map_err(std::io::Error::other)?,
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let cancel = CancellationToken::new();
        let router = axum::Router::new()
            .fallback(forward)
            .with_state(shared.clone());
        let stop = cancel.clone();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(stop.cancelled_owned())
                .await;
        });
        Ok(RoundRobin {
            base,
            shared,
            cancel,
        })
    }

    /// The balancer's URL for `path`, for example `url_for("/mcp")`.
    pub fn url_for(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    /// How many requests each upstream received, in the order given.
    pub fn counts(&self) -> Vec<usize> {
        self.shared
            .counts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

impl Drop for RoundRobin {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn forward(State(shared): State<Arc<Shared>>, request: Request) -> Response {
    let turn = shared.next.fetch_add(1, Ordering::SeqCst) % shared.upstreams.len();
    shared.counts.lock().unwrap_or_else(|p| p.into_inner())[turn] += 1;
    let (parts, body) = request.into_parts();
    let Ok(body) = to_bytes(body, MAX_BODY).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let path = parts
        .uri
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_owned();
    let mut upstream = shared
        .client
        .request(parts.method, format!("{}{path}", shared.upstreams[turn]))
        .body(body);
    for (name, value) in &parts.headers {
        if !HOP_BY_HOP.contains(&name.as_str()) {
            upstream = upstream.header(name, value);
        }
    }
    let answer = match upstream.send().await {
        Ok(answer) => answer,
        Err(error) => return (StatusCode::BAD_GATEWAY, error.to_string()).into_response(),
    };
    let mut response = Response::builder().status(answer.status());
    for (name, value) in answer.headers() {
        if !HOP_BY_HOP.contains(&name.as_str()) {
            response = response.header(HeaderName::from(name), value);
        }
    }
    let stream = answer
        .bytes_stream()
        .map(|chunk| chunk.map_err(std::io::Error::other));
    response
        .body(Body::from_stream(stream))
        .unwrap_or_else(|e| (StatusCode::BAD_GATEWAY, e.to_string()).into_response())
}
