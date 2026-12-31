//! The local signed HTTP callback (APP-005, criterion 6; interface.md,
//! "Approval callback"; gate.md, "Channels"; rulings on #217).
//!
//! - **Delivery.** callgate POSTs each request's body to `[approvals.callback]
//!   url`, a literal loopback address. Any 2xx is delivered; otherwise the
//!   request is sent again, 1 s later, then 2 s, doubling to 60 s, while it
//!   is pending. Each failure is journaled as `approval_delivery_failed`.
//!   Redirects are not followed, and no proxy is used.
//! - **Answers.** The approver POSTs its answer to `/approvals/<id>` on
//!   `[approvals.callback] listen`, a loopback listener of its own. It
//!   refuses a `Host` that is not loopback and any `Origin` (403), a body
//!   over 64 KiB (413), a missing or bad signature, a `t` more than 5
//!   minutes from callgate's clock or an answer that does not hold for its
//!   request (400), an unknown approval (404) and a decided one (409).
//!   Every response but 204 has the body `{"code", "message"}`.
//! - **Signatures.** Both directions carry `Callgate-Signature: t=<unix
//!   seconds>,v1=<hex HMAC-SHA256>`, under the secret's value as the key,
//!   over `"<direction>.<t>.<raw body>"`, `direction` `request` or
//!   `answer`, so a signed request is never an answer.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use callgate_journal::ApprovalState;
use callgate_mcp::HttpClient;
use callgate_secrets::{ExposeSecret, SecretString};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::Sha256;

use super::answer::{AnswerForm, MAX_ANSWER_BYTES, Verdict};
use super::ask::Approver;
use super::{Answer, AnswerError, Found};
use crate::clock::Clock;

/// Who answers through the callback, until team mode (ruling 5 on #217):
/// the operator's own screen.
/// The callback channel's failures are not capped: its retries are bounded
/// by their backoff and the request's expiry (#350).
const UNCAPPED: u32 = u32::MAX;

const APPROVER: &str = "callback";

/// The channel, as the journal names it.
const CHANNEL: &str = "callback";

/// The most a signature's `t` may be from callgate's clock.
const MAX_SKEW_S: u64 = 5 * 60;

/// The first wait before a delivery is sent again, and the longest.
const FIRST_RETRY: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(60);

/// How long one delivery may take.
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(10);

/// The longest a request body, and so a delivery, may be (interface.md).
pub const MAX_REQUEST_BYTES: usize = 1024 * 1024;

/// The header both directions are signed in.
const SIGNATURE: &str = "callgate-signature";

/// The callback's settings and its HTTP client.
pub(crate) struct Callback {
    url: String,
    listen: SocketAddr,
    key: SecretString,
    client: HttpClient,
    /// The host's clock: deliveries' and answers' signed times (#266).
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for Callback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The URL may carry a token, and the key is a secret: neither is
        // shown.
        f.debug_struct("Callback")
            .field("listen", &self.listen)
            .finish_non_exhaustive()
    }
}

impl Callback {
    /// The callback's HTTP client.
    pub(crate) fn http_client() -> Result<HttpClient, String> {
        HttpClient::build(|| {
            reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .timeout(DELIVERY_TIMEOUT)
        })
        .map_err(|error| format!("cannot build the callback's HTTP client: {error}"))
    }

    /// The callback to `url`, listening on `listen`, signing with `key`.
    /// Warns when `url` is `https://` and the machine has no CA roots: each
    /// delivery then fails (#475).
    pub(crate) fn new(
        url: &str,
        listen: SocketAddr,
        key: SecretString,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, String> {
        let client = Self::http_client()?;
        if let Some(why) = client.no_roots_for(url) {
            tracing::warn!("no approval request can be delivered to the callback: {why}");
        }
        Ok(Self {
            url: url.to_owned(),
            listen,
            key,
            client,
            clock,
        })
    }

    /// `Callgate-Signature` for `body` in `direction` at `t`.
    fn signature(&self, direction: &str, t: u64, body: &[u8]) -> String {
        format!("t={t},v1={}", hex(&self.mac(direction, t, body)))
    }

    fn mac(&self, direction: &str, t: u64, body: &[u8]) -> Vec<u8> {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.key.expose_secret().as_bytes())
            .expect("HMAC takes a key of any length");
        mac.update(format!("{direction}.{t}.").as_bytes());
        mac.update(body);
        mac.finalize().into_bytes().to_vec()
    }

    /// Now on the host's clock, in milliseconds since 1970.
    fn now_ms(&self) -> u64 {
        crate::clock::now_ms(self.clock.as_ref())
    }

    /// Now on the host's clock, in seconds since 1970: what a signature's
    /// `t` is.
    fn now_s(&self) -> u64 {
        self.now_ms() / 1000
    }

    /// Whether `header` signs `body` as an answer within the clock skew.
    fn verifies(&self, header: Option<&str>, body: &[u8]) -> bool {
        let Some((t, tag)) = header.and_then(parse_signature) else {
            return false;
        };
        if self.now_s().abs_diff(t) > MAX_SKEW_S {
            return false;
        }
        let mut mac = Hmac::<Sha256>::new_from_slice(self.key.expose_secret().as_bytes())
            .expect("HMAC takes a key of any length");
        mac.update(format!("answer.{t}.").as_bytes());
        mac.update(body);
        mac.verify_slice(&tag).is_ok()
    }

    /// Delivers request `approval_id`'s `body` until a 2xx, while the
    /// request is pending, journaling each failure in run `run_id`
    /// (`Approvals::delivery_failed`).
    pub(crate) async fn deliver(
        self: Arc<Self>,
        approver: Arc<Approver>,
        run_id: String,
        approval_id: String,
        body: Value,
    ) {
        let bytes = body.to_string().into_bytes();
        if bytes.len() > MAX_REQUEST_BYTES {
            approver
                .engine()
                .delivery_failed(
                    &run_id,
                    &approval_id,
                    CHANNEL,
                    "the request is over 1 MiB",
                    UNCAPPED,
                )
                .await;
            return;
        }
        let mut wait = FIRST_RETRY;
        loop {
            let pending = matches!(
                approver.engine().row(&approval_id).await,
                Ok(Some(row)) if row.state == ApprovalState::Pending && row.expires_at_ms > self.now_ms()
            );
            if !pending {
                return;
            }
            let Err(error) = self.send(&bytes).await else {
                return;
            };
            tracing::warn!(approval_id = %approval_id, error = %error, "an approval request was not delivered; it is sent again");
            approver
                .engine()
                .delivery_failed(&run_id, &approval_id, CHANNEL, &error, UNCAPPED)
                .await;
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(MAX_RETRY);
        }
    }

    /// Sends the request body `bytes` once; why it was not taken, if it was
    /// not.
    async fn send(&self, bytes: &[u8]) -> Result<(), String> {
        if let Some(why) = self.client.no_roots_for(&self.url) {
            return Err(why.to_owned());
        }
        let signed = self.signature("request", self.now_s(), bytes);
        let sent = self
            .client
            .client()
            .post(&self.url)
            .header(header::CONTENT_TYPE, "application/json")
            .header(SIGNATURE, signed)
            .body(bytes.to_vec())
            .send()
            .await;
        match sent {
            Ok(response) if response.status().is_success() => Ok(()),
            Ok(response) => Err(format!("status {}", response.status().as_u16())),
            Err(error) if error.is_timeout() => Err("the callback did not answer in time".into()),
            Err(error) if error.is_connect() => Err("the callback could not be reached".into()),
            Err(_) => Err("the delivery failed".into()),
        }
    }

    /// Starts the answer listener on `listen`: it answers until the
    /// returned task is aborted. When another process holds `listen` (a
    /// second `serve` of the project), this one starts without it and warns
    /// (ruling (b) of the architect's review of #273): the process holding
    /// it stores the answers it takes, and this process's waiting calls take
    /// theirs from the store.
    pub(crate) async fn listen(
        self: Arc<Self>,
        approver: Arc<Approver>,
    ) -> Result<Option<tokio::task::JoinHandle<()>>, String> {
        let listener = match tokio::net::TcpListener::bind(self.listen).await {
            Ok(listener) => listener,
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                tracing::warn!(
                    listen = %self.listen,
                    "another process listens for approval answers on {}: this one starts without \
                     the listener. Answers to its requests go through the process holding {}, \
                     which stores them for this one",
                    self.listen,
                    self.listen
                );
                return Ok(None);
            }
            Err(error) => {
                return Err(format!(
                    "cannot listen for approval answers on {} ([approvals.callback] listen): {error}",
                    self.listen
                ));
            }
        };
        let state = Listener {
            callback: self,
            approver,
        };
        let app = Router::new()
            .route("/approvals/{id}", post(answer))
            .fallback(not_found)
            // One more byte than an answer may hold, so a longer one is
            // seen as too large, not cut.
            .layer(DefaultBodyLimit::max(MAX_ANSWER_BYTES + 1))
            .with_state(Arc::new(state));
        Ok(Some(tokio::spawn(async move {
            callgate_mcp::test_hooks::panic_member_if_asked("callback-listener");
            if let Err(error) = axum::serve(listener, app).await {
                tracing::warn!(error = %error, "the approval answer listener stopped");
            }
        })))
    }
}

/// What the listener answers with.
struct Listener {
    callback: Arc<Callback>,
    approver: Arc<Approver>,
}

/// A response with `{"code", "message"}`.
fn refused(status: StatusCode, code: &str, message: &str) -> Response {
    let body = json!({"code": code, "message": message}).to_string();
    (status, [(header::CONTENT_TYPE, "application/json")], body).into_response()
}

async fn not_found() -> Response {
    refused(
        StatusCode::NOT_FOUND,
        "unknown_approval",
        "answers go to POST /approvals/<id>",
    )
}

/// `POST /approvals/<id>`.
async fn answer(
    State(listener): State<Arc<Listener>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let invalid = |message: &str| refused(StatusCode::BAD_REQUEST, "invalid_answer", message);
    if !loopback_host(headers.get(header::HOST).and_then(|v| v.to_str().ok()))
        || headers.contains_key(header::ORIGIN)
    {
        return refused(
            StatusCode::FORBIDDEN,
            "forbidden",
            "the listener takes answers from loopback only, with no Origin",
        );
    }
    let body = match body {
        Ok(body) if body.len() <= MAX_ANSWER_BYTES => body,
        _ => {
            return refused(
                StatusCode::PAYLOAD_TOO_LARGE,
                "answer_too_large",
                "an answer is at most 64 KiB",
            );
        }
    };
    let signature = headers.get(SIGNATURE).and_then(|v| v.to_str().ok());
    if !listener.callback.verifies(signature, &body) {
        return invalid("the answer's Callgate-Signature does not verify");
    }
    let form = match AnswerForm::parse(&body) {
        Ok(form) => form,
        Err(error) => return invalid(error.message()),
    };
    if form.id != id {
        return invalid("the answer's `id` is not the one in the path");
    }
    let engine = listener.approver.engine();
    let now = listener.callback.now_ms();
    let found = match engine.find(&id).await {
        Ok(Some(found)) => found,
        Ok(None) => {
            return refused(
                StatusCode::NOT_FOUND,
                "unknown_approval",
                "there is no approval with that id",
            );
        }
        Err(error) => {
            tracing::warn!(error = %error, "an approval cannot be read");
            return refused(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "callgate cannot read the approval",
            );
        }
    };
    if found.state() != ApprovalState::Pending || found.expires_at_ms() <= now {
        return decided(&id, &found, now);
    }
    let Found::Read(row) = found else {
        return unreadable();
    };
    if let Err(error) = form.check(&row, engine.grant_cap()) {
        return invalid(error.message());
    }
    let (answer, grants) = match &form.verdict {
        Verdict::Approve(grants) => (Answer::Approve, grants.as_slice()),
        Verdict::Deny => (Answer::Deny, &[][..]),
    };
    match engine
        .answer_with_grants(
            &id,
            answer,
            grants,
            APPROVER,
            CHANNEL,
            listener.callback.now_ms(),
        )
        .await
    {
        Ok(()) => {
            listener.approver.answered(&id);
            StatusCode::NO_CONTENT.into_response()
        }
        Err(AnswerError::Unknown) => refused(
            StatusCode::NOT_FOUND,
            "unknown_approval",
            "there is no approval with that id",
        ),
        Err(AnswerError::Unreadable) => unreadable(),
        Err(AnswerError::Decided(_) | AnswerError::Expired) => match engine.find(&id).await {
            Ok(Some(found)) => decided(&id, &found, listener.callback.now_ms()),
            _ => refused(
                StatusCode::CONFLICT,
                "approval_decided",
                &format!("approval {id} is decided already"),
            ),
        },
        Err(AnswerError::Invalid(_)) => {
            invalid("the request was changed in the store, so it takes no answer")
        }
        Err(AnswerError::Refused(why)) => invalid(&why),
        Err(AnswerError::Store(error)) => {
            tracing::warn!(error = %error, "an approval answer could not be stored");
            refused(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "callgate could not store the answer",
            )
        }
    }
}

/// 409 `approval_decided`, saying how and through which channel at
/// `now_ms`.
fn decided(id: &str, found: &Found, now_ms: u64) -> Response {
    let message = format!(
        "approval {id} is decided already: {}",
        found.decided_how(now_ms)
    );
    refused(StatusCode::CONFLICT, "approval_decided", &message)
}

/// 409 `approval_unreadable` (#588): the request is pending, and its row
/// cannot be read, so it takes no answer.
fn unreadable() -> Response {
    refused(
        StatusCode::CONFLICT,
        "approval_unreadable",
        "the approval cannot be read from the store, so it takes no answer; it ends when it \
         expires",
    )
}

/// Whether `host`, a `Host` header, names a loopback address.
fn loopback_host(host: Option<&str>) -> bool {
    let Some(host) = host else {
        return false;
    };
    let name = match host.strip_prefix('[') {
        Some(bracketed) => bracketed.split(']').next().unwrap_or_default(),
        None => host.rsplit_once(':').map_or(host, |(name, _)| name),
    };
    name.eq_ignore_ascii_case("localhost")
        || name
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

/// `t` and the tag of `t=<digits>,v1=<64 hex>`.
fn parse_signature(header: &str) -> Option<(u64, Vec<u8>)> {
    let (t, v1) = header.split_once(',')?;
    let t = t.strip_prefix("t=")?;
    let v1 = v1.strip_prefix("v1=")?;
    if t.is_empty() || t.len() > 20 || !t.bytes().all(|b| b.is_ascii_digit()) || v1.len() != 64 {
        return None;
    }
    let tag = (0..32)
        .map(|i| u8::from_str_radix(v1.get(2 * i..2 * i + 2)?, 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    Some((t.parse().ok()?, tag))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn callback() -> Callback {
        Callback::new(
            "http://127.0.0.1:1/approvals",
            "127.0.0.1:1".parse().expect("an address"),
            SecretString::from("cb-secret".to_owned()),
            Arc::new(crate::clock::SystemClock),
        )
        .expect("a callback")
    }

    #[test]
    fn app_005_answers_are_signed_as_answers_within_five_minutes() {
        let callback = callback();
        let body = br#"{"id":"apr_1","answer":"approve"}"#;
        let now = callback.now_s();
        let answer = callback.signature("answer", now, body);
        assert!(callback.verifies(Some(&answer), body));
        assert!(!callback.verifies(Some(&answer), b"{}"), "another body");
        let request = callback.signature("request", now, body);
        assert!(
            !callback.verifies(Some(&request), body),
            "a request is no answer"
        );
        let old = callback.signature("answer", now - 301, body);
        assert!(!callback.verifies(Some(&old), body), "too old");
        for bad in [
            "",
            "t=1",
            "v1=00",
            &format!("t={now},v1={}", "0".repeat(63)),
            &format!("t={now},v1={}", "g".repeat(64)),
            &format!("t=-{now},v1={}", "0".repeat(64)),
        ] {
            assert!(!callback.verifies(Some(bad), body), "{bad}");
        }
        assert!(!callback.verifies(None, body));
    }

    #[test]
    fn app_005_the_listener_takes_loopback_hosts_only() {
        for host in ["127.0.0.1:8091", "127.9.9.9", "[::1]:8091", "localhost:1"] {
            assert!(loopback_host(Some(host)), "{host}");
        }
        for host in [
            "evil.example:80",
            "10.0.0.1:8091",
            "[::]:1",
            "0.0.0.0:1",
            "",
        ] {
            assert!(!loopback_host(Some(host)), "{host}");
        }
        assert!(!loopback_host(None));
    }

    #[test]
    fn app_005_the_callback_shows_neither_its_url_nor_its_key() {
        let shown = format!("{:?}", callback());
        assert!(
            !shown.contains("cb-secret") && !shown.contains("/approvals"),
            "{shown}"
        );
    }
}
