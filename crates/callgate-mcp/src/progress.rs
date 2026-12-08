//! A passthrough call's progress (decision on #19): a downstream server's
//! `notifications/progress` for the call reach the client that asked for
//! them, under the client's own `progressToken`.
//!
//! - Only a call whose client sent a token is followed. rmcp gives each
//!   request to a server a token of its own, and that token routes the
//!   server's notifications back to the call ([`Routes`]). They are routed
//!   as the connection's transport receives them ([`Watched`]), in the order
//!   the server sent them and before rmcp reads the call's answer, because
//!   rmcp hands each notification to its handler in a task of its own.
//! - At most [`MAX_PER_SECOND`] a second reach the client per call; the
//!   excess is dropped and counted.
//! - `message` is the server's text: redacted (CRD-003), control characters
//!   escaped, and cut at [`MAX_MESSAGE_CHARS`] characters, an escape never
//!   split.
//! - `progress` and `total` are numbers the protocol types as numbers, so
//!   they cannot be redacted to a marker: a notification where either holds
//!   a secret is dropped, and a warning says so once per call (B4 of the
//!   architect's review of #293).
//! - Notifications that arrive before the call's answer reach the client
//!   before it.
//! - Each forwarded notification's `progress` is past the last one's, as the
//!   protocol requires; one that is not is dropped and counted.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use rmcp::model::{JsonRpcMessage, ProgressNotificationParam, ProgressToken, ServerNotification};
use rmcp::service::{RxJsonRpcMessage, TxJsonRpcMessage};
use rmcp::transport::Transport;
use rmcp::{Peer, RoleClient, RoleServer};
use tokio::sync::mpsc;

use crate::stderr::LineRedactor;

/// Most progress notifications one call forwards in a second.
pub const MAX_PER_SECOND: usize = 10;

/// Longest progress message forwarded, in characters, escapes included.
pub const MAX_MESSAGE_CHARS: usize = 200;

/// The window [`MAX_PER_SECOND`] counts in.
const WINDOW: Duration = Duration::from_secs(1);

/// Notifications of one call waiting to be forwarded; more are dropped.
const QUEUE: usize = 32;

/// Notifications for a token no call follows yet, kept for the call that is
/// about to follow it ([`Routes::follow`]), and how long.
const EARLY: usize = 16;
const EARLY_FOR: Duration = Duration::from_secs(1);

/// One progress update of a call, as the client gets it.
#[derive(Debug, Clone, PartialEq)]
pub struct Update {
    /// The progress so far.
    pub progress: f64,
    /// The total, when the server knows it.
    pub total: Option<f64>,
    /// The server's message, cleaned ([`clean`]).
    pub message: Option<String>,
}

/// Where a call's progress goes: the client that asked for it.
#[async_trait]
pub trait ProgressSink: Send + Sync {
    /// Sends `update` on. A client that has gone away is not an error.
    async fn progress(&self, update: Update);
}

/// A client's progress, by the token it sent with its call.
pub(crate) struct ClientProgress {
    peer: Peer<RoleServer>,
    token: ProgressToken,
}

impl ClientProgress {
    pub(crate) fn new(peer: Peer<RoleServer>, token: ProgressToken) -> Self {
        Self { peer, token }
    }
}

#[async_trait]
impl ProgressSink for ClientProgress {
    async fn progress(&self, update: Update) {
        let mut params = ProgressNotificationParam::new(self.token.clone(), update.progress);
        params.total = update.total;
        params.message = update.message;
        if let Err(error) = self.peer.notify_progress(params).await {
            tracing::debug!(error = %error, "a progress notification did not reach the client");
        }
    }
}

/// The calls on one connection whose progress is followed, by the token
/// rmcp sent with each.
#[derive(Default)]
pub(crate) struct Routes {
    inner: Mutex<RoutesInner>,
}

#[derive(Default)]
struct RoutesInner {
    calls: HashMap<ProgressToken, Followed>,
    /// Notifications that came before their call followed its token, newest
    /// last: a fast server can answer before `follow` runs.
    early: VecDeque<(Instant, ProgressNotificationParam)>,
}

struct Followed {
    updates: mpsc::Sender<ProgressNotificationParam>,
    /// Notifications dropped because the call's queue was full.
    dropped: Arc<AtomicU64>,
}

impl Routes {
    fn inner(&self) -> std::sync::MutexGuard<'_, RoutesInner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Follows the call rmcp sent with `token` until the [`Route`] is
    /// dropped, starting with what came for it before.
    pub(crate) fn follow(self: &Arc<Self>, token: ProgressToken) -> Route {
        let (sender, updates) = mpsc::channel(QUEUE);
        let dropped = Arc::new(AtomicU64::new(0));
        let mut inner = self.inner();
        let mut kept = VecDeque::with_capacity(inner.early.len());
        for (at, notification) in inner.early.drain(..) {
            if notification.progress_token == token {
                if sender.try_send(notification).is_err() {
                    dropped.fetch_add(1, Ordering::Relaxed);
                }
            } else {
                kept.push_back((at, notification));
            }
        }
        inner.early = kept;
        inner.calls.insert(
            token.clone(),
            Followed {
                updates: sender,
                dropped: Arc::clone(&dropped),
            },
        );
        Route {
            routes: Arc::clone(self),
            token,
            updates,
            dropped,
        }
    }

    /// Hands `notification` to the call whose token it names. One for a
    /// token no call follows is kept a moment for a call about to, then
    /// dropped; one for a call whose queue is full is dropped and counted.
    pub(crate) fn deliver(&self, notification: ProgressNotificationParam) {
        let mut inner = self.inner();
        if let Some(followed) = inner.calls.get(&notification.progress_token) {
            if followed.updates.try_send(notification).is_err() {
                followed.dropped.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
        let now = Instant::now();
        while inner
            .early
            .front()
            .is_some_and(|(at, _)| now.duration_since(*at) >= EARLY_FOR)
        {
            inner.early.pop_front();
        }
        if inner.early.len() >= EARLY {
            inner.early.pop_front();
        }
        inner.early.push_back((now, notification));
    }
}

/// One followed call's notifications. Dropping it stops the following.
pub(crate) struct Route {
    routes: Arc<Routes>,
    token: ProgressToken,
    pub(crate) updates: mpsc::Receiver<ProgressNotificationParam>,
    dropped: Arc<AtomicU64>,
}

impl Route {
    /// Notifications dropped because the call's queue was full.
    pub(crate) fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

impl Drop for Route {
    fn drop(&mut self) {
        self.routes.inner().calls.remove(&self.token);
    }
}

/// A connection's transport, with each `notifications/progress` the server
/// sends routed to its call ([`Routes::deliver`]) as it is received: in the
/// server's order, and before rmcp reads what follows it, such as the call's
/// answer. A `notifications/tools/list_changed` moves the server's listing
/// epoch on, so the server is listed again before its listing is used
/// (CON-005). rmcp then handles each as usual.
pub(crate) struct Watched<T> {
    pub(crate) inner: T,
    pub(crate) routes: Arc<Routes>,
    pub(crate) epoch: Arc<AtomicU64>,
}

impl<T: Transport<RoleClient>> Transport<RoleClient> for Watched<T> {
    type Error = T::Error;

    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleClient>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        self.inner.send(item)
    }

    async fn receive(&mut self) -> Option<RxJsonRpcMessage<RoleClient>> {
        let message = self.inner.receive().await?;
        if let JsonRpcMessage::Notification(notification) = &message {
            match &notification.notification {
                ServerNotification::ProgressNotification(progress) => {
                    self.routes.deliver(progress.params.clone());
                }
                ServerNotification::ToolListChangedNotification(_) => {
                    self.epoch.fetch_add(1, Ordering::SeqCst);
                }
                _ => {}
            }
        }
        Some(message)
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.inner.close()
    }
}

/// Forwards one call's notifications to its client, at most
/// [`MAX_PER_SECOND`] a second, each message cleaned.
pub(crate) struct Forward<'a> {
    sink: &'a dyn ProgressSink,
    redactor: Option<&'a dyn LineRedactor>,
    /// When each forwarded notification in the last [`WINDOW`] went.
    sent: VecDeque<Instant>,
    /// The last forwarded notification's `progress`.
    last: Option<f64>,
    /// Notifications over the rate, or not past the last one, dropped.
    pub(crate) dropped: u64,
    /// Whether a notification was dropped for a secret in its numbers.
    secret_dropped: bool,
}

impl<'a> Forward<'a> {
    pub(crate) fn new(sink: &'a dyn ProgressSink, redactor: Option<&'a dyn LineRedactor>) -> Self {
        Self {
            sink,
            redactor,
            sent: VecDeque::with_capacity(MAX_PER_SECOND),
            last: None,
            dropped: 0,
            secret_dropped: false,
        }
    }

    /// Forwards `notification`, unless its `progress` is not past the last
    /// one forwarded, or [`MAX_PER_SECOND`] went in the last second.
    pub(crate) async fn pass(&mut self, notification: ProgressNotificationParam) {
        let holds = |number: f64| {
            self.redactor
                .is_some_and(|redactor| redactor.number_holds_secret(number))
        };
        if holds(notification.progress) || notification.total.is_some_and(holds) {
            self.dropped += 1;
            if !self.secret_dropped {
                self.secret_dropped = true;
                tracing::warn!(
                    "a server's progress notification held a secret value in its numbers, \
                     so it was not forwarded"
                );
            }
            return;
        }
        if self.last.is_some_and(|last| notification.progress <= last) {
            self.dropped += 1;
            return;
        }
        let now = Instant::now();
        while self
            .sent
            .front()
            .is_some_and(|at| now.duration_since(*at) >= WINDOW)
        {
            self.sent.pop_front();
        }
        if self.sent.len() >= MAX_PER_SECOND {
            self.dropped += 1;
            return;
        }
        self.sent.push_back(now);
        self.last = Some(notification.progress);
        let update = Update {
            progress: notification.progress,
            total: notification.total,
            message: notification
                .message
                .map(|message| clean(&message, self.redactor)),
        };
        self.sink.progress(update).await;
    }
}

/// A server's progress `message` as a client may see it: redacted first,
/// so a cut cannot leave the start of a secret; then each control character
/// escaped (`\n`, `\r`, `\t`, else `\u{…}`); then cut at
/// [`MAX_MESSAGE_CHARS`] characters, before an escape that would not fit.
pub(crate) fn clean(message: &str, redactor: Option<&dyn LineRedactor>) -> String {
    let redacted = match redactor {
        Some(redactor) => redactor.redact(message),
        None => message.to_owned(),
    };
    let mut out = String::with_capacity(redacted.len().min(MAX_MESSAGE_CHARS * 4));
    let mut chars = 0;
    for c in redacted.chars() {
        let escaped = match c {
            '\n' => "\\n".to_owned(),
            '\r' => "\\r".to_owned(),
            '\t' => "\\t".to_owned(),
            c if c.is_control() => format!("\\u{{{:x}}}", u32::from(c)),
            c => c.to_string(),
        };
        let width = escaped.chars().count();
        if chars + width > MAX_MESSAGE_CHARS {
            // Cut here: the start of a secret before the cut goes too (#146).
            let partial = redactor.map_or(0, |redactor| redactor.partial_suffix(&out));
            let mut end = out.len().saturating_sub(partial);
            while !out.is_char_boundary(end) {
                end -= 1;
            }
            out.truncate(end);
            break;
        }
        chars += width;
        out.push_str(&escaped);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Recorded(Mutex<Vec<Update>>);

    #[async_trait]
    impl ProgressSink for Recorded {
        async fn progress(&self, update: Update) {
            self.0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(update);
        }
    }

    /// A redactor whose only secret is the number 4,111.
    struct Numbers;

    impl LineRedactor for Numbers {
        fn redact(&self, line: &str) -> String {
            line.to_owned()
        }

        fn number_holds_secret(&self, number: f64) -> bool {
            number == 4_111.0
        }
    }

    /// B4 of the architect's review of #293: a notification whose
    /// `progress` or `total` holds a secret is dropped and counted; the
    /// others still pass.
    #[tokio::test]
    async fn crd_003_a_progress_number_that_holds_a_secret_is_dropped() {
        let sink = Recorded(Mutex::new(Vec::new()));
        let mut forward = Forward::new(&sink, Some(&Numbers));
        forward.pass(notice(1, 4_111.0)).await;
        let mut total = notice(1, 2.0);
        total.total = Some(4_111.0);
        forward.pass(total).await;
        forward.pass(notice(1, 3.0)).await;
        let got: Vec<f64> = sink
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .map(|update| update.progress)
            .collect();
        assert_eq!(got, vec![3.0]);
        assert_eq!(forward.dropped, 2);
    }

    struct Masks(&'static str);

    impl LineRedactor for Masks {
        fn redact(&self, line: &str) -> String {
            line.replace(self.0, "[REDACTED:t]")
        }
    }

    fn token(n: i64) -> ProgressToken {
        ProgressToken(rmcp::model::NumberOrString::Number(n))
    }

    fn notice(token_n: i64, progress: f64) -> ProgressNotificationParam {
        ProgressNotificationParam::new(token(token_n), progress)
    }

    #[test]
    fn exp_001_messages_are_redacted_then_escaped_then_cut() {
        let masks = Masks("tok-SECRET");
        assert_eq!(clean("plain", None), "plain");
        assert_eq!(
            clean("a\nb\r\tc\u{1b}[2J\u{7f}\u{9b}", None),
            "a\\nb\\r\\tc\\u{1b}[2J\\u{7f}\\u{9b}"
        );
        // A secret across the cut: redacted before it, so no start of it
        // is left.
        let long = format!("{}tok-SECRET{}", "y".repeat(195), "z".repeat(10));
        let cleaned = clean(&long, Some(&masks));
        assert!(!cleaned.contains("tok-"), "{cleaned}");
        assert_eq!(cleaned.chars().count(), MAX_MESSAGE_CHARS);
        // An escape that does not fit is left out whole.
        let edge = format!("{}\u{1b}", "x".repeat(MAX_MESSAGE_CHARS - 3));
        assert_eq!(clean(&edge, None), "x".repeat(MAX_MESSAGE_CHARS - 3));
        // Characters, not bytes.
        let wide = "é".repeat(300);
        assert_eq!(clean(&wide, None).chars().count(), MAX_MESSAGE_CHARS);
    }

    #[tokio::test]
    async fn exp_001_at_most_10_a_second_reach_the_client() {
        let sink = Recorded(Mutex::new(Vec::new()));
        let mut forward = Forward::new(&sink, None);
        for n in 1..=25 {
            forward.pass(notice(1, f64::from(n))).await;
        }
        assert_eq!(forward.dropped, 15);
        let sent: Vec<f64> = sink
            .0
            .lock()
            .expect("lock")
            .iter()
            .map(|u| u.progress)
            .collect();
        assert_eq!(sent, (1..=10).map(f64::from).collect::<Vec<_>>());
        // A second later there is room again.
        tokio::time::sleep(WINDOW).await;
        forward.pass(notice(1, 26.0)).await;
        assert_eq!(sink.0.lock().expect("lock").len(), 11);
    }

    #[tokio::test]
    async fn exp_001_progress_that_does_not_advance_is_dropped() {
        // Out of order (rmcp handles each notification in its own task) or
        // repeated: only what is past the last forwarded goes on.
        let sink = Recorded(Mutex::new(Vec::new()));
        let mut forward = Forward::new(&sink, None);
        for n in [1.0, 2.0, 5.0, 3.0, 4.0, 5.0, 6.0] {
            forward.pass(notice(1, n)).await;
        }
        let sent: Vec<f64> = sink
            .0
            .lock()
            .expect("lock")
            .iter()
            .map(|u| u.progress)
            .collect();
        assert_eq!(sent, [1.0, 2.0, 5.0, 6.0]);
        assert_eq!(forward.dropped, 3);
    }

    #[tokio::test]
    async fn exp_001_routes_follow_only_their_own_token() {
        let routes = Arc::new(Routes::default());
        // Before its call follows it: kept for it.
        routes.deliver(notice(7, 1.0));
        // A token no call will follow.
        routes.deliver(notice(9, 1.0));
        let mut route = routes.follow(token(7));
        routes.deliver(notice(7, 2.0));
        routes.deliver(notice(8, 1.0));
        let mut got = Vec::new();
        while let Ok(n) = route.updates.try_recv() {
            got.push(n.progress);
        }
        assert_eq!(got, [1.0, 2.0]);
        drop(route);
        assert!(routes.inner().calls.is_empty());
        // A full queue drops and counts.
        let route = routes.follow(token(10));
        for n in 0..(QUEUE + 5) {
            routes.deliver(notice(10, n as f64));
        }
        assert_eq!(route.dropped(), 5);
        // What waits for a follower is bounded.
        for n in 0..(EARLY as i64 + 10) {
            routes.deliver(notice(100 + n, 1.0));
        }
        assert!(routes.inner().early.len() <= EARLY);
    }
}
