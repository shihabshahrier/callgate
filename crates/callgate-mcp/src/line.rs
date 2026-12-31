//! What a server sends, seen before rmcp parses it (#162, #170).
//!
//! rmcp bounds one message at [`MAX_MESSAGE_BYTES`]. On stdio it drops a
//! longer line and logs an error, and the request it answered waits for its
//! timeout. [`Lines`] sees every byte a stdio server writes before rmcp
//! does: it counts each line and scans it ([`Message`]), as it streams and
//! in fixed memory, for the top-level `id` of an answer. A line that reaches
//! the bound is cut there for rmcp (it gets a short line it cannot parse,
//! and ignores) and the rest of it is dropped. An answer over the bound is
//! recorded in [`Oversized`] by its id, where the request waiting for it
//! finds it and fails at once; any other message over the bound is logged
//! at `warn`, naming the server and the size. The HTTP transport does the
//! same for a body or an SSE event (`http.rs`, `sse.rs`).
//!
//! A line that is not one JSON text serde_json reads (a byte that is not
//! UTF-8, JSON cut short, anything else that is not JSON) is one rmcp drops
//! with nothing but a `debug` line (its issue #938). The scan checks each
//! line as it streams ([`crate::syntax::Syntax`]) and accounts for each such
//! line exactly once (#453): it ends the request that waits for the `id`
//! read whole before the break, when no `method` came before it, or it is
//! counted for the connection; the first counted line is logged at `warn`,
//! and the count again when the connection ends. A line that breaks part
//! way is cut just after the byte that breaks it, so rmcp still reads no
//! JSON in it. A line of white space alone is no message, and not counted.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use rmcp::model::RequestId;
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::Notify;

use crate::listing::MAX_MESSAGE_BYTES;

/// Most ids of oversized answers kept for requests still to look for them.
const KEPT: usize = 64;

/// Why the transport ended a request without the server's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Ended {
    /// The answer was over the bound on one message, and was dropped.
    TooLarge,
    /// The request's POST was redirected to this URL, which `[servers]` does
    /// not admit (CON-006): nothing was sent there.
    NotAllowed(String),
    /// The request's POST was answered with a redirect that callgate does
    /// not follow (#792), of this status: a 301, 302 or 303 wherever it
    /// leads, or a 307 or a 308 to an admitted URL on another origin.
    /// Nothing was sent to its target, and the request is not told as one
    /// that was not made.
    Redirected(u16),
    /// The answer was refused before rmcp read it, for this: a repeated
    /// key, raw and bounded, or nesting too deep (TRU-003, the ruling on
    /// #336; F4 of the review of #339). Named only where the redactor is.
    Refused(crate::keys::Refusal),
    /// The answer was a line callgate could not read (#453): not JSON, cut
    /// short, or a byte that is not UTF-8. rmcp drops such a line.
    Unreadable,
}

/// Most bytes of a line callgate keeps, as the line streams, to name the
/// first line it could not read in the log (#453): enough that a secret
/// starting inside the 64 characters the log shows is whole when it is
/// redacted, as for a refused key.
pub(crate) const HEAD_BYTES: usize = 1_024;

/// The methods of the requests whose answers the dispatcher waits for
/// through [`Oversized::answered`] (`list_page`, `call_once`,
/// `call_followed`): a line callgate cannot read that answers one ends it
/// (#453). An answer to another (`initialize`, `ping`) is counted, and its
/// request ends at its `timeout`.
const WAITED: [&str; 2] = ["tools/call", "tools/list"];

/// An SSE event a response ended in, whose data callgate could not read,
/// and which rmcp asks for again (#453; the architect's 8246628320 on
/// #782): its answer's `id`, read whole before the byte that broke its
/// data with no `method` before it, its data's length, and its first bytes.
/// By SSE's rules an event its stream ends in is no event, and rmcp, which
/// has an event id from before it, asks the server for the events after
/// that id. So the event is held for its request ([`Asked`]), neither
/// counted nor ending a request.
#[derive(Debug)]
pub(crate) struct Cut {
    pub(crate) id: Option<RequestId>,
    pub(crate) bytes: usize,
    pub(crate) head: Vec<u8>,
}

/// A request whose SSE response ended before an answer to it passed, and
/// which rmcp will ask for again (B of the architect's 8248077471 on #782):
/// rmcp's last event id for it, so a response asked for again from that id
/// is that request's ([`Oversized::held_request`], the one use of an event
/// id), and the event held for it, if one is. The request decides what
/// becomes of that event, never an event's place in a response or its
/// event id (8247677679):
///
/// - at most one is held for a request: a response of that request cut
///   again replaces it, uncounted;
/// - the entry goes, its event uncounted, when the request has its account
///   another way: an answer to it passes on to rmcp whole, a result or the
///   server's own error, in whichever response ([`Oversized::let_go`]), or
///   a result reaches [`Oversized::received`]; or callgate ends the request
///   itself (an answer it cannot read, a refused one, or one over the
///   bound);
/// - the one tie: in a response asked for again for that request, an event
///   callgate cannot read that names no request is taken as the event held
///   come again when that names none either, and is counted as itself
///   ([`Oversized::let_go_naming_none`]);
/// - otherwise the entry stays until its request ends with no answer, and
///   its event is accounted for then, once: rmcp gave up asking (the server
///   refused, or it ran out of retries) and told the request that its
///   response closed before its answer, and the event ends the request it
///   names, as an answer callgate could not read, or is counted; or the
///   request's wait ended (its `timeout`), or the connection ended: it is
///   counted, so a timeout's `unreadable_lines` has it. With no event in
///   it, the entry goes uncounted.
#[derive(Debug)]
struct Asked {
    server: Arc<str>,
    request: RequestId,
    /// rmcp's last event id for the request's response, up to
    /// [`crate::sse::ID_BYTES`]: it asks for the events after it.
    from: String,
    cut: Option<Cut>,
}

/// The ids of requests the transport ended on one connection (answers over
/// the bound, POSTs whose redirect `[servers]` refused, and POSTs answered
/// with a redirect that is not followed), each with why, and the requests
/// waiting for theirs.
#[derive(Debug, Default)]
pub(crate) struct Oversized {
    ids: Mutex<VecDeque<(RequestId, Ended)>>,
    /// The ids of answers whose `result` had `cacheScope: ""`, which rmcp
    /// reads as no `cacheScope` (C4 (d) of the review of #275): the listing
    /// that asked warns of it. At most [`KEPT`], oldest dropped.
    empty_scopes: Mutex<VecDeque<RequestId>>,
    /// How many waits there are for each id.
    waiting: Mutex<HashMap<RequestId, usize>>,
    /// The requests callgate's transport took to send whose answers the
    /// dispatcher waits for ([`WAITED`]), from before their first byte is
    /// written until their wait ends, their send fails or their answer
    /// comes (#453; point 1 of the architect's 8245698866 on #782): a line
    /// callgate cannot read that names one ends it, though its wait has not
    /// begun. At most [`KEPT`], oldest dropped.
    open: Mutex<VecDeque<RequestId>>,
    /// The requests rmcp will ask for again ([`Asked`]), one entry for a
    /// request. At most [`KEPT`], the oldest then forgotten, and an event
    /// held in it counted.
    asked: Mutex<VecDeque<Asked>>,
    /// Whether a refused message was logged for this connection already:
    /// it is logged once (#336).
    logged_repeat: AtomicBool,
    /// What redacts a refused key before the log names it (F3 of the
    /// architect's review of #339): the connection's, once it starts.
    redactor: LogRedactor,
    /// The lines of this connection that callgate could not read and that
    /// ended no request (#453), saturating at `u64::MAX`.
    unreadable: AtomicU64,
    /// Whether the first of them was logged: once for the connection.
    warned_unreadable: AtomicBool,
    /// Whether their count was logged as the connection ended.
    totalled: AtomicBool,
    seen: Notify,
}

/// The redactor a connection's log lines name a server's text through.
#[derive(Default)]
struct LogRedactor(std::sync::OnceLock<std::sync::Arc<dyn crate::LineRedactor>>);

impl std::fmt::Debug for LogRedactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.get().is_some() {
            "LogRedactor(set)"
        } else {
            "LogRedactor"
        })
    }
}

impl Oversized {
    /// Records that the answer to `id` was over the bound. Returns whether a
    /// request is waiting for it: one that is not was given up already.
    pub(crate) fn record(&self, id: RequestId) -> bool {
        self.end(id, Ended::TooLarge)
    }

    /// Records that request `id`'s POST was redirected to `url`, which
    /// `[servers]` does not admit. Returns whether a request is waiting for
    /// it.
    pub(crate) fn refuse(&self, id: RequestId, url: &str) -> bool {
        self.end(id, Ended::NotAllowed(url.to_owned()))
    }

    /// Names a refused key in this connection's log through `redactor`
    /// (F3): set once, as the connection starts.
    pub(crate) fn redacting(&self, redactor: Option<&std::sync::Arc<dyn crate::LineRedactor>>) {
        if let Some(redactor) = redactor {
            let _ = self.redactor.0.set(redactor.clone());
        }
    }

    /// Records that request `id`'s POST was answered with a redirect of
    /// `status` that callgate does not follow (#792). Returns whether a
    /// request is waiting for it.
    pub(crate) fn redirected(&self, id: RequestId, status: u16) -> bool {
        self.end(id, Ended::Redirected(status))
    }

    /// Records that the answer to `id` was refused for `refusal`. Returns
    /// whether a request is waiting for it.
    pub(crate) fn refused(&self, id: RequestId, refusal: crate::keys::Refusal) -> bool {
        self.end(id, Ended::Refused(refusal))
    }

    fn end(&self, id: RequestId, why: Ended) -> bool {
        // callgate ends the request: an event held for it is let go before
        // its wait can see the end (point 2 of the architect's 8247677679
        // on #782).
        self.let_go(&id);
        let waited = self
            .waiting
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains_key(&id);
        {
            let mut ids = self.ids.lock().unwrap_or_else(|p| p.into_inner());
            if ids.len() == KEPT {
                ids.pop_front();
            }
            ids.push_back((id, why));
        }
        self.seen.notify_waiters();
        waited
    }

    /// The request `message` is, as callgate's transport takes it to send,
    /// before any byte of it is written (#453): one whose answer the
    /// dispatcher waits for ([`WAITED`]) is open from now until it ends, and
    /// its id is returned. Its wait begins only once rmcp has sent it, so a
    /// line that answers it before then still finds it.
    pub(crate) fn sending(&self, message: &rmcp::model::ClientJsonRpcMessage) -> Option<RequestId> {
        let rmcp::model::JsonRpcMessage::Request(request) = message else {
            return None;
        };
        let method = request.request.method();
        if !WAITED.contains(&method) {
            return None;
        }
        let mut open = self.open.lock().unwrap_or_else(|p| p.into_inner());
        if !open.contains(&request.id) {
            if open.len() == KEPT {
                open.pop_front();
            }
            open.push_back(request.id.clone());
        }
        Some(request.id.clone())
    }

    /// Request `id`'s send failed: it is no longer open.
    pub(crate) fn not_sent(&self, id: &RequestId) {
        self.close(id);
    }

    /// The answer `message` came through rmcp: its request is no longer
    /// open, and its entry ([`Asked`]) goes. When `message` is a result, the
    /// request has its answer, and an event held for it is let go,
    /// uncounted (point 2 of the architect's 8247677679 on #782). When it
    /// is an error, it is not the server's own, which lets go of the event
    /// where it passes ([`Oversized::let_go`]), nor callgate's, which let go
    /// of it as callgate ended the request: rmcp gave up asking (it tells the
    /// request so when the response closed before its answer), and the event
    /// ends the request it names or is counted.
    pub(crate) fn received(&self, message: &rmcp::service::RxJsonRpcMessage<rmcp::RoleClient>) {
        let (id, result) = match message {
            rmcp::model::JsonRpcMessage::Response(response) => (&response.id, true),
            rmcp::model::JsonRpcMessage::Error(rmcp::model::JsonRpcError {
                id: Some(id), ..
            }) => (id, false),
            _ => return,
        };
        // Before it is closed: the event may end it.
        if let Some(Asked {
            server,
            cut: Some(cut),
            ..
        }) = self.take_asked(id).filter(|_| !result)
        {
            self.account(&server, cut);
        }
        self.close(id);
    }

    /// Keeps `request`, whose SSE response from `server` ended before an
    /// answer to it passed and which rmcp will ask for again from event id
    /// `from` (B of the architect's 8248077471 on #782), with `cut`, the
    /// event its response ended in, if one was, held in place of one held for
    /// it already, uncounted. Only while the request is open or waits:
    /// otherwise nothing is kept, and `cut` is given back, to be counted.
    /// Past [`KEPT`], the oldest entry is forgotten, and an event held in it
    /// counted.
    pub(crate) fn keep(
        &self,
        server: &Arc<str>,
        request: &RequestId,
        from: String,
        cut: Option<Cut>,
    ) -> Option<Cut> {
        let forgotten = {
            // As the waits are, so a request that stops waiting in between
            // finds its entry, or none is kept.
            let waiting = self.waiting.lock().unwrap_or_else(|p| p.into_inner());
            let open = self.open.lock().unwrap_or_else(|p| p.into_inner());
            if !waiting.contains_key(request) && !open.contains(request) {
                return cut;
            }
            let mut asked = self.asked.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = asked.iter_mut().find(|entry| entry.request == *request) {
                entry.from = from;
                if cut.is_some() {
                    entry.cut = cut;
                }
                None
            } else {
                asked.push_back(Asked {
                    server: Arc::clone(server),
                    request: request.clone(),
                    from,
                    cut,
                });
                if asked.len() > KEPT {
                    asked.pop_front()
                } else {
                    None
                }
            }
        };
        if let Some(Asked {
            server,
            cut: Some(cut),
            ..
        }) = forgotten
        {
            self.count_cut(&server, cut);
        }
        None
    }

    /// The request kept with rmcp's last event id `from`, if one is: a
    /// response rmcp asks for again from `from` is that request's.
    pub(crate) fn held_request(&self, from: &str) -> Option<RequestId> {
        let asked = self.asked.lock().unwrap_or_else(|p| p.into_inner());
        asked
            .iter()
            .find(|entry| entry.from == from)
            .map(|entry| entry.request.clone())
    }

    /// rmcp's last event id for the response of `request` moved to `to`: it
    /// asks for that request's response again from `to` now.
    pub(crate) fn moved(&self, request: &RequestId, to: &str) {
        let mut asked = self.asked.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = asked.iter_mut().find(|entry| entry.request == *request) {
            to.clone_into(&mut entry.from);
        }
    }

    /// rmcp's last event id for the response of `request` moved to one
    /// callgate does not keep (over [`crate::sse::ID_BYTES`]), so no response
    /// asked for again from it can be told to be that request's: its entry
    /// goes, and the event held in it is accounted for now, as when rmcp does
    /// not ask again (point 1 of the architect's 8247433731 on #782). It ends
    /// the request it names, or is counted.
    pub(crate) fn settle(&self, request: &RequestId) {
        if let Some(Asked {
            server,
            cut: Some(cut),
            ..
        }) = self.take_asked(request)
        {
            self.account(&server, cut);
        }
    }

    /// Whether an event is held for request `id`: only then is an answer to
    /// it read a second time, as rmcp reads it, where it passes.
    pub(crate) fn holds(&self, id: &RequestId) -> bool {
        let asked = self.asked.lock().unwrap_or_else(|p| p.into_inner());
        asked
            .iter()
            .any(|entry| entry.request == *id && entry.cut.is_some())
    }

    /// Request `id` has its account another way: an answer to it passed on
    /// to rmcp whole, or callgate ended it. Its entry goes, and the event
    /// held in it is let go, uncounted (point 2 of the architect's
    /// 8247677679 on #782).
    pub(crate) fn let_go(&self, id: &RequestId) {
        drop(self.take_asked(id));
    }

    /// The tie (point 3 of the architect's 8247677679 on #782): in a
    /// response asked for again for `request`, an event callgate cannot read
    /// that names no request came. When the event held for `request` names
    /// none either, it is taken as that event come again, which is counted
    /// as itself: the held one is let go. The entry stays: rmcp may ask for
    /// the request's response again.
    pub(crate) fn let_go_naming_none(&self, request: &RequestId) {
        let mut asked = self.asked.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = asked.iter_mut().find(|entry| entry.request == *request)
            && entry.cut.as_ref().is_some_and(|cut| cut.id.is_none())
        {
            entry.cut = None;
        }
    }

    /// Takes out the entry for request `id`.
    fn take_asked(&self, id: &RequestId) -> Option<Asked> {
        let mut asked = self.asked.lock().unwrap_or_else(|p| p.into_inner());
        let at = asked.iter().position(|entry| entry.request == *id)?;
        asked.remove(at)
    }

    /// Counts `cut`, an event `server` sent: it ends no request.
    fn count_cut(&self, server: &str, cut: Cut) {
        handle(
            server,
            self,
            Seen::Unreadable {
                id: None,
                bytes: cut.bytes,
                head: cut.head,
            },
        );
    }

    /// Accounts for `cut`, an event `server` sent, as an event callgate
    /// cannot read: it ends the request it names, or is counted.
    fn account(&self, server: &str, cut: Cut) {
        handle(
            server,
            self,
            Seen::Unreadable {
                id: cut.id,
                bytes: cut.bytes,
                head: cut.head,
            },
        );
    }

    /// Forgets every request kept, and counts every event held: the
    /// connection ended, or its start did.
    pub(crate) fn count_held(&self) {
        let asked = std::mem::take(&mut *self.asked.lock().unwrap_or_else(|p| p.into_inner()));
        for entry in asked {
            if let Some(cut) = entry.cut {
                self.count_cut(&entry.server, cut);
            }
        }
    }

    fn close(&self, id: &RequestId) {
        let mut open = self.open.lock().unwrap_or_else(|p| p.into_inner());
        open.retain(|open| open != id);
    }

    /// Ends request `id` for `why` only when it is open or waits, and says
    /// whether it was (#453): a line that is ended for no request is counted
    /// instead, never both. The waits are held while the end is recorded,
    /// so a request that stops waiting in between still finds it, or no
    /// request does and the line is counted.
    fn end_if_waiting(&self, id: RequestId, why: Ended) -> bool {
        {
            let waiting = self.waiting.lock().unwrap_or_else(|p| p.into_inner());
            let mut open = self.open.lock().unwrap_or_else(|p| p.into_inner());
            let at = open.iter().position(|open| *open == id);
            if !waiting.contains_key(&id) && at.is_none() {
                return false;
            }
            if let Some(at) = at {
                open.remove(at);
            }
            drop(open);
            // callgate ends the request: an event held for it is let go
            // before its wait can see the end (point 2 of the architect's
            // 8247677679 on #782).
            self.let_go(&id);
            let mut ids = self.ids.lock().unwrap_or_else(|p| p.into_inner());
            if ids.len() == KEPT {
                ids.pop_front();
            }
            ids.push_back((id, why));
        }
        self.seen.notify_waiters();
        true
    }

    /// The lines of this connection callgate could not read that ended no
    /// request (#453).
    pub(crate) fn unreadable_lines(&self) -> u64 {
        self.unreadable.load(Ordering::Relaxed)
    }

    /// Counts one more such line; returns whether it is the first.
    fn count_unreadable(&self) -> bool {
        let _ = self
            .unreadable
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                Some(count.saturating_add(1))
            });
        !self.warned_unreadable.swap(true, Ordering::Relaxed)
    }

    /// Whether the first unreadable line of the connection was logged, so
    /// no line's first bytes need be kept for it any more.
    fn warned_unreadable(&self) -> bool {
        self.warned_unreadable.load(Ordering::Relaxed)
    }

    /// The connection to `server` ended: how many lines it could not read
    /// is logged at `warn`, once, when that is not 0 (#453).
    pub(crate) fn connection_ended(&self, server: &str) {
        self.count_held();
        let unreadable_lines = self.unreadable_lines();
        if unreadable_lines > 0 && !self.totalled.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                server,
                unreadable_lines,
                "the connection ended; the server wrote {unreadable_lines} line(s) on it that \
                 callgate could not read and that were tied to no request"
            );
        }
    }

    /// Records that the answer to `id` had `cacheScope: ""` in its
    /// `result`.
    pub(crate) fn empty_cache_scope(&self, id: RequestId) {
        let mut ids = self.empty_scopes.lock().unwrap_or_else(|p| p.into_inner());
        if ids.len() == KEPT {
            ids.pop_front();
        }
        ids.push_back(id);
    }

    /// Whether the answer to `id` had `cacheScope: ""`, taking the record.
    /// The transport records it before rmcp reads the answer, so a request
    /// that has its answer finds it.
    pub(crate) fn take_empty_cache_scope(&self, id: &RequestId) -> bool {
        let mut ids = self.empty_scopes.lock().unwrap_or_else(|p| p.into_inner());
        match ids.iter().position(|seen| seen == id) {
            Some(at) => {
                ids.remove(at);
                true
            }
            None => false,
        }
    }

    /// The ids recorded and not taken yet, oldest first.
    pub(crate) fn recorded(&self) -> Vec<RequestId> {
        let ids = self.ids.lock().unwrap_or_else(|p| p.into_inner());
        ids.iter().map(|(id, _)| id.clone()).collect()
    }

    /// Takes `id` out, when the transport ended it, with why.
    fn take(&self, id: &RequestId) -> Option<Ended> {
        let mut ids = self.ids.lock().unwrap_or_else(|p| p.into_inner());
        let at = ids.iter().position(|(seen, _)| seen == id)?;
        ids.remove(at).map(|(_, why)| why)
    }

    /// Returns, with why, once the transport ends request `id` (its answer
    /// seen over the bound, or its redirect refused); never for a request
    /// that gets its answer.
    pub(crate) async fn answered(&self, id: &RequestId) -> Ended {
        let _waiting = Waiting::new(self, id);
        loop {
            let notified = self.seen.notified();
            tokio::pin!(notified);
            // Registered before the check, so a record in between wakes it.
            notified.as_mut().enable();
            if let Some(why) = self.take(id) {
                return why;
            }
            notified.await;
        }
    }
}

/// One wait for an id, counted while it lasts.
struct Waiting<'o> {
    oversized: &'o Oversized,
    id: RequestId,
}

impl<'o> Waiting<'o> {
    fn new(oversized: &'o Oversized, id: &RequestId) -> Self {
        *oversized
            .waiting
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(id.clone())
            .or_default() += 1;
        Self {
            oversized,
            id: id.clone(),
        }
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        let ended = {
            let mut waiting = self
                .oversized
                .waiting
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            match waiting.get_mut(&self.id) {
                Some(count) => {
                    *count -= 1;
                    let last = *count == 0;
                    if last {
                        waiting.remove(&self.id);
                        // Its last wait ended: so did the request (#453).
                        let mut open = self
                            .oversized
                            .open
                            .lock()
                            .unwrap_or_else(|p| p.into_inner());
                        open.retain(|open| *open != self.id);
                    }
                    last
                }
                None => false,
            }
        };
        // Its entry goes. An event held for it did not come in its time: it
        // is counted, so a `timeout` has it in its count (#453; point 3 of
        // the architect's 8246628320 on #782). Once the waits are let go:
        // counting logs.
        if ended
            && let Some(Asked {
                server,
                cut: Some(cut),
                ..
            }) = self.oversized.take_asked(&self.id)
        {
            self.oversized.count_cut(&server, cut);
        }
    }
}

/// What a message over the bound was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Seen {
    /// The answer to request `id`.
    Answer(RequestId),
    /// Something else (a notification, a request of the server's own, or
    /// no JSON-RPC message), of this many bytes.
    Dropped(usize),
    /// Not over the bound: the answer to request `id`, whose `result` has
    /// `cacheScope: ""`.
    EmptyCacheScope(RequestId),
    /// A message refused for `refusal` (#336; F4 of the review of #339):
    /// the answer to request `id`, or something else when `id` is `None`.
    Refused {
        id: Option<RequestId>,
        refusal: crate::keys::Refusal,
    },
    /// A line callgate could not read (#453), seen at the byte that broke
    /// it: its `id` was read whole before that byte, with no `method`
    /// before it, so it is the answer to the request with that id if one
    /// waits.
    UnreadableAnswer(RequestId),
    /// A line callgate could not read (#453), seen at its end, that ended
    /// no request at the byte that broke it: `id` as for
    /// [`Seen::UnreadableAnswer`] when it broke only at its end (cut short),
    /// its length without its `\n`, and its first bytes, at most
    /// [`HEAD_BYTES`] (none once the connection logged its first such line).
    Unreadable {
        id: Option<RequestId>,
        bytes: usize,
        head: Vec<u8>,
    },
}

/// Records or logs what an oversized, refused or unreadable message was, for
/// `server`. Returns `false` only for a [`Seen::UnreadableAnswer`] no request
/// waits for: the scan then reports its line again at its end, to be
/// counted ([`LineScan::unclaimed`]).
pub(crate) fn handle(server: &str, oversized: &Oversized, seen: Seen) -> bool {
    let bound = MAX_MESSAGE_BYTES / 1_048_576;
    match seen {
        Seen::Answer(id) => {
            if oversized.record(id) {
                tracing::debug!(
                    server,
                    "an answer over the {bound} MiB bound on one message"
                );
            } else {
                tracing::warn!(
                    server,
                    "an answer over the {bound} MiB bound on one message was dropped: no \
                     request waits for it"
                );
            }
        }
        Seen::Dropped(bytes) => tracing::warn!(
            server,
            bytes,
            "a message of {bytes} bytes, over the {bound} MiB bound on one message, was dropped"
        ),
        Seen::EmptyCacheScope(id) => oversized.empty_cache_scope(id),
        // Logged once for the connection, named as `quoted` names what a
        // server sent: redacted with the connection's redactor, escaped, cut
        // at 64 characters with no part of a secret at the cut (F3 of the
        // review of #339); an answer fails its request at once.
        Seen::Refused { id, refusal } => {
            let answer = id.is_some();
            let first = !oversized.logged_repeat.swap(true, Ordering::Relaxed);
            if first {
                let redactor = oversized.redactor.0.get().map(|r| &**r);
                tracing::warn!(
                    server,
                    refused = %refusal.named(redactor),
                    answer,
                    "a message was refused: {}; later ones on this connection are logged at debug",
                    refusal.reason(redactor)
                );
            } else {
                tracing::debug!(server, answer, "another message was refused");
            }
            if let Some(id) = id {
                oversized.refused(id, refusal);
            }
        }
        Seen::UnreadableAnswer(id) => return unreadable_answer(server, oversized, id),
        Seen::Unreadable { id, bytes, head } => {
            if id.is_some_and(|id| unreadable_answer(server, oversized, id)) {
                return true;
            }
            if oversized.count_unreadable() {
                let redactor = oversized.redactor.0.get().map(|r| &**r);
                let line = named_head(&head, bytes, redactor);
                tracing::warn!(
                    server,
                    bytes,
                    line = %line,
                    "the server wrote a line of {bytes} bytes that callgate could not read \
                     (not JSON, cut short, or a byte that is not UTF-8) and could tie to no \
                     request; it was dropped, and later ones on this connection are only counted"
                );
            } else {
                tracing::debug!(
                    server,
                    bytes,
                    "another line callgate could not read was dropped and counted"
                );
            }
        }
    }
    true
}

/// How the log names `head`, the first bytes of a line of `bytes` bytes
/// callgate could not read (#453): as a refused key is named, redacted with
/// `redactor`, then escaped, then cut at 64 characters with no part of a
/// secret at that cut or where the kept bytes end. A byte that is not UTF-8
/// is shown as U+FFFD.
fn named_head(head: &[u8], bytes: usize, redactor: Option<&dyn crate::LineRedactor>) -> String {
    crate::error::quoted_start(&String::from_utf8_lossy(head), bytes > head.len(), redactor)
}

/// Ends the request that waits for `id`, the answer callgate could not
/// read (#453); `false` when none waits.
fn unreadable_answer(server: &str, oversized: &Oversized, id: RequestId) -> bool {
    let ended = oversized.end_if_waiting(id, Ended::Unreadable);
    if ended {
        tracing::debug!(
            server,
            "an answer callgate could not read ended its request"
        );
    }
    ended
}

/// TRU-003 (#742): whether `message`, as rmcp parsed it from `server`, is
/// refused after the parse ([`crate::parsed_refusal`]). It is
/// handled as a message the scan refuses ([`Seen::Refused`]): logged once
/// for the connection, and an answer fails its request with
/// `protocol_error`. The caller drops it.
pub(crate) fn refused_after_parse(
    server: &str,
    oversized: &Oversized,
    message: &rmcp::service::RxJsonRpcMessage<rmcp::RoleClient>,
) -> bool {
    let Some(refusal) = crate::parsed_refusal(message) else {
        return false;
    };
    let id = match message {
        rmcp::model::JsonRpcMessage::Response(response) => Some(response.id.clone()),
        rmcp::model::JsonRpcMessage::Error(error) => error.id.clone(),
        rmcp::model::JsonRpcMessage::Request(_) | rmcp::model::JsonRpcMessage::Notification(_) => {
            None
        }
    };
    handle(server, oversized, Seen::Refused { id, refusal });
    true
}

/// A server's transport whose every message is checked once rmcp has parsed
/// it ([`refused_after_parse`]): the Streamable HTTP one. The stdio one,
/// `ChildTransport`, checks in its own `receive`.
pub(crate) struct CheckedAfterParse<T> {
    inner: T,
    server: String,
    oversized: Arc<Oversized>,
}

impl<T> CheckedAfterParse<T> {
    pub(crate) fn new(inner: T, server: &str, oversized: Arc<Oversized>) -> Self {
        Self {
            inner,
            server: server.to_owned(),
            oversized,
        }
    }
}

/// Sends `item` with `send`, a transport's, the request it is open on
/// `oversized` first ([`Oversized::sending`]), and no longer open if the
/// send fails (#453). The send is boxed: rmcp awaits a server's handshake
/// in the task that starts the connection, which may be a run's, deep
/// already, and the boxed send adds a pointer to it, where the send itself
/// added its whole state (a stack overflow in a resumed run's first call,
/// found by `app_006_an_approved_plan_wait_runs_once_for_the_identical_script`).
pub(crate) fn sent_through<F, E>(
    oversized: &Arc<Oversized>,
    item: rmcp::service::TxJsonRpcMessage<rmcp::RoleClient>,
    send: impl FnOnce(rmcp::service::TxJsonRpcMessage<rmcp::RoleClient>) -> F,
) -> futures_util::future::BoxFuture<'static, Result<(), E>>
where
    F: Future<Output = Result<(), E>> + Send + 'static,
{
    let open = oversized.sending(&item);
    let oversized = Arc::clone(oversized);
    let sending = send(item);
    Box::pin(async move {
        let sent = sending.await;
        if let (Err(_), Some(id)) = (&sent, &open) {
            oversized.not_sent(id);
        }
        sent
    })
}

/// The transport goes when the connection ends: the lines of its SSE
/// streams callgate could not read are counted in the log (#453).
impl<T> Drop for CheckedAfterParse<T> {
    fn drop(&mut self) {
        self.oversized.connection_ended(&self.server);
    }
}

impl<T: rmcp::transport::Transport<rmcp::RoleClient>> rmcp::transport::Transport<rmcp::RoleClient>
    for CheckedAfterParse<T>
{
    type Error = T::Error;

    /// A request is open to the reader of its answers before any byte of
    /// it is sent (#453; [`Oversized::sending`]).
    fn send(
        &mut self,
        item: rmcp::service::TxJsonRpcMessage<rmcp::RoleClient>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        sent_through(&self.oversized, item, |item| self.inner.send(item))
    }

    async fn receive(&mut self) -> Option<rmcp::service::RxJsonRpcMessage<rmcp::RoleClient>> {
        loop {
            let message = self.inner.receive().await?;
            self.oversized.received(&message);
            if !refused_after_parse(&self.server, &self.oversized, &message) {
                return Some(message);
            }
        }
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.inner.close()
    }
}

/// One stdio line's scan: its length, and the message it holds so far. A
/// line that reaches the bound is cut there: the byte that would pass the
/// bound becomes the line's `\n`, and the rest of the line, up to its own
/// `\n`, is dropped. So no line rmcp reads is longer than the bound, its
/// `\n` included. A line that stops being JSON part way is cut just after
/// the byte that breaks it, so the part rmcp reads is no JSON either
/// (#453).
#[derive(Debug)]
pub(crate) struct LineScan {
    /// The longest line within the bound, its `\n` included.
    bound: usize,
    /// Bytes of the line so far, without its `\n`.
    length: usize,
    message: Message,
    /// Its keys, for a repeated one, and its nesting (#336; F4).
    keys: crate::keys::KeyScan,
    /// Why the line was refused, once it is: it is cut there.
    refused: Option<crate::keys::Refusal>,
    /// How many bytes of a UTF-8 BOM start the line: rmcp's codec drops
    /// one before it parses a line, so the id is read after it (F9).
    bom: usize,
    /// Whether the line was cut, at the bound or for a refusal.
    cut: bool,
    /// Whether this line's answer was reported.
    reported: bool,
    /// Whether the line is one JSON text so far (#453).
    syntax: crate::syntax::Syntax,
    /// Once a byte broke the line: the id of the answer it is, read whole
    /// before that byte with no `method` before it, if any.
    broken: Option<Option<RequestId>>,
    /// The byte before broke the line: this one ends it for rmcp.
    end_next: bool,
    /// The line was ended for rmcp just after the byte that broke it: the
    /// rest of it is dropped.
    ended: bool,
    /// No request waited for the id of the broken line: it is counted at
    /// its end.
    unclaimed: bool,
    /// The line's first bytes, at most [`HEAD_BYTES`], kept while
    /// `keep_head` for the log to name a line it could not read.
    head: Vec<u8>,
    keep_head: bool,
}

/// What a stdio server writes: every line is scanned before rmcp reads it.
impl callgate_proto::UntrustedParser for LineScan {}

/// UTF-8's byte order mark.
const BOM: [u8; 3] = [0xef, 0xbb, 0xbf];

impl LineScan {
    pub(crate) fn new(bound: usize) -> Self {
        Self {
            bound,
            length: 0,
            message: Message::default(),
            keys: crate::keys::KeyScan::new(),
            refused: None,
            bom: 0,
            cut: false,
            reported: false,
            syntax: crate::syntax::Syntax::new(),
            broken: None,
            end_next: false,
            ended: false,
            unclaimed: false,
            head: Vec::new(),
            keep_head: true,
        }
    }

    /// The next line starts: what is kept across lines stays.
    fn reset(&mut self) {
        let mut head = std::mem::take(&mut self.head);
        head.clear();
        let keep_head = self.keep_head;
        *self = Self::new(self.bound);
        self.head = head;
        self.keep_head = keep_head;
    }

    /// No request waited for the id of the line that broke: its end reports
    /// it as a line to count (#453).
    pub(crate) fn unclaimed(&mut self) {
        self.unclaimed = true;
    }

    /// The connection logged its first unreadable line: no line's first
    /// bytes are kept from the next line on.
    pub(crate) fn stop_keeping_heads(&mut self) {
        self.keep_head = false;
    }

    /// Takes one byte of the stream: returns the byte to pass on, if any,
    /// and what an oversized, refused or unreadable line was, once that is
    /// known. Its answer is known as soon as the line passes the bound when
    /// its id and a `result` or `error` came first, otherwise at the line's
    /// end. A line that breaks is reported at the byte that breaks it when
    /// it is an answer by then, otherwise at its end. Each line is reported
    /// at most once, but for an unreadable answer no request claimed
    /// ([`LineScan::unclaimed`]), reported again at its end.
    pub(crate) fn byte(&mut self, byte: u8) -> (Option<u8>, Option<Seen>) {
        if byte == b'\n' {
            return self.end_line();
        }
        // A UTF-8 BOM at the line's start is dropped by rmcp's codec before
        // it parses the line, so the id is read after it (F9).
        let in_bom = self.length == self.bom && self.bom < BOM.len() && byte == BOM[self.bom];
        self.length = self.length.saturating_add(1);
        if self.keep_head && self.head.len() < HEAD_BYTES {
            self.head.push(byte);
        }
        let end_here = std::mem::take(&mut self.end_next);
        // The JSON check reads the byte before the id scan does, so the
        // answer the line is before its break is known as it was (#453).
        let breaks = !self.cut && self.broken.is_none() && !self.check(byte, in_bom);
        let answer_before = breaks.then(|| self.message.answer().cloned()).flatten();
        if in_bom {
            self.bom += 1;
        } else {
            self.message.byte(byte);
        }
        // A refused message ends the line for rmcp where it is found, as the
        // bound does (#336). A refusal at the byte that breaks the line (its
        // nesting, which breaks both) is the refusal.
        if !self.cut
            && self.broken.is_none()
            && let Some(refusal) = self.keys.byte(byte)
        {
            self.refused = Some(refusal.clone());
            self.cut = true;
            return (Some(b'\n'), None);
        }
        let pass = if self.cut || self.ended {
            None
        } else if end_here {
            // Just after the byte that broke it: what rmcp reads of the
            // line is no JSON, and is within the bound, since that byte was.
            self.ended = true;
            Some(b'\n')
        } else if self.length.saturating_add(1) > self.bound {
            // With its `\n`, the line would pass the bound: it ends here for
            // rmcp.
            self.cut = true;
            Some(b'\n')
        } else {
            Some(byte)
        };
        if breaks && !self.cut {
            self.broken = Some(answer_before.clone());
            self.end_next = true;
            if let Some(id) = answer_before {
                return (pass, Some(Seen::UnreadableAnswer(id)));
            }
        }
        let seen = if self.cut && !self.reported && self.refused.is_none() {
            self.message.answer_so_far().cloned().map(|id| {
                self.reported = true;
                Seen::Answer(id)
            })
        } else {
            None
        };
        (pass, seen)
    }

    /// Whether the line is still one JSON text, or the start of one, with
    /// `byte`, which is part of a BOM when `in_bom`.
    fn check(&mut self, byte: u8, in_bom: bool) -> bool {
        if in_bom {
            return true;
        }
        // A BOM begun and not ended: rmcp drops only a whole one, and
        // serde_json reads no part of one.
        if (1..BOM.len()).contains(&self.bom) {
            return false;
        }
        self.syntax.byte(byte)
    }

    /// The stream ended inside a line: what the line was, when callgate
    /// could not read it (#453; point 4 of the architect's 8245698866 on
    /// #782), as at its `\n`. rmcp reads nothing of a line its stream ends
    /// in, so nothing passes on.
    pub(crate) fn end_of_stream(&mut self) -> Option<Seen> {
        let (_, seen) = self.end_line();
        seen.filter(|seen| matches!(seen, Seen::Unreadable { .. }))
    }

    /// The line's `\n`: what passes on, and what the line was.
    fn end_line(&mut self) -> (Option<u8>, Option<Seen>) {
        // rmcp ends a message at every `\n`, inside a string or not.
        let unreadable = |scan: &Self, id: Option<RequestId>| Seen::Unreadable {
            id,
            bytes: scan.length,
            head: scan.head.clone(),
        };
        let seen = if self.cut {
            (!self.reported).then(|| match (self.refused.take(), self.message.answer()) {
                (Some(refusal), id) => Seen::Refused {
                    id: id.cloned(),
                    refusal,
                },
                (None, Some(id)) => Seen::Answer(id.clone()),
                (None, None) => Seen::Dropped(self.length.saturating_add(1)),
            })
        } else if let Some(answer) = self.broken.take() {
            // An answer's request was ended at the byte that broke it,
            // unless none waited for it.
            (answer.is_none() || self.unclaimed).then(|| unreadable(self, None))
        } else if (1..BOM.len()).contains(&self.bom) {
            // Part of a BOM and nothing else.
            Some(unreadable(self, None))
        } else if self.syntax.whole() {
            self.message
                .empty_cache_scope_answer()
                .cloned()
                .map(Seen::EmptyCacheScope)
        } else if self.syntax.blank() {
            // White space alone, or nothing: no message.
            None
        } else {
            // Cut short: the line ended inside a value.
            let id = self.message.answer().cloned();
            Some(unreadable(self, id))
        };
        // A cut line had its `\n` already.
        let pass = (!self.cut && !self.ended).then_some(b'\n');
        self.reset();
        (pass, seen)
    }
}

/// A stdio server's stdout, as rmcp reads it, with each line counted,
/// scanned and cut at the bound (see the module docs).
pub(crate) struct Lines<R> {
    inner: R,
    server: Arc<str>,
    scan: LineScan,
    oversized: Arc<Oversized>,
}

impl<R> Lines<R> {
    pub(crate) fn new(inner: R, server: &str, oversized: Arc<Oversized>) -> Self {
        Self {
            inner,
            server: server.into(),
            scan: LineScan::new(MAX_MESSAGE_BYTES),
            oversized,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Lines<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let start = buf.filled().len();
        loop {
            let room = buf.remaining() > 0;
            ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
            let read = buf.filled().len() - start;
            if read == 0 {
                // The end of the stream: a line begun in it is accounted
                // for (#453).
                if room && let Some(seen) = this.scan.end_of_stream() {
                    handle(&this.server, &this.oversized, seen);
                }
                return Poll::Ready(Ok(()));
            }
            // Each byte read passes on as at most one byte, so the bytes
            // passed on are written over those read, in place.
            let filled = &mut buf.filled_mut()[start..];
            let mut kept = 0;
            for at in 0..read {
                let (pass, seen) = this.scan.byte(filled[at]);
                if let Some(byte) = pass {
                    filled[kept] = byte;
                    kept += 1;
                }
                if let Some(seen) = seen
                    && !handle(&this.server, &this.oversized, seen)
                {
                    this.scan.unclaimed();
                }
                if this.oversized.warned_unreadable() {
                    this.scan.stop_keeping_heads();
                }
            }
            buf.set_filled(start + kept);
            if kept > 0 {
                return Poll::Ready(Ok(()));
            }
            // All of it was the dropped part of a cut line: read on, since
            // nothing passed on would read as the end of the stream.
        }
    }
}

/// The reader goes when the connection ends: its server exited, or the
/// connection was closed. The lines it could not read are counted in the
/// log (#453).
impl<R> Drop for Lines<R> {
    fn drop(&mut self) {
        self.oversized.connection_ended(&self.server);
    }
}

/// What the reader does with `bytes`, its lines bounded at `bound` bytes
/// with their `\n`: the bytes it passes on, each answer over the bound with
/// the index of its line, and each refused line (a repeated key, or nesting
/// too deep: #336, F4 of the review of #339) with the index of its line and
/// its id when it is an answer, which fails its request as an answer over
/// the bound does. A line is reported at most once, as an answer or as a
/// refusal. Each line that is not JSON (#453) is given once too, with the
/// id of the request it ends when one waits for it: as if one waits for
/// every id. For the fuzz target (`fuzz/fuzz_targets/stdio_line_scan.rs`).
pub fn scan_lines(bytes: &[u8], bound: usize) -> ScannedLines {
    let mut scan = LineScan::new(bound);
    let mut line = 0;
    let mut scanned = ScannedLines {
        passed: Vec::with_capacity(bytes.len()),
        answers: Vec::new(),
        refused: Vec::new(),
        unreadable: Vec::new(),
    };
    for &byte in bytes {
        let (pass, seen) = scan.byte(byte);
        scanned.passed.extend(pass);
        match seen {
            Some(Seen::Answer(id)) => scanned.answers.push((line, id)),
            Some(Seen::Refused { id, .. }) => scanned.refused.push((line, id)),
            Some(Seen::UnreadableAnswer(id)) => scanned.unreadable.push((line, Some(id))),
            Some(Seen::Unreadable { id, .. }) => scanned.unreadable.push((line, id)),
            _ => {}
        }
        if byte == b'\n' {
            line += 1;
        }
    }
    if let Some(Seen::Unreadable { id, .. }) = scan.end_of_stream() {
        scanned.unreadable.push((line, id));
    }
    scanned
}

/// What [`scan_lines`] gives.
#[derive(Debug)]
pub struct ScannedLines {
    /// The bytes passed on to rmcp.
    pub passed: Vec<u8>,
    /// Each answer over the bound: its line's index, and its id.
    pub answers: Vec<(usize, RequestId)>,
    /// Each refused line: its index, and its id when it is an answer.
    pub refused: Vec<(usize, Option<RequestId>)>,
    /// Each line that is not JSON (#453): its index, and the id of the
    /// request it ends, read whole before the byte that broke it with no
    /// `method` before it; `None` for a line that is counted.
    pub unreadable: Vec<(usize, Option<RequestId>)>,
}

/// Longest key, in its JSON form, read at the top of a message: enough for
/// `"id"`, `"method"`, `"result"` and `"error"` written with escapes.
const MAX_KEY: usize = 48;
/// Longest `id` value, in its JSON form, read.
const MAX_ID: usize = 256;

/// Whether the scan reads an `id` whose JSON form, as written, is `form`:
/// it keeps at most [`MAX_ID`] bytes of it, and a longer one is no id
/// callgate sends, so the scan drops it. For the fuzz target
/// (`fuzz/fuzz_targets/stdio_line_scan.rs`), so it leaves such an id out by
/// the scan's own limit (H11 of the Phase 2 gate, 8182336143 on #744).
pub fn keeps_id(form: &[u8]) -> bool {
    form.len() <= MAX_ID
}

/// Where the scan is in a message's top-level object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Expect {
    /// Before the message's first byte that is not white space.
    #[default]
    Start,
    Key,
    Colon,
    Value,
    /// After a value: `,` or `}`.
    Next,
    /// The message is not one JSON object as the scan reads it: nothing
    /// in it is taken for an id.
    Unreadable,
}

/// The scan of one message's top-level object, as it streams: its `id`, and
/// whether it is an answer (`result` or `error`) or a request or a
/// notification (`method`). Fixed memory: a key is kept to [`MAX_KEY`]
/// bytes and the id to [`MAX_ID`].
#[derive(Debug, Default)]
pub(crate) struct Message {
    /// Nesting: 1 inside the top-level object.
    depth: usize,
    in_string: bool,
    escaped: bool,
    expect: Expect,
    /// The JSON form of the top-level key being read, or of the last one.
    key: Vec<u8>,
    /// Whether the key was longer than [`MAX_KEY`].
    key_long: bool,
    /// The JSON form of the top-level `id` value being read.
    value: Option<Vec<u8>>,
    /// The message's top-level `id`, once read whole.
    id: Option<RequestId>,
    /// A top-level `method`: a request or a notification, not an answer.
    method: bool,
    /// A top-level `result` or `error`: an answer.
    answer: bool,
    /// Inside the top-level `result`, when it is an object.
    in_result: bool,
    /// How far `"cacheScope": ""` has been matched among `result`'s members.
    scope: Scope,
}

/// The scan of `"cacheScope": ""` among the members of an answer's
/// `result` (C4 (d) of the review of #275): rmcp reads an empty
/// `cacheScope` as none, so it is seen here, before rmcp. In valid JSON,
/// `"cacheScope"` followed by `:` at that depth is a member's key, and `""`
/// followed by `,` or `}` its whole value. An escaped spelling of the key
/// is not matched: the scope then counts as absent, as rmcp reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Scope {
    #[default]
    Idle,
    /// This many bytes of `"cacheScope"` matched.
    Key(usize),
    Colon,
    Value,
    /// The value's opening quote.
    Open,
    /// `""`: the value ended empty.
    Close,
    /// Matched: sticky for the message.
    Found,
}

/// The key the scan looks for, with its quotes.
const CACHE_SCOPE_KEY: &[u8] = b"\"cacheScope\"";

impl Scope {
    /// The state after `byte` among `result`'s members; `in_string` says
    /// whether the byte is inside a string.
    fn next(self, byte: u8, in_string: bool) -> Scope {
        let space = matches!(byte, b' ' | b'\t' | b'\r' | b'\n');
        match self {
            Scope::Found => Scope::Found,
            Scope::Key(matched) if CACHE_SCOPE_KEY.get(matched) == Some(&byte) => {
                if matched + 1 == CACHE_SCOPE_KEY.len() {
                    Scope::Colon
                } else {
                    Scope::Key(matched + 1)
                }
            }
            Scope::Colon if space => Scope::Colon,
            Scope::Colon if byte == b':' => Scope::Value,
            Scope::Value if space => Scope::Value,
            Scope::Value if byte == b'"' => Scope::Open,
            Scope::Open if byte == b'"' => Scope::Close,
            Scope::Close if space => Scope::Close,
            Scope::Close if matches!(byte, b',' | b'}') => Scope::Found,
            // A string that opens may be the key.
            _ if byte == b'"' && !in_string => Scope::Key(1),
            _ => Scope::Idle,
        }
    }
}

impl Message {
    /// The id of the answer this is, as far as it was read: an id, and a
    /// `result` or `error`, and no `method` so far.
    pub(crate) fn answer_so_far(&self) -> Option<&RequestId> {
        self.id.as_ref().filter(|_| self.answer && !self.method)
    }

    /// The id of the answer this is, read whole: an id and no `method`.
    pub(crate) fn answer(&self) -> Option<&RequestId> {
        self.id.as_ref().filter(|_| !self.method)
    }

    /// The id of the answer this is, read whole, when its `result` has
    /// `cacheScope: ""`.
    pub(crate) fn empty_cache_scope_answer(&self) -> Option<&RequestId> {
        self.answer().filter(|_| self.scope == Scope::Found)
    }

    /// Takes the next byte of the message. A `\n` is white space here: the
    /// caller ends a message.
    pub(crate) fn byte(&mut self, byte: u8) {
        if self.in_result && self.depth == 2 && self.expect != Expect::Unreadable {
            self.scope = self.scope.next(byte, self.in_string);
        }
        self.read(byte);
        if self.depth < 2 {
            self.in_result = false;
        }
    }

    fn read(&mut self, byte: u8) {
        if self.expect == Expect::Unreadable {
            return;
        }
        if self.in_string {
            self.keep(byte);
            if self.escaped {
                self.escaped = false;
            } else if byte == b'\\' {
                self.escaped = true;
            } else if byte == b'"' {
                self.in_string = false;
                if self.depth == 1 {
                    self.ended_string();
                }
            }
            return;
        }
        match byte {
            b' ' | b'\t' | b'\r' | b'\n' => self.ended_literal(),
            b'"' => {
                if self.depth == 1 {
                    match self.expect {
                        Expect::Key => {
                            self.key.clear();
                            self.key_long = false;
                        }
                        Expect::Value => {}
                        _ => return self.unreadable(),
                    }
                }
                self.in_string = true;
                self.keep(byte);
            }
            b'{' | b'[' => {
                match (self.depth, self.expect) {
                    (0, Expect::Start) if byte == b'{' => self.expect = Expect::Key,
                    (0, _) => return self.unreadable(),
                    // A container is no id: what an id is, is a number or a
                    // string.
                    (1, Expect::Value) => {
                        self.value = None;
                        self.in_result =
                            byte == b'{' && self.key_name().as_deref() == Some("result");
                    }
                    (1, _) => return self.unreadable(),
                    _ => {}
                }
                self.depth = self.depth.saturating_add(1);
            }
            b'}' | b']' => {
                self.ended_literal();
                match self.depth {
                    0 => return self.unreadable(),
                    1 if byte == b'}' && matches!(self.expect, Expect::Key | Expect::Next) => {
                        // The object ended; anything after it but white
                        // space is not read.
                        self.expect = Expect::Unreadable;
                    }
                    1 => return self.unreadable(),
                    2 => self.expect = Expect::Next,
                    _ => {}
                }
                self.depth -= 1;
            }
            b':' if self.depth == 1 => {
                if self.expect != Expect::Colon {
                    return self.unreadable();
                }
                self.expect = Expect::Value;
                let key = self.key_name();
                match key.as_deref() {
                    Some("id") => self.value = Some(Vec::new()),
                    Some("method") => self.method = true,
                    Some("result" | "error") => self.answer = true,
                    _ => {}
                }
            }
            b',' if self.depth == 1 => {
                self.ended_literal();
                if self.expect != Expect::Next {
                    return self.unreadable();
                }
                self.expect = Expect::Key;
            }
            _ if self.depth == 1 => match self.expect {
                // A literal value (a number, `true`, `false`, `null`).
                Expect::Value | Expect::Next => {
                    self.expect = Expect::Next;
                    self.keep(byte);
                }
                Expect::Start => {}
                _ => self.unreadable(),
            },
            _ if self.depth == 0 => self.unreadable(),
            _ => {}
        }
    }

    /// Adds `byte` to the top-level key or `id` value being read.
    fn keep(&mut self, byte: u8) {
        if self.depth != 1 {
            return;
        }
        match self.expect {
            Expect::Key if self.in_string || byte == b'"' => {
                if self.key.len() < MAX_KEY {
                    self.key.push(byte);
                } else {
                    self.key_long = true;
                }
            }
            Expect::Value | Expect::Next => {
                if let Some(value) = &mut self.value {
                    if value.len() < MAX_ID {
                        value.push(byte);
                    } else {
                        // Longer than any id callgate sends: not one of its
                        // requests.
                        self.value = None;
                    }
                }
            }
            _ => {}
        }
    }

    /// A top-level string ended: a key, or a string value.
    fn ended_string(&mut self) {
        match self.expect {
            Expect::Key => self.expect = Expect::Colon,
            Expect::Value => {
                self.expect = Expect::Next;
                self.ended_value();
            }
            _ => {}
        }
    }

    /// A top-level literal value ends at white space, `,` or `}`.
    fn ended_literal(&mut self) {
        if self.depth == 1 && self.expect == Expect::Next {
            self.ended_value();
        }
    }

    /// The top-level `id` value, if this was it, read whole: kept when it
    /// is the first.
    fn ended_value(&mut self) {
        if let Some(value) = self.value.take()
            && self.id.is_none()
            && let Ok(id) = serde_json::from_slice::<RequestId>(&value)
        {
            self.id = Some(id);
        }
    }

    /// The top-level key just read, decoded, unless it was too long.
    fn key_name(&self) -> Option<String> {
        if self.key_long {
            return None;
        }
        serde_json::from_slice::<String>(&self.key).ok()
    }

    fn unreadable(&mut self) {
        self.expect = Expect::Unreadable;
        self.value = None;
        self.id = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::{Value, json};

    /// The answer `text` is, when its `result` has `cacheScope: ""`.
    fn empty_scope(text: &str) -> Option<RequestId> {
        let mut message = Message::default();
        for &byte in text.as_bytes() {
            message.byte(byte);
        }
        message.empty_cache_scope_answer().cloned()
    }

    /// C4 (d) of the review of #275: an answer's `result` member
    /// `"cacheScope": ""` is seen, however it is spaced; nothing else is.
    #[test]
    fn con_005_an_empty_cache_scope_is_seen_only_where_it_is_one() {
        for text in [
            r#"{"jsonrpc":"2.0","id":3,"result":{"tools":[],"cacheScope":""}}"#,
            r#"{"jsonrpc":"2.0","id":3,"result":{"cacheScope":"","tools":[]}}"#,
            "{\"id\":3,\"result\":{ \"cacheScope\" \t:\r\n \"\" \n},\"jsonrpc\":\"2.0\"}",
            r#"{"result":{"tools":[{"name":"t","inputSchema":{}}],"ttlMs":5,"cacheScope":""},"id":3}"#,
        ] {
            assert_eq!(empty_scope(text), Some(RequestId::Number(3)), "{text}");
        }
        for text in [
            // Another scope, or a value that only starts empty.
            r#"{"id":3,"result":{"cacheScope":"private"}}"#,
            r#"{"id":3,"result":{"cacheScope":"" "x"}}"#,
            // Deeper than `result`'s own members, or at the top level.
            r#"{"id":3,"result":{"tools":[{"cacheScope":""}]}}"#,
            r#"{"id":3,"result":{"x":{"cacheScope":""}}}"#,
            r#"{"id":3,"cacheScope":"","result":{}}"#,
            // In a string.
            r#"{"id":3,"result":{"x":"\"cacheScope\":\"\","}}"#,
            // An escaped key is not matched: the scope counts as absent.
            r#"{"id":3,"result":{"cache\u0053cope":""}}"#,
            // Not an answer with a result.
            r#"{"id":3,"error":{"cacheScope":""}}"#,
            r#"{"id":3,"method":"x","params":{"cacheScope":""}}"#,
            r#"{"method":"x","result":{"cacheScope":""}}"#,
        ] {
            assert_eq!(empty_scope(text), None, "{text}");
        }
    }

    /// A stdio line with one is recorded by its id before rmcp reads it; a
    /// line cut at the bound is not.
    #[test]
    fn con_005_a_stdio_answer_with_an_empty_cache_scope_is_recorded() {
        let oversized = Oversized::default();
        let mut scan = LineScan::new(1_024);
        let line = "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"tools\":[],\"cacheScope\":\"\"}}\n";
        for &byte in line.as_bytes() {
            if let (_, Some(seen)) = scan.byte(byte) {
                handle("svc", &oversized, seen);
            }
        }
        assert!(oversized.take_empty_cache_scope(&RequestId::Number(7)));
        assert!(
            !oversized.take_empty_cache_scope(&RequestId::Number(7)),
            "taken once"
        );
        assert!(
            oversized.recorded().is_empty(),
            "nothing was over the bound"
        );
    }

    /// The bound the scans below use, so a line over it is short.
    const BOUND: usize = 200;

    /// The answers a scan with `bound` reports for `line`, a `\n` added.
    fn reported_with(bound: usize, line: &[u8]) -> Vec<RequestId> {
        let mut bytes = line.to_vec();
        bytes.push(b'\n');
        scan_lines(&bytes, bound)
            .answers
            .into_iter()
            .map(|(_, id)| id)
            .collect()
    }

    fn reported(line: &[u8]) -> Vec<RequestId> {
        reported_with(BOUND, line)
    }

    /// The line of an object with `fields` in that order, and a string of
    /// `pad` bytes under `"pad"` first or last.
    fn line(fields: &[(&str, Value)], pad: usize, first: bool) -> Vec<u8> {
        let mut parts: Vec<String> = fields
            .iter()
            .map(|(key, value)| format!("{}:{value}", Value::from(*key)))
            .collect();
        let filler = format!("\"pad\":\"{}\"", "p".repeat(pad));
        if first {
            parts.insert(0, filler);
        } else {
            parts.push(filler);
        }
        format!("{{{}}}", parts.join(",")).into_bytes()
    }

    fn over(fields: &[(&str, Value)], first: bool) -> Vec<u8> {
        line(fields, BOUND, first)
    }

    fn answer(id: Value) -> Vec<(&'static str, Value)> {
        vec![
            ("jsonrpc", json!("2.0")),
            ("id", id),
            ("result", json!({"tools": []})),
        ]
    }

    /// #162: an answer over the bound is reported by its id, wherever the
    /// id is in it; an answer within the bound, a request, a notification
    /// and anything that is not one JSON object are not.
    #[test]
    fn con_003_an_answer_over_the_bound_is_reported_by_its_id() {
        assert_eq!(
            reported(&over(&answer(json!(7)), false)),
            vec![RequestId::Number(7)]
        );
        // The id after the bulk.
        assert_eq!(
            reported(&over(&answer(json!(7)), true)),
            vec![RequestId::Number(7)]
        );
        let mut fields = answer(json!("a\"b"));
        fields.reverse();
        assert_eq!(
            reported(&over(&fields, false)),
            vec![RequestId::String("a\"b".into())]
        );
        // Within the bound: the line is exactly the bound, its `\n` included.
        let base = line(&answer(json!(7)), 0, false).len();
        let fits = line(&answer(json!(7)), BOUND - base - 1, false);
        assert_eq!(fits.len() + 1, BOUND);
        assert_eq!(reported(&fits), vec![]);
        let one_over = line(&answer(json!(7)), BOUND - base, false);
        assert_eq!(reported(&one_over), vec![RequestId::Number(7)]);
        // A server's own request has an id of its own numbering.
        let request = [
            ("jsonrpc", json!("2.0")),
            ("id", json!(7)),
            ("method", json!("sampling/createMessage")),
        ];
        assert_eq!(reported(&over(&request, false)), vec![]);
        assert_eq!(reported(&over(&request, true)), vec![]);
        // Not an object, or no id.
        let mut array = b"[".to_vec();
        array.extend(over(&answer(json!(7)), false));
        array.push(b']');
        assert_eq!(reported(&array), vec![]);
        let anonymous = [("jsonrpc", json!("2.0")), ("result", json!({}))];
        assert_eq!(reported(&over(&anonymous, false)), vec![]);
        // A nested `id` is not the message's, and a container is no id.
        let nested = [("jsonrpc", json!("2.0")), ("result", json!({"id": 3}))];
        assert_eq!(reported(&over(&nested, false)), vec![]);
        assert_eq!(reported(&over(&answer(json!([1])), false)), vec![]);
        // Keys written with escapes are the same keys.
        let escaped = format!(
            "{{\"\\u0069d\":9,\"\\u0072esult\":{{}},\"pad\":\"{}\"}}",
            "p".repeat(BOUND)
        );
        assert_eq!(reported(escaped.as_bytes()), vec![RequestId::Number(9)]);
    }

    /// The real bound: rmcp's 16 MiB, its `\n` included.
    #[test]
    fn con_003_the_bound_is_rmcps() {
        let base = line(&answer(json!(1)), 0, false).len();
        let fits = line(&answer(json!(1)), MAX_MESSAGE_BYTES - base - 1, false);
        assert_eq!(reported_with(MAX_MESSAGE_BYTES, &fits), vec![]);
        let over = line(&answer(json!(1)), MAX_MESSAGE_BYTES - base, false);
        assert_eq!(
            reported_with(MAX_MESSAGE_BYTES, &over),
            vec![RequestId::Number(1)]
        );
    }

    /// Reported as soon as the line reaches the bound when the id and
    /// `result` came first; once per line; and the next line starts afresh.
    #[test]
    fn con_003_an_early_id_is_reported_at_the_bound_once() {
        let long = over(&answer(json!(5)), false);
        let mut scan = LineScan::new(BOUND);
        let mut at = None;
        for (i, &byte) in long.iter().enumerate() {
            if scan.byte(byte).1.is_some() {
                assert!(at.is_none(), "reported twice");
                at = Some(i);
            }
        }
        // The bound-th byte: with its `\n`, the line cannot fit.
        assert_eq!(at, Some(BOUND - 1));
        assert_eq!(scan.byte(b'\n'), (None, None), "reported again at the end");
        let short = line(&answer(json!(5)), 0, false);
        for &byte in short.iter() {
            assert_eq!(scan.byte(byte), (Some(byte), None));
        }
        assert_eq!(scan.byte(b'\n'), (Some(b'\n'), None));
    }

    /// #170: a line that reaches the bound is cut there for rmcp, which then
    /// reads no line longer than the bound; the rest of it is dropped, and
    /// the next line passes whole. A notification over the bound is
    /// reported as dropped, with its size.
    #[test]
    fn con_001_a_line_over_the_bound_is_cut_for_rmcp() {
        let notice = [
            ("jsonrpc", json!("2.0")),
            ("method", json!("notifications/message")),
        ];
        let long = over(&notice, false);
        let short = line(&answer(json!(1)), 0, false);
        let mut stream = long.clone();
        stream.push(b'\n');
        stream.extend(&short);
        stream.push(b'\n');
        let ScannedLines {
            passed,
            answers,
            refused,
            ..
        } = scan_lines(&stream, BOUND);
        assert!(answers.is_empty(), "{answers:?}");
        assert!(refused.is_empty(), "{refused:?}");
        let lines: Vec<&[u8]> = passed.split_inclusive(|b| *b == b'\n').collect();
        assert_eq!(lines.len(), 2, "{passed:?}");
        assert_eq!(lines[0].len(), BOUND);
        assert_eq!(&lines[0][..BOUND - 1], &long[..BOUND - 1]);
        assert_eq!(lines[1], [&short[..], b"\n"].concat());
        // The notification is reported dropped, with every byte it had.
        let mut scan = LineScan::new(BOUND);
        let dropped: Vec<Seen> = stream.iter().filter_map(|&b| scan.byte(b).1).collect();
        assert_eq!(dropped, [Seen::Dropped(long.len() + 1)]);
    }

    /// A refused line (a repeated key, #336) is given with its id when it is
    /// an answer, so its request fails at once, and is never reported as an
    /// answer too; an answer over the bound whose repeated key comes after
    /// the cut is an answer only (H11 of the Phase 2 gate, 8179914587 on
    /// #206). The first line is the fuzz target's seed
    /// `refused_line_over_bound`: over its bound of 80 bytes, with the key
    /// repeated before the cut.
    #[test]
    fn tru_003_scan_lines_gives_each_refused_line_once_with_its_id() {
        let seed: &[u8] = br#"{"jsonrpc":"2.0","id":7,"result":{"content":[{"text":"text","text":"long long long"}]}}"#;
        assert!(seed.len() + 1 > 80);
        let refused_within = br#"{"jsonrpc":"2.0","id":"s","result":{"a":1,"a":2}}"#;
        let notice = br#"{"jsonrpc":"2.0","method":"m","params":{"a":1,"a":2}}"#;
        for (bound, line, id) in [
            (80, seed, Some(RequestId::Number(7))),
            (
                BOUND,
                &refused_within[..],
                Some(RequestId::String("s".into())),
            ),
            (BOUND, &notice[..], None),
        ] {
            let ScannedLines {
                answers, refused, ..
            } = scan_lines(&[line, b"\n"].concat(), bound);
            assert!(answers.is_empty(), "{answers:?}");
            assert_eq!(refused, [(0, id)]);
        }
        let cut_first = br#"{"jsonrpc":"2.0","id":9,"result":{"a":"0123456789abcdef","a":1}}"#;
        let ScannedLines {
            answers, refused, ..
        } = scan_lines(&[&cut_first[..], b"\n"].concat(), 40);
        assert_eq!(answers, [(0, RequestId::Number(9))]);
        assert!(refused.is_empty(), "{refused:?}");
    }

    /// The scan reads an `id` of at most [`MAX_ID`] bytes in its JSON form
    /// and drops a longer one, as [`keeps_id`] says: a whole answer over the
    /// bound whose id is at the limit is given with its id, as an answer or
    /// as a refused line; one byte longer, it is neither an answer nor a
    /// refusal with an id (8182336143 on #744). The fuzz target's seed
    /// `answer_id_over_scan_limit` is the answer one byte longer.
    #[test]
    fn tru_003_scan_lines_keeps_an_id_up_to_the_scans_limit() {
        for chars in [MAX_ID - 2, MAX_ID - 1] {
            let text = "a".repeat(chars);
            let form = format!("{text:?}");
            assert_eq!(form.len(), chars + 2);
            let kept = form.len() <= MAX_ID;
            assert_eq!(keeps_id(form.as_bytes()), kept, "{} bytes", form.len());
            let id = kept.then(|| RequestId::String(text.as_str().into()));
            let answer = format!(r#"{{"jsonrpc":"2.0","id":{form},"result":{{}}}}"#);
            // The key repeats before the bound: the line is refused, and the
            // id after it is still read.
            let refused_line = format!(r#"{{"jsonrpc":"2.0","result":1,"result":2,"id":{form}}}"#);
            for line in [&answer, &refused_line] {
                assert!(line.len() + 1 > 80);
            }
            let ScannedLines {
                answers, refused, ..
            } = scan_lines(format!("{answer}\n").as_bytes(), 80);
            assert!(refused.is_empty(), "{refused:?}");
            match &id {
                Some(id) => assert_eq!(answers, [(0, id.clone())]),
                None => assert!(answers.is_empty(), "{answers:?}"),
            }
            let ScannedLines {
                answers, refused, ..
            } = scan_lines(format!("{refused_line}\n").as_bytes(), 80);
            assert!(answers.is_empty(), "{answers:?}");
            assert_eq!(refused, [(0, id.clone())]);
        }
    }

    #[tokio::test]
    async fn con_001_the_reader_passes_cut_lines_and_never_an_empty_read() {
        use tokio::io::AsyncReadExt as _;
        // A long line, read through a small buffer, so a whole read can be
        // the dropped part of it.
        let notice = [("jsonrpc", json!("2.0")), ("method", json!("x"))];
        let mut stream = line(&notice, 4 * MAX_MESSAGE_BYTES, false);
        stream.push(b'\n');
        stream.extend(b"{}\n");
        let oversized = Arc::new(Oversized::default());
        let mut lines = Lines::new(&stream[..], "s", oversized);
        let mut passed = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = lines.read(&mut chunk).await.expect("read");
            if n == 0 {
                break;
            }
            passed.extend(&chunk[..n]);
        }
        assert_eq!(passed.len(), MAX_MESSAGE_BYTES + 3);
        assert!(passed.ends_with(b"\n{}\n"));
    }

    #[tokio::test]
    async fn con_003_a_request_waiting_for_its_id_is_woken() {
        let oversized = std::sync::Arc::new(Oversized::default());
        let waiting = tokio::spawn({
            let oversized = oversized.clone();
            async move { oversized.answered(&RequestId::Number(2)).await }
        });
        oversized.record(RequestId::Number(1));
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        oversized.record(RequestId::Number(2));
        tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
            .await
            .expect("woken")
            .expect("joined");
        // Kept for a request that looks after it was recorded.
        oversized.record(RequestId::Number(3));
        oversized.answered(&RequestId::Number(3)).await;
    }

    fn json_value() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::Bool),
            any::<i64>().prop_map(Value::from),
            "[a-z\"\\\\{}\\[\\]:,\n\u{e9}]{0,12}".prop_map(Value::String),
        ];
        leaf.prop_recursive(4, 32, 6, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
                prop::collection::btree_map("[a-z\"i]{0,6}", inner, 0..4)
                    .prop_map(|map| Value::Object(map.into_iter().collect())),
            ]
        })
    }

    proptest! {
        /// The scan agrees with serde on the id of any answer over the
        /// bound, whatever its fields and their order, and reports nothing
        /// for a request.
        #[test]
        fn con_003_the_scan_finds_what_serde_reads(
            id in prop_oneof![
                any::<i64>().prop_map(RequestId::Number),
                "[a-z\"\\\\]{0,10}".prop_map(|s| RequestId::String(s.into())),
            ],
            result in json_value(),
            order in any::<[u8; 4]>(),
            first in any::<bool>(),
            request in any::<bool>(),
        ) {
            // A request has a method and params where an answer has a
            // result.
            let (key, extra) = if request { ("params", Some(("method", json!("x")))) } else { ("result", None) };
            let mut fields = vec![
                ("jsonrpc", json!("2.0")),
                ("id", json!(id)),
                (key, result),
            ];
            fields.extend(extra);
            let mut keyed: Vec<_> = fields.into_iter().zip(order).collect();
            keyed.sort_by_key(|(_, key)| *key);
            let fields: Vec<_> = keyed.into_iter().map(|(field, _)| field).collect();
            let long = over(&fields, first);
            // serde reads the same id from the same line.
            let parsed: Value = serde_json::from_slice(&long).expect("JSON");
            prop_assert_eq!(&parsed["id"], &json!(id));
            let expected = if request { vec![] } else { vec![id] };
            prop_assert_eq!(reported(&long), expected);
        }

        /// Any bytes at all: no panic, at most one report per line, and no
        /// line passed on is longer than the bound.
        #[test]
        fn con_003_the_scan_takes_any_bytes(bytes in prop::collection::vec(any::<u8>(), 0..2_048)) {
            let mut scan = LineScan::new(16);
            let mut reports = 0;
            let mut passed = Vec::new();
            for byte in bytes {
                let (pass, seen) = scan.byte(byte);
                passed.extend(pass);
                if seen.is_some() {
                    reports += 1;
                }
                prop_assert!(reports <= 1);
                if byte == b'\n' {
                    reports = 0;
                }
            }
            for line in passed.split_inclusive(|b| *b == b'\n') {
                prop_assert!(line.len() <= 16, "{line:?}");
            }
        }
    }

    // --- a line callgate cannot read (#453) -------------------------------

    /// Replaces one secret, and reports a cut-short start of it.
    struct One(&'static str);

    impl crate::LineRedactor for One {
        fn redact(&self, line: &str) -> String {
            line.replace(self.0, "[REDACTED:tok]")
        }

        fn partial_suffix(&self, text: &str) -> usize {
            (1..self.0.len())
                .rev()
                .find(|n| text.ends_with(&self.0[..*n]))
                .unwrap_or(0)
        }
    }

    /// Waits until a request waits for `id` on `oversized`, for at most 10
    /// seconds.
    async fn waits(oversized: &Oversized, id: &RequestId) {
        for _ in 0..10_000 {
            if oversized
                .waiting
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .contains_key(id)
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        panic!("no request waits for {id:?}");
    }

    /// What [`Lines`] passes on of `stream`, its connection's `oversized`.
    async fn read_through(stream: &[u8], oversized: &Arc<Oversized>) -> Vec<u8> {
        use tokio::io::AsyncReadExt as _;
        let mut lines = Lines::new(stream, "svc", Arc::clone(oversized));
        let mut passed = Vec::new();
        lines.read_to_end(&mut passed).await.expect("read");
        passed
    }

    /// #453, rule 1 of the architect's 8244720795: each line that does not
    /// parse is accounted for exactly once. It ends the request that waits
    /// for the `id` read whole before the byte that broke it, when no
    /// `method` came before that byte; otherwise it is counted: a line with a
    /// `method` before the break, one whose `id` comes after it or is not
    /// read whole, one whose `id` nothing waits for, and one with no `id`.
    /// What rmcp reads of each is no JSON. Rule 9: a server's own request
    /// that breaks after its `id` and before its `method`, while a call with
    /// the same `id` waits, ends that call.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tru_002_a_line_that_does_not_parse_ends_a_waiting_request_or_is_counted() {
        // What, the line, the id a request waits for, and whether the line
        // ends that request.
        let cases: [(&str, &[u8], Option<i64>, bool); 10] = [
            (
                "a byte that is not UTF-8",
                b"{\"jsonrpc\":\"2.0\",\"id\":5,\"result\":{\"a\":\"\xff\"}}",
                Some(5),
                true,
            ),
            (
                "JSON cut short",
                b"{\"jsonrpc\":\"2.0\",\"id\":6,\"result\":{\"content\":[",
                Some(6),
                true,
            ),
            (
                "UTF-8 that is not JSON",
                "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":pong «more»".as_bytes(),
                Some(7),
                true,
            ),
            (
                "an error answer",
                b"{\"jsonrpc\":\"2.0\",\"id\":8,\"error\":{\"code\":1,\"message\":\"\xc0\"}}",
                Some(8),
                true,
            ),
            (
                "an id nothing waits for",
                b"{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{\"a\":\"\xff\"}}",
                None,
                false,
            ),
            (
                "a method before the break",
                b"{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"x\",\"params\":{\"a\":\"\xff\"}}",
                Some(10),
                false,
            ),
            (
                "the id after the break",
                b"{\"jsonrpc\":\"2.0\",\"result\":{\"a\":\"\xff\"},\"id\":11}",
                Some(11),
                false,
            ),
            (
                "an id not read whole",
                b"{\"jsonrpc\":\"2.0\",\"result\":{},\"id\":1x}",
                Some(1),
                false,
            ),
            ("no id", b"svc: starting", None, false),
            (
                "a request that breaks before its method (rule 9)",
                b"{\"jsonrpc\":\"2.0\",\"id\":12,\"params\":{\"a\":\"\xff\"},\"method\":\"m\"}",
                Some(12),
                true,
            ),
        ];
        let mut wrong = Vec::new();
        for (what, line, waits_for, ends) in cases {
            let oversized = Arc::new(Oversized::default());
            let waiter = waits_for.map(|id| {
                let oversized = Arc::clone(&oversized);
                tokio::spawn(async move { oversized.answered(&RequestId::Number(id)).await })
            });
            if let Some(id) = waits_for {
                waits(&oversized, &RequestId::Number(id)).await;
            }
            let passed = read_through(&[line, b"\n"].concat(), &oversized).await;
            let read = passed.strip_suffix(b"\n").unwrap_or(&passed);
            if serde_json::from_slice::<Value>(read).is_ok() {
                wrong.push(format!(
                    "{what}: rmcp reads {:?}",
                    String::from_utf8_lossy(read)
                ));
            }
            let ended = match waiter {
                Some(mut waiter) => {
                    let wait = std::time::Duration::from_millis(if ends { 5_000 } else { 200 });
                    let ended = tokio::time::timeout(wait, &mut waiter).await;
                    waiter.abort();
                    ended.ok().map(|joined| joined.expect("joined"))
                }
                None => None,
            };
            let counted = oversized.unreadable_lines();
            let expected = (ends.then_some(Ended::Unreadable), u64::from(!ends));
            if (ended.clone(), counted) != expected {
                wrong.push(format!(
                    "{what}: ended {ended:?} and counted {counted}, not {expected:?}"
                ));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// #453: `scan_lines` gives each line that does not parse once, with the
    /// id of the request it ends or as a line to count, never as an answer
    /// over the bound or a refusal too. What it passes on of a line that
    /// breaks part way ends just after the byte that broke it, so rmcp reads
    /// no JSON in it, never a whole message with the rest cut off; every
    /// other line passes as it came.
    #[test]
    fn tru_002_scan_lines_gives_each_line_that_does_not_parse_once() {
        let lines: [&[u8]; 8] = [
            br#"{"jsonrpc":"2.0","id":1,"result":{}}"#,
            b"{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"a\":\"\xff\"}}",
            b"log line",
            br#"{"jsonrpc":"2.0","id":3,"result":["#,
            b"   ",
            br#"{"jsonrpc":"2.0","id":4,"result":{}}{"jsonrpc":"2.0","id":5,"result":{}}"#,
            br#"{"jsonrpc":"2.0","id":6,"method":"m","params":["#,
            br#"{"jsonrpc":"2.0","id":7,"result":{}} x"#,
        ];
        let mut stream = lines.join(&b'\n');
        stream.push(b'\n');
        let ScannedLines {
            passed,
            answers,
            refused,
            unreadable,
        } = scan_lines(&stream, BOUND);
        assert!(answers.is_empty(), "{answers:?}");
        assert!(refused.is_empty(), "{refused:?}");
        let id = RequestId::Number;
        assert_eq!(
            unreadable,
            [
                (1, Some(id(2))),
                (2, None),
                (3, Some(id(3))),
                (5, Some(id(4))),
                (6, None),
                (7, Some(id(7))),
            ]
        );
        let out: Vec<&[u8]> = passed.split(|b| *b == b'\n').collect();
        let expected: [&[u8]; 9] = [
            lines[0],
            b"{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"a\":\"\xff",
            b"l",
            lines[3],
            lines[4],
            br#"{"jsonrpc":"2.0","id":4,"result":{}}{"#,
            lines[6],
            lines[7],
            b"",
        ];
        assert_eq!(out, expected);
        for (index, line) in out.iter().enumerate().take(8) {
            let is_json = serde_json::from_slice::<Value>(line).is_ok();
            assert_eq!(is_json, index == 0, "line {index}: {line:?}");
        }
    }

    /// #453, rule 2 of 8244720795: a line that is empty, or white space
    /// alone (with a BOM rmcp drops, too), is no message: nothing is
    /// reported, so nothing is counted or logged, and it passes as it came,
    /// for rmcp to skip.
    #[tokio::test]
    async fn tru_002_a_blank_line_is_no_message() {
        let stream = b"\n   \n\t \r\n\r\n\xef\xbb\xbf\n\xef\xbb\xbf \t\n{\"jsonrpc\":\"2.0\",\"method\":\"m\"}\n";
        let ScannedLines {
            passed, unreadable, ..
        } = scan_lines(stream, BOUND);
        assert!(unreadable.is_empty(), "{unreadable:?}");
        assert_eq!(passed, stream);
        let oversized = Arc::new(Oversized::default());
        assert_eq!(read_through(stream, &oversized).await, stream);
        assert_eq!(oversized.unreadable_lines(), 0);
        assert!(!oversized.warned_unreadable());
    }

    /// #453, rule 5 of 8244720795: fixed memory. The count saturates. A
    /// line's first bytes are kept as it streams, at most [`HEAD_BYTES`] of
    /// them, never the line whole; and none once its connection logged the
    /// first line it could not read.
    #[tokio::test]
    async fn tru_002_the_count_saturates_and_a_line_is_never_held_whole() {
        let oversized = Oversized::default();
        oversized.unreadable.store(u64::MAX - 1, Ordering::Relaxed);
        for _ in 0..2 {
            let seen = Seen::Unreadable {
                id: None,
                bytes: 1,
                head: b"x".to_vec(),
            };
            assert!(handle("svc", &oversized, seen));
        }
        assert_eq!(oversized.unreadable_lines(), u64::MAX);
        // A long line: its report has the first bytes, and the scan never
        // kept more of it than that.
        let mut long = b"log ".to_vec();
        long.extend(std::iter::repeat_n(b'.', 100_000));
        let mut scan = LineScan::new(MAX_MESSAGE_BYTES);
        let mut seen = Vec::new();
        for &byte in &long {
            seen.extend(scan.byte(byte).1);
            assert!(
                scan.head.capacity() <= HEAD_BYTES,
                "{}",
                scan.head.capacity()
            );
        }
        seen.extend(scan.byte(b'\n').1);
        match &seen[..] {
            [
                Seen::Unreadable {
                    id: None,
                    bytes,
                    head,
                },
            ] => {
                assert_eq!(*bytes, long.len());
                assert_eq!(head[..], long[..HEAD_BYTES]);
            }
            other => panic!("{other:?}"),
        }
        // Once its connection logged its first such line, the reader keeps
        // no line's first bytes.
        let oversized = Arc::new(Oversized::default());
        let stream = b"first log\nsecond log\n";
        let mut lines = Lines::new(&stream[..], "svc", Arc::clone(&oversized));
        let mut passed = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut lines, &mut passed)
            .await
            .expect("read");
        assert_eq!(oversized.unreadable_lines(), 2);
        assert!(!lines.scan.keep_head);
        assert!(lines.scan.head.is_empty());
    }

    /// #453, rule 6 of 8244720795: the first bytes of a line callgate could
    /// not read are named as a refused key's name is: redacted with the
    /// connection's redactor, then escaped, then cut at 64 characters with
    /// no part of a secret at the cut, or at the bytes kept.
    #[test]
    fn tru_002_a_lines_first_bytes_are_named_redacted_escaped_and_cut() {
        const SECRET: &str = "tok-CANARY-straddle-0123456789abcdef";
        let redactor = One(SECRET);
        let head = format!("boot token={SECRET} \x1b]0;t\x07 {}", ".".repeat(2_000));
        let named = named_head(head.as_bytes(), 5_000, Some(&redactor));
        assert!(!named.contains("CANARY"), "{named}");
        assert!(named.contains("[REDACTED:tok]"), "{named}");
        assert!(!named.contains(['\x1b', '\x07']), "{named:?}");
        assert!(named.contains("\\u{1b}"), "{named}");
        assert!(
            named.ends_with('…') && named.chars().count() <= 65,
            "{named}"
        );
        // A secret the 64 characters cut: no part of it is shown.
        let at_cut = format!("{} {SECRET}", "0".repeat(50));
        let named = named_head(at_cut.as_bytes(), at_cut.len(), Some(&redactor));
        assert!(!named.contains("tok-"), "{named}");
        // One the kept bytes cut, the line being longer: none of it either.
        let kept_cut = format!("{} {}", "0".repeat(40), &SECRET[..10]);
        let named = named_head(kept_cut.as_bytes(), 10_000, Some(&redactor));
        assert!(!named.contains("tok-"), "{named}");
        // A byte that is not UTF-8 is shown as U+FFFD, never raw.
        let named = named_head(b"log \xff\xfe end", 12, None);
        assert_eq!(named, "log \u{fffd}\u{fffd} end");
    }

    /// A request callgate's transport takes from rmcp to send, as JSON.
    fn request(id: i64, method: &str) -> rmcp::model::ClientJsonRpcMessage {
        serde_json::from_value(json!({
            "jsonrpc": "2.0", "id": id, "method": method,
            "params": {"name": "x", "arguments": {}},
        }))
        .expect("a request")
    }

    /// #453, point 1 and 2 of the architect's 8245698866 on #782 (the
    /// reviewer's finding 1, 8245658519): a request is known to the line
    /// reader from the moment callgate's transport takes it to send, before
    /// any byte of it is written. Its unreadable answer, read through
    /// [`Lines`] before the request waits, ends it: `answered` returns at
    /// once, and the line is not counted. A line whose `id` no request sent
    /// has is still counted, as is one whose request's send failed or whose
    /// wait ended, and one answering `initialize`, which callgate's own
    /// requests do not wait for through [`Oversized::answered`]. No line both
    /// ends a request and is counted.
    #[tokio::test]
    async fn tru_002_an_unreadable_answer_read_before_its_request_waits_ends_it() {
        let oversized = Arc::new(Oversized::default());
        assert_eq!(
            oversized.sending(&request(5, "tools/call")),
            Some(RequestId::Number(5))
        );
        assert_eq!(
            oversized.sending(&request(6, "tools/list")),
            Some(RequestId::Number(6))
        );
        assert_eq!(
            oversized.sending(&request(7, "tools/call")),
            Some(RequestId::Number(7))
        );
        oversized.not_sent(&RequestId::Number(7));
        assert_eq!(oversized.sending(&request(0, "initialize")), None);
        assert_eq!(
            oversized.sending(&request(8, "tools/call")),
            Some(RequestId::Number(8))
        );
        // Request 8's wait begins and ends before its answer comes.
        {
            let wait = oversized.answered(&RequestId::Number(8));
            let _ = tokio::time::timeout(std::time::Duration::from_millis(10), wait).await;
        }
        let stream = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":5,\"result\":{\"content\":[\n",
            "{\"jsonrpc\":\"2.0\",\"id\":6,\"result\":tools\n",
            "{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":x\n",
            "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":x\n",
            "{\"jsonrpc\":\"2.0\",\"id\":0,\"result\":{\"protocolVersion\":\n",
            "{\"jsonrpc\":\"2.0\",\"id\":8,\"result\":x\n",
            "svc: log\n",
        );
        read_through(stream.as_bytes(), &oversized).await;
        for id in [5, 6] {
            let ended = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                oversized.answered(&RequestId::Number(id)),
            )
            .await;
            assert_eq!(ended.ok(), Some(Ended::Unreadable), "request {id}");
        }
        // Ids 9 (never sent), 7 (its send failed), 0 (`initialize`), 8 (its
        // wait ended), and the log line.
        assert_eq!(oversized.unreadable_lines(), 5);
        assert!(
            oversized.recorded().is_empty(),
            "{:?}",
            oversized.recorded()
        );
    }

    /// #453, point 4 of the architect's 8245698866 on #782: a line begun and
    /// not ended when the stream ends, which does not parse, is accounted
    /// for as any other line: counted, and logged if it is the first, or the
    /// end of the request its `id` names. rmcp reads nothing of such a line.
    /// One that is JSON, or blank, is neither.
    #[tokio::test]
    async fn tru_002_a_line_begun_and_not_ended_at_the_streams_end_is_accounted() {
        let oversized = Arc::new(Oversized::default());
        read_through(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\nsvc: exiting",
            &oversized,
        )
        .await;
        assert_eq!(oversized.unreadable_lines(), 1);
        assert!(oversized.warned_unreadable());
        let oversized = Arc::new(Oversized::default());
        oversized.sending(&request(3, "tools/call"));
        read_through(
            b"{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"content\":[",
            &oversized,
        )
        .await;
        assert_eq!(oversized.unreadable_lines(), 0);
        assert_eq!(oversized.recorded(), [RequestId::Number(3)]);
        let oversized = Arc::new(Oversized::default());
        read_through(b"svc: broken \xff at the end", &oversized).await;
        assert_eq!(oversized.unreadable_lines(), 1);
        for whole in [&b"{\"jsonrpc\":\"2.0\",\"method\":\"m\"}"[..], b"  \t", b""] {
            let oversized = Arc::new(Oversized::default());
            read_through(whole, &oversized).await;
            assert_eq!(oversized.unreadable_lines(), 0, "{whole:?}");
        }
        // `scan_lines` gives it too.
        let ScannedLines { unreadable, .. } = scan_lines(b"a\nb", BOUND);
        assert_eq!(unreadable, [(0, None), (1, None)]);
    }
}
