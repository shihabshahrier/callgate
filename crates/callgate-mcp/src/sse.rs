//! A server's SSE events, each bounded at [`MAX_MESSAGE_BYTES`] (#170).
//!
//! rmcp ends the whole stream at the first event over its bound. Here the
//! bytes of a response are split into events first, in fixed memory: an
//! event within the bound is passed on as it came (comment lines left out,
//! line ends written as `\n`), to be parsed by `sse-stream` as rmcp does.
//! An event over the bound is not kept: its data is scanned as it streams
//! ([`Message`]) for the `id` of an answer. An answer is recorded in
//! [`Oversized`], where the request waiting for it finds it, and replaced by
//! an error for that id, so rmcp lets the request go at once. Anything else
//! is dropped and logged at `warn`, naming the server and the size, and the
//! stream goes on.
//!
//! An event's size is counted as rmcp counts it: the bytes of its lines that
//! are not comments, plus one for each line's end, and the line being read.
//!
//! An event within the bound is scanned for a repeated key or too deep a
//! nesting (#336) in the data `sse-stream` itself reads from the bytes passed
//! on, never in a second framing of the stream: two framers that disagree
//! (a BOM before the first field, for one) are a bypass by construction (F1
//! of the architect's review of #339). An event over the bound is never
//! scanned, so the scan's memory stays within the bound (F2).
//!
//! rmcp drops a message event whose data serde_json cannot parse with a
//! `debug` line only (its issue #938), and `sse-stream` ends the stream at
//! a byte that is not UTF-8, so the request such an event answered waited
//! out its timeout (#453). Such an event is never passed on. It is
//! accounted for as a stdio line callgate cannot read is: it ends the
//! request that waits for the `id` read whole before the byte that broke
//! its data, with no `method` before it, and that request gets an error in
//! its place; otherwise it is counted for the connection. An event with no
//! data, or white space alone (a priming event), is no message. Data is
//! judged as `sse-stream` reads it; bytes it cannot read are judged as this
//! splitter read their `data` lines.
//!
//! An event its response ends in is no event by SSE's rules. When rmcp asks
//! for the response's events again (it has an event id from before the
//! event, [`Events::asked_again`]) and the response is a known request's,
//! such an event that callgate cannot read ends no request and is not
//! counted: it is held for that request ([`crate::line::Cut`]; the
//! architect's 8246628320 on #782). The request decides what becomes of it,
//! never an event's place or its event id (8247677679): it is let go when
//! the request has its account another way, an answer to it passed on whole
//! or callgate ending it, and is accounted for once when the request ends
//! with no answer. callgate ends a call for such an event only when rmcp
//! will not ask for the response again, or has given up; while it will, an
//! event whose request is not known is counted (A of 8248077471). A
//! request whose response ends or fails before its answer, cut or not, is
//! kept with rmcp's last event id, so the response asked for again is
//! known to be that request's (B).

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_util::Stream;
use rmcp::model::{ErrorData, RequestId, ServerJsonRpcMessage};
use rmcp::transport::common::client_side_sse::SseRetryPolicy;

use crate::line::{Cut, HEAD_BYTES, Message, Oversized, Seen, handle};
use crate::listing::MAX_MESSAGE_BYTES;
use crate::syntax::Syntax;

/// What the error for an answer over the bound says, in its place.
pub(crate) const TOO_LARGE: &str = "callgate dropped the answer: it is over the 16 MiB bound on \
                                    one message";

/// What a request gets in place of an answer refused before rmcp read it
/// (#336): the request's own error names why ([`crate::keys::Refusal`]).
pub(crate) const REFUSED: &str = "callgate dropped the answer: it repeats a key in one \
                                  of its objects, has a key serde_json keeps for itself, or nests too deep";

/// The refused answer to request `id`, as an error rmcp reads for it, so
/// rmcp lets the request go.
pub(crate) fn refused(id: RequestId) -> ServerJsonRpcMessage {
    ServerJsonRpcMessage::error(ErrorData::internal_error(REFUSED, None), Some(id))
}

/// What a request gets in place of an answer callgate could not read
/// (#453); the request's own error says so ([`crate::DispatchError`]).
pub(crate) const UNREADABLE: &str = "callgate dropped the answer: it is not JSON, is cut short, \
                                     or holds a byte that is not UTF-8";

/// The answer to request `id` callgate could not read, as an error rmcp
/// reads for it, so rmcp lets the request go.
pub(crate) fn unreadable(id: RequestId) -> ServerJsonRpcMessage {
    ServerJsonRpcMessage::error(ErrorData::internal_error(UNREADABLE, None), Some(id))
}

/// What the first message `sse-stream` reads from an event's bytes is, when
/// it is not passed on as it came.
#[derive(Debug)]
enum Verdict {
    /// Refused before rmcp reads it (#336), with the id of the answer it
    /// is, if it is one.
    Refused(crate::keys::Refusal, Option<RequestId>),
    /// A message event whose data is not JSON (#453): the id of the answer
    /// read whole before the byte that broke it, the data's length, and its
    /// first bytes.
    Unreadable {
        id: Option<RequestId>,
        bytes: usize,
        head: Vec<u8>,
    },
    /// Bytes `sse-stream` cannot read: a byte that is not UTF-8.
    NotRead,
}

/// Where `data`, a message event's data as `sse-stream` reads it, stops
/// being JSON as serde_json reads it (#453): `None` when it is JSON, or
/// white space alone; otherwise the index of the byte that broke it (its
/// length when it is cut short) and the id of the answer read whole before
/// that byte, with no `method` before it. rmcp drops no BOM from an event's
/// data.
fn unreadable_data(data: &[u8]) -> Option<(usize, Option<RequestId>)> {
    let mut syntax = Syntax::new();
    let mut message = Message::default();
    for (at, &byte) in data.iter().enumerate() {
        if !syntax.byte(byte) {
            return Some((at, message.answer().cloned()));
        }
        message.byte(byte);
    }
    (!syntax.whole() && !syntax.blank()).then(|| (data.len(), message.answer().cloned()))
}

/// The longest event id callgate keeps for asking again (#453; point 1 of
/// the architect's 8247433731 on #782): a server's event id is untrusted,
/// up to the bound on one event, and what is kept for a request rmcp asks
/// for again is fixed in size. A longer id is not kept, only the fact that
/// it was longer, and nothing is kept from it.
pub(crate) const ID_BYTES: usize = HEAD_BYTES;

/// rmcp's last event id, as callgate keeps it ([`ID_BYTES`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum LastId {
    /// rmcp has none.
    #[default]
    None,
    /// At most [`ID_BYTES`].
    Kept(String),
    /// Longer: not kept.
    Long,
}

impl LastId {
    fn of(id: &str) -> Self {
        if id.len() > ID_BYTES {
            Self::Long
        } else {
            Self::Kept(id.to_owned())
        }
    }
}

/// What rmcp takes, for asking again ([`Events::asked_again`]), from events
/// passed on: the last event id among them, and whether one gave a `retry`;
/// the requests with an event held that an answer among them is for (point
/// 2 of the architect's 8247677679 on #782); and whether one is, as the scan
/// reads it, an answer to the response's own request, after which rmcp reads
/// the response no further and asks for nothing again.
#[derive(Debug, Default)]
struct Resume {
    id: Option<LastId>,
    retry: bool,
    answered: Vec<RequestId>,
    ends: bool,
}

/// What the first message `sse-stream` reads from `bytes`, the bytes of
/// whole events about to be passed on, is when it is not passed on as it
/// came ([`Verdict`]), and what rmcp takes from the events read
/// ([`Resume`]). `first`: they are the first bytes of the response, whose
/// first line `sse-stream` reads after a BOM; else a leading empty line
/// stands for the lines before them, so it reads them as rmcp will. A
/// refusal found at the byte that breaks the data (its nesting, which breaks
/// both) is the refusal, as on stdio. An answer to a request `holds` says
/// has an event held is read as rmcp reads it, and named in
/// [`Resume::answered`] when it is a result or an error for that request;
/// one to `request`, the response's own, sets [`Resume::ends`].
fn verdict_in(
    bytes: &Bytes,
    first: bool,
    request: Option<&RequestId>,
    holds: &dyn Fn(&RequestId) -> bool,
) -> (Option<Verdict>, Resume) {
    use futures_util::{FutureExt as _, StreamExt as _};
    let before = if first { "" } else { "\n" };
    let chunks = futures_util::stream::iter([
        Ok::<_, std::io::Error>(Bytes::from_static(before.as_bytes())),
        Ok(bytes.clone()),
    ]);
    let mut events = sse_stream::SseStream::from_bytes_stream(chunks);
    let mut resume = Resume::default();
    // The chunks are all here: every event is ready at once.
    loop {
        let event = match events.next().now_or_never() {
            Some(Some(Ok(event))) => event,
            Some(Some(Err(_))) => return (Some(Verdict::NotRead), resume),
            _ => return (None, resume),
        };
        // rmcp takes an event's id and `retry` before it looks at its type
        // or data.
        if let Some(id) = &event.id {
            resume.id = Some(LastId::of(id));
        }
        resume.retry |= event.retry.is_some();
        let Some(data) = event.data else {
            continue;
        };
        let data = data.as_bytes();
        // rmcp reads the data of a message event only.
        let message = matches!(event.event.as_deref(), None | Some("" | "message"));
        let unreadable = message.then(|| unreadable_data(data)).flatten();
        let scanned = unreadable
            .as_ref()
            .map_or(data.len(), |(at, _)| at.saturating_add(1).min(data.len()));
        let mut scan = crate::keys::KeyScan::new();
        for &byte in &data[..scanned] {
            scan.byte(byte);
        }
        if let Some(refusal) = scan.refused().cloned() {
            let id = (!scan.has_method()).then(|| scan.top_level_id()).flatten();
            return (Some(Verdict::Refused(refusal, id)), resume);
        }
        if let Some((_, id)) = unreadable {
            let unreadable = Verdict::Unreadable {
                id,
                bytes: data.len(),
                head: data[..data.len().min(HEAD_BYTES)].to_vec(),
            };
            return (Some(unreadable), resume);
        }
        if message
            && !scan.has_method()
            && let Some(id) = scan.top_level_id()
        {
            resume.ends |= Some(&id) == request;
            // An answer whole, for a request with an event held: parsed as
            // rmcp parses it, only then, so it is what rmcp reads (a result
            // or the server's own error for that request), not a guess.
            if holds(&id) {
                let answers = match serde_json::from_slice::<ServerJsonRpcMessage>(data) {
                    Ok(ServerJsonRpcMessage::Response(response)) => response.id == id,
                    Ok(ServerJsonRpcMessage::Error(error)) => error.id.as_ref() == Some(&id),
                    _ => false,
                };
                if answers {
                    resume.answered.push(id);
                }
            }
        }
    }
}

/// The answer to request `id` over the bound, as an error rmcp reads for
/// it.
pub(crate) fn too_large(id: RequestId) -> ServerJsonRpcMessage {
    ServerJsonRpcMessage::error(ErrorData::internal_error(TOO_LARGE, None), Some(id))
}

/// Where the splitter is in the line being read.
#[derive(Debug)]
enum Field {
    /// Reading the field's name: its length so far, and whether it is
    /// `data` so far.
    Name { length: usize, data: bool },
    /// In a `data` field's value; `first` until its first byte (a single
    /// space there is not part of the value).
    Data { first: bool },
    /// In another field's value, or a comment.
    Other,
}

impl Default for Field {
    fn default() -> Self {
        Field::Name {
            length: 0,
            data: true,
        }
    }
}

/// The SSE events of one response, split and bounded.
#[derive(Debug)]
pub(crate) struct Events {
    bound: usize,
    server: Arc<str>,
    oversized: Arc<Oversized>,
    /// The event's lines so far, without its comments, each ended by `\n`;
    /// emptied once the event is over the bound.
    event: Vec<u8>,
    /// The event's size so far, without the line being read.
    retained: usize,
    /// Bytes of the line being read, without its end.
    line: usize,
    comment: bool,
    field: Field,
    previous_cr: bool,
    over: bool,
    /// The event's data, scanned.
    message: Message,
    /// The event's data, checked as JSON as this splitter reads it (#453),
    /// and the id of the answer read whole before the byte that broke it,
    /// once one did: for bytes `sse-stream` cannot read.
    syntax: Syntax,
    broken: Option<Option<RequestId>>,
    data_lines: usize,
    /// Whether bytes of this response were passed on already: `sse-stream`
    /// drops a BOM only before the first line it reads.
    passed: bool,
    /// The answer of an event over the bound, once reported.
    answered: Option<RequestId>,
    /// For a response rmcp may ask for again (#453): rmcp's retry policy;
    /// `None` where none is asked for again (the fuzz targets).
    retry: Option<Arc<dyn SseRetryPolicy>>,
    /// The request whose response this is, when known.
    request: Option<RequestId>,
    /// rmcp's last event id: the one it asked for this response from, then
    /// that of each event passed on with one; kept up to [`ID_BYTES`].
    last_id: LastId,
    /// Whether an event passed on gave a `retry`.
    retry_given: bool,
    /// Whether this response is one rmcp asked for again for `request`,
    /// found from the event id it asked from: the tie of point 3 of the
    /// architect's 8247677679 on #782 is had in it alone.
    again: bool,
    /// Whether an answer to `request` passed, as the scan reads it: rmcp
    /// reads the response no further, and asks for nothing again.
    answer_passed: bool,
}

/// What an HTTP server sends as an SSE stream, split here into events.
impl callgate_proto::UntrustedParser for Events {}

impl Events {
    pub(crate) fn new(server: &str, oversized: Arc<Oversized>) -> Self {
        Self::bounded(MAX_MESSAGE_BYTES, server, oversized)
    }

    pub(crate) fn bounded(bound: usize, server: &str, oversized: Arc<Oversized>) -> Self {
        Self {
            bound,
            server: server.into(),
            oversized,
            event: Vec::new(),
            retained: 0,
            line: 0,
            comment: false,
            field: Field::default(),
            previous_cr: false,
            over: false,
            message: Message::default(),
            syntax: Syntax::new(),
            broken: None,
            data_lines: 0,
            passed: false,
            answered: None,
            retry: None,
            request: None,
            last_id: LastId::None,
            retry_given: false,
            again: false,
            answer_passed: false,
        }
    }

    /// For a response rmcp may ask for again (#453), with its retry policy
    /// `retry`: the response to the POST of `request`, or the response
    /// rmcp asked for from event id `from`, which is the request's kept with
    /// that id, with an event held or none, if one is
    /// ([`Oversized::held_request`]; point 6 of the architect's 8247677679
    /// and B of 8248077471 on #782: the one use of an event id). An id over
    /// [`ID_BYTES`] is not kept, and nothing is kept from it.
    pub(crate) fn resuming(
        mut self,
        retry: Arc<dyn SseRetryPolicy>,
        request: Option<RequestId>,
        from: Option<String>,
    ) -> Self {
        self.last_id = from.as_deref().map_or(LastId::None, LastId::of);
        let held = match (&request, &self.last_id) {
            (None, LastId::Kept(from)) => self.oversized.held_request(from),
            _ => None,
        };
        self.again = held.is_some();
        self.request = request.or(held);
        self.retry = Some(retry);
        self
    }

    /// Whether rmcp asks for this response's events again once it ends, as
    /// rmcp 3.9.0 decides for a request's response
    /// (`SseAutoReconnectStream`, made with `new_after_event_id`): only once
    /// it has an event id, and then after the server's `retry`, or after its
    /// policy's first interval when the policy gives one. It asks with that
    /// id (`Last-Event-ID`), and the server gives the events after it again.
    /// With no event id it does not ask again for a request's response, and
    /// asks for nothing again on its standalone stream. Its last id, when it
    /// is over [`ID_BYTES`] and so not kept here, is taken as none (point 1 of
    /// the architect's 8247433731 on #782): the event is accounted for at
    /// once.
    fn asked_again(&self) -> Option<&str> {
        let LastId::Kept(id) = &self.last_id else {
            return None;
        };
        self.retry
            .as_ref()
            .filter(|retry| self.retry_given || retry.retry(0).is_some())
            .map(|_| id.as_str())
    }

    /// rmcp takes `resume` from events passed on. An answer among them lets
    /// go of the event held for its request (point 2 of the architect's
    /// 8247677679 on #782), first, so an answer that came is never also
    /// accounted for by what follows. The event held for this response's
    /// request moves with rmcp's last event id; one over [`ID_BYTES`] holds
    /// nothing, and the event held is then accounted for at once, as when
    /// rmcp does not ask again.
    fn took(&mut self, resume: Resume) {
        for id in &resume.answered {
            self.oversized.let_go(id);
        }
        self.answer_passed |= resume.ends;
        self.retry_given |= resume.retry;
        let Some(id) = resume.id else {
            return;
        };
        match (&id, &self.request) {
            (LastId::Kept(to), Some(request)) => self.oversized.moved(request, to),
            (LastId::Long, Some(request)) => self.oversized.settle(request),
            _ => {}
        }
        self.last_id = id;
    }

    /// Takes the next bytes of the response; each event they complete is
    /// added to `out`.
    pub(crate) fn chunk(&mut self, bytes: &[u8], out: &mut VecDeque<Bytes>) {
        for &byte in bytes {
            self.byte(byte, out);
        }
    }

    /// The response ended: an event it left unfinished is passed on as it
    /// is, for the SSE parser to treat as it does, once what that parser
    /// reads of it is scanned. One whose data, as this splitter read it, is
    /// not JSON is accounted for as an event callgate cannot read (#453):
    /// the SSE parser drops it, as SSE drops an event its stream ends in.
    /// When rmcp will not ask for the events again ([`Events::asked_again`]),
    /// it is accounted for at once, as a stdio line the stream ends in is.
    /// While rmcp will, it ends no call (A of the architect's 8248077471 on
    /// #782): the response's request, when it is known and no answer to it
    /// passed, is kept with rmcp's last event id, cut event or none (B), and
    /// the event is held for it, in place of one held for it already
    /// ([`Cut`]; 8246628320 and 8247677679); otherwise the event is counted.
    pub(crate) fn finish(&mut self, out: &mut VecDeque<Bytes>) {
        let cut = if self.over || self.event.is_empty() {
            None
        } else {
            let event = std::mem::take(&mut self.event);
            let broken = self.broken.clone().or_else(|| {
                (self.data_lines > 0 && !self.syntax.whole() && !self.syntax.blank())
                    .then(|| self.message.answer().cloned())
            });
            match broken {
                Some(id) => Some((
                    id,
                    event.len(),
                    event[..event.len().min(HEAD_BYTES)].to_vec(),
                )),
                None => {
                    self.pass(event, out);
                    None
                }
            }
        };
        let cut = cut.map(|(id, bytes, head)| Cut { id, bytes, head });
        let Some(from) = self.asked_again().map(str::to_owned) else {
            if let Some(Cut { id, bytes, head }) = cut {
                self.unreadable(id, bytes, head, out);
            }
            return;
        };
        // An answer to the request passed already: the event is not it.
        let unkept = match &self.request {
            Some(request) if !self.answer_passed => {
                self.oversized.keep(&self.server, request, from, cut)
            }
            _ => cut,
        };
        if let Some(Cut { bytes, head, .. }) = unkept {
            handle(
                &self.server,
                &self.oversized,
                Seen::Unreadable {
                    id: None,
                    bytes,
                    head,
                },
            );
        }
    }

    /// The response failed part way (an error, not an end). rmcp 3.9.0 asks
    /// for it again at once when it has an event id, and the event being
    /// read is dropped, as SSE drops it. The response's request, when it is
    /// known and no answer to it passed, is kept with rmcp's last event id
    /// (B of the architect's 8248077471 on #782), so the response asked for
    /// again is known to be that request's.
    pub(crate) fn failed(&mut self) {
        if self.retry.is_none() || self.answer_passed {
            return;
        }
        if let (LastId::Kept(from), Some(request)) = (&self.last_id, &self.request) {
            // Nothing cut is kept: nothing comes back.
            let _ = self
                .oversized
                .keep(&self.server, request, from.clone(), None);
        }
    }

    /// Passes `event`, whole events' bytes, on, unless what `sse-stream`
    /// reads of them is refused (#336; F1 of the review of #339) or cannot
    /// be read (#453): then an answer's request gets an error in its place,
    /// and anything else is dropped, and counted when it could not be read.
    fn pass(&mut self, event: Vec<u8>, out: &mut VecDeque<Bytes>) {
        let first = !self.passed;
        let event = Bytes::from(event);
        let oversized = Arc::clone(&self.oversized);
        let (verdict, resume) = verdict_in(&event, first, self.request.as_ref(), &|id| {
            oversized.holds(id)
        });
        match verdict {
            None => {
                self.passed = true;
                self.took(resume);
                out.push_back(event);
            }
            Some(Verdict::Unreadable { id, bytes, head }) => self.unreadable(id, bytes, head, out),
            Some(Verdict::NotRead) => {
                // Judged as this splitter read the event's data: up to the
                // byte that broke it, or whole.
                let id = self
                    .broken
                    .clone()
                    .unwrap_or_else(|| self.message.answer().cloned());
                let head = event[..event.len().min(HEAD_BYTES)].to_vec();
                self.unreadable(id, event.len(), head, out);
            }
            Some(Verdict::Refused(refusal, id)) => {
                handle(
                    &self.server,
                    &self.oversized,
                    Seen::Refused {
                        id: id.clone(),
                        refusal,
                    },
                );
                if let Some(id) = id {
                    let error =
                        serde_json::to_string(&refused(id)).unwrap_or_else(|_| String::from("{}"));
                    self.passed = true;
                    out.push_back(Bytes::from(format!("data: {error}\n\n")));
                }
            }
        }
    }

    /// An event callgate could not read (#453), of `bytes` bytes starting
    /// with `head`: it ends the request that waits for `id`, which gets an
    /// error in its place, or it is counted. Counted, naming no request, in
    /// a response asked for again for a request, it is the event held for
    /// that request come again when that one names none either (the tie of
    /// point 3 of the architect's 8247677679 on #782), which is let go.
    fn unreadable(
        &mut self,
        id: Option<RequestId>,
        bytes: usize,
        head: Vec<u8>,
        out: &mut VecDeque<Bytes>,
    ) {
        if id.is_none()
            && self.again
            && let Some(request) = &self.request
        {
            self.oversized.let_go_naming_none(request);
        }
        let ended = id
            .clone()
            .is_some_and(|id| handle(&self.server, &self.oversized, Seen::UnreadableAnswer(id)));
        match id.filter(|_| ended) {
            Some(id) => {
                let error =
                    serde_json::to_string(&unreadable(id)).unwrap_or_else(|_| String::from("{}"));
                self.passed = true;
                out.push_back(Bytes::from(format!("data: {error}\n\n")));
            }
            None => {
                handle(
                    &self.server,
                    &self.oversized,
                    Seen::Unreadable {
                        id: None,
                        bytes,
                        head,
                    },
                );
            }
        }
    }

    /// One byte of an event's data, as the SSE parser joins its lines.
    fn data_byte(&mut self, byte: u8) {
        if self.broken.is_none() && !self.syntax.byte(byte) {
            self.broken = Some(self.message.answer().cloned());
        }
        self.message.byte(byte);
    }

    fn byte(&mut self, byte: u8, out: &mut VecDeque<Bytes>) {
        if std::mem::take(&mut self.previous_cr) && byte == b'\n' {
            // The `\n` of a `\r\n`.
            return;
        }
        match byte {
            b'\r' => {
                self.end_line(out);
                self.previous_cr = true;
            }
            b'\n' => self.end_line(out),
            _ => {
                if self.line == 0 {
                    self.comment = byte == b':';
                    self.field = if self.comment {
                        Field::Other
                    } else {
                        Field::default()
                    };
                }
                self.line = self.line.saturating_add(1);
                // The bound is checked before the byte is kept, so the event
                // never grows past it (F2 of the review of #339).
                self.check();
                if !self.comment && !self.over {
                    self.event.push(byte);
                }
                self.field(byte);
                self.check();
            }
        }
    }

    /// Follows `byte` through the line's field, scanning a `data` value.
    fn field(&mut self, byte: u8) {
        let named = match &mut self.field {
            Field::Name { length, data } if byte == b':' => Some(*data && *length == 4),
            Field::Name { length, data } => {
                *data = *data && b"data".get(*length) == Some(&byte);
                *length = length.saturating_add(1);
                None
            }
            Field::Data { first } => {
                // A single space at the value's start is not part of it.
                if !std::mem::take(first) || byte != b' ' {
                    self.data_byte(byte);
                }
                None
            }
            Field::Other => None,
        };
        match named {
            Some(true) => {
                self.data_line();
                self.field = Field::Data { first: true };
            }
            Some(false) => self.field = Field::Other,
            None => {}
        }
    }

    /// A `data` line starts: after the first, the SSE parser joins them with
    /// `\n`.
    fn data_line(&mut self) {
        if self.data_lines > 0 {
            self.data_byte(b'\n');
        }
        self.data_lines = self.data_lines.saturating_add(1);
    }

    fn end_line(&mut self, out: &mut VecDeque<Bytes>) {
        if self.line == 0 {
            self.end_event(out);
            return;
        }
        if let Field::Name {
            length: 4,
            data: true,
        } = self.field
        {
            // `data` with no colon: a data line with an empty value.
            self.data_line();
        }
        if !self.comment {
            self.retained = self.retained.saturating_add(self.line).saturating_add(1);
            if !self.over {
                self.event.push(b'\n');
            }
        }
        self.line = 0;
        self.comment = false;
        self.field = Field::default();
        self.check();
    }

    /// Whether the event passed the bound; then it is no longer kept, and
    /// an answer is reported as soon as its id is known.
    fn check(&mut self) {
        if !self.over && self.retained.saturating_add(self.line) > self.bound {
            self.over = true;
            self.event = Vec::new();
        }
        if self.over
            && self.answered.is_none()
            && let Some(id) = self.message.answer_so_far()
        {
            let id = id.clone();
            handle(&self.server, &self.oversized, Seen::Answer(id.clone()));
            self.answered = Some(id);
        }
    }

    fn end_event(&mut self, out: &mut VecDeque<Bytes>) {
        if self.over {
            let answer = self.answered.take().or_else(|| {
                let id = self.message.answer().cloned()?;
                handle(&self.server, &self.oversized, Seen::Answer(id.clone()));
                Some(id)
            });
            match answer {
                // In its place, an error for the request, so rmcp lets it go.
                Some(id) => {
                    let error = serde_json::to_string(&too_large(id))
                        .unwrap_or_else(|_| String::from("{}"));
                    self.passed = true;
                    out.push_back(Bytes::from(format!("data: {error}\n\n")));
                }
                None => {
                    handle(&self.server, &self.oversized, Seen::Dropped(self.retained));
                }
            }
        } else if !self.event.is_empty() {
            // Recorded before rmcp reads the answer (C4 (d) of the review
            // of #275).
            if let Some(id) = self.message.empty_cache_scope_answer() {
                handle(
                    &self.server,
                    &self.oversized,
                    Seen::EmptyCacheScope(id.clone()),
                );
            }
            self.event.push(b'\n');
            let event = std::mem::take(&mut self.event);
            self.pass(event, out);
        }
        self.event.clear();
        self.retained = 0;
        self.over = false;
        self.message = Message::default();
        self.syntax = Syntax::new();
        self.broken = None;
        self.data_lines = 0;
        self.answered = None;
    }
}

/// A response's bytes, as the events [`Events`] passes on.
pub(crate) struct Bounded<E> {
    inner: Pin<Box<dyn Stream<Item = Result<Bytes, E>> + Send>>,
    events: Events,
    ready: VecDeque<Bytes>,
    done: bool,
}

impl<E> Bounded<E> {
    pub(crate) fn new(
        inner: impl Stream<Item = Result<Bytes, E>> + Send + 'static,
        events: Events,
    ) -> Self {
        Self {
            inner: Box::pin(inner),
            events,
            ready: VecDeque::new(),
            done: false,
        }
    }
}

impl<E> Stream for Bounded<E> {
    type Item = Result<Bytes, E>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        loop {
            if let Some(event) = this.ready.pop_front() {
                return Poll::Ready(Some(Ok(event)));
            }
            if this.done {
                return Poll::Ready(None);
            }
            match this.inner.as_mut().poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(chunk))) => this.events.chunk(&chunk, &mut this.ready),
                Poll::Ready(Some(Err(error))) => {
                    this.events.failed();
                    return Poll::Ready(Some(Err(error)));
                }
                Poll::Ready(None) => {
                    this.events.finish(&mut this.ready);
                    this.done = true;
                }
            }
        }
    }
}

/// What [`Events`] does with `bytes`, split into chunks at `cuts`, with
/// events bounded at `bound`: the bytes it passes on, and the ids of the
/// answers over the bound it reported. For the fuzz target
/// (`fuzz/fuzz_targets/sse_events.rs`).
pub fn split_events(bytes: &[u8], cuts: &[usize], bound: usize) -> (Vec<u8>, Vec<RequestId>) {
    let oversized = Arc::new(Oversized::default());
    let mut events = Events::bounded(bound, "fuzz", oversized.clone());
    let mut out = VecDeque::new();
    let mut at = 0;
    for &cut in cuts.iter().chain(std::iter::once(&bytes.len())) {
        let cut = cut.clamp(at, bytes.len());
        events.chunk(&bytes[at..cut], &mut out);
        at = cut;
    }
    events.finish(&mut out);
    let passed: Vec<u8> = out.into_iter().flat_map(|b| b.to_vec()).collect();
    (passed, oversized.recorded())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const BOUND: usize = 200;

    fn split(bytes: &[u8]) -> (Vec<u8>, Vec<RequestId>) {
        split_events(bytes, &[], BOUND)
    }

    fn event(message: &Value) -> String {
        format!("event: message\ndata: {message}\n\n")
    }

    /// #170: events within the bound pass as they came, in any chunks.
    #[test]
    fn con_001_events_within_the_bound_pass_whole() {
        let a = event(&json!({"jsonrpc": "2.0", "id": 1, "result": {}}));
        let b = "id: 7\r\ndata: {\"jsonrpc\":\r\ndata: \"2.0\"}\r\n\r\n";
        let stream = format!("{a}: a comment\n{b}");
        let (passed, answers) = split(stream.as_bytes());
        assert!(answers.is_empty());
        let expected = format!("{a}id: 7\ndata: {{\"jsonrpc\":\ndata: \"2.0\"}}\n\n");
        assert_eq!(String::from_utf8(passed).expect("utf8"), expected);
        // Split at every byte, the same.
        let cuts: Vec<usize> = (0..stream.len()).collect();
        let (one_by_one, _) = split_events(stream.as_bytes(), &cuts, BOUND);
        assert_eq!(String::from_utf8(one_by_one).expect("utf8"), expected);
    }

    /// An answer over the bound becomes an error for its id; a
    /// notification over it is dropped; the events after pass.
    #[test]
    fn con_001_an_event_over_the_bound_is_replaced_or_dropped() {
        let pad = "p".repeat(BOUND);
        let answer = event(&json!({"jsonrpc": "2.0", "id": 9, "result": {"pad": pad}}));
        let notice = event(&json!({"jsonrpc": "2.0", "method": "x", "params": {"pad": pad}}));
        let small = event(&json!({"jsonrpc": "2.0", "id": 10, "result": {}}));
        let (passed, answers) = split(format!("{notice}{answer}{small}").as_bytes());
        assert_eq!(answers, [RequestId::Number(9)]);
        let expected = format!(
            "data: {}\n\n{small}",
            serde_json::to_string(&too_large(RequestId::Number(9))).expect("json")
        );
        assert_eq!(String::from_utf8(passed).expect("utf8"), expected);
    }

    /// The size is rmcp's: data split over lines still counts whole, and a
    /// comment line counts only while it is read. The data is JSON, a
    /// string, since an event whose data is not JSON is not passed on
    /// (#453).
    #[test]
    fn con_001_the_size_is_counted_as_rmcp_counts_it() {
        // One line of exactly the bound, its end included: within.
        let fits = format!("data:\"{}\"\n\n", "x".repeat(BOUND - 8));
        assert_eq!(split(fits.as_bytes()).0, fits.as_bytes());
        let over = format!("data:\"{}\"\n\n", "x".repeat(BOUND - 7));
        assert!(split(over.as_bytes()).0.is_empty());
        // Many comment lines, none over the bound alone: not counted.
        let comments = ": c\n".repeat(BOUND);
        let flood = format!("{comments}data: {{}}\n\n");
        assert_eq!(split(flood.as_bytes()).0, b"data: {}\n\n");
    }

    /// C4 (d) of the review of #275: an SSE event that answers a request
    /// with `cacheScope: ""` in its `result` is recorded by its id by the
    /// time the event is passed on, so before rmcp reads it; an event with
    /// another scope, or a notification, records nothing.
    #[test]
    fn con_005_an_sse_answer_with_an_empty_cache_scope_is_recorded() {
        let oversized = Arc::new(Oversized::default());
        let mut events = Events::bounded(1_024, "svc", oversized.clone());
        let mut out = VecDeque::new();
        let empty = event(&json!({"jsonrpc": "2.0", "id": 4,
                                  "result": {"tools": [], "cacheScope": ""}}));
        let private = event(&json!({"jsonrpc": "2.0", "id": 5,
                                    "result": {"tools": [], "cacheScope": "private"}}));
        let notice = event(&json!({"jsonrpc": "2.0", "method": "x",
                                   "params": {"cacheScope": ""}}));
        // Data split over two lines, as an SSE server may send it.
        let split_data = "data: {\"jsonrpc\":\"2.0\",\"id\":6,\"result\":{\"tools\":[],\ndata: \"cacheScope\":\"\"}}\n\n";
        events.chunk(empty.as_bytes(), &mut out);
        assert_eq!(out.len(), 1, "the event is passed on");
        assert!(
            oversized.take_empty_cache_scope(&RequestId::Number(4)),
            "recorded by the time the event is passed on"
        );
        events.chunk(private.as_bytes(), &mut out);
        events.chunk(notice.as_bytes(), &mut out);
        events.chunk(split_data.as_bytes(), &mut out);
        events.finish(&mut out);
        assert_eq!(out.len(), 4, "every event is passed on");
        assert!(!oversized.take_empty_cache_scope(&RequestId::Number(5)));
        assert!(oversized.take_empty_cache_scope(&RequestId::Number(6)));
        assert!(
            oversized.recorded().is_empty(),
            "nothing was over the bound"
        );
    }

    /// #453, criterion 5 of the architect's 8013890575: an SSE message event
    /// whose data does not parse (a byte that is not UTF-8, JSON cut short,
    /// or anything else that is not JSON) is never passed on, where rmcp
    /// would drop it with a `debug` line, or `sse-stream` end the stream at
    /// a byte that is not UTF-8, and the request it answered would wait out
    /// its timeout. It is accounted for as a stdio line is: it ends the sent
    /// request whose `id` was read whole before the break, with no `method`
    /// before it, and that request gets an error in its place for rmcp;
    /// otherwise it is counted. An event with no data, with data of white
    /// space alone (a priming event), or of another type than a message,
    /// passes as it came, and is not counted.
    #[test]
    fn tru_002_an_sse_event_callgate_cannot_read_ends_its_request_or_is_counted() {
        #[derive(Debug, PartialEq)]
        enum Then {
            Ends,
            Counted,
            Passes,
        }
        use Then::{Counted, Ends, Passes};
        let cases: [(&str, &[u8], Option<i64>, Then); 16] = [
            (
                "a byte that is not UTF-8",
                b"data: {\"jsonrpc\":\"2.0\",\"id\":5,\"result\":{\"a\":\"caf\xe9\"}}\n\n",
                Some(5),
                Ends,
            ),
            (
                "JSON cut short",
                b"data: {\"jsonrpc\":\"2.0\",\"id\":6,\"result\":{\"content\":[\n\n",
                Some(6),
                Ends,
            ),
            (
                "UTF-8 that is not JSON",
                b"data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":pong}\n\n",
                Some(7),
                Ends,
            ),
            (
                "data on two lines, broken on the second",
                b"data: {\"jsonrpc\":\"2.0\",\"id\":8,\ndata: \"result\":x}\n\n",
                Some(8),
                Ends,
            ),
            (
                "a byte that is not UTF-8 in the event's id",
                b"id: \xff\ndata: {\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{}}\n\n",
                Some(9),
                Ends,
            ),
            (
                "the last event, not ended",
                b"data: {\"jsonrpc\":\"2.0\",\"id\":14,\"result\":x}",
                Some(14),
                Ends,
            ),
            (
                "an id no request sent has",
                b"data: {\"jsonrpc\":\"2.0\",\"id\":10,\"result\":x}\n\n",
                None,
                Counted,
            ),
            (
                "the id after the break",
                b"data: {\"jsonrpc\":\"2.0\",\"result\":x,\"id\":11}\n\n",
                Some(11),
                Counted,
            ),
            (
                "a method before the break",
                b"data: {\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"m\",\"params\":x}\n\n",
                Some(12),
                Counted,
            ),
            ("a log line", b"data: svc: starting\n\n", None, Counted),
            (
                "a byte that is not UTF-8, and no id",
                b"data: caf\xe9\n\n",
                None,
                Counted,
            ),
            ("a priming event", b"id: 1\ndata:\n\n", None, Passes),
            ("data of white space", b"data:  \t\n\n", None, Passes),
            ("no data", b"id: 2\nretry: 10\n\n", None, Passes),
            (
                "another type of event",
                b"event: endpoint\ndata: /mcp?x\n\n",
                None,
                Passes,
            ),
            (
                "a whole answer",
                b"data: {\"jsonrpc\":\"2.0\",\"id\":13,\"result\":{}}\n\n",
                Some(13),
                Passes,
            ),
        ];
        let mut wrong = Vec::new();
        for (what, stream, sent, then) in cases {
            let oversized = Arc::new(Oversized::default());
            if let Some(id) = sent {
                let request: rmcp::model::ClientJsonRpcMessage = serde_json::from_value(
                    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
                           "params": {"name": "x", "arguments": {}}}),
                )
                .expect("a request");
                oversized.sending(&request);
            }
            let mut events = Events::new("web", Arc::clone(&oversized));
            let mut out = VecDeque::new();
            events.chunk(stream, &mut out);
            events.finish(&mut out);
            let passed: Vec<u8> = out.into_iter().flat_map(|bytes| bytes.to_vec()).collect();
            let ended = oversized.recorded();
            let counted = oversized.unreadable_lines();
            let got = match (&ended[..], counted) {
                ([id], 0) if Some(id) == sent.map(RequestId::Number).as_ref() => {
                    let error = serde_json::to_string(&unreadable(id.clone())).expect("JSON");
                    if passed != format!("data: {error}\n\n").into_bytes() {
                        wrong.push(format!(
                            "{what}: passed {:?}",
                            String::from_utf8_lossy(&passed)
                        ));
                    }
                    Ends
                }
                ([], 1) if passed.is_empty() => Counted,
                ([], 0) if passed == stream => Passes,
                _ => {
                    wrong.push(format!(
                        "{what}: ended {ended:?}, counted {counted}, passed {:?}",
                        String::from_utf8_lossy(&passed)
                    ));
                    continue;
                }
            };
            if got != then {
                wrong.push(format!("{what}: {got:?}, not {then:?}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// rmcp's retry policy for SSE responses, as callgate's HTTP transport
    /// has it.
    fn policy() -> Arc<dyn SseRetryPolicy> {
        rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig::with_uri(
            "http://127.0.0.1:1/mcp",
        )
        .retry_config
    }

    /// Request `id`, a `tools/call`, sent: open on `oversized`.
    fn sent(oversized: &Oversized, id: i64) {
        let request: rmcp::model::ClientJsonRpcMessage =
            serde_json::from_value(json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
                   "params": {"name": "x", "arguments": {}}}))
            .expect("a request");
        oversized.sending(&request);
    }

    /// The bytes `events` passes on of `stream`, read to its end.
    fn read(mut events: Events, stream: &[u8]) -> Vec<u8> {
        let mut out = VecDeque::new();
        events.chunk(stream, &mut out);
        events.finish(&mut out);
        out.into_iter().flat_map(|bytes| bytes.to_vec()).collect()
    }

    /// The reviewer's case on #782 (8246601120): a priming event with an
    /// id and a `retry`.
    const PRIMING: &[u8] = b"id: e1\nretry: 50\ndata:\n\n";

    /// Event `e2`, request `id`'s answer, cut part way by the response's
    /// end.
    fn cut(id: i64) -> Vec<u8> {
        format!(
            "id: e2\ndata: {{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"content\":[{{\"type\":\"text\",\"te"
        )
        .into_bytes()
    }

    /// Event `e2` whole.
    fn whole(id: i64) -> Vec<u8> {
        format!(
            "id: e2\ndata: {{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"pong\"}}]}}}}\n\n"
        )
        .into_bytes()
    }

    /// What `oversized` ended, and what it counted.
    fn accounted(oversized: &Oversized) -> (Vec<RequestId>, u64) {
        (oversized.recorded(), oversized.unreadable_lines())
    }

    /// A connection whose response to request 5, a POST's, ended in its
    /// answer cut after event `e1`: held, neither ended nor counted.
    fn holding() -> Arc<Oversized> {
        let oversized = Arc::new(Oversized::default());
        sent(&oversized, 5);
        let events = Events::new("web", Arc::clone(&oversized)).resuming(
            policy(),
            Some(RequestId::Number(5)),
            None,
        );
        assert_eq!(read(events, &[PRIMING, &cut(5)].concat()), PRIMING);
        assert_eq!(accounted(&oversized), (vec![], 0));
        oversized
    }

    /// The response rmcp asks for again from event id `from`.
    fn resumed(oversized: &Arc<Oversized>, from: &str) -> Events {
        Events::new("web", Arc::clone(oversized)).resuming(policy(), None, Some(from.to_owned()))
    }

    /// #453, points 1 and 2 of the architect's 8246628320 on #782 (the
    /// reviewer's 8246601120): an SSE event its response ends in, whose data
    /// callgate cannot read, ends no request and is not counted when rmcp
    /// will ask for it again, which is rmcp 3.9.0's own condition: it has an
    /// event id from before the event, and an interval to wait (the server's
    /// `retry`, or its policy's first). When the event comes again whole, it
    /// passes: the call gets its answer, and nothing is counted. With no
    /// event id before it, or no interval, or no retry policy (the fuzz
    /// targets), it is accounted for at once, as before.
    #[test]
    fn tru_002_an_sse_event_rmcp_asks_for_again_ends_nothing_and_is_not_counted() {
        let oversized = holding();
        let again = read(resumed(&oversized, "e1"), &whole(5));
        assert_eq!(again, whole(5), "the answer passes when it comes again");
        let answer: ServerJsonRpcMessage =
            serde_json::from_slice(&again[b"id: e2\ndata: ".len()..]).expect("an answer");
        oversized.received(&answer);
        oversized.connection_ended("web");
        assert_eq!(
            accounted(&oversized),
            (vec![], 0),
            "answered, never counted"
        );

        /// A policy that gives no interval, as rmcp's `NeverRetry`
        /// (which only rmcp can make).
        #[derive(Debug)]
        struct NoInterval;
        impl SseRetryPolicy for NoInterval {
            fn retry(&self, _: usize) -> Option<std::time::Duration> {
                None
            }
        }
        let never: Arc<dyn SseRetryPolicy> = Arc::new(NoInterval);
        for (what, stream, retry, held) in [
            (
                "an id and a retry",
                [PRIMING, &cut(5)].concat(),
                Some(policy()),
                true,
            ),
            (
                "an id, no retry, the policy's interval",
                [&b"id: e1\ndata:\n\n"[..], &cut(5)].concat(),
                Some(policy()),
                true,
            ),
            (
                "an id and a retry, a policy with no interval",
                [PRIMING, &cut(5)].concat(),
                Some(Arc::clone(&never)),
                true,
            ),
            (
                "an id, no retry, a policy with no interval",
                [&b"id: e1\ndata:\n\n"[..], &cut(5)].concat(),
                Some(Arc::clone(&never)),
                false,
            ),
            (
                "no event id before it",
                [&b"retry: 50\ndata:\n\n"[..], &cut(5)[b"id: e2\n".len()..]].concat(),
                Some(policy()),
                false,
            ),
            ("no retry policy", [PRIMING, &cut(5)].concat(), None, false),
        ] {
            let oversized = Arc::new(Oversized::default());
            sent(&oversized, 5);
            let events = Events::new("web", Arc::clone(&oversized));
            let events = match retry {
                Some(retry) => events.resuming(retry, Some(RequestId::Number(5)), None),
                None => events,
            };
            let passed = read(events, &stream);
            let error = serde_json::to_string(&unreadable(RequestId::Number(5))).expect("JSON");
            if held {
                assert_eq!(accounted(&oversized), (vec![], 0), "{what}");
                assert!(!passed.ends_with(error.as_bytes()), "{what}");
            } else {
                assert_eq!(
                    accounted(&oversized),
                    (vec![RequestId::Number(5)], 0),
                    "{what}: ended at once"
                );
                assert!(
                    passed.ends_with(format!("data: {error}\n\n").as_bytes()),
                    "{what}"
                );
            }
        }
    }

    /// #453, points 3 and 4 of the architect's 8246628320 on #782: an SSE
    /// event held while rmcp asks for it again is accounted for exactly
    /// once in every ending, and never both counted and answered:
    ///
    /// - it comes again whole: it passes, nothing counted, nothing ended;
    /// - it comes again whole and unreadable: it ends its request, once;
    /// - it comes again cut again, or not at all: it stays held, from
    ///   rmcp's last event id (a priming event moves it);
    /// - rmcp gives up asking (the GET refused, or no more retries) and
    ///   tells the request its response closed before its answer: the event
    ///   ends the request it answers, as an answer callgate could not read;
    /// - the request's wait ends (its `timeout`), or the connection ends: it
    ///   is counted;
    /// - an answer for the request reaches rmcp some other way: it is let go,
    ///   uncounted (point 2 of the architect's 8247677679 on #782);
    /// - past 64 held, the oldest is counted.
    #[tokio::test]
    async fn tru_002_an_sse_event_held_is_accounted_for_once_in_every_ending() {
        let five = || vec![RequestId::Number(5)];
        let gave_up = || {
            ServerJsonRpcMessage::error(
                ErrorData::internal_error(
                    "streamable HTTP response stream closed before its final response",
                    None,
                ),
                Some(RequestId::Number(5)),
            )
        };

        let oversized = holding();
        let bad = b"id: e2\ndata: {\"jsonrpc\":\"2.0\",\"id\":5,\"result\":x}\n\n";
        let passed = read(resumed(&oversized, "e1"), bad);
        let error = serde_json::to_string(&unreadable(RequestId::Number(5))).expect("JSON");
        assert_eq!(passed, format!("data: {error}\n\n").into_bytes());
        oversized.received(&gave_up());
        oversized.connection_ended("web");
        assert_eq!(accounted(&oversized), (five(), 0), "whole and unreadable");

        let oversized = holding();
        assert!(read(resumed(&oversized, "e1"), &cut(5)).is_empty());
        assert!(read(resumed(&oversized, "e1"), b"").is_empty());
        assert_eq!(
            accounted(&oversized),
            (vec![], 0),
            "cut again, then nothing"
        );
        assert_eq!(read(resumed(&oversized, "e1"), &whole(5)), whole(5));
        oversized.connection_ended("web");
        assert_eq!(accounted(&oversized), (vec![], 0), "then whole");

        let oversized = holding();
        let priming = b"id: e3\nretry: 50\ndata:\n\n";
        assert_eq!(read(resumed(&oversized, "e1"), priming), priming);
        assert_eq!(read(resumed(&oversized, "e3"), &whole(5)), whole(5));
        oversized.connection_ended("web");
        assert_eq!(
            accounted(&oversized),
            (vec![], 0),
            "moved by a priming event"
        );

        let oversized = holding();
        assert!(read(resumed(&oversized, "e1"), b"").is_empty());
        oversized.received(&gave_up());
        oversized.connection_ended("web");
        assert_eq!(accounted(&oversized), (five(), 0), "rmcp gave up");

        let oversized = holding();
        let waited = tokio::time::timeout(
            std::time::Duration::from_millis(10),
            oversized.answered(&RequestId::Number(5)),
        )
        .await;
        assert!(waited.is_err());
        assert_eq!(accounted(&oversized), (vec![], 1), "its wait ended");
        oversized.received(&gave_up());
        oversized.connection_ended("web");
        assert_eq!(accounted(&oversized), (vec![], 1), "counted once");

        let oversized = holding();
        oversized.connection_ended("web");
        assert_eq!(accounted(&oversized), (vec![], 1), "the connection ended");

        let oversized = holding();
        let answer: ServerJsonRpcMessage =
            serde_json::from_slice(&whole(5)[b"id: e2\ndata: ".len()..]).expect("an answer");
        oversized.received(&answer);
        oversized.connection_ended("web");
        assert_eq!(
            accounted(&oversized),
            (vec![], 0),
            "answered some other way"
        );

        let oversized = Arc::new(Oversized::default());
        for id in 0..65 {
            sent(&oversized, id);
            let events = Events::new("web", Arc::clone(&oversized)).resuming(
                policy(),
                Some(RequestId::Number(id)),
                None,
            );
            let primed = format!("id: p{id}\ndata:\n\n");
            read(events, &[primed.as_bytes(), &cut(id)].concat());
        }
        assert_eq!(accounted(&oversized), (vec![], 1), "past 64 held");
    }

    /// #453, point 1 of the architect's 8247433731 on #782: what is kept
    /// for an event held is fixed in size, and a server's event id is
    /// untrusted. An event id is kept up to [`HEAD_BYTES`]; a cut event whose
    /// last event id is one byte over is not held, and is accounted for at
    /// once, as when no reconnect follows: its call ends, once, as an answer
    /// callgate could not read, and nothing is counted. One at the bound is
    /// held. An id over the bound that moves rmcp's last id past an event
    /// held, or that a response is asked for again from, holds nothing
    /// either: the event held is accounted for then.
    #[test]
    fn tru_002_an_sse_event_after_an_event_id_over_the_bound_is_not_held() {
        let five = || vec![RequestId::Number(5)];
        let error = serde_json::to_string(&unreadable(RequestId::Number(5))).expect("JSON");
        let ended = format!("data: {error}\n\n").into_bytes();
        for (what, length, held) in [
            ("one byte over the bound", HEAD_BYTES + 1, false),
            ("at the bound", HEAD_BYTES, true),
        ] {
            let oversized = Arc::new(Oversized::default());
            sent(&oversized, 5);
            let primed = format!("id: {}\nretry: 50\ndata:\n\n", "i".repeat(length));
            let events = Events::new("web", Arc::clone(&oversized)).resuming(
                policy(),
                Some(RequestId::Number(5)),
                None,
            );
            let passed = read(events, &[primed.as_bytes(), &cut(5)].concat());
            oversized.connection_ended("web");
            if held {
                assert_eq!(passed, primed.as_bytes(), "{what}");
                assert_eq!(
                    accounted(&oversized),
                    (vec![], 1),
                    "{what}: held, then counted"
                );
            } else {
                assert_eq!(passed, [primed.as_bytes(), &ended].concat(), "{what}");
                assert_eq!(accounted(&oversized), (five(), 0), "{what}: ended at once");
            }
        }

        // rmcp's last id moves to one over the bound while an event is held.
        let oversized = holding();
        let long = format!("id: {}\ndata:\n\n", "i".repeat(HEAD_BYTES + 1));
        let passed = read(resumed(&oversized, "e1"), long.as_bytes());
        assert_eq!(passed, long.as_bytes());
        assert_eq!(accounted(&oversized), (five(), 0), "moved past the bound");
        oversized.connection_ended("web");
        assert_eq!(accounted(&oversized), (five(), 0), "once");

        // A response asked for again from an id over the bound.
        let oversized = Arc::new(Oversized::default());
        sent(&oversized, 5);
        let from = "i".repeat(HEAD_BYTES + 1);
        let passed = read(resumed(&oversized, &from), &cut(5));
        oversized.connection_ended("web");
        assert_eq!(passed, ended, "asked for again from a long id");
        assert_eq!(
            accounted(&oversized),
            (five(), 0),
            "asked for again from a long id"
        );
    }

    /// A notification with no event id, as in the reviewer's case (a) of
    /// 8247531786 on #782.
    const NOTE: &[u8] =
        b"data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n";

    /// Event `e2`, an answer whose `id` comes last, cut part way before it:
    /// it names no request.
    fn cut_before_id() -> Vec<u8> {
        b"id: e2\ndata: {\"jsonrpc\":\"2.0\",\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"pong\"}]},\"i".to_vec()
    }

    /// Request `id` sent, and its POST's response `stream` read.
    fn posted(oversized: &Arc<Oversized>, id: i64, stream: &[u8]) -> Vec<u8> {
        sent(oversized, id);
        let events = Events::new("web", Arc::clone(oversized)).resuming(
            policy(),
            Some(RequestId::Number(id)),
            None,
        );
        read(events, stream)
    }

    /// What rmcp tells request `id` when it gives up asking for its
    /// response again.
    fn given_up(id: i64) -> ServerJsonRpcMessage {
        ServerJsonRpcMessage::error(
            ErrorData::internal_error(
                "streamable HTTP response stream closed before its final response",
                None,
            ),
            Some(RequestId::Number(id)),
        )
    }

    /// The message an event `e2` passed on carries.
    fn message_of(event: &[u8]) -> ServerJsonRpcMessage {
        serde_json::from_slice(&event[b"id: e2\ndata: ".len()..]).expect("a message")
    }

    /// The event callgate passes on in place of request `id`'s answer it
    /// could not read.
    fn ended(id: i64) -> Vec<u8> {
        let error = serde_json::to_string(&unreadable(RequestId::Number(id))).expect("JSON");
        format!("data: {error}\n\n").into_bytes()
    }

    /// #453, the reviewer's case (a) of 8247531786 on #782, ruled in the
    /// architect's 8247677679 (the request decides what becomes of a held
    /// event, never an event's place): the server gives an event id to some
    /// events only, so when rmcp asks again from `e1` a notification with
    /// none comes first. It lets go of nothing: the event stays held for
    /// request 5, and when the connection ends with no answer it is counted,
    /// once. The same when the held answer's `id` comes after the cut, so
    /// it names no request.
    #[test]
    fn tru_002_a_held_event_is_not_let_go_by_an_event_sent_again_before_it() {
        let oversized = Arc::new(Oversized::default());
        let passed = posted(&oversized, 5, &[PRIMING, NOTE, &cut(5)].concat());
        assert_eq!(passed, [PRIMING, NOTE].concat());
        assert_eq!(accounted(&oversized), (vec![], 0), "held");
        assert_eq!(read(resumed(&oversized, "e1"), NOTE), NOTE);
        assert_eq!(
            oversized.held_request("e1"),
            Some(RequestId::Number(5)),
            "still held after the notification"
        );
        oversized.connection_ended("web");
        assert_eq!(
            accounted(&oversized),
            (vec![], 1),
            "(a): counted at the end"
        );

        let oversized = Arc::new(Oversized::default());
        posted(&oversized, 5, &[PRIMING, NOTE, &cut_before_id()].concat());
        assert_eq!(accounted(&oversized), (vec![], 0), "held, naming none");
        assert_eq!(read(resumed(&oversized, "e1"), NOTE), NOTE);
        oversized.connection_ended("web");
        assert_eq!(
            accounted(&oversized),
            (vec![], 1),
            "(a), the id after the cut: counted at the end"
        );
    }

    /// #453, the reviewer's case (b) of 8247531786 on #782, ruled in
    /// 8247677679: two calls wait and the server numbers each response's
    /// events from `e1` (MCP forbids it). Both answers are cut. Call 6's
    /// answer comes again whole in the response asked for from `e1`: it lets
    /// go of the event held for call 6 alone, by its own `id`, and nothing
    /// is counted. When rmcp gives up on call 5, the event held for it ends
    /// it, once, as an answer callgate could not read.
    #[test]
    fn tru_002_a_held_event_is_let_go_by_its_own_requests_answer_only() {
        let oversized = Arc::new(Oversized::default());
        for id in [5, 6] {
            posted(&oversized, id, &[PRIMING, &cut(id)].concat());
        }
        let again = read(resumed(&oversized, "e1"), &whole(6));
        assert_eq!(again, whole(6));
        oversized.received(&message_of(&again));
        assert_eq!(accounted(&oversized), (vec![], 0), "(b): 6 answered");
        oversized.received(&given_up(5));
        assert_eq!(
            accounted(&oversized),
            (vec![RequestId::Number(5)], 0),
            "(b): 5 given up"
        );
        oversized.connection_ended("web");
        assert_eq!(
            accounted(&oversized),
            (vec![RequestId::Number(5)], 0),
            "(b): at the end"
        );
    }

    /// #453, point 2 of the architect's 8247677679 on #782: the server's own
    /// JSON-RPC error for the call, whole, passes on to rmcp and lets go of
    /// the event held for the call, by its `id`, whichever response it came
    /// in: the call gets that error, nothing is counted, and it is not ended
    /// as an answer callgate could not read when the error reaches
    /// `received`.
    #[test]
    fn tru_002_a_held_event_is_let_go_when_the_servers_own_error_for_its_call_passes() {
        let error: &[u8] = b"id: e2\ndata: {\"jsonrpc\":\"2.0\",\"id\":5,\"error\":{\"code\":-32001,\"message\":\"no such file\"}}\n\n";
        let oversized = holding();
        let passed = read(resumed(&oversized, "e1"), &[NOTE, error].concat());
        assert_eq!(passed, [NOTE, error].concat(), "the call gets the error");
        oversized.received(&message_of(error));
        oversized.connection_ended("web");
        assert_eq!(
            accounted(&oversized),
            (vec![], 0),
            "in the response asked for again"
        );

        let oversized = holding();
        assert_eq!(
            posted(&oversized, 6, error),
            error,
            "the call gets the error"
        );
        oversized.received(&message_of(error));
        oversized.connection_ended("web");
        assert_eq!(
            accounted(&oversized),
            (vec![], 0),
            "in another request's response"
        );
    }

    /// #453, point 2 of the architect's 8247677679 on #782: callgate ends the
    /// call itself for a later event in the response asked for again (an
    /// answer it cannot read, a refused one, or one over the bound), and the
    /// event held for the call is let go then: the call is ended once, and
    /// nothing more is ended or counted when rmcp's error for it comes
    /// through `received`.
    #[test]
    fn tru_002_a_held_event_is_let_go_when_callgate_ends_its_call_for_a_later_event() {
        let pad = "p".repeat(BOUND);
        let over = format!(
            "id: e2\ndata: {{\"jsonrpc\":\"2.0\",\"id\":5,\"result\":{{\"pad\":\"{pad}\"}}}}\n\n"
        );
        let cases: [(&str, usize, &[u8], ServerJsonRpcMessage); 3] = [
            (
                "unreadable when whole",
                MAX_MESSAGE_BYTES,
                b"id: e2\ndata: {\"jsonrpc\":\"2.0\",\"id\":5,\"result\":x}\n\n",
                unreadable(RequestId::Number(5)),
            ),
            (
                "refused",
                MAX_MESSAGE_BYTES,
                b"id: e2\ndata: {\"jsonrpc\":\"2.0\",\"id\":5,\"result\":{\"a\":1,\"a\":2}}\n\n",
                refused(RequestId::Number(5)),
            ),
            (
                "over the bound",
                BOUND,
                over.as_bytes(),
                too_large(RequestId::Number(5)),
            ),
        ];
        for (what, bound, stream, error) in cases {
            let oversized = holding();
            let events = Events::bounded(bound, "web", Arc::clone(&oversized)).resuming(
                policy(),
                None,
                Some("e1".to_owned()),
            );
            let passed = read(events, stream);
            let event = format!("data: {}\n\n", serde_json::to_string(&error).expect("JSON"));
            assert_eq!(passed, event.into_bytes(), "{what}");
            oversized.received(&error);
            oversized.received(&given_up(5));
            oversized.connection_ended("web");
            assert_eq!(
                accounted(&oversized),
                (vec![RequestId::Number(5)], 0),
                "{what}: ended once, nothing counted"
            );
        }
    }

    /// #453, point 5 of the architect's 8247677679 on #782: at most one event
    /// is held for a request. A response of the same request that is cut
    /// again replaces it, uncounted: one account at the end, for the later
    /// event.
    #[test]
    fn tru_002_a_response_cut_twice_holds_one_event_for_its_request() {
        let oversized = holding();
        assert!(read(resumed(&oversized, "e1"), &cut(5)).is_empty());
        assert!(read(resumed(&oversized, "e1"), &cut(5)).is_empty());
        assert_eq!(accounted(&oversized), (vec![], 0), "cut again: held");
        oversized.connection_ended("web");
        assert_eq!(accounted(&oversized), (vec![], 1), "one account at the end");

        let oversized = holding();
        assert!(read(resumed(&oversized, "e1"), &cut_before_id()).is_empty());
        oversized.received(&given_up(5));
        oversized.connection_ended("web");
        assert_eq!(
            accounted(&oversized),
            (vec![], 1),
            "the later event, naming none, is the one held"
        );
    }

    /// #453, point 3 of the architect's 8247677679 on #782, the one tie: in a
    /// response asked for again for a request, an event callgate cannot
    /// read that names no request is taken as the held event come again when
    /// the held one names none either. It is counted as itself and the held
    /// one is let go. When the held one names a request, or the event comes
    /// in a response not asked for again for that request, there is no tie:
    /// the event is counted, and the held one stays.
    #[test]
    fn tru_002_an_event_naming_no_request_sent_again_is_the_held_one_naming_none() {
        let again: &[u8] =
            b"id: e2\ndata: {\"jsonrpc\":\"2.0\",\"result\":{\"content\":x},\"id\":5}\n\n";
        let oversized = Arc::new(Oversized::default());
        posted(&oversized, 5, &[PRIMING, &cut_before_id()].concat());
        assert!(read(resumed(&oversized, "e1"), again).is_empty());
        assert_eq!(accounted(&oversized), (vec![], 1), "counted as itself");
        oversized.received(&given_up(5));
        oversized.connection_ended("web");
        assert_eq!(accounted(&oversized), (vec![], 1), "the tie: once");

        let oversized = holding();
        assert!(read(resumed(&oversized, "e1"), again).is_empty());
        assert_eq!(accounted(&oversized), (vec![], 1), "counted");
        oversized.received(&given_up(5));
        assert_eq!(
            accounted(&oversized),
            (vec![RequestId::Number(5)], 1),
            "the held one names 5: no tie, it ends 5"
        );

        let oversized = Arc::new(Oversized::default());
        posted(&oversized, 5, &[PRIMING, &cut_before_id()].concat());
        assert!(posted(&oversized, 6, again).is_empty());
        oversized.connection_ended("web");
        assert_eq!(
            accounted(&oversized),
            (vec![], 2),
            "in another request's response: no tie"
        );
    }

    /// #453, point 4 of the architect's 8247677679 on #782: after an event
    /// with no id is sent again first, the event held stays held until its
    /// request ends with no answer, and is accounted for then, once: rmcp
    /// gave up (it ends the request it names), the wait ended (counted), or
    /// the connection ended (counted).
    #[tokio::test]
    async fn tru_002_a_held_event_after_an_event_sent_again_is_accounted_once_in_each_ending() {
        let sent_again = || {
            let oversized = holding();
            assert_eq!(read(resumed(&oversized, "e1"), NOTE), NOTE);
            assert_eq!(accounted(&oversized), (vec![], 0), "still held");
            oversized
        };

        let oversized = sent_again();
        oversized.received(&given_up(5));
        oversized.connection_ended("web");
        assert_eq!(
            accounted(&oversized),
            (vec![RequestId::Number(5)], 0),
            "rmcp gave up"
        );

        let oversized = sent_again();
        let waited = tokio::time::timeout(
            std::time::Duration::from_millis(10),
            oversized.answered(&RequestId::Number(5)),
        )
        .await;
        assert!(waited.is_err());
        oversized.received(&given_up(5));
        oversized.connection_ended("web");
        assert_eq!(accounted(&oversized), (vec![], 1), "the wait ended");

        let oversized = sent_again();
        oversized.connection_ended("web");
        assert_eq!(accounted(&oversized), (vec![], 1), "the connection ended");
    }

    /// #453, point 1 of the architect's 8247677679 on #782, with A of
    /// 8248077471 (row 8): a held event belongs to the request whose
    /// response it was cut in, and an event whose response has no known
    /// request is not held. When rmcp will ask for that response again, the
    /// event is counted and ends no call: it may be the answer rmcp is still
    /// fetching. Such are a response asked for again from an event id
    /// nothing is kept for, and a POST's response that is not a request's.
    /// When rmcp will not ask again, it ends the call it names at once, as
    /// before.
    #[test]
    fn tru_002_an_event_cut_in_a_response_with_no_known_request_is_not_held() {
        let oversized = Arc::new(Oversized::default());
        sent(&oversized, 5);
        let passed = read(resumed(&oversized, "e9"), &[PRIMING, &cut(5)].concat());
        assert_eq!(passed, PRIMING);
        oversized.connection_ended("web");
        assert_eq!(
            accounted(&oversized),
            (vec![], 1),
            "asked for again from an id nothing is kept for: counted, call 5 not ended"
        );

        let oversized = Arc::new(Oversized::default());
        sent(&oversized, 5);
        let events = Events::new("web", Arc::clone(&oversized)).resuming(policy(), None, None);
        let passed = read(events, &[PRIMING, &cut(5)].concat());
        assert_eq!(passed, PRIMING);
        oversized.connection_ended("web");
        assert_eq!(
            accounted(&oversized),
            (vec![], 1),
            "a response that is no request's: counted, call 5 not ended"
        );

        /// A policy that gives no interval, as rmcp's `NeverRetry`.
        #[derive(Debug)]
        struct NoInterval;
        impl SseRetryPolicy for NoInterval {
            fn retry(&self, _: usize) -> Option<std::time::Duration> {
                None
            }
        }
        let oversized = Arc::new(Oversized::default());
        sent(&oversized, 5);
        let events = Events::new("web", Arc::clone(&oversized)).resuming(
            Arc::new(NoInterval),
            None,
            Some("e9".to_owned()),
        );
        let passed = read(events, &cut(5));
        assert_eq!(passed, ended(5));
        oversized.connection_ended("web");
        assert_eq!(
            accounted(&oversized),
            (vec![RequestId::Number(5)], 0),
            "rmcp will not ask again: call 5 ended at once"
        );
    }

    /// Request `id`'s answer, whole, with its `id` last.
    fn whole_id_last(id: i64) -> Vec<u8> {
        format!(
            "id: e2\ndata: {{\"jsonrpc\":\"2.0\",\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"pong\"}}]}},\"id\":{id}}}\n\n"
        )
        .into_bytes()
    }

    /// An event with id `from`, a `retry` and no data: a polling server's
    /// first.
    fn primed(from: &str) -> Vec<u8> {
        format!("id: {from}\nretry: 50\ndata:\n\n").into_bytes()
    }

    /// The bytes `events` passes on of `stream`, after which the response
    /// fails part way (an error, not an end).
    async fn read_failing(events: Events, stream: &[u8]) -> Vec<u8> {
        use futures_util::StreamExt as _;
        let chunks = futures_util::stream::iter([
            Ok(Bytes::copy_from_slice(stream)),
            Err(std::io::Error::other("the connection was reset")),
        ]);
        let mut bounded = Bounded::new(chunks, events);
        let mut passed = Vec::new();
        while let Some(Ok(bytes)) = bounded.next().await {
            passed.extend_from_slice(&bytes);
        }
        passed
    }

    /// #453, row 1 of the architect's 8248077471 on #782 (A and B): a server
    /// that polls. Its POST's response is an event with an id and a `retry`
    /// and no data, and ends before the answer, so callgate keeps request 5
    /// with rmcp's last event id. The response rmcp asks for again from `e1`
    /// is that request's: cut part way through the answer, the event is
    /// held for it and ends no call. The next one brings the answer whole:
    /// the call gets it, nothing is counted or ended, and nothing is kept
    /// afterwards. The same when the POST's response fails part way after
    /// its first event instead of ending: rmcp asks again at once.
    #[tokio::test]
    async fn tru_002_a_polling_servers_answer_cut_on_a_reconnect_comes_on_the_next() {
        for fails in [false, true] {
            let what = if fails { "failed" } else { "ended" };
            let oversized = Arc::new(Oversized::default());
            sent(&oversized, 5);
            let events = Events::new("web", Arc::clone(&oversized)).resuming(
                policy(),
                Some(RequestId::Number(5)),
                None,
            );
            let passed = if fails {
                read_failing(events, PRIMING).await
            } else {
                read(events, PRIMING)
            };
            assert_eq!(passed, PRIMING, "{what}");
            assert_eq!(
                oversized.held_request("e1"),
                Some(RequestId::Number(5)),
                "{what}: kept for request 5"
            );
            assert!(
                read(resumed(&oversized, "e1"), &cut(5)).is_empty(),
                "{what}"
            );
            assert_eq!(
                accounted(&oversized),
                (vec![], 0),
                "{what}: held, not ended"
            );
            let again = read(resumed(&oversized, "e1"), &whole(5));
            assert_eq!(again, whole(5), "{what}: the answer");
            oversized.received(&message_of(&again));
            assert_eq!(
                accounted(&oversized),
                (vec![], 0),
                "{what}: nothing counted"
            );
            assert_eq!(oversized.held_request("e1"), None, "{what}: nothing kept");
            assert_eq!(oversized.held_request("e2"), None, "{what}: nothing kept");
        }
    }

    /// #453, row 2 of 8248077471 on #782: row 1 with the answer's `id`
    /// after the cut, so the event held names no request.
    #[test]
    fn tru_002_a_polling_servers_answer_cut_before_its_id_comes_on_the_next() {
        let oversized = Arc::new(Oversized::default());
        assert_eq!(posted(&oversized, 5, PRIMING), PRIMING);
        assert!(read(resumed(&oversized, "e1"), &cut_before_id()).is_empty());
        assert_eq!(accounted(&oversized), (vec![], 0), "held, naming none");
        let again = read(resumed(&oversized, "e1"), &whole_id_last(5));
        assert_eq!(again, whole_id_last(5), "the answer");
        oversized.received(&message_of(&again));
        assert_eq!(accounted(&oversized), (vec![], 0), "nothing counted");
        assert_eq!(oversized.held_request("e1"), None, "nothing kept");
        assert_eq!(oversized.held_request("e2"), None, "nothing kept");
    }

    /// #453, row 3 of 8248077471 on #782: row 1 where the answer never comes
    /// (the next response ends with nothing). Each ending of point 4 of
    /// 8247677679 accounts for the event held once: rmcp gave up (it ends
    /// call 5), the wait ended (counted), the connection ended (counted).
    #[tokio::test]
    async fn tru_002_a_polling_servers_answer_that_never_comes_is_accounted_once() {
        let cut_on_reconnect = || {
            let oversized = Arc::new(Oversized::default());
            posted(&oversized, 5, PRIMING);
            assert!(read(resumed(&oversized, "e1"), &cut(5)).is_empty());
            assert!(read(resumed(&oversized, "e1"), b"").is_empty());
            assert_eq!(accounted(&oversized), (vec![], 0), "held");
            oversized
        };

        let oversized = cut_on_reconnect();
        oversized.received(&given_up(5));
        oversized.connection_ended("web");
        assert_eq!(
            accounted(&oversized),
            (vec![RequestId::Number(5)], 0),
            "rmcp gave up"
        );

        let oversized = cut_on_reconnect();
        let waited = tokio::time::timeout(
            std::time::Duration::from_millis(10),
            oversized.answered(&RequestId::Number(5)),
        )
        .await;
        assert!(waited.is_err());
        oversized.received(&given_up(5));
        oversized.connection_ended("web");
        assert_eq!(accounted(&oversized), (vec![], 1), "the wait ended");

        let oversized = cut_on_reconnect();
        oversized.connection_ended("web");
        assert_eq!(accounted(&oversized), (vec![], 1), "the connection ended");
    }

    /// #453, row 4 of 8248077471 on #782: a polling server's responses are
    /// never cut, and rmcp gives up: the call gets rmcp's error, nothing is
    /// ended or counted, and nothing is kept.
    #[test]
    fn tru_002_a_polling_servers_request_rmcp_gives_up_on_is_not_counted() {
        let oversized = Arc::new(Oversized::default());
        posted(&oversized, 5, PRIMING);
        assert!(read(resumed(&oversized, "e1"), b"").is_empty());
        oversized.received(&given_up(5));
        assert_eq!(
            accounted(&oversized),
            (vec![], 0),
            "nothing ended or counted"
        );
        assert_eq!(oversized.held_request("e1"), None, "nothing kept");
        oversized.connection_ended("web");
        assert_eq!(accounted(&oversized), (vec![], 0), "at the end");
    }

    /// #453, row 5 of 8248077471 on #782: rmcp's last event id moves inside a
    /// response asked for again (an event `e3` with no data), which then
    /// ends: the one asked for after it, from `e3`, is still request 5's,
    /// and its cut is held for it.
    #[test]
    fn tru_002_a_response_asked_for_again_after_the_last_id_moved_is_still_its_requests() {
        let oversized = Arc::new(Oversized::default());
        posted(&oversized, 5, PRIMING);
        let moved = primed("e3");
        assert_eq!(read(resumed(&oversized, "e1"), &moved), moved);
        assert_eq!(oversized.held_request("e1"), None, "moved");
        assert_eq!(
            oversized.held_request("e3"),
            Some(RequestId::Number(5)),
            "moved"
        );
        assert!(read(resumed(&oversized, "e3"), &cut(5)).is_empty());
        assert_eq!(accounted(&oversized), (vec![], 0), "held for request 5");
        let again = read(resumed(&oversized, "e3"), &whole(5));
        assert_eq!(again, whole(5), "the answer");
        oversized.received(&message_of(&again));
        assert_eq!(accounted(&oversized), (vec![], 0), "nothing counted");
    }

    /// #453, row 6 of 8248077471 on #782: after each ending nothing is kept.
    /// Many calls one after another, more than 64, each to a polling server
    /// and each ending another way (the answer comes again, rmcp gives up,
    /// the wait ends, the answer comes with nothing cut), leave the
    /// connection holding nothing; only the calls whose wait ended count.
    #[tokio::test]
    async fn tru_002_calls_one_after_another_leave_nothing_kept() {
        let oversized = Arc::new(Oversized::default());
        for id in 0..132 {
            let from = format!("p{id}");
            posted(&oversized, id, &primed(&from));
            match id % 4 {
                0 => {
                    assert!(read(resumed(&oversized, &from), &cut(id)).is_empty());
                    let again = read(resumed(&oversized, &from), &whole(id));
                    oversized.received(&message_of(&again));
                }
                1 => {
                    assert!(read(resumed(&oversized, &from), &cut(id)).is_empty());
                    oversized.received(&given_up(id));
                }
                2 => {
                    assert!(read(resumed(&oversized, &from), &cut(id)).is_empty());
                    let waited = tokio::time::timeout(
                        std::time::Duration::from_millis(1),
                        oversized.answered(&RequestId::Number(id)),
                    )
                    .await;
                    assert!(waited.is_err());
                }
                _ => {
                    assert!(read(resumed(&oversized, &from), b"").is_empty());
                    oversized.received(&message_of(&whole(id)));
                }
            }
            assert_eq!(oversized.held_request(&from), None, "{id}: nothing kept");
            assert_eq!(oversized.held_request("e2"), None, "{id}: nothing kept");
        }
        assert_eq!(oversized.unreadable_lines(), 33, "the waits that ended");
    }

    /// #453, row 7 of 8248077471 on #782: more than 64 requests a polling
    /// server is asked again for at once. The oldest, call 0, is forgotten:
    /// an event cut in its next response, which rmcp asks for again, is
    /// counted, and does not end call 0, which still waits.
    #[tokio::test]
    async fn tru_002_past_64_requests_asked_for_again_the_oldest_is_forgotten() {
        let oversized = Arc::new(Oversized::default());
        let waits = Arc::clone(&oversized);
        let wait = tokio::spawn(async move { waits.answered(&RequestId::Number(0)).await });
        tokio::task::yield_now().await;
        for id in 0..65 {
            posted(&oversized, id, &primed(&format!("p{id}")));
        }
        assert_eq!(oversized.held_request("p0"), None, "forgotten");
        assert_eq!(oversized.held_request("p1"), Some(RequestId::Number(1)));
        assert_eq!(oversized.held_request("p64"), Some(RequestId::Number(64)));
        assert!(read(resumed(&oversized, "p0"), &cut(0)).is_empty());
        assert_eq!(
            accounted(&oversized),
            (vec![], 1),
            "counted, and call 0 not ended"
        );
        assert!(!wait.is_finished(), "call 0 still waits");
        wait.abort();
    }
}
