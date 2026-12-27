//! The worker's end of the sandbox protocol (runtime.md, "Start-up
//! sequence"): confine, say `ready`, then run one script per `start` until
//! the host closes stdin.
//!
//! Frames are read from stdin and written to stdout whole, one at a time;
//! the worker is single-threaded, so a `log` never splits another frame.

use std::collections::BTreeSet;
use std::fmt;
use std::io::{self, Read as _, Write as _};
use std::process::ExitCode;

use callgate_proto::{
    HostMessage, Language, MAX_MESSAGE_BYTES, PROTOCOL_VERSION, ProtocolError, WorkerMessage,
    check_start, decode_host_message,
};

use crate::script;

/// Exit codes: confinement failed (the worker never said `ready`).
const EXIT_CONFINE: u8 = 3;
/// The host broke the protocol.
const EXIT_PROTOCOL: u8 = 4;
/// Reading stdin or writing stdout failed.
const EXIT_IO: u8 = 5;

/// Why the worker stops.
#[derive(Debug)]
pub(crate) enum Fatal {
    /// The host sent something the protocol does not allow here.
    Protocol(String),
    /// The pipes failed, or the host closed stdin in the middle of a run.
    Io(io::Error),
}

impl fmt::Display for Fatal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(reason) => write!(f, "sandbox protocol: {reason}"),
            Self::Io(error) => write!(f, "worker I/O: {error}"),
        }
    }
}

impl From<io::Error> for Fatal {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<ProtocolError> for Fatal {
    fn from(error: ProtocolError) -> Self {
        Self::Protocol(error.to_string())
    }
}

impl Fatal {
    fn code(&self) -> u8 {
        match self {
            Self::Protocol(_) => EXIT_PROTOCOL,
            Self::Io(_) => EXIT_IO,
        }
    }
}

/// Runs the worker. Returns when the host closes stdin between runs, or on a
/// fatal error. Everything runs on a stack of [`crate::STACK_BYTES`],
/// grown on the main thread before the worker confines itself: a confined
/// worker can start no thread, and the stack it inherits is whatever
/// `serve`'s was (#495).
pub(crate) fn main() -> ExitCode {
    stacker::grow(crate::STACK_BYTES, confined)
}

/// [`main`]'s work, on the worker's own stack: its warm-up, its
/// confinement, then its runs.
fn confined() -> ExitCode {
    script::warm_up();
    if let Err(error) = callgate_confine::confine(crate::LIMITS) {
        eprintln!("callgate-worker: {error}");
        return ExitCode::from(EXIT_CONFINE);
    }
    match serve() {
        Ok(()) => ExitCode::SUCCESS,
        Err(fatal) => {
            eprintln!("callgate-worker: {fatal}");
            ExitCode::from(fatal.code())
        }
    }
}

fn serve() -> Result<(), Fatal> {
    send(&WorkerMessage::Ready {
        protocol: PROTOCOL_VERSION,
        engines: vec![Language::Python],
    })?;
    // The results of the last run's calls that it never read (a gather
    // that raised, its error caught): the host may have sent them before
    // it read the run's end. Exactly these are dropped before the next
    // `start`; anything else stays a violation (K2 of the review of #285).
    let mut unread = BTreeSet::new();
    while let Some(message) = recv()? {
        if let HostMessage::Result { seq, .. } = &message
            && unread.remove(seq)
        {
            continue;
        }
        unread.clear();
        check_start(&message)?;
        let HostMessage::Start {
            language,
            code,
            stubs,
            limits,
            seed,
            clock_ms,
            ..
        } = message
        else {
            unreachable!("check_start accepts only `start`");
        };
        let ended = match language {
            Language::Python => script::run(&code, &stubs, limits, seed, clock_ms)?,
            Language::Javascript => {
                return Err(Fatal::Protocol(
                    "this worker runs only Python (it did not offer javascript)".into(),
                ));
            }
        };
        send(&ended.message)?;
        unread = ended.unread;
    }
    Ok(())
}

/// Sends one message as one frame.
pub(crate) fn send(message: &WorkerMessage) -> Result<(), Fatal> {
    write_frame(&message.encode()?)
}

/// Writes one encoded frame.
pub(crate) fn write_frame(frame: &[u8]) -> Result<(), Fatal> {
    let mut out = io::stdout().lock();
    out.write_all(frame)?;
    out.flush()?;
    Ok(())
}

/// The next message from the host, or `None` when it closed stdin between
/// frames.
pub(crate) fn recv() -> Result<Option<HostMessage>, Fatal> {
    let mut input = io::stdin().lock();
    let mut header = [0u8; 4];
    let mut read = 0;
    while read < header.len() {
        match input.read(&mut header[read..])? {
            0 if read == 0 => return Ok(None),
            0 => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
            n => read += n,
        }
    }
    let length = u32::from_be_bytes(header) as usize;
    if length > MAX_MESSAGE_BYTES {
        return Err(ProtocolError::TooLarge {
            length,
            max: MAX_MESSAGE_BYTES,
        }
        .into());
    }
    let mut frame = Vec::with_capacity(header.len() + length);
    frame.extend_from_slice(&header);
    frame.resize(header.len() + length, 0);
    input.read_exact(&mut frame[header.len()..])?;
    match decode_host_message(&frame)? {
        Some((message, used)) if used == frame.len() => Ok(Some(message)),
        _ => Err(Fatal::Protocol(
            "a frame that is not one whole message".into(),
        )),
    }
}
