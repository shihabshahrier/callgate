//! The checker's side of its protocol (`callgate_proto::typecheck`):
//! confine, warm up, say `ready`, then one answer per request until stdin
//! ends.

use std::fmt;
use std::io::{self, Read as _, Write as _};
use std::process::ExitCode;

use callgate_proto::typecheck::{CheckRequest, CheckerMessage, decode_check_request};
use callgate_proto::{MAX_MESSAGE_BYTES, PROTOCOL_VERSION, ProtocolError};

use crate::check::Checker;

/// Exit codes, as the worker's: confinement failed (the checker never said
/// `ready`), the host broke the protocol, or stdin or stdout failed.
const EXIT_CONFINE: u8 = 3;
const EXIT_PROTOCOL: u8 = 4;
const EXIT_IO: u8 = 5;

/// What ends the checker.
#[derive(Debug)]
enum Fatal {
    Protocol(String),
    Io(io::Error),
}

impl fmt::Display for Fatal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(reason) => write!(f, "type-check protocol: {reason}"),
            Self::Io(error) => write!(f, "type checker I/O: {error}"),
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

pub(crate) fn main() -> ExitCode {
    // On a stack of a named size, never the limit the process inherits (a
    // host's `ulimit -s`, a container's default; ruling 8044945570 on
    // #251). It is allocated here, on the main thread, before the
    // confinement, and everything below runs on it: the confinement allows
    // no new thread, and a thread started before it would leave the main
    // thread unconfined, sharing its memory.
    stacker::grow(crate::STACK_BYTES, confined)
}

/// The checker's life, on its own stack.
fn confined() -> ExitCode {
    // Confined first, before anything else runs (D1 of the architect's
    // review of #251): seccomp, `no_new_privs` and Landlock apply per
    // thread, and the confinement allows no new thread, so a thread started
    // before it would stay unconfined for the checker's whole life.
    if let Err(error) = callgate_confine::confine(crate::LIMITS) {
        eprintln!("callgate-typecheck: {error}");
        return ExitCode::from(EXIT_CONFINE);
    }
    // Then the checker's first database and its built-in typeshed, before
    // `ready`: the first script is checked as fast as the next ones.
    let mut checker = Checker::default();
    let _ = checker.check(&CheckRequest {
        script: "x = 1\n".into(),
        stubs: String::new(),
        callable: Vec::new(),
    });
    match serve(&mut checker) {
        Ok(()) => ExitCode::SUCCESS,
        Err(fatal) => {
            eprintln!("callgate-typecheck: {fatal}");
            ExitCode::from(match fatal {
                Fatal::Protocol(_) => EXIT_PROTOCOL,
                Fatal::Io(_) => EXIT_IO,
            })
        }
    }
}

fn serve(checker: &mut Checker) -> Result<(), Fatal> {
    send(&CheckerMessage::Ready {
        protocol: PROTOCOL_VERSION,
    })?;
    while let Some(request) = recv()? {
        send(&checker.check(&request))?;
    }
    Ok(())
}

fn send(message: &CheckerMessage) -> Result<(), Fatal> {
    let mut out = io::stdout().lock();
    out.write_all(&message.encode()?)?;
    out.flush()?;
    Ok(())
}

/// The next request, or `None` once stdin ends between requests.
fn recv() -> Result<Option<CheckRequest>, Fatal> {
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
    let length = usize::try_from(u32::from_be_bytes(header)).unwrap_or(usize::MAX);
    if length > MAX_MESSAGE_BYTES {
        return Err(Fatal::Protocol(format!(
            "a frame of {length} bytes, over {MAX_MESSAGE_BYTES}"
        )));
    }
    let mut frame = Vec::with_capacity(header.len() + length);
    frame.extend_from_slice(&header);
    frame.resize(header.len() + length, 0);
    input.read_exact(&mut frame[header.len()..])?;
    match decode_check_request(&frame)? {
        Some((request, used)) if used == frame.len() => Ok(Some(request)),
        _ => Err(Fatal::Protocol("an incomplete frame".into())),
    }
}
