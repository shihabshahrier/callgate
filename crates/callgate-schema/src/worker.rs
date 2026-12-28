//! The schema worker's loop (ADR-019; runtime.md, "The schema worker").
//!
//! 1. **Its stack.** The library compiles and checks by recursion, so the
//!    work runs on a deep stack, [`STACK_BYTES`]. On Linux it is the main
//!    thread's, which grows as it is used up to `RLIMIT_STACK`: the worker
//!    raises that limit (or to the hard limit, if lower) and execs itself
//!    again, once, before anything else. A thread's stack would be reserved
//!    whole against `RLIMIT_AS`, and Landlock and seccomp confine only the
//!    thread that applies them, so a thread made first would not be
//!    confined. Elsewhere (macOS) the host's Seatbelt profile confines the
//!    whole process from its start and denies `exec`, and `RLIMIT_AS` is
//!    not enforced, so the work runs on a thread with that stack. A stack
//!    overflow ends the worker, which the host reads as a failure and
//!    replaces.
//! 2. **Confinement** ([`callgate_confine`]), before it reads any input,
//!    with [`LIMITS`], and its memory limit ([`MEMORY_BYTES`], counted by
//!    [`crate::held`]): past it the worker ends with
//!    [`crate::held::EXIT_MEMORY`].
//! 3. **`ready`**, then one answer per request, in order, until stdin
//!    closes. A request it cannot read ends it: the host fails that
//!    request closed and starts another worker. It never ends on its own
//!    between two requests: a compile that leaves it spent says so in its
//!    answer, and the host retires it (item 1 of the architect's re-check
//!    on #372).

use std::io::{Read, Write};
use std::process::ExitCode;

use callgate_proto::schema::{SCHEMA_PROTOCOL_VERSION, SchemaAnswer, decode_schema_request};

use crate::Schemas;

/// The heap a worker may hold (ADR-019, point 1), counted by its allocator
/// on every platform ([`crate::held`]).
pub const MEMORY_BYTES: usize = 512 * 1024 * 1024;

/// The worker's limits: 1 GiB of address space, a backstop on Linux above
/// [`MEMORY_BYTES`] for what the count does not see (the 256 MiB stack,
/// the binary, the allocator's slack), and on macOS from 15.4 only, in an
/// arm64 build, over what the worker has mapped when it confines itself,
/// its work thread's stack included (#584). An allocation the backstop
/// refuses ends the worker as the count does ([`crate::held`]). Then the CPU seconds over its life, a backstop too,
/// since the host bounds each request by the worker's CPU time and retires
/// a worker by its age before this.
pub const LIMITS: callgate_confine::Limits = callgate_confine::Limits {
    address_space_bytes: 1024 * 1024 * 1024,
    cpu_seconds: callgate_proto::schema::SCHEMA_WORKER_CPU_SECONDS,
};

/// The main thread's stack, raised before the worker re-execs itself: room
/// for the deepest work measured within the host's bounds (about 82 MiB
/// in a debug build, R2 of the review of #338), with room.
pub const STACK_BYTES: u64 = 256 * 1024 * 1024;

/// Exit statuses.
const EXIT_STACK: u8 = 3;
const EXIT_CONFINE: u8 = 4;
const EXIT_PROTOCOL: u8 = 5;
const EXIT_IO: u8 = 6;

/// Runs the worker until the host closes stdin; or, as `probe <name>
/// [port]`, attempts one forbidden operation, confined as the worker is, and
/// reports whether the sandbox refused it (#347, criterion 7).
pub fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    match args.split_first() {
        None => {}
        #[cfg(unix)]
        Some((command, rest)) if command == "probe" => {
            return ExitCode::from(callgate_confine::probe::main(
                "callgate-schema-worker",
                LIMITS,
                rest,
            ));
        }
        Some(_) => {
            eprintln!("usage: callgate-schema-worker [probe <name> [port]]");
            return ExitCode::from(2);
        }
    }
    if let Err(error) = deep_stack() {
        eprintln!("callgate-schema-worker: {error}");
        return ExitCode::from(EXIT_STACK);
    }
    // The deep stack comes first and the confinement on it, so on macOS
    // the work thread's stack is in the size the address-space limit
    // starts from, as the script worker's and the checker's are ((b) of
    // the ruling 8131229995 on #584).
    on_deep_stack(confined).unwrap_or_else(|error| {
        eprintln!("callgate-schema-worker: {error}");
        ExitCode::from(EXIT_IO)
    })
}

/// [`main`]'s work, on the deep stack: the confinement, then the requests.
fn confined() -> ExitCode {
    if let Err(error) = callgate_confine::confine(LIMITS) {
        eprintln!("callgate-schema-worker: {error}");
        return ExitCode::from(EXIT_CONFINE);
    }
    crate::held::set_limit(MEMORY_BYTES);
    match serve(&mut std::io::stdin().lock(), &mut std::io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Fatal::Protocol(error)) => {
            eprintln!("callgate-schema-worker: {error}");
            ExitCode::from(EXIT_PROTOCOL)
        }
        Err(Fatal::Io(error)) => {
            eprintln!("callgate-schema-worker: {error}");
            ExitCode::from(EXIT_IO)
        }
    }
}

/// Why the loop stopped before stdin closed.
#[derive(Debug)]
pub enum Fatal {
    /// A request it cannot read, or an answer it cannot write.
    Protocol(callgate_proto::ProtocolError),
    /// Reading stdin or writing stdout failed.
    Io(std::io::Error),
}

/// Sends `ready`, then answers each request read from `input` on `output`,
/// until `input` ends between frames.
pub fn serve(input: &mut impl Read, output: &mut impl Write) -> Result<(), Fatal> {
    send(
        output,
        &SchemaAnswer::Ready {
            protocol: SCHEMA_PROTOCOL_VERSION,
            version: env!("CARGO_PKG_VERSION").to_owned(),
        },
    )?;
    let mut schemas = Schemas::new();
    loop {
        let mut header = [0u8; 4];
        match input.read_exact(&mut header) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(Fatal::Io(error)),
        }
        let length = usize::try_from(u32::from_be_bytes(header)).unwrap_or(usize::MAX);
        if length > callgate_proto::MAX_MESSAGE_BYTES {
            return Err(Fatal::Protocol(callgate_proto::ProtocolError::TooLarge {
                length,
                max: callgate_proto::MAX_MESSAGE_BYTES,
            }));
        }
        let mut frame = Vec::with_capacity(4 + length);
        frame.extend_from_slice(&header);
        frame.resize(4 + length, 0);
        input.read_exact(&mut frame[4..]).map_err(Fatal::Io)?;
        let request = match decode_schema_request(&frame) {
            Ok(Some((request, _))) => request,
            Ok(None) => unreachable!("the whole frame was read"),
            Err(error) => return Err(Fatal::Protocol(error)),
        };
        let answer = schemas.answer(request);
        send(output, &answer)?;
    }
}

fn send(output: &mut impl Write, answer: &SchemaAnswer) -> Result<(), Fatal> {
    let frame = answer.encode().map_err(Fatal::Protocol)?;
    output.write_all(&frame).map_err(Fatal::Io)?;
    output.flush().map_err(Fatal::Io)
}

/// Runs `work` where the stack is deep: on Linux this thread, after
/// [`deep_stack`], so the confinement `work` applies holds for the
/// worker's only thread; elsewhere a thread of [`STACK_BYTES`], started
/// before `work` confines the process, so its stack is mapped before the
/// address-space limit is set (#584). An error is a thread that could not
/// start or that panicked.
fn on_deep_stack<T: Send>(work: impl FnOnce() -> T + Send) -> std::io::Result<T> {
    if cfg!(target_os = "linux") {
        return Ok(work());
    }
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("callgate-schema-worker".into())
            .stack_size(usize::try_from(STACK_BYTES).unwrap_or(usize::MAX))
            .spawn_scoped(scope, work)?
            .join()
            .map_err(|_| std::io::Error::other("the schema worker's thread panicked"))
    })
}

/// Raises `RLIMIT_STACK` to [`STACK_BYTES`] (or the hard limit, if lower)
/// and execs this binary again with the same arguments and environment,
/// unless it is already that high: after the exec it is, so this happens
/// once (Linux).
#[cfg(target_os = "linux")]
fn deep_stack() -> Result<(), String> {
    use std::os::unix::process::CommandExt as _;

    use nix::sys::resource::{Resource, getrlimit, setrlimit};

    let (soft, hard) = getrlimit(Resource::RLIMIT_STACK)
        .map_err(|error| format!("cannot read RLIMIT_STACK: {error}"))?;
    let wanted = STACK_BYTES.min(hard);
    if soft >= wanted {
        return Ok(());
    }
    setrlimit(Resource::RLIMIT_STACK, wanted, hard)
        .map_err(|error| format!("cannot raise RLIMIT_STACK: {error}"))?;
    let exe =
        std::env::current_exe().map_err(|error| format!("cannot find its own binary: {error}"))?;
    let error = std::process::Command::new(exe)
        .args(std::env::args_os().skip(1))
        .exec();
    Err(format!("cannot exec itself with a deeper stack: {error}"))
}

/// macOS: the work runs on a thread of [`STACK_BYTES`] ([`on_deep_stack`]).
#[cfg(all(unix, not(target_os = "linux")))]
fn deep_stack() -> Result<(), String> {
    Ok(())
}

#[cfg(not(unix))]
fn deep_stack() -> Result<(), String> {
    Err("this platform has no schema worker yet (Windows is Phase 5)".into())
}

#[cfg(test)]
mod tests {
    use callgate_proto::schema::{CheckPath, SchemaRequest, decode_schema_answer};

    use super::*;

    const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn answers(mut output: &[u8]) -> Vec<SchemaAnswer> {
        let mut answers = Vec::new();
        while let Some((answer, used)) = decode_schema_answer(output).expect("an answer") {
            answers.push(answer);
            output = &output[used..];
        }
        answers
    }

    #[test]
    fn gat_002_the_worker_says_ready_then_answers_each_request_in_order() {
        let mut input = Vec::new();
        for request in [
            SchemaRequest::Check {
                id: 1,
                hash: HASH.into(),
                formats: false,
                value: "{}".into(),
                path: CheckPath::Arguments,
            },
            SchemaRequest::Compile {
                id: 2,
                hash: HASH.into(),
                schema: r#"{"type":"object","required":["a"]}"#.into(),
                formats: false,
            },
            SchemaRequest::Check {
                id: 3,
                hash: HASH.into(),
                formats: false,
                value: "{}".into(),
                path: CheckPath::Arguments,
            },
        ] {
            input.extend(request.encode().expect("encodes"));
        }
        let mut output = Vec::new();
        serve(&mut input.as_slice(), &mut output).expect("served");
        let answers = answers(&output);
        assert_eq!(answers.len(), 4, "{answers:?}");
        assert_eq!(
            answers[0],
            SchemaAnswer::Ready {
                protocol: SCHEMA_PROTOCOL_VERSION,
                version: env!("CARGO_PKG_VERSION").to_owned(),
            }
        );
        assert_eq!(
            answers[1],
            SchemaAnswer::Unknown {
                id: 1,
                hash: HASH.into()
            }
        );
        assert_eq!(
            answers[2],
            SchemaAnswer::Compiled {
                id: 2,
                spent: false
            }
        );
        assert!(
            matches!(
                &answers[3],
                SchemaAnswer::Invalid {
                    id: 3,
                    problem: Some(_)
                }
            ),
            "{:?}",
            answers[3]
        );
    }

    #[test]
    fn gat_002_a_request_the_worker_cannot_read_ends_it() {
        let mut input = vec![0, 0, 0, 3];
        input.extend_from_slice(b"{x}");
        let mut output = Vec::new();
        assert!(matches!(
            serve(&mut input.as_slice(), &mut output),
            Err(Fatal::Protocol(_))
        ));
        let mut cut = SchemaRequest::Check {
            id: 1,
            hash: HASH.into(),
            formats: false,
            value: "{}".into(),
            path: CheckPath::Result,
        }
        .encode()
        .expect("encodes");
        cut.truncate(cut.len() - 2);
        assert!(matches!(
            serve(&mut cut.as_slice(), &mut Vec::new()),
            Err(Fatal::Io(_))
        ));
    }

    /// Item 1 of the architect's re-check on #372 (N1), on the worker's
    /// side: the worker's own loop never ends between two requests of one
    /// call. A compile that leaves `serve`'s `Schemas` spent is answered
    /// `spent: true`, and the call's check after it is still answered; the
    /// loop ends only when stdin closes. The pool's tests use a stand-in
    /// and `Schemas`' tests call `answer` directly, so only this test sees
    /// the loop itself.
    #[test]
    fn gat_002_a_worker_spent_by_a_compile_still_answers_that_calls_check() {
        /// Reads `input`; on its first read, after `serve` has taken its
        /// baseline, it holds `leak` bytes the cache does not own (reserved,
        /// never touched), past `MAX_CACHED_BYTES`.
        struct Leaking<'a> {
            input: &'a [u8],
            leak: usize,
            held: Option<Vec<u8>>,
        }
        impl Read for Leaking<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.held.is_none() {
                    self.held = Some(Vec::with_capacity(self.leak));
                }
                self.input.read(buf)
            }
        }
        let mut input = Vec::new();
        for request in [
            SchemaRequest::Compile {
                id: 1,
                hash: HASH.into(),
                schema: r#"{"type":"object","required":["a"]}"#.into(),
                formats: false,
            },
            SchemaRequest::Check {
                id: 2,
                hash: HASH.into(),
                formats: false,
                value: r#"{"a":1}"#.into(),
                path: CheckPath::Arguments,
            },
        ] {
            input.extend(request.encode().expect("encodes"));
        }
        let mut reader = Leaking {
            input: &input,
            leak: crate::MAX_CACHED_BYTES + (32 << 20),
            held: None,
        };
        let mut output = Vec::new();
        serve(&mut reader, &mut output).expect("served until stdin closed");
        assert!(reader.held.is_some(), "the leak was never made");
        let answers = answers(&output);
        assert_eq!(
            answers.get(1),
            Some(&SchemaAnswer::Compiled { id: 1, spent: true }),
            "{answers:?}"
        );
        assert_eq!(
            answers.get(2),
            Some(&SchemaAnswer::Valid { id: 2 }),
            "the check after the spending compile: {answers:?}"
        );
        assert_eq!(answers.len(), 3, "{answers:?}");
    }
}
