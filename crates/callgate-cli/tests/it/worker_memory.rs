//! EXE-003, #584: a script's worker is confined to an address space that
//! follows its memory limit (rulings 8115414003 and 8119509950 on #584).
//!
//! The host passes the limit when it starts the worker, as
//! `callgate-worker --memory-mb <M>`, `M` in `1..=4096` as
//! `[execute.limits] memory_mb` allows. The worker reads it strictly, sets
//! its address space from it before it is ready, and refuses a `start`
//! whose memory limit is above it (condition 1 of 8115414003). On Linux the
//! bound is `RLIMIT_AS`: the allocator's hard ceiling for `M`, the worker's
//! stack and a measured fixed part (criterion 2). On macOS it is the same
//! number counted from what the worker has mapped when it confines itself,
//! from Darwin 24.4 (macOS 15.4) only; an older macOS sets none (the ruling
//! 8128469216).
//!
//! Each test runs the worker binary directly, under [`LIMIT`]. A worker
//! that parses deep text runs only under an address-space cap set before it
//! starts (#349): [`CAP_KIB`], which today's flat 4 GiB does not fit under,
//! so before the bound such a worker cannot even confine itself.
//!
//! The answers to deep text below were measured on Monty 1.7.0 (8119428915)
//! and are measured again at a Monty bump: the issue's repro dies on a
//! guard page of the parser's stack, in debug and in release (8119509950),
//! at a `memory_mb` of 1024; the `eval` of a long run of brackets reaches
//! the bound at 64. At 64 and 128 MiB the debug worker's bound refuses the
//! repro's memory before the guard page, and it ends as out of memory; from
//! 256 MiB, and in release at every limit, it reaches the guard page.

use std::io::{Read as _, Write as _};
use std::os::unix::process::ExitStatusExt as _;
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use callgate_proto::{
    FailureKind, HostMessage, Language, LimitKind, Limits, PROTOCOL_VERSION, WorkerMessage,
};

const WORKER: &str = env!("CARGO_BIN_EXE_callgate-worker");
const MIB: u64 = 1 << 20;
/// The most a worker may take to answer here, deep text included (a debug
/// build parses slowly).
const LIMIT: Duration = Duration::from_secs(180);
/// The address-space cap, in KiB, of every worker here that parses deep
/// text, set before it starts (#349): the cap of `serve` in the schema
/// worker's tests. A worker at `--memory-mb 64` fits under it with its new
/// bound; today's flat 4 GiB does not.
const CAP_KIB: u64 = 4_000_000;
/// The worker's exit code when the address space refuses it memory, as for
/// an allocation the allocator refuses (`monty`'s `OOM_EXIT_CODE`).
const OOM_EXIT_CODE: i32 = 65;
/// The worker's exit code for a message it refuses (`serve.rs`).
const EXIT_PROTOCOL: i32 = 4;

/// The issue's repro (#584): one line of prefix hides 250,000 brackets
/// from Monty's own nesting check.
const REPRO: &str = "try:\n    exec('x = f\"\"\"{\"\"\"\\ny = ' + '(' * 250000 + 'f(' + \
                     'yield 1, ' * 5000 + 'yield 1 = 1)')\nexcept SyntaxError as e:\n    \
                     print('SyntaxError', str(e)[:80])\n";

/// `eval` of `n` brackets behind the same prefix: the shape that reaches the
/// bound (8119428915).
fn deep_eval(n: usize) -> String {
    format!("eval('(f\"\"\"{{\"\"\"\\n' + '(' * {n} + '1')\n")
}

/// A worker started as `callgate-worker <args>`, in an empty environment and
/// a fresh directory, under `cap_kib` if given, its pipes kept.
struct Started {
    child: Child,
    stdin: Option<ChildStdin>,
    _dir: tempfile::TempDir,
}

fn start(args: &[&str], cap_kib: Option<u64>) -> Started {
    let dir = tempfile::tempdir().expect("a directory");
    let mut command = match cap_kib {
        None => {
            let mut command = Command::new(WORKER);
            command.args(args);
            command
        }
        Some(kib) => {
            let mut command = Command::new("/bin/sh");
            command
                .args([
                    "-c",
                    "ulimit -v \"$1\" && shift && exec \"$0\" \"$@\"",
                    WORKER,
                    &kib.to_string(),
                ])
                .args(args);
            command
        }
    };
    let mut child = command
        .env_clear()
        .current_dir(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start callgate-worker");
    let stdin = child.stdin.take();
    Started {
        child,
        stdin,
        _dir: dir,
    }
}

/// How a worker ended: its status, every message it sent, its stderr.
struct Ended {
    status: ExitStatus,
    messages: Vec<WorkerMessage>,
    stdout: Vec<u8>,
    stderr: String,
}

impl Started {
    /// The worker's first message, read as it comes.
    fn first_message(&mut self) -> WorkerMessage {
        let stdout = self.child.stdout.as_mut().expect("stdout");
        let mut length = [0_u8; 4];
        stdout.read_exact(&mut length).expect("a frame's length");
        let mut frame = length.to_vec();
        frame.resize(4 + u32::from_be_bytes(length) as usize, 0);
        stdout.read_exact(&mut frame[4..]).expect("a frame");
        let (message, _) = callgate_proto::decode_worker_message(&frame)
            .expect("a valid message")
            .expect("a whole frame");
        message
    }

    /// Writes `bytes`, closes stdin, and waits for the end, at most
    /// [`LIMIT`]: past it the worker is killed and the test fails.
    fn finish(mut self, bytes: &[u8]) -> Ended {
        if let Some(mut stdin) = self.stdin.take() {
            // A worker that refused its arguments has closed its end.
            let _ = stdin.write_all(bytes);
        }
        let pid = self.child.id();
        let (done, watched) = mpsc::channel::<()>();
        let watchdog = std::thread::spawn(move || {
            if watched.recv_timeout(LIMIT) == Err(mpsc::RecvTimeoutError::Timeout) {
                let pid = nix::unistd::Pid::from_raw(i32::try_from(pid).expect("a pid"));
                let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL);
                return true;
            }
            false
        });
        let output = self.child.wait_with_output().expect("wait for the worker");
        let _ = done.send(());
        assert!(
            !watchdog.join().expect("the watchdog"),
            "the worker did not end within {LIMIT:?}"
        );
        let mut messages = Vec::new();
        let mut rest = output.stdout.as_slice();
        while let Ok(Some((message, used))) = callgate_proto::decode_worker_message(rest) {
            messages.push(message);
            rest = &rest[used..];
        }
        Ended {
            status: output.status,
            messages,
            stdout: output.stdout,
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }
}

/// A `start` of `code` with a memory limit of `memory_bytes`.
fn start_message(code: &str, memory_bytes: u64) -> Vec<u8> {
    HostMessage::Start {
        protocol: PROTOCOL_VERSION,
        run_id: "run-584".to_owned(),
        language: Language::Python,
        code: code.to_owned(),
        stubs: String::new(),
        limits: Limits {
            memory_bytes,
            recursion_depth: 1000,
            duration_ms: 120_000,
            suspensions: 1000,
        },
        seed: 0,
        clock_ms: 0,
    }
    .encode()
    .expect("encode")
}

fn is_ready(message: &WorkerMessage) -> bool {
    matches!(message, WorkerMessage::Ready { .. })
}

#[test]
fn exe_003_a_worker_starts_only_with_a_memory_limit_it_reads_strictly() {
    // Condition 1 of 8115414003: the value the host passes is parsed
    // strictly, and one outside what the config allows (`memory_mb` in
    // 1..=4096) stops the worker. A worker with no limit to read does not
    // start either: it would have no bound to confine itself to. Each is
    // refused before the worker is ready: a non-zero exit, nothing on
    // stdout, and stderr names the flag.
    let refused: &[&[&str]] = &[
        &[],
        &["--memory-mb"],
        &["--memory-mb", ""],
        &["--memory-mb", "abc"],
        &["--memory-mb", "0"],
        &["--memory-mb", "4097"],
        &["--memory-mb", "18446744073709551617"],
        &["--memory-mb", "-1"],
        &["--memory-mb", "+64"],
        &["--memory-mb", "064"],
        &["--memory-mb", " 64"],
        &["--memory-mb", "64 "],
        &["--memory-mb", "0x40"],
        &["--memory-mb", "64.0"],
        &["--memory-mb=64"],
        &["--memory-mb", "64", "--memory-mb", "64"],
        &["--memory-mb", "64", "64"],
        &["--memory", "64"],
    ];
    for args in refused {
        let ended = start(args, None).finish(b"");
        assert!(
            !ended.status.success(),
            "callgate-worker {args:?} was accepted: {:?}",
            ended.status
        );
        assert!(
            ended.stdout.is_empty(),
            "callgate-worker {args:?} wrote on stdout: {:?}",
            ended.messages
        );
        assert!(
            ended.stderr.contains("--memory-mb"),
            "callgate-worker {args:?} did not name --memory-mb: {}",
            ended.stderr
        );
    }
}

#[test]
fn exe_003_a_worker_starts_with_each_memory_limit_the_config_allows() {
    // The smallest, the default, and the largest `memory_mb`: the worker
    // confines itself and is ready, then ends cleanly when stdin closes.
    for memory_mb in ["1", "64", "256", "4096"] {
        let ended = start(&["--memory-mb", memory_mb], None).finish(b"");
        assert!(
            ended.messages.first().is_some_and(is_ready),
            "--memory-mb {memory_mb}: not ready: {:?} {}",
            ended.messages,
            ended.stderr
        );
        assert!(
            ended.status.success(),
            "--memory-mb {memory_mb}: {:?} {}",
            ended.status,
            ended.stderr
        );
    }
}

#[test]
fn exe_003_a_worker_refuses_a_start_above_the_memory_limit_it_was_confined_for() {
    // Condition 1 of 8115414003: the address space was set from the limit
    // the worker was started with, so a `start` that asks for more memory
    // would run past it. The worker refuses it as a protocol error, before
    // the script runs; the same `start` within the limit runs.
    let above =
        start(&["--memory-mb", "64"], None).finish(&start_message("print('ran')", 64 * MIB + 1));
    assert!(
        above.messages.first().is_some_and(is_ready),
        "not ready: {:?} {}",
        above.messages,
        above.stderr
    );
    assert_eq!(
        above.messages.len(),
        1,
        "the start above the limit was answered: {:?}",
        above.messages
    );
    assert_eq!(
        above.status.code(),
        Some(EXIT_PROTOCOL),
        "{:?}: {}",
        above.status,
        above.stderr
    );
    assert!(
        above.stderr.contains("memory"),
        "the refusal does not say why: {}",
        above.stderr
    );

    let within =
        start(&["--memory-mb", "64"], None).finish(&start_message("print('ran')", 64 * MIB));
    assert!(
        within
            .messages
            .iter()
            .any(|m| matches!(m, WorkerMessage::Done { .. })),
        "the start within the limit did not run: {:?} {}",
        within.messages,
        within.stderr
    );
    assert!(within.status.success(), "{:?}", within.status);
}

/// Linux: `pid`'s soft and hard `RLIMIT_AS`, in bytes (`None` for
/// unlimited), from `/proc/<pid>/limits`.
#[cfg(target_os = "linux")]
fn address_space_limit(pid: u32) -> (Option<u64>, Option<u64>) {
    let limits = std::fs::read_to_string(format!("/proc/{pid}/limits")).expect("limits");
    let line = limits
        .lines()
        .find(|line| line.starts_with("Max address space"))
        .expect("an address-space line");
    let mut values = line["Max address space".len()..].split_whitespace();
    let mut value = || match values.next().expect("a value") {
        "unlimited" => None,
        number => Some(number.parse().expect("bytes")),
    };
    (value(), value())
}

/// Linux: the address-space bound of a worker started with `--memory-mb
/// <memory_mb>`, once it is ready; soft and hard must be equal.
#[cfg(target_os = "linux")]
fn bound_for(memory_mb: u64) -> u64 {
    let mut started = start(&["--memory-mb", &memory_mb.to_string()], None);
    let ready = started.first_message();
    assert!(is_ready(&ready), "--memory-mb {memory_mb}: {ready:?}");
    let (soft, hard) = address_space_limit(started.child.id());
    let ended = started.finish(b"");
    assert!(ended.status.success(), "{:?}", ended.status);
    assert_eq!(soft, hard, "--memory-mb {memory_mb}: soft and hard differ");
    soft.unwrap_or_else(|| panic!("--memory-mb {memory_mb}: no address-space limit"))
}

#[cfg(target_os = "linux")]
#[test]
fn exe_003_the_worker_address_space_follows_its_memory_limit() {
    // Criterion 2: no flat 4 GiB, but the allocator's ceiling for
    // `memory_mb` (`memory_mb` and Monty's 4 MiB of headroom), the worker's
    // stack and a fixed part. So the bound is below 4 GiB at 64 MiB, room
    // for all of `memory_mb` and the stack at every value, and moves by
    // the whole step from 64 to 4,096.
    let stack = callgate_proto::STACK_BYTES as u64;
    let bounds: Vec<(u64, u64)> = [1, 64, 256, 4096]
        .into_iter()
        .map(|memory_mb| (memory_mb, bound_for(memory_mb)))
        .collect();
    for &(memory_mb, bound) in &bounds {
        assert!(
            bound >= memory_mb * MIB + 4 * MIB + stack,
            "--memory-mb {memory_mb}: a bound of {bound} bytes leaves no room for the \
             allocator's ceiling and the {stack}-byte stack"
        );
    }
    assert!(
        bounds.windows(2).all(|pair| pair[0].1 < pair[1].1),
        "the bound does not grow with memory_mb: {bounds:?}"
    );
    let at = |memory_mb: u64| {
        bounds
            .iter()
            .find(|b| b.0 == memory_mb)
            .expect("measured")
            .1
    };
    assert!(
        at(64) < 4 << 30,
        "still 4 GiB or more at 64 MiB: {bounds:?}"
    );
    assert!(
        at(4096) - at(64) >= (4096 - 64) * MIB,
        "the bound moves by less than memory_mb does: {bounds:?}"
    );
    // The fixed part is measured in the pull request; this keeps it from
    // growing past 1 GiB unnoticed.
    assert!(
        at(64) - 64 * MIB - 4 * MIB - stack < 1 << 30,
        "the fixed part is 1 GiB or more: {bounds:?}"
    );
}

/// What a worker at `--memory-mb <memory_mb>`, under [`CAP_KIB`], did with
/// `code`: its end (past its `ready`, which this reads first), its bound,
/// and the largest resident set of any process this test waited for
/// (`RUSAGE_CHILDREN`: here, that worker alone).
#[cfg(target_os = "linux")]
fn parsed(code: &str, memory_mb: u64) -> (Ended, u64, u64) {
    let mut started = start(&["--memory-mb", &memory_mb.to_string()], Some(CAP_KIB));
    let ready = started.first_message();
    assert!(is_ready(&ready), "{ready:?}");
    let (bound, _) = address_space_limit(started.child.id());
    let bound = bound.expect("a bound");
    let ended = started.finish(&start_message(code, memory_mb * MIB));
    let usage = nix::sys::resource::getrusage(nix::sys::resource::UsageWho::RUSAGE_CHILDREN)
        .expect("getrusage");
    // KiB on Linux.
    let peak = u64::try_from(usage.max_rss()).expect("a size") * 1024;
    (ended, bound, peak)
}

/// Criterion 4: the worker's peak resident memory stays under its bound,
/// for the issue's repro (at 1024 MiB, where it reaches the guard page) and
/// for the deepest `eval`s. Each case is its own test, so its process
/// waited for that worker alone.
#[cfg(target_os = "linux")]
#[rstest::rstest]
#[case::repro(REPRO.to_owned(), 1024)]
#[case::eval_of_a_million_brackets(deep_eval(1_000_000), 64)]
#[case::eval_of_brackets_as_long_as_memory_mb_allows(deep_eval(16 * 1024 * 1024), 64)]
fn exe_003_a_parse_of_deep_text_stays_under_the_address_space_bound(
    #[case] code: String,
    #[case] memory_mb: u64,
) {
    let (ended, bound, peak) = parsed(&code, memory_mb);
    assert!(
        peak < bound,
        "peak resident memory {peak} bytes, bound {bound} bytes: {:?} {}",
        ended.status,
        ended.stderr
    );
    if code == REPRO {
        // A guard page of the parser's stack, before the bound (#599).
        assert_eq!(
            ended.status.signal(),
            Some(nix::libc::SIGSEGV),
            "the repro: {:?} {:?} {}",
            ended.status,
            ended.messages,
            ended.stderr
        );
    } else {
        // The bound: a stack segment or an allocation it refuses ends the
        // worker as out of memory, or the interpreter's own limit does
        // first.
        let interpreter = ended.messages.iter().any(|m| {
            matches!(
                m,
                WorkerMessage::Failed {
                    kind: FailureKind::Limit,
                    limit: Some(LimitKind::Memory),
                    ..
                }
            )
        });
        assert!(
            ended.status.code() == Some(OOM_EXIT_CODE) || interpreter,
            "not ended as out of memory: {:?} {:?} {}",
            ended.status,
            ended.messages,
            ended.stderr
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn exe_003_a_stack_segment_the_bound_refuses_ends_the_worker_as_out_of_memory() {
    // Condition 5 of 8115414003: a stack segment the address space refuses
    // ends the worker with OOM_EXIT_CODE, which the host answers as the
    // memory limit, and not with a panic (101) or a signal. The million
    // brackets reach the bound in debug and in release (8119428915).
    let (ended, _, _) = parsed(&deep_eval(1_000_000), 64);
    assert_eq!(
        ended.status.code(),
        Some(OOM_EXIT_CODE),
        "{:?} {:?} {}",
        ended.status,
        ended.messages,
        ended.stderr
    );
    assert!(
        ended.messages.is_empty(),
        "the worker answered past its ready: {:?}",
        ended.messages
    );
}

/// macOS: the kernel's release as `uname -r` gives it, and whether it is
/// Darwin 24.4 (macOS 15.4) or later, where the worker sets its own
/// address-space limit (#584, the ruling 8128469216). Read here on its own,
/// not through the product's rule.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn macos_release() -> (String, bool) {
    let output = Command::new("uname").arg("-r").output().expect("uname -r");
    let release = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let mut numbers = release
        .split('.')
        .map(|n| n.parse::<u32>().expect("a release of numbers"));
    let major = numbers.next().expect("a major number");
    let minor = numbers.next().expect("a minor number");
    let bounded = (major, minor) >= (24, 4);
    (release, bounded)
}

/// Criteria 4 and 5 on macOS (the ruling 8128469216, item 1): from Darwin
/// 24.4 (macOS 15.4) the worker sets its own address-space limit once it
/// runs, and the million brackets of `eval` take stack segments until the
/// limit refuses one. The worker then ends with OOM_EXIT_CODE, which the
/// host answers as the memory limit, and answers nothing past its ready.
/// No limit is set before the worker starts: before macOS 15.4 an exec
/// under one can panic the kernel (#601, rule 3), so the worker's own limit
/// is the cap (#349). Before Darwin 24.4 nothing bounds such a parse, so
/// the test does not start it there and says why. Only an aarch64 build
/// sets the limit (the ruling 8130926689), so it builds on no other.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn exe_003_a_macos_worker_bounds_deep_text_from_macos_15_4() {
    let (release, bounded) = macos_release();
    if !bounded {
        eprintln!(
            "kernel release {release}: before Darwin 24.4 the worker sets no address-space \
             limit, and a deep parse with no cap is not started (#349)"
        );
        return;
    }
    let mut started = start(&["--memory-mb", "64"], None);
    let ready = started.first_message();
    assert!(is_ready(&ready), "{ready:?}");
    let ended = started.finish(&start_message(&deep_eval(1_000_000), 64 * MIB));
    assert_eq!(
        ended.status.code(),
        Some(OOM_EXIT_CODE),
        "kernel release {release}: {:?} {:?} {}",
        ended.status,
        ended.messages,
        ended.stderr
    );
    assert!(
        ended.messages.is_empty(),
        "the worker answered past its ready: {:?}",
        ended.messages
    );
}
