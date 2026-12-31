//! #584, the architect's question on the type checker (8131010237): does
//! it run into its address-space limit on macOS, where that limit is set
//! over what the checker has mapped when it confines itself (its stack
//! among it), and on Linux, where it is absolute?
//!
//! The checker has no counting allocator: past its limit an allocation is
//! refused and the process aborts, which the host answers as `crash` and
//! fails open. No admitted script should get there. Its limit is 768 MiB
//! for what it maps after its confinement (`callgate_typecheck::LIMITS`),
//! and the worst shape measured, `f(a)` lines, peaks at 261 MiB resident.
//! Here the real checker, started as `serve` starts it, checks the
//! largest `f(a)` script the type check's bounds admit and must answer
//! it, then end with success when stdin closes: on macOS that also shows
//! that 768 MiB covers what its allocator maps for it.

#![cfg(unix)]

use std::io::{Read as _, Write as _};
use std::process::{Command, Stdio};

use callgate_proto::prescan::{Bounds, prescan, within_bytes};
use callgate_proto::typecheck::{
    CheckRequest, CheckerMessage, check_checker_ready, decode_checker_message,
};

/// The next message on `stdout`.
fn read_message(stdout: &mut impl std::io::Read) -> CheckerMessage {
    let mut header = [0u8; 4];
    stdout.read_exact(&mut header).expect("a frame's length");
    let length = usize::try_from(u32::from_be_bytes(header)).expect("length");
    let mut frame = header.to_vec();
    frame.resize(4 + length, 0);
    stdout.read_exact(&mut frame[4..]).expect("a frame");
    decode_checker_message(&frame)
        .expect("a message")
        .expect("a whole frame")
        .0
}

/// The script: `f` defined, then as many `f(a)` lines as the type check's
/// bounds (the byte bound and the scan's) admit.
fn the_largest_f_of_a_script() -> String {
    let script = |lines: usize| {
        format!(
            "def f(x: int) -> int:\n    return x\n\na = 1\n{}",
            "f(a)\n".repeat(lines)
        )
    };
    let admitted = |lines: usize| {
        within_bytes(&script(lines)).is_ok() && prescan(&script(lines), &Bounds::TYPE_CHECK).is_ok()
    };
    let (mut low, mut high) = (0, callgate_proto::MAX_SCRIPT_BYTES);
    assert!(admitted(low) && !admitted(high));
    while high - low > 1 {
        let middle = low + (high - low) / 2;
        if admitted(middle) {
            low = middle;
        } else {
            high = middle;
        }
    }
    script(low)
}

#[test]
fn exe_005_the_checker_answers_the_worst_admitted_shape_under_its_address_space_limit() {
    let script = the_largest_f_of_a_script();
    let mut child = Command::new(env!("CARGO_BIN_EXE_callgate-typecheck"))
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the checker starts");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = child.stdout.take().expect("stdout");
    check_checker_ready(&read_message(&mut stdout)).expect("ready");
    let request = CheckRequest {
        script: script.clone(),
        stubs: String::new(),
        callable: Vec::new(),
    };
    stdin
        .write_all(&request.encode().expect("frame"))
        .expect("the request");
    stdin.flush().expect("flush");
    let mut header = [0u8; 4];
    let answered = stdout.read_exact(&mut header);
    let mut stderr = String::new();
    if answered.is_err() {
        drop(stdin);
        let status = child.wait().expect("the checker ends");
        child
            .stderr
            .take()
            .expect("stderr")
            .read_to_string(&mut stderr)
            .ok();
        panic!(
            "the checker ended on a script of {} bytes without an answer: {status:?}\n{stderr}",
            script.len()
        );
    }
    let length = usize::try_from(u32::from_be_bytes(header)).expect("length");
    let mut frame = header.to_vec();
    frame.resize(4 + length, 0);
    stdout.read_exact(&mut frame[4..]).expect("a frame");
    let answer = decode_checker_message(&frame)
        .expect("a message")
        .expect("a whole frame")
        .0;
    assert!(
        matches!(answer, CheckerMessage::Checked { .. }),
        "a script of {} bytes: {answer:?}",
        script.len()
    );
    drop(stdin);
    let status = child.wait().expect("the checker ends");
    child
        .stderr
        .take()
        .expect("stderr")
        .read_to_string(&mut stderr)
        .ok();
    assert!(status.success(), "{status:?}\n{stderr}");
}
