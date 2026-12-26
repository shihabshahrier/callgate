//! EXE-005, D1 of the architect's review of #251: the type checker is
//! confined before it warms up, so no thread of it reads the model's text
//! unconfined. seccomp, `no_new_privs` and Landlock apply per thread, and
//! the confinement allows no new thread, so a thread the warm-up started
//! before it would stay unconfined for the checker's whole life.
//!
//! The real `callgate-typecheck` is started as `serve` starts it (a clean
//! environment, its three standard descriptors), checks a real script,
//! and then, while it waits for the next request, every thread under
//! `/proc/<pid>/task/` shows `Seccomp: 2` (filtering) and `NoNewPrivs: 1`.
//!
//! Tests a and b of the architect's rule 8045485017 on the checker's side,
//! and the ruling 8044945570 (its own stack): the same binary, under a
//! shell's `ulimit -s` of 8 MiB and of 256 KiB, answers the four shapes
//! whose trees the scan underestimates, at the largest script, as not
//! checked (bounds), checks the deepest script the bounds admit, and exits
//! with success, so no stack limit it inherits decides a check.

#![cfg(target_os = "linux")]

use std::io::Write as _;
use std::process::{Command, Stdio};

use callgate_proto::typecheck::{
    CheckRequest, CheckerMessage, Unchecked, check_checker_ready, decode_checker_message,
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

/// Each thread of `pid`, with the `Seccomp` and `NoNewPrivs` lines of its
/// status.
fn threads(pid: u32) -> Vec<(String, String, String)> {
    let mut all = Vec::new();
    for entry in std::fs::read_dir(format!("/proc/{pid}/task")).expect("tasks") {
        let entry = entry.expect("task");
        let status =
            std::fs::read_to_string(entry.path().join("status")).expect("the task's status");
        let field = |name: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .map(|value| value.trim().to_owned())
                .unwrap_or_default()
        };
        all.push((
            entry.file_name().to_string_lossy().into_owned(),
            field("Seccomp:"),
            field("NoNewPrivs:"),
        ));
    }
    all
}

#[test]
fn exe_005_every_thread_of_the_checker_is_confined_after_a_real_check() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_callgate-typecheck"))
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the checker starts");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = child.stdout.take().expect("stdout");
    let ready = read_message(&mut stdout);
    check_checker_ready(&ready).expect("ready");
    let request = CheckRequest {
        script: "issues = repo.list_issues(owner=\"a\", repo=\"b\")\n\
                 repo.list_issues(owner=\"a\", rpo=\"b\")\n"
            .into(),
        stubs: "# server: repo · 1 tool\n\
                \"\"\"Server `repo` is `repo` in scripts.\"\"\"\n\
                from typing import Any\n\n\
                def list_issues(*, owner: str, repo: str) -> Any: ...\n"
            .into(),
        callable: vec!["repo.list_issues".into()],
    };
    stdin
        .write_all(&request.encode().expect("frame"))
        .expect("the request");
    stdin.flush().expect("flush");
    let answer = read_message(&mut stdout);
    assert!(
        matches!(&answer, CheckerMessage::Checked { findings, .. } if !findings.is_empty()),
        "a real check, with a finding: {answer:?}"
    );
    let all = threads(child.id());
    assert!(!all.is_empty());
    for (tid, seccomp, no_new_privs) in &all {
        assert_eq!(
            seccomp,
            "2",
            "thread {tid} of {} is not filtered",
            all.len()
        );
        assert_eq!(
            no_new_privs,
            "1",
            "thread {tid} of {} may gain privileges",
            all.len()
        );
    }
    drop(stdin);
    let status = child.wait().expect("the checker ends");
    assert!(status.success(), "{status:?}");
}

/// The four shapes of 8045485017, each a syntax error the parser still
/// builds a whole tree for, as one line of `step`s after `head` filling
/// the largest script that reaches the checker.
fn shapes_at_the_largest_script() -> Vec<(&'static str, String)> {
    let mib = callgate_proto::MAX_SCRIPT_BYTES;
    [
        ("1: attributes with no name", "x = a", ".. "),
        ("1: calls on attributes with no name", "x = a", ".()"),
        ("1: subscripts on attributes with no name", "x = a", ".[0]"),
        ("2: yields after commas", "x = yield 1", ", yield 1"),
        ("3: closers of another kind", "x = ", "f(],"),
        (
            "4: or, and and < under lambdas",
            "x = ",
            "1 or 1 and 1 < lambda: ",
        ),
    ]
    .into_iter()
    .map(|(shape, head, step)| {
        let steps = (mib - head.len() - 1) / step.len();
        (shape, format!("{head}{}\n", step.repeat(steps)))
    })
    .collect()
}

/// The real checker, started as `serve` starts it but under a `ulimit -s`
/// of `stack_kib`: each request of `scripts` in turn, with no stubs, and
/// its answers, then its exit status once stdin ends.
fn checked_under_a_stack_limit(
    stack_kib: u32,
    scripts: &[String],
) -> (Vec<CheckerMessage>, std::process::ExitStatus) {
    let mut child = Command::new("/bin/sh")
        .arg("-c")
        .arg(format!("ulimit -s {stack_kib} && exec \"$0\""))
        .arg(env!("CARGO_BIN_EXE_callgate-typecheck"))
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the checker starts");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = child.stdout.take().expect("stdout");
    check_checker_ready(&read_message(&mut stdout)).expect("ready");
    let mut answers = Vec::new();
    for script in scripts {
        let request = CheckRequest {
            script: script.clone(),
            stubs: String::new(),
            callable: Vec::new(),
        };
        stdin
            .write_all(&request.encode().expect("frame"))
            .expect("the request");
        stdin.flush().expect("flush");
        answers.push(read_message(&mut stdout));
    }
    drop(stdin);
    let status = child.wait().expect("the checker ends");
    (answers, status)
}

/// Test b of 8045485017, the checker's half: the real checker, run as a
/// process, answers each of the four shapes at the largest script by its
/// bounds (not checked), and ends with success when stdin ends: no
/// abort. Under the 8 MiB stack limit a shell gives, and under 256 KiB.
#[test]
fn exe_005_the_checker_process_answers_the_four_shapes_by_their_bounds() {
    let shapes = shapes_at_the_largest_script();
    let scripts: Vec<String> = shapes.iter().map(|(_, script)| script.clone()).collect();
    for stack_kib in [8 * 1024, 256] {
        let (answers, status) = checked_under_a_stack_limit(stack_kib, &scripts);
        for ((shape, _), answer) in shapes.iter().zip(&answers) {
            assert!(
                matches!(
                    answer,
                    CheckerMessage::Unchecked {
                        cause: Unchecked::Bounds
                    }
                ),
                "{shape}, ulimit -s {stack_kib}: {answer:?}"
            );
        }
        assert!(status.success(), "ulimit -s {stack_kib}: {status:?}");
    }
}

/// Ruling 8044945570 on #251, point 1: the checker sizes its own stack and
/// never depends on the limit it inherits. Under a `ulimit -s` of 256 KiB
/// the real checker still checks 200 calls around a 998-operator chain,
/// which the type check's bounds admit, and ends with success.
#[test]
fn exe_005_the_checker_checks_the_deepest_admitted_script_under_a_small_stack_limit() {
    let script = format!(
        "x = {}1{}{}\n",
        "f(".repeat(200),
        " + 1".repeat(998),
        ")".repeat(200)
    );
    let (answers, status) = checked_under_a_stack_limit(256, &[script]);
    assert!(
        matches!(answers[0], CheckerMessage::Checked { .. }),
        "{:?}",
        answers[0]
    );
    assert!(status.success(), "{status:?}");
}
