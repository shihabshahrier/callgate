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

#![cfg(target_os = "linux")]

use std::io::Write as _;
use std::process::{Command, Stdio};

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
