//! The `outside-group` helper: the program it starts runs in a process group
//! of its own, not the caller's, and outlives the helper.
#![cfg(unix)]

use std::process::Command;
use std::time::{Duration, Instant};

use callgate_testkit::outside_group::outside_group_path;

/// `ps -o <field>= -p <pid>`, trimmed.
fn ps(field: &str, pid: &str) -> String {
    let out = Command::new("ps")
        .args(["-o", &format!("{field}="), "-p", pid])
        .output()
        .expect("ps");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[test]
fn outside_group_starts_a_program_in_a_group_of_its_own() {
    let marker = format!("{}", 3_200_000 + std::process::id());
    let status = Command::new(outside_group_path())
        .args(["sleep", &marker])
        .status()
        .expect("outside-group");
    assert!(status.success(), "outside-group: {status}");

    // The helper has exited; its child is still running, outside the
    // group of the process that ran the helper (this test).
    let deadline = Instant::now() + Duration::from_secs(5);
    let pid = loop {
        let out = Command::new("pgrep")
            .args(["-f", &format!("sleep {marker}")])
            .output()
            .expect("pgrep");
        let found = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if !found.is_empty() || Instant::now() > deadline {
            break found;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(!pid.is_empty(), "the program did not outlive outside-group");
    let theirs = ps("pgid", &pid);
    let ours = ps("pgid", &std::process::id().to_string());
    let _ = Command::new("kill").args(["-9", &pid]).status();
    assert_ne!(theirs, ours, "the program is in the caller's process group");
    assert_eq!(theirs, pid, "the program does not lead a group of its own");
}

#[test]
fn outside_group_without_a_program_is_a_usage_error() {
    let out = Command::new(outside_group_path())
        .output()
        .expect("outside-group");
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("usage: outside-group"));
}
