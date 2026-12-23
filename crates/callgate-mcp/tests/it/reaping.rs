//! CON-003 (#152): callgate owns each stdio server's process and reaps its
//! leader only after the group's last signal. Until then the leader is a
//! zombie, so its pid, the group's id, cannot go to another process, and
//! every signal to the group reaches only the server's own processes.
//!
//! The architect's ruling on #152: the stop counts the group's live members
//! (Linux `/proc/<pid>/stat`, skipping state `Z`; macOS `KERN_PROC_PGRP`)
//! instead of `kill(-id, 0)`, which the unreaped leader would always
//! answer. The count only shortens a wait: the final SIGKILL is always sent,
//! then the leader is reaped.

#[cfg(target_os = "linux")]
use std::path::Path;
use std::time::{Duration, Instant};

use callgate_mcp::{Dispatcher, SERVER_STOP_GRACE, ServerConfig};

use crate::support::{github_process, within};

/// A stdio server that runs `script` in `/bin/sh`.
fn shell(name: &str, script: String) -> ServerConfig {
    ServerConfig::stdio(name, "/bin/sh").args(["-c".to_owned(), script])
}

/// The github mock's command line, quoted for `/bin/sh`.
fn mock_command(mock: &callgate_testkit::stdio::StdioMock) -> String {
    std::iter::once(mock.program().display().to_string())
        .chain(mock.args().iter().cloned())
        .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The state and process group of process `pid`, from `/proc/<pid>/stat`;
/// `None` once it has been reaped.
#[cfg(target_os = "linux")]
fn stat(pid: u32) -> Option<(char, i64)> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // `pid (comm) state ppid pgrp …`; `comm` may hold spaces or parentheses.
    let rest = &text[text.rfind(')')? + 1..];
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let _ppid = fields.next()?;
    let pgrp = fields.next()?.parse().ok()?;
    Some((state, pgrp))
}

/// A pid a script wrote to `path`, once it is there.
#[cfg(target_os = "linux")]
fn pid_in(path: &Path) -> Option<u32> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_003_a_leader_that_exits_at_once_is_reaped_after_its_groups_last_signal() {
    // The ruling's first test. The server's leader starts a member that
    // ignores SIGTERM, then exits at once, so the server never answers. The
    // stop ends the member with the final SIGKILL, and until then the
    // leader is unreaped: whenever the member is alive, the leader is still
    // there as a zombie leading its group. The leader is reaped afterwards.
    let dir = std::env::temp_dir().join(format!("callgate-152-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let leader_file = dir.join("leader.pid");
    let member_file = dir.join("member.pid");
    let script = format!(
        "echo $$ > '{}'\n(trap '' TERM; exec sleep 300 < /dev/null > /dev/null 2>&1) &\n\
         echo $! > '{}'\nexit 0\n",
        leader_file.display(),
        member_file.display()
    );
    let dispatcher = Dispatcher::new(vec![
        shell("early", script).timeout(Duration::from_secs(10)),
    ])
    .expect("a valid config");
    let watching = {
        let (leader_file, member_file) = (leader_file.clone(), member_file.clone());
        std::thread::spawn(move || watch(&leader_file, &member_file))
    };
    let listed = within(dispatcher.list_tools("early")).await;
    assert!(
        listed.is_err(),
        "a server whose leader exits at once listed its tools"
    );
    within(dispatcher.shutdown()).await;
    let watched = watching.join().expect("the watcher");
    assert!(watched.member_seen, "the member was never seen running");
    assert!(
        watched.member_ended,
        "the member that ignores SIGTERM outlived the stop: no final SIGKILL"
    );
    assert!(
        watched.reaped_early.is_none(),
        "the leader was reaped while its group still had a member: {:?}",
        watched.reaped_early
    );
    assert!(
        watched.leader_seen_as_zombie,
        "the leader was never seen unreaped while its member ran"
    );
    assert!(
        watched.leader_reaped,
        "the leader was never reaped (a zombie left)"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// What [`watch`] saw.
#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
struct Watched {
    member_seen: bool,
    member_ended: bool,
    leader_seen_as_zombie: bool,
    /// The leader's and the member's states when the leader was found gone
    /// while the member still ran.
    reaped_early: Option<String>,
    leader_reaped: bool,
}

/// Polls the leader and its member every 2 ms until the member has ended
/// and the leader has been reaped, or 30 s have passed.
#[cfg(target_os = "linux")]
fn watch(leader_file: &Path, member_file: &Path) -> Watched {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut watched = Watched::default();
    let (leader, member) = loop {
        if let (Some(leader), Some(member)) = (pid_in(leader_file), pid_in(member_file)) {
            break (leader, member);
        }
        if Instant::now() > deadline {
            return watched;
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    while Instant::now() < deadline {
        // The leader is ours while it still leads its own group: a reused
        // pid would lead another.
        let leader_state = stat(leader).filter(|(_, pgrp)| *pgrp == i64::from(leader));
        let member_state = stat(member);
        let member_running = member_state.is_some_and(|(state, _)| state != 'Z');
        if member_running {
            watched.member_seen = true;
            match leader_state {
                Some(('Z', _)) => watched.leader_seen_as_zombie = true,
                Some(_) => {}
                None => {
                    watched.reaped_early.get_or_insert_with(|| {
                        format!("leader {leader} gone, member {member} {member_state:?}")
                    });
                }
            }
        } else if watched.member_seen || member_state.is_none() {
            watched.member_ended = true;
            if leader_state.is_none() {
                watched.leader_reaped = true;
                return watched;
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    watched
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_003_a_server_that_exits_when_its_input_closes_stops_at_once() {
    // The ruling's fast stop, first case: a server that exits as its input
    // closes leaves an empty group behind its unreaped leader. Counting the
    // live members ends the stop at once; a test of `kill(-id, 0)`, which
    // the unreaped leader answers, would wait out the grace twice.
    //
    // #415: the limit is one grace, as #364 made it two for the next test.
    // A stop that waits out a grace still fails, while the mock's own exit
    // is not held to 500 ms on a busy box: the next test's shell took 0.6 s
    // to 1.0 s at a load of 61 to 77.
    let mock = github_process(false);
    let dispatcher = Dispatcher::new(vec![
        ServerConfig::stdio("github", mock.program()).args(mock.args()),
    ])
    .expect("a valid config");
    within(dispatcher.list_tools("github"))
        .await
        .expect("the server lists its tools");
    let began = Instant::now();
    within(dispatcher.shutdown()).await;
    let took = began.elapsed();
    assert!(
        took < SERVER_STOP_GRACE,
        "the stop of a server that exits on its own took {took:?}: it waited out a grace"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_003_a_group_empty_after_sigterm_ends_the_stop() {
    // The ruling's fast stop: a server that does not exit when its input
    // closes, and exits on SIGTERM with nothing left in its group. The stop
    // sends SIGTERM once the grace for its input is up, then returns as the
    // group empties, not after a second grace.
    //
    // #364: the limit is two graces. A stop that waits out a second grace
    // after SIGTERM takes the two and more, so it still fails (6.4 s with
    // the leader always counted alive), while the shell's own way to its
    // exit is no longer held to 500 ms: past the grace it took up to 1.0 s
    // at load 61, and 0.6 s and 0.9 s at load 77 failed the old limit. The
    // shell waits on its `sleep` with `wait`, which a trapped signal
    // interrupts, so it exits at SIGTERM rather than after the `sleep` in
    // hand.
    let mock = github_process(false);
    let script = format!(
        "{}\ntrap 'exit 0' TERM\nwhile :; do sleep 1 & wait $!; done\n",
        mock_command(&mock)
    );
    let dispatcher = Dispatcher::new(vec![shell("github", script)]).expect("a valid config");
    within(dispatcher.list_tools("github"))
        .await
        .expect("the server lists its tools");
    let began = Instant::now();
    within(dispatcher.shutdown()).await;
    let took = began.elapsed();
    assert!(
        took < SERVER_STOP_GRACE * 2,
        "the stop took {took:?}: it waited out a second grace after SIGTERM"
    );
}
