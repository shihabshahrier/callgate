//! A stdio server's process group (#138). On Unix each stdio server starts
//! as the leader of a group of its own, so its children (a wrapper's `npx`
//! or `uvx`, a shell's background jobs) are in it too, and none of them
//! gets a terminal's Ctrl-C. When callgate is done with a server, the whole
//! group gets SIGTERM, then SIGKILL once [`GRACE`] has passed with any of it
//! left. Every group is registered with the dispatcher that started it, so
//! [`Dispatcher::shutdown`](crate::Dispatcher::shutdown) ends the groups of
//! servers that failed to start too, and [`stop_all`] ends every group in
//! the process (`doctor` on Ctrl-C).
//!
//! A group's id is its leader's pid. The kernel does not reuse it while any
//! process of the group is left; once the group is gone, signalling it fails
//! with `ESRCH`, so each signal is sent only after checking that something
//! of the group is still there.
//!
//! Windows has no process groups; a job object is the equivalent, and is
//! left to the Phase 3 platform work. There a server's own process is ended
//! (`kill_on_drop`), not its children.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// How long a server has to exit after its input closes, and its group to
/// end after SIGTERM, before the next step.
pub const GRACE: Duration = Duration::from_secs(2);

/// How often an ending group is checked.
const POLL: Duration = Duration::from_millis(20);

/// The groups of servers that are running or ending, each with the
/// dispatcher that started it.
static GROUPS: Mutex<BTreeMap<i32, u64>> = Mutex::new(BTreeMap::new());

/// Numbers dispatchers, as the owners of groups.
static OWNERS: AtomicU64 = AtomicU64::new(1);

fn groups() -> std::sync::MutexGuard<'static, BTreeMap<i32, u64>> {
    GROUPS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A new owner number, for one dispatcher.
pub(crate) fn owner() -> u64 {
    OWNERS.fetch_add(1, Ordering::Relaxed)
}

/// The process group of one stdio server: ended when this is stopped or
/// dropped.
#[derive(Debug)]
pub(crate) struct ProcessGroup {
    id: i32,
}

impl ProcessGroup {
    /// The group the process `pid` leads (it was started with
    /// `process_group(0)`), registered for `owner`. `None` where there are
    /// no process groups.
    pub(crate) fn of(pid: Option<u32>, owner: u64) -> Option<Self> {
        if cfg!(not(unix)) {
            return None;
        }
        let id = i32::try_from(pid?).ok().filter(|id| *id > 0)?;
        groups().insert(id, owner);
        Some(Self { id })
    }

    /// Ends the server as the MCP lifecycle has a client end a stdio server:
    /// `closing` closes its input and waits for it to exit; if it has not
    /// within [`GRACE`], the group gets SIGTERM, and SIGKILL once another
    /// [`GRACE`] has passed with any of it left. What is left of the group
    /// when its leader exits (a wrapper's children) gets SIGTERM at once.
    /// Returns once the group is gone.
    pub(crate) async fn stop(self, closing: impl Future) {
        let id = self.id;
        std::mem::forget(self);
        let _ = tokio::time::timeout(GRACE, closing).await;
        end([id]).await;
    }
}

impl Drop for ProcessGroup {
    /// Ends the group without waiting: SIGTERM now, SIGKILL from a thread
    /// once [`GRACE`] has passed with any of it left.
    fn drop(&mut self) {
        let id = self.id;
        terminate(id);
        let spawned = std::thread::Builder::new()
            .name("callgate-server-group".into())
            .spawn(move || {
                let deadline = Instant::now() + GRACE;
                while !gone(id) && Instant::now() < deadline {
                    std::thread::sleep(POLL);
                }
                kill(id);
            });
        if spawned.is_err() {
            kill(id);
        }
    }
}

/// Ends the groups `owner` registered that are still there: those of
/// servers whose start failed or timed out, or that were dropped.
pub(crate) async fn stop_owned(owner: u64) {
    let ids: Vec<i32> = groups()
        .iter()
        .filter(|(_, by)| **by == owner)
        .map(|(id, _)| *id)
        .collect();
    end(ids).await;
}

/// Ends every server process group in this process at once: SIGTERM, then
/// SIGKILL once [`GRACE`] has passed with any of a group left. Returns once
/// they are gone. For a process about to exit that cannot wait for its
/// dispatchers to shut down, such as `callgate doctor` on Ctrl-C.
pub async fn stop_all() {
    let ids: Vec<i32> = groups().keys().copied().collect();
    end(ids).await;
}

/// SIGTERM to each group, then SIGKILL to any left after [`GRACE`]; returns
/// once they are gone, or a further [`GRACE`] has passed (a process blocked
/// in the kernel ends only when it returns from there).
async fn end(ids: impl IntoIterator<Item = i32>) {
    let ids: Vec<i32> = ids.into_iter().collect();
    for id in &ids {
        terminate(*id);
    }
    settle(&ids).await;
    for id in &ids {
        kill(*id);
    }
    settle(&ids).await;
}

/// Waits until no process of `ids` is left, for at most [`GRACE`].
async fn settle(ids: &[i32]) {
    let deadline = Instant::now() + GRACE;
    while ids.iter().any(|id| !gone(*id)) && Instant::now() < deadline {
        tokio::time::sleep(POLL).await;
    }
}

#[cfg(unix)]
fn pid(id: i32) -> Option<rustix::process::Pid> {
    rustix::process::Pid::from_raw(id)
}

/// SIGTERM to the group, if any of it is left.
fn terminate(id: i32) {
    #[cfg(unix)]
    if !gone(id)
        && let Some(pid) = pid(id)
    {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::TERM);
    }
}

/// SIGKILL to what is left of the group, which is then no longer registered.
fn kill(id: i32) {
    #[cfg(unix)]
    if !gone(id)
        && let Some(pid) = pid(id)
    {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    }
    groups().remove(&id);
}

/// Whether no process of the group is left (a leader not yet reaped still
/// counts).
fn gone(id: i32) -> bool {
    #[cfg(unix)]
    {
        pid(id).is_none_or(|pid| rustix::process::test_kill_process_group(pid).is_err())
    }
    #[cfg(not(unix))]
    {
        let _ = id;
        true
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::process::CommandExt as _;
    use std::process::Command;

    use super::*;

    /// A shell leading its own group, with a background `sleep` in it, and
    /// a thread that reaps the shell (as tokio reaps a server).
    fn wrapper(script: &str) -> i32 {
        let mut child = Command::new("sh")
            .args(["-c", script])
            .process_group(0)
            .spawn()
            .expect("sh");
        let id = i32::try_from(child.id()).expect("pid");
        std::thread::spawn(move || child.wait());
        std::thread::sleep(Duration::from_millis(100));
        assert!(!gone(id));
        id
    }

    fn registered(id: i32) -> bool {
        groups().contains_key(&id)
    }

    #[tokio::test]
    async fn con_003_stopping_a_group_ends_every_process_in_it() {
        let id = wrapper("sleep 300 & sleep 300");
        let group = ProcessGroup::of(u32::try_from(id).ok(), owner()).expect("group");
        let began = Instant::now();
        group.stop(std::future::ready(())).await;
        assert!(gone(id), "something of the group is left");
        assert!(!registered(id));
        assert!(began.elapsed() < GRACE, "SIGTERM was enough");
    }

    #[tokio::test]
    async fn con_003_a_group_that_ignores_sigterm_gets_sigkill_after_the_grace() {
        let id = wrapper("trap '' TERM; sleep 300 & while :; do sleep 1; done");
        let group = ProcessGroup::of(u32::try_from(id).ok(), owner()).expect("group");
        let began = Instant::now();
        group.stop(std::future::ready(())).await;
        assert!(gone(id), "something of the group is left");
        assert!(began.elapsed() >= GRACE, "SIGKILL came before the grace");
    }

    #[tokio::test]
    async fn con_003_a_dropped_group_ends_and_its_owner_waits_for_it() {
        let mine = owner();
        let theirs = owner();
        let id = wrapper("trap '' TERM; while :; do sleep 1; done");
        let other = wrapper("sleep 300");
        let group = ProcessGroup::of(u32::try_from(id).ok(), mine).expect("group");
        let kept = ProcessGroup::of(u32::try_from(other).ok(), theirs).expect("group");
        drop(group);
        stop_owned(mine).await;
        assert!(gone(id) && !registered(id));
        assert!(!gone(other), "another owner's group was ended");
        kept.stop(std::future::ready(())).await;
    }

    #[tokio::test]
    async fn con_003_stop_all_ends_every_registered_group() {
        let a = wrapper("sleep 300 & sleep 300");
        let b = wrapper("sleep 300");
        let groups = [
            ProcessGroup::of(u32::try_from(a).ok(), owner()),
            ProcessGroup::of(u32::try_from(b).ok(), owner()),
        ];
        stop_all().await;
        assert!(gone(a) && gone(b));
        assert!(!registered(a) && !registered(b));
        // Already ended: dropping them signals nothing.
        drop(groups);
    }
}
