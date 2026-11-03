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
//! A group's id is its leader's pid, and rmcp reaps the leader when it
//! exits, so the id must not be trusted forever: once the whole group has
//! gone, the kernel may give the number to another process. Before each
//! signal, callgate checks ([`ours`]) that:
//! - the group is still registered as this server's: it is unregistered the
//!   first time callgate sees it gone, and never signalled after that;
//! - some process is still in the group (`kill(-id, 0)`);
//! - if a process with the id exists (the leader, alive or not yet
//!   reaped), it leads group `id` and is in callgate's session (`getpgid`,
//!   `getsid`): a reused pid is another session's, or leads no group.
//!   If none exists, the leader was reaped but the group still has members,
//!   and they keep the number in use: it cannot have been reused while they
//!   live.
//!
//! Left open until callgate owns the server's process and reaps the leader
//! only after the group's last signal (#152): a group that empties, has its
//! number reused by a new process in callgate's session, and is signalled
//! before callgate saw it empty. A process that leaves the group
//! (`setsid`, a double fork into a group of its own) is not ended.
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

/// One registered group: the dispatcher that started it, and the token of
/// this registration (a later server whose group has the same id gets
/// another).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    owner: u64,
    token: u64,
}

/// The groups of servers that are running or ending.
static GROUPS: Mutex<BTreeMap<i32, Entry>> = Mutex::new(BTreeMap::new());

/// Numbers dispatchers (as owners) and registrations (as tokens).
static NUMBERS: AtomicU64 = AtomicU64::new(1);

fn groups() -> std::sync::MutexGuard<'static, BTreeMap<i32, Entry>> {
    GROUPS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn next_number() -> u64 {
    NUMBERS.fetch_add(1, Ordering::Relaxed)
}

/// A new owner number, for one dispatcher.
pub(crate) fn owner() -> u64 {
    next_number()
}

/// A group as one registration knows it.
#[derive(Debug, Clone, Copy)]
struct Handle {
    id: i32,
    token: u64,
}

/// The process group of one stdio server: ended when this is stopped or
/// dropped.
#[derive(Debug)]
pub(crate) struct ProcessGroup {
    handle: Handle,
}

impl ProcessGroup {
    /// The group the process `pid` leads (it was started with
    /// `process_group(0)`), registered for `owner`. `None` where there are
    /// no process groups.
    pub(crate) fn of(pid: Option<u32>, owner: u64) -> Option<Self> {
        if cfg!(not(unix)) {
            return None;
        }
        let id = i32::try_from(pid?).ok().filter(|id| *id > 1)?;
        let token = next_number();
        groups().insert(id, Entry { owner, token });
        Some(Self {
            handle: Handle { id, token },
        })
    }

    /// Ends the server as the MCP lifecycle has a client end a stdio server:
    /// `closing` closes its input and waits for it to exit; if it has not
    /// within [`GRACE`], the group gets SIGTERM, and SIGKILL once another
    /// [`GRACE`] has passed with any of it left. What is left of the group
    /// when its leader exits (a wrapper's children) gets SIGTERM then.
    /// Returns once the group is gone. If this is dropped before it
    /// returns, the group is still registered, and [`Drop`] ends it.
    pub(crate) async fn stop(self, closing: impl Future) {
        let _ = tokio::time::timeout(GRACE, closing).await;
        end([self.handle]).await;
    }
}

impl Drop for ProcessGroup {
    /// Ends the group without waiting, unless it has ended already: SIGTERM
    /// now, SIGKILL from a thread once [`GRACE`] has passed with any of it
    /// left.
    fn drop(&mut self) {
        let handle = self.handle;
        if !registered(handle) {
            return;
        }
        terminate(handle);
        let spawned = std::thread::Builder::new()
            .name("callgate-server-group".into())
            .spawn(move || {
                let deadline = Instant::now() + GRACE;
                while ours(handle) && Instant::now() < deadline {
                    std::thread::sleep(POLL);
                }
                kill(handle);
            });
        if spawned.is_err() {
            kill(handle);
        }
    }
}

/// The groups registered now, of `owner` when one is given.
fn registered_now(owner: Option<u64>) -> Vec<Handle> {
    groups()
        .iter()
        .filter(|(_, entry)| owner.is_none_or(|owner| entry.owner == owner))
        .map(|(id, entry)| Handle {
            id: *id,
            token: entry.token,
        })
        .collect()
}

/// Ends the groups `owner` registered that are still there: those of
/// servers whose start failed or timed out, or that were dropped.
pub(crate) async fn stop_owned(owner: u64) {
    loop {
        let handles = registered_now(Some(owner));
        if handles.is_empty() {
            return;
        }
        end(handles).await;
    }
}

/// Ends every server process group in this process: SIGTERM, then SIGKILL
/// once [`GRACE`] has passed with any of a group left, again until none is
/// registered (one a server's start registers meanwhile is ended too).
/// Returns once they are gone. For a process about to exit that cannot wait
/// for its dispatchers to shut down, such as `callgate doctor` on Ctrl-C.
pub async fn stop_all() {
    loop {
        let handles = registered_now(None);
        if handles.is_empty() {
            return;
        }
        end(handles).await;
    }
}

/// SIGTERM to each group, then SIGKILL to any left after [`GRACE`]; returns
/// once they are gone, or a further [`GRACE`] has passed (a process blocked
/// in the kernel ends only when it returns from there). Every one is
/// unregistered.
async fn end(handles: impl IntoIterator<Item = Handle>) {
    let handles: Vec<Handle> = handles.into_iter().collect();
    for handle in &handles {
        terminate(*handle);
    }
    settle(&handles).await;
    for handle in &handles {
        kill(*handle);
    }
    settle(&handles).await;
}

/// Waits until no group of `handles` is still ours to signal, for at most
/// [`GRACE`].
async fn settle(handles: &[Handle]) {
    let deadline = Instant::now() + GRACE;
    while handles.iter().any(|handle| alive(handle.id)) && Instant::now() < deadline {
        tokio::time::sleep(POLL).await;
    }
}

/// Whether `handle` is still the registration of its group.
fn registered(handle: Handle) -> bool {
    groups()
        .get(&handle.id)
        .is_some_and(|entry| entry.token == handle.token)
}

/// Unregisters `handle`, if it is still the registration of its group.
fn forget(handle: Handle) {
    let mut groups = groups();
    if groups
        .get(&handle.id)
        .is_some_and(|entry| entry.token == handle.token)
    {
        groups.remove(&handle.id);
    }
}

/// Whether `handle`'s group may be signalled now: the checks of the module
/// documentation. A group that fails them is unregistered, and never
/// signalled again.
fn ours(handle: Handle) -> bool {
    if !registered(handle) {
        return false;
    }
    if alive(handle.id) && leads_our_group(handle.id) {
        return true;
    }
    forget(handle);
    false
}

/// SIGTERM to the group, if it is still ours.
fn terminate(handle: Handle) {
    #[cfg(unix)]
    if ours(handle)
        && let Some(pid) = pid(handle.id)
    {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::TERM);
    }
    #[cfg(not(unix))]
    let _ = handle;
}

/// SIGKILL to what is left of the group, if it is still ours; then it is
/// no longer registered.
fn kill(handle: Handle) {
    #[cfg(unix)]
    if ours(handle)
        && let Some(pid) = pid(handle.id)
    {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    }
    forget(handle);
}

#[cfg(unix)]
fn pid(id: i32) -> Option<rustix::process::Pid> {
    rustix::process::Pid::from_raw(id)
}

/// Whether some process is still in group `id` (a leader not yet reaped
/// counts).
fn alive(id: i32) -> bool {
    #[cfg(unix)]
    {
        pid(id).is_some_and(|pid| rustix::process::test_kill_process_group(pid).is_ok())
    }
    #[cfg(not(unix))]
    {
        let _ = id;
        false
    }
}

/// Whether the process `id`, if there is one, leads group `id` in
/// callgate's session. With no such process (the leader was reaped), the
/// group's members hold the number, so it is the one the server led.
fn leads_our_group(id: i32) -> bool {
    #[cfg(unix)]
    {
        use rustix::io::Errno;
        use rustix::process::{getpgid, getsid};
        let Some(pid) = pid(id) else {
            return false;
        };
        match getpgid(Some(pid)) {
            Ok(group) if group == pid => match (getsid(Some(pid)), getsid(None)) {
                (Ok(theirs), Ok(mine)) => theirs == mine,
                // A process of another session may refuse `getsid`.
                _ => false,
            },
            Ok(_) => false,
            Err(Errno::SRCH) => true,
            Err(_) => false,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = id;
        false
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::process::CommandExt as _;
    use std::process::Command;

    use super::*;

    /// The registry is process-wide and `stop_all` ends everything in it,
    /// so the tests that use it run one at a time, even under `cargo test`.
    static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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
        assert!(alive(id));
        id
    }

    fn registered_id(id: i32) -> bool {
        groups().contains_key(&id)
    }

    fn group(id: i32, owner: u64) -> ProcessGroup {
        ProcessGroup::of(u32::try_from(id).ok(), owner).expect("group")
    }

    #[tokio::test]
    async fn con_003_stopping_a_group_ends_every_process_in_it() {
        let _serial = SERIAL.lock().await;
        let id = wrapper("sleep 300 & sleep 300");
        let group = group(id, owner());
        let began = Instant::now();
        group.stop(std::future::ready(())).await;
        assert!(!alive(id), "something of the group is left");
        assert!(!registered_id(id));
        assert!(began.elapsed() < GRACE, "SIGTERM was enough");
    }

    #[tokio::test]
    async fn con_003_a_group_that_ignores_sigterm_gets_sigkill_after_the_grace() {
        let _serial = SERIAL.lock().await;
        let id = wrapper("trap '' TERM; sleep 300 & while :; do sleep 1; done");
        let group = group(id, owner());
        let began = Instant::now();
        group.stop(std::future::ready(())).await;
        assert!(!alive(id), "something of the group is left");
        assert!(began.elapsed() >= GRACE, "SIGKILL came before the grace");
    }

    #[tokio::test]
    async fn con_003_a_dropped_group_ends_and_its_owner_waits_for_it() {
        let _serial = SERIAL.lock().await;
        let mine = owner();
        let theirs = owner();
        let id = wrapper("trap '' TERM; while :; do sleep 1; done");
        let other = wrapper("sleep 300");
        let dropped = group(id, mine);
        let kept = group(other, theirs);
        drop(dropped);
        stop_owned(mine).await;
        assert!(!alive(id) && !registered_id(id));
        assert!(alive(other), "another owner's group was ended");
        kept.stop(std::future::ready(())).await;
    }

    #[tokio::test]
    async fn con_003_stop_all_ends_every_registered_group() {
        let _serial = SERIAL.lock().await;
        let a = wrapper("sleep 300 & sleep 300");
        let b = wrapper("sleep 300");
        let groups = [group(a, owner()), group(b, owner())];
        stop_all().await;
        assert!(!alive(a) && !alive(b));
        assert!(!registered_id(a) && !registered_id(b));
        // Already ended: dropping them signals nothing.
        drop(groups);
    }

    /// #140's design review (tester): dropping a group, with no
    /// `stop_owned` or `stop_all` after it, ends it on its own: SIGTERM,
    /// which this group ignores, then SIGKILL from `Drop`'s thread after the
    /// grace. A `Drop` that did nothing would leave it running.
    #[tokio::test]
    async fn con_003_dropping_a_group_ends_it_without_a_stop() {
        let _serial = SERIAL.lock().await;
        let id = wrapper("trap '' TERM; sleep 300 & while :; do sleep 1; done");
        let dropped = group(id, owner());
        let began = Instant::now();
        drop(dropped);
        let deadline = began + GRACE + Duration::from_secs(1);
        while alive(id) && Instant::now() < deadline {
            tokio::time::sleep(POLL).await;
        }
        assert!(!alive(id), "a dropped group outlived the grace plus 1 s");
        assert!(
            began.elapsed() >= GRACE - POLL,
            "SIGKILL came before the grace: {:?}",
            began.elapsed()
        );
    }

    /// #140's design review: a stop whose future is dropped part way leaves
    /// the group registered, and its `Drop` still ends it.
    #[tokio::test]
    async fn con_003_a_stop_cut_short_still_ends_the_group() {
        let _serial = SERIAL.lock().await;
        let id = wrapper("trap '' TERM; while :; do sleep 1; done");
        let group = group(id, owner());
        // The stop is dropped while it waits for the server's input to close.
        let stop = group.stop(std::future::pending::<()>());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), stop)
                .await
                .is_err()
        );
        let deadline = Instant::now() + GRACE + Duration::from_secs(1);
        while alive(id) && Instant::now() < deadline {
            tokio::time::sleep(POLL).await;
        }
        assert!(!alive(id), "the group outlived a cut-short stop");
        assert!(!registered_id(id));
    }

    /// A group seen gone is unregistered, and its id is never signalled
    /// again, whatever has the number now.
    #[tokio::test]
    async fn con_003_a_group_seen_gone_is_never_signalled_again() {
        let _serial = SERIAL.lock().await;
        let id = wrapper("sleep 0.1");
        let group = group(id, owner());
        let deadline = Instant::now() + GRACE;
        while alive(id) && Instant::now() < deadline {
            tokio::time::sleep(POLL).await;
        }
        assert!(!ours(group.handle));
        assert!(!registered_id(id));
        // A later registration of the same id is another's, not this one's.
        groups().insert(id, Entry { owner: 0, token: 0 });
        assert!(!registered(group.handle));
        groups().remove(&id);
        drop(group);
    }

    /// A process of another session that has a group's number does not
    /// pass the checks: callgate's own session leader stands in for one
    /// (it leads a group, but not one callgate started).
    #[test]
    fn con_003_only_a_group_in_callgates_session_is_ours() {
        let me = rustix::process::getpid();
        let mine = me.as_raw_nonzero().get();
        // callgate leads no group of its own under a test runner, or leads
        // its own; either way the check must agree with getpgid and getsid.
        let leads = rustix::process::getpgid(None).ok() == Some(me);
        assert_eq!(leads_our_group(mine), leads);
        // PID 1 leads its group; it is ours only if it shares our session.
        let init = rustix::process::Pid::from_raw(1);
        assert_eq!(
            leads_our_group(1),
            rustix::process::getsid(init).ok() == rustix::process::getsid(None).ok()
        );
    }
}
