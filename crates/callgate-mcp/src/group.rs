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
//! A group's id is its leader's pid. callgate holds each server's leader
//! ([`Leader`]) and reaps it only after the group's last signal (#152):
//! until then the leader is a zombie at most, so its pid, the group's id,
//! cannot go to another process, and every signal to the group reaches only
//! the server's own processes. Because the unreaped leader keeps
//! `kill(-id, 0)` answering, a group's live members are counted instead
//! ([`alive`]: `/proc` on Linux, libproc on macOS, zombies skipped). The
//! count only shortens a wait: a held group always gets its final SIGKILL,
//! so a member the count cannot see (`hidepid`, another uid, a fork between
//! two scans) still ends. Then the leader is reaped, and its exit status
//! logged.
//!
//! One SIGKILL is not always enough (#673): macOS copies the group's pids
//! and then signals each, so a child forked meanwhile gets none and runs
//! on. (Linux signals a group and adds a forked child to it under one lock.)
//! So the group is counted after its SIGKILL and gets another each [`POLL`]
//! while a live member is left, for at most a further [`GRACE`]; it stays
//! registered until then. One that still has a member then is given up,
//! with a warning ([`given_up`]).
//!
//! The checks of #140 stay, as a second guard, and are the guard for a
//! group whose leader callgate does not hold. Before each signal, callgate
//! checks ([`ours`]) that:
//! - the group is still registered as this server's: it is unregistered the
//!   first time callgate sees it gone (when it does not hold its leader),
//!   and never signalled after that;
//! - callgate holds its leader unreaped, or some live process is still in
//!   the group;
//! - if a process with the id exists (the leader, alive or not yet
//!   reaped), it leads group `id` and is in callgate's session (`getpgid`,
//!   `getsid`): a reused pid is another session's, or leads no group.
//!   If none exists, the leader was reaped but the group still has members,
//!   and they keep the number in use: it cannot have been reused while they
//!   live.
//!
//! A process that leaves the group (`setsid`, a double fork into a group of
//! its own) is not ended.
//!
//! Every registered group is also entered into [`ENTERED`], a registry the
//! kill of an exit with no stop reads ([`kill_all_now`], #385): a panic on
//! `main` or `serve`'s early-end deadline exits at once, so no destructor
//! and no stop ends the servers. A group leaves it in [`forget`], which
//! comes before its leader's reap, so a number read there is still ours.
//!
//! Windows has no process groups; a job object is the equivalent, and is
//! left to the Phase 3 platform work. There a server's own process is ended
//! (`kill_on_drop`), not its children.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use callgate_proto::slots::{SLOTS, Slots, Spawning};

/// How long a server has to exit after its input closes, and its group to
/// end after SIGTERM, before the next step.
pub const GRACE: Duration = Duration::from_secs(2);

/// How often an ending group is checked.
const POLL: Duration = Duration::from_millis(20);

/// How many SIGKILLs [`kill_all_now`] sends at most, one each [`POLL`]: half
/// a second of them, inside the second `serve`'s early end has to spare
/// after its deadline (#385, #488).
const EXIT_KILLS: usize = 25;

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

/// The registered groups' numbers, for [`kill_all_now`] (#385): entered
/// with their registration, gone with it.
static ENTERED: Slots = Slots::new();

/// The leaders callgate holds, by the token of their group's registration
/// (#152). A leader leaves only when it is reaped, after its group's last
/// signal, even if the group was unregistered first.
static LEADERS: Mutex<BTreeMap<u64, Leader>> = Mutex::new(BTreeMap::new());

fn groups() -> std::sync::MutexGuard<'static, BTreeMap<i32, Entry>> {
    GROUPS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn leaders() -> std::sync::MutexGuard<'static, BTreeMap<u64, Leader>> {
    LEADERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A stdio server's leader process, which callgate holds unreaped until its
/// group has had its last signal (#152): while it is held, its pid cannot
/// go to another process. Shared by the server's transport, which waits for
/// it to exit and may kill it, and its [`ProcessGroup`], which reaps it.
#[derive(Clone, Debug)]
pub(crate) struct Leader {
    server: Arc<str>,
    pid: Option<u32>,
    child: Arc<Mutex<Option<tokio::process::Child>>>,
    /// Spawned for the load at `serve`'s start ([`crate::quietly`]) and not
    /// started yet (CON-001): its end is logged at `debug`, since the first
    /// call that needs the server reports it. Cleared once it has started.
    quiet: Arc<std::sync::atomic::AtomicBool>,
}

impl Leader {
    pub(crate) fn new(server: &str, child: tokio::process::Child) -> Self {
        Self {
            server: server.into(),
            pid: child.id(),
            child: Arc::new(Mutex::new(Some(child))),
            quiet: Arc::new(std::sync::atomic::AtomicBool::new(
                crate::connection::quiet(),
            )),
        }
    }

    /// The server has started: its end from now on is logged as any.
    pub(crate) fn started(&self) {
        self.quiet.store(false, std::sync::atomic::Ordering::SeqCst);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<tokio::process::Child>> {
        self.child
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The leader's pid, as it was spawned.
    pub(crate) fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// Whether callgate still holds the leader unreaped.
    fn held(&self) -> bool {
        self.lock().is_some()
    }

    /// Whether the leader has exited (or was reaped), without reaping it.
    #[cfg(unix)]
    pub(crate) fn exited(&self) -> bool {
        let child = self.lock();
        let Some(pid) = child
            .as_ref()
            .and(self.pid)
            .and_then(|pid| i32::try_from(pid).ok())
        else {
            return true;
        };
        let Some(pid) = rustix::process::Pid::from_raw(pid) else {
            return true;
        };
        // The lock is held, so the leader cannot be reaped meanwhile and
        // `pid` is still its.
        use rustix::process::{WaitId, WaitIdOptions, waitid};
        let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
        matches!(waitid(WaitId::Pid(pid), options), Ok(Some(_)))
    }

    /// SIGKILL to the leader alone, while it is held; it is not reaped.
    pub(crate) fn kill(&self) {
        if let Some(child) = self.lock().as_mut() {
            let _ = child.start_kill();
        }
    }

    /// Reaps the leader, waiting at most `limit` for it to exit, and logs
    /// how it ended. Returns whether it was reaped; one that was not is
    /// still held.
    pub(crate) async fn reap(&self, limit: Duration) -> bool {
        let Some(mut child) = self.lock().take() else {
            return true;
        };
        match tokio::time::timeout(limit, child.wait()).await {
            Ok(status) => {
                self.ended(status);
                true
            }
            Err(_) => {
                *self.lock() = Some(child);
                false
            }
        }
    }

    /// [`reap`](Self::reap), from a thread outside the runtime.
    fn reap_blocking(&self, limit: Duration) {
        let deadline = Instant::now() + limit;
        let mut child = self.lock();
        while let Some(held) = child.as_mut() {
            match held.try_wait() {
                Ok(Some(status)) => {
                    child.take();
                    drop(child);
                    self.ended(Ok(status));
                    return;
                }
                Err(error) => {
                    child.take();
                    drop(child);
                    self.ended(Err(error));
                    return;
                }
                Ok(None) if Instant::now() >= deadline => return,
                Ok(None) => {
                    drop(child);
                    std::thread::sleep(POLL);
                    child = self.lock();
                }
            }
        }
    }

    fn ended(&self, status: std::io::Result<std::process::ExitStatus>) {
        let server = &*self.server;
        match status {
            Ok(status) if status.success() => {
                tracing::debug!(server, %status, "the server's process was reaped");
            }
            // A server that failed to start for the load at `serve`'s start
            // (CON-001) is reported at the first call that needs it.
            Ok(status) if self.quiet.load(std::sync::atomic::Ordering::SeqCst) => {
                tracing::debug!(server, %status, "the server's process was reaped");
            }
            // A crash, or the group's signals.
            Ok(status) => tracing::info!(server, %status, "the server's process was reaped"),
            Err(error) => {
                tracing::warn!(server, %error, "the server's process could not be reaped")
            }
        }
    }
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
        let mut groups = groups();
        if !ENTERED.enter(id) && ENTERED.first_full() {
            tracing::warn!(
                group = id,
                "the registry of server groups for an exit with no stop is full \
                 ({SLOTS}); a group not in it is ended only by a stop"
            );
        }
        // A registration this one replaces (its number reused while it was
        // still registered) leaves the registry: one entry per number.
        if groups.insert(id, Entry { owner, token }).is_some() {
            ENTERED.leave(id);
        }
        drop(groups);
        // An exit with no stop has begun, and may have read the registry
        // before this: the group is killed here (#850).
        if ENTERED.is_closed() {
            kill_now(id);
        }
        Some(Self {
            handle: Handle { id, token },
        })
    }

    /// The group holds `leader` (#152): it is reaped only after the group's
    /// last signal, and until then the group is always signalled, its
    /// count of members only shortening the waits.
    pub(crate) fn holding(self, leader: Leader) -> Self {
        leaders().insert(self.handle.token, leader);
        self
    }

    /// Ends the server as the MCP lifecycle has a client end a stdio server:
    /// `closing` closes its input and waits for it to exit; if it has not
    /// within [`GRACE`], the group gets SIGTERM, and SIGKILL once another
    /// [`GRACE`] has passed with any of it left. What is left of the group
    /// when its leader exits (a wrapper's children) gets SIGTERM then.
    /// Returns once the group is gone and its leader reaped. If this is
    /// dropped before it returns, the group is still registered, and
    /// [`Drop`] ends it.
    pub(crate) async fn stop(self, closing: impl Future) {
        let _ = tokio::time::timeout(GRACE, closing).await;
        end([self.handle]).await;
    }
}

impl Drop for ProcessGroup {
    /// Ends the group without waiting, unless it has ended already: SIGTERM
    /// now, SIGKILL from a thread once [`GRACE`] has passed with any of it
    /// left (always, for a group whose leader it holds), then the leader is
    /// reaped.
    fn drop(&mut self) {
        let handle = self.handle;
        if !registered(handle) || !terminate(handle) {
            reap_blocking(handle);
            return;
        }
        let spawned = std::thread::Builder::new()
            .name("callgate-server-group".into())
            .spawn(move || {
                let deadline = Instant::now() + GRACE;
                while ours(handle) && alive(handle.id) && Instant::now() < deadline {
                    std::thread::sleep(POLL);
                }
                kill_blocking(handle);
                reap_blocking(handle);
            });
        if spawned.is_err() {
            kill_blocking(handle);
            reap_blocking(handle);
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

/// SIGTERM to each group, then SIGKILL to any left after [`GRACE`], again
/// each [`POLL`] while a member is left (#673); returns once they are gone,
/// or a further [`GRACE`] has passed (a process blocked in the kernel ends
/// only when it returns from there). Every one is unregistered.
async fn end(handles: impl IntoIterator<Item = Handle>) {
    let handles: Vec<Handle> = handles.into_iter().collect();
    // A group that is not ours is neither signalled nor waited for.
    let signalled: Vec<Handle> = handles
        .iter()
        .copied()
        .filter(|handle| terminate(*handle))
        .collect();
    settle(&signalled).await;
    for handle in &signalled {
        kill(*handle);
    }
    // A member that is left gets SIGKILL again (#673). Every group signalled
    // here is waited for, whoever sent its SIGKILL: a dropped group's own
    // thread can end it first and unregister it (#159), and then `kill`
    // sends nothing.
    let mut left = signalled;
    left.retain(|handle| alive(handle.id));
    let deadline = Instant::now() + GRACE;
    while !left.is_empty() && Instant::now() < deadline {
        tokio::time::sleep(POLL).await;
        left.retain(|handle| alive(handle.id));
        for handle in &left {
            kill(*handle);
        }
    }
    for handle in &left {
        given_up(*handle);
    }
    for handle in &handles {
        forget(*handle);
    }
    // The groups have had their last signal: their leaders are reaped now
    // (#152), and not before.
    for handle in &handles {
        reap(*handle).await;
    }
}

/// Reaps the leader of `handle`'s group, when callgate holds it; one that
/// has not exited within [`GRACE`] of its SIGKILL (blocked in the kernel)
/// is left to tokio, which kills and reaps a dropped child.
async fn reap(handle: Handle) {
    let leader = leaders().remove(&handle.token);
    if let Some(leader) = leader
        && !leader.reap(GRACE).await
    {
        leader.lock().take();
    }
}

/// [`reap`], from a thread outside the runtime.
fn reap_blocking(handle: Handle) {
    let leader = leaders().remove(&handle.token);
    if let Some(leader) = leader {
        leader.reap_blocking(GRACE);
        leader.lock().take();
    }
}

/// Waits until no group of `handles` has a live member, for at most
/// [`GRACE`], before the SIGKILL. A group seen gone whose leader callgate
/// does not hold is unregistered at once, so a number reused meanwhile is
/// never signalled (#140 re-verification); one whose leader it holds stays
/// registered for its final SIGKILL (#152). One no longer registered
/// (another session's, say) is not waited for.
async fn settle(handles: &[Handle]) {
    let deadline = Instant::now() + GRACE;
    loop {
        let mut left = false;
        for handle in handles {
            if !registered(*handle) {
                continue;
            }
            if alive(handle.id) {
                left = true;
            } else if !held(*handle) {
                forget(*handle);
            }
        }
        if !left || Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep(POLL).await;
    }
}

/// Whether `handle` is still the registration of its group.
fn registered(handle: Handle) -> bool {
    groups()
        .get(&handle.id)
        .is_some_and(|entry| entry.token == handle.token)
}

/// Unregisters `handle`, if it is still the registration of its group;
/// whether it was.
fn forget(handle: Handle) -> bool {
    let mut groups = groups();
    let registered = groups
        .get(&handle.id)
        .is_some_and(|entry| entry.token == handle.token);
    if registered {
        groups.remove(&handle.id);
        ENTERED.leave(handle.id);
    }
    registered
}

/// Unregisters a group that still has a live member a [`GRACE`] after its
/// first SIGKILL, and says so (#673), once: only the one that unregisters it
/// does, when a dropped group's thread and a stop both end it.
fn given_up(handle: Handle) {
    if forget(handle) {
        tracing::warn!(
            group = handle.id,
            "a server's process group still has a live process {} s after its \
             SIGKILL; callgate no longer signals it",
            GRACE.as_secs()
        );
    }
}

/// A server's spawn begins (#850), counted until its group is registered
/// ([`ProcessGroup::of`]): `None`, and nothing may be started, once an exit
/// with no stop has begun.
pub(crate) fn starting() -> Option<Spawning<'static>> {
    ENTERED.spawning()
}

/// An exit with no stop begins (#850): no server starts from now on. Before
/// [`wait_for_spawns`] and [`kill_all_now`].
pub fn start_no_more() {
    ENTERED.close();
}

/// Waits for the servers being started to be registered, for at most
/// `bound`: whether none is left ([`Slots::wait_for_spawns`]).
pub fn wait_for_spawns(bound: Duration) -> bool {
    ENTERED.wait_for_spawns(bound)
}

/// SIGKILL to every server group registered now, at once (#385): for an
/// exit that runs no stop and no destructor, a panic on `main` or `serve`'s
/// early-end deadline. It reads [`ENTERED`] and takes no lock, allocates
/// nothing and awaits nothing, so it can run in a panic hook whatever lock
/// another thread holds. Its children die with a group; a process that
/// left the group (`setsid`) does not.
///
/// On macOS the signal can miss a child forked meanwhile (#673), so it is
/// sent again each [`POLL`], at most [`EXIT_KILLS`] times, until the kernel
/// answers that no group has a member left to signal. It does not count
/// zombies there, so an unreaped leader does not prolong this. The members
/// are not counted ([`alive`]): that allocates. On Linux one signal misses
/// no child, and the kernel's answer does count zombies, so it is sent once.
pub fn kill_all_now() {
    let kills = if cfg!(any(target_os = "macos", test)) {
        EXIT_KILLS
    } else {
        1
    };
    // #850 (test-hooks builds only): the record of the exits with no stop
    // has what the registry holds as it is read.
    #[cfg(feature = "test-hooks")]
    callgate_proto::test_exit::record_read("servers", &ENTERED);
    for sent in 1..=kills {
        let mut left = false;
        // Read again each time: a group that left the registry meanwhile may
        // have had its leader reaped, and is not signalled.
        ENTERED.each(|id| left |= kill_now(id));
        if !left || sent == kills {
            return;
        }
        std::thread::sleep(POLL);
    }
}

/// SIGKILL to group `id`, without the checks of [`ours`]: a number in
/// [`ENTERED`] is one whose leader has not been reaped. Whether the kernel
/// found a member to signal.
fn kill_now(id: i32) -> bool {
    // Unit tests never signal a real group this way: a fake one records it.
    #[cfg(test)]
    {
        if fake::get(id).is_none() {
            return false;
        }
        fake::lock(&fake::SENT).push((id, "KILL-NOW"));
        let mut missed = fake::lock(&fake::MISSED);
        let Some(more) = missed.get_mut(&id).filter(|more| **more > 0) else {
            return false;
        };
        *more -= 1;
        true
    }
    #[cfg(all(unix, not(test)))]
    {
        pid(id).is_some_and(|pid| {
            rustix::process::kill_process_group(pid, rustix::process::Signal::KILL).is_ok()
        })
    }
    #[cfg(all(not(unix), not(test)))]
    {
        let _ = id;
        false
    }
}

/// Whether `handle`'s group may be signalled now: the checks of the module
/// documentation. A group that fails them is unregistered, and never
/// signalled again.
fn ours(handle: Handle) -> bool {
    if !registered(handle) {
        return false;
    }
    if (held(handle) || alive(handle.id)) && leads_our_group(handle.id) {
        return true;
    }
    forget(handle);
    false
}

/// Whether callgate holds the leader of `handle`'s group unreaped (#152).
fn held(handle: Handle) -> bool {
    #[cfg(test)]
    if let Some(fake) = fake::get(handle.id) {
        // A process with the number that leads the group in callgate's
        // session stands for its unreaped leader.
        return fake.leader == Some(true);
    }
    leaders().get(&handle.token).is_some_and(Leader::held)
}

/// A fake process table for the unit tests, for groups numbered past any
/// real pid (`pid_max` is at most 2^22): the signal functions below consult
/// it first, and record what they would send instead of sending it. It lets
/// a test empty a group, then reuse its number, at a chosen moment.
#[cfg(test)]
mod fake {
    use std::collections::BTreeMap;
    use std::sync::{Mutex, MutexGuard};

    /// A fake group.
    #[derive(Clone, Copy, Debug)]
    pub(super) struct Proc {
        /// Whether some process is in it.
        pub members: bool,
        /// Whether a process with the group's number leads it in callgate's
        /// session (`Some(true)`), leads it in another (`Some(false)`), or
        /// does not exist (`None`: the leader was reaped).
        pub leader: Option<bool>,
    }

    pub(super) static PROCS: Mutex<BTreeMap<i32, Proc>> = Mutex::new(BTreeMap::new());
    /// Each signal the functions would have sent: the group and `TERM` or
    /// `KILL`.
    pub(super) static SENT: Mutex<Vec<(i32, &'static str)>> = Mutex::new(Vec::new());
    /// How many more SIGKILLs of [`kill_all_now`](super::kill_all_now) leave
    /// a member of a group alive, as one forked during the signal is on
    /// macOS (#673); a group that is not here ends at the first.
    pub(super) static MISSED: Mutex<BTreeMap<i32, usize>> = Mutex::new(BTreeMap::new());

    pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
        mutex
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) fn get(id: i32) -> Option<Proc> {
        lock(&PROCS).get(&id).copied()
    }
}

/// SIGTERM to the group, if it is still ours; whether it was.
fn terminate(handle: Handle) -> bool {
    #[cfg(test)]
    if fake::get(handle.id).is_some() {
        let ours = ours(handle);
        if ours {
            fake::lock(&fake::SENT).push((handle.id, "TERM"));
        }
        return ours;
    }
    #[cfg(unix)]
    if ours(handle)
        && let Some(pid) = pid(handle.id)
    {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::TERM);
        return true;
    }
    #[cfg(not(unix))]
    let _ = handle;
    false
}

/// SIGKILL to what is left of the group, if it is still ours. It stays
/// registered: its caller sends another while a member is left (#673), and
/// unregisters it then.
fn kill(handle: Handle) {
    #[cfg(test)]
    if fake::get(handle.id).is_some() {
        if ours(handle) {
            fake::lock(&fake::SENT).push((handle.id, "KILL"));
        }
        return;
    }
    #[cfg(unix)]
    if ours(handle)
        && let Some(pid) = pid(handle.id)
    {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    }
    #[cfg(not(unix))]
    let _ = handle;
}

/// [`kill`], again each [`POLL`] while a member is left, for at most
/// [`GRACE`], from a thread outside the runtime; then the group is
/// unregistered. As [`end`] does.
fn kill_blocking(handle: Handle) {
    kill(handle);
    let deadline = Instant::now() + GRACE;
    while alive(handle.id) {
        if Instant::now() >= deadline {
            given_up(handle);
            return;
        }
        std::thread::sleep(POLL);
        if alive(handle.id) {
            kill(handle);
        }
    }
    forget(handle);
}

#[cfg(unix)]
fn pid(id: i32) -> Option<rustix::process::Pid> {
    rustix::process::Pid::from_raw(id)
}

/// Whether some live process is still in group `id`: its members are
/// counted, zombies skipped, so a leader callgate has not reaped yet does
/// not count (#152). Where they cannot be counted, `kill(-id, 0)` answers,
/// which counts such a leader, so a wait is only longer.
fn alive(id: i32) -> bool {
    #[cfg(test)]
    if let Some(fake) = fake::get(id) {
        return fake.members;
    }
    #[cfg(unix)]
    {
        let Some(pid) = pid(id) else {
            return false;
        };
        // No process at all in it: nothing to count.
        if rustix::process::test_kill_process_group(pid).is_err() {
            return false;
        }
        let some = || members(id).is_none_or(|count| count > 0);
        // On macOS the pids are listed first and each is read after: a
        // member that forks and dies in between leaves a child that is not
        // on the list (#673). A list made after that has it.
        some() || (cfg!(target_os = "macos") && some())
    }
    #[cfg(not(unix))]
    {
        let _ = id;
        false
    }
}

/// The live processes in group `id`, zombies skipped, or `None` where they
/// cannot be counted. In builds with test hooks,
/// `CALLGATE_TEST_GROUP_MEMBERS=0` makes it 0 (#152: a member the count
/// cannot see still gets the final SIGKILL).
#[cfg(unix)]
fn members(id: i32) -> Option<usize> {
    #[cfg(feature = "test-hooks")]
    if std::env::var_os("CALLGATE_TEST_GROUP_MEMBERS").is_some_and(|count| count == "0") {
        return Some(0);
    }
    count::members(id)
}

/// Counting a group's live members.
#[cfg(unix)]
mod count {
    /// From `/proc/<pid>/stat`: field 3 is the state (`Z` a zombie, `X`
    /// dead) and field 5 the process group.
    #[cfg(target_os = "linux")]
    pub(super) fn members(id: i32) -> Option<usize> {
        let mut count = 0;
        for entry in std::fs::read_dir("/proc").ok().into_iter().flatten() {
            let Ok(entry) = entry else {
                continue;
            };
            let name = entry.file_name();
            let Some(pid) = name
                .to_str()
                .filter(|n| n.bytes().all(|b| b.is_ascii_digit()))
            else {
                continue;
            };
            // A process that ends between the listing and the read is gone.
            let Ok(stat) = std::fs::read(format!("/proc/{pid}/stat")) else {
                continue;
            };
            if live_member(&stat, id) {
                count += 1;
            }
        }
        Some(count)
    }

    /// Whether a `/proc/<pid>/stat` line is of a live process in group
    /// `id`. The command name in parentheses may hold anything, so the
    /// fields are read after its last `)`.
    #[cfg(target_os = "linux")]
    fn live_member(stat: &[u8], id: i32) -> bool {
        let Some(close) = stat.iter().rposition(|b| *b == b')') else {
            return false;
        };
        let mut fields = stat[close + 1..]
            .split(|b| b.is_ascii_whitespace())
            .filter(|field| !field.is_empty());
        let state = fields.next();
        let _ppid = fields.next();
        let group = fields
            .next()
            .and_then(|field| std::str::from_utf8(field).ok())
            .and_then(|field| field.parse::<i32>().ok());
        group == Some(id) && !matches!(state, Some(b"Z" | b"X" | b"x"))
    }

    /// From libproc: the pids in the group (`proc_listpgrppids`), and for
    /// each its status (`proc_pidinfo`, `PROC_PIDT_SHORTBSDINFO`), skipping
    /// `SZOMB`. A process whose status cannot be read (it ended meanwhile,
    /// or callgate may not read it) is not counted: the final SIGKILL still
    /// reaches it.
    #[cfg(target_os = "macos")]
    #[allow(unsafe_code)]
    pub(super) fn members(id: i32) -> Option<usize> {
        use std::mem::size_of;
        let mut pids: Vec<libc::pid_t> = vec![0; 64];
        let listed = loop {
            let bytes = libc::c_int::try_from(pids.len() * size_of::<libc::pid_t>()).ok()?;
            // SAFETY: `pids` is a live, writable allocation of `bytes`
            // bytes for the whole call, and its length in bytes is what is
            // passed; libproc writes at most that many bytes of pids into
            // it and returns how many pids it wrote.
            let returned = unsafe { libc::proc_listpgrppids(id, pids.as_mut_ptr().cast(), bytes) };
            let (listed, full) = pids_listed(i64::from(returned), pids.len())?;
            if !full {
                break listed;
            }
            // Full: the group may have more; ask again with room.
            if pids.len() >= 1 << 16 {
                return None;
            }
            pids.resize(pids.len() * 4, 0);
        };
        let size = libc::c_int::try_from(size_of::<libc::proc_bsdshortinfo>()).ok()?;
        let live = pids[..listed]
            .iter()
            .filter(|pid| **pid > 0)
            .filter(|pid| {
                // SAFETY: an all-zero `proc_bsdshortinfo` is a valid value
                // of the plain C struct.
                let mut info: libc::proc_bsdshortinfo = unsafe { std::mem::zeroed() };
                // SAFETY: `info` is a live, writable `proc_bsdshortinfo` of
                // `size` bytes for the whole call, and `size` is passed;
                // libproc writes at most that many bytes and returns how many.
                let got = unsafe {
                    libc::proc_pidinfo(
                        **pid,
                        libc::PROC_PIDT_SHORTBSDINFO,
                        0,
                        std::ptr::from_mut(&mut info).cast(),
                        size,
                    )
                };
                got == size && info.pbsi_status != libc::SZOMB
            })
            .count();
        Some(live)
    }

    /// #201: what `proc_listpgrppids` returned, read against the
    /// buffer's room. It runs on every OS, so Linux CI pins the arithmetic
    /// that only macOS uses.
    #[cfg(test)]
    mod listing {
        use super::pids_listed;

        #[test]
        fn con_003_proc_listpgrppids_returns_a_count_of_pids() {
            // Apple's libproc returns `proc_listpids(...) / sizeof(int)`:
            // a count of pids, never bytes.
            assert_eq!(pids_listed(0, 64), Some((0, false)));
            assert_eq!(pids_listed(1, 64), Some((1, false)));
            assert_eq!(pids_listed(3, 64), Some((3, false)));
            assert_eq!(pids_listed(63, 64), Some((63, false)));
            // As many as there is room for: the group may have more.
            assert_eq!(pids_listed(64, 64), Some((64, true)));
            // Never more than the room, whatever is returned.
            assert_eq!(pids_listed(100, 64), Some((64, true)));
            // An error.
            assert_eq!(pids_listed(-1, 64), None);
        }
    }

    /// What `proc_listpgrppids` returned, against a buffer with room for
    /// `room` pids: how many it listed, and whether it filled the buffer, in
    /// which case the group may have more. Apple's libproc returns a count of
    /// pids (`proc_listpids(...) / sizeof(int)`), not of bytes (#201); a
    /// negative value is an error. Pure, so every OS tests it.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    fn pids_listed(returned: i64, room: usize) -> Option<(usize, bool)> {
        let returned = usize::try_from(returned).ok()?;
        Some((returned.min(room), returned >= room))
    }

    /// Elsewhere the members are not counted.
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub(super) fn members(_id: i32) -> Option<usize> {
        None
    }

    #[cfg(all(test, target_os = "linux"))]
    mod tests {
        use super::live_member;

        #[test]
        fn con_003_a_stat_line_is_read_after_the_command_name() {
            assert!(live_member(b"12 (sh) S 1 12 12 0", 12));
            assert!(!live_member(b"12 (sh) Z 1 12 12 0", 12));
            assert!(!live_member(b"12 (sh) S 1 13 13 0", 12));
            // A name that holds `) Z 1 12` is the name, not the fields.
            assert!(live_member(b"40 (a) Z 1 12 (b) R 1 12 12 0", 12));
            assert!(!live_member(b"40 (a) R 1 12 (b) Z 1 12 12 0", 12));
            assert!(!live_member(b"no parenthesis", 12));
            assert!(!live_member(b"12 (sh)", 12));
        }
    }
}

/// Whether the process `id`, if there is one, leads group `id` in
/// callgate's session. With no such process (the leader was reaped), the
/// group's members hold the number, so it is the one the server led.
fn leads_our_group(id: i32) -> bool {
    #[cfg(test)]
    if let Some(fake) = fake::get(id) {
        // No such process: the members hold the number (ESRCH above).
        return fake.leader.unwrap_or(true);
    }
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
    use std::io::{BufRead as _, BufReader};
    use std::os::unix::process::CommandExt as _;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;

    use super::*;

    /// The registry is process-wide and `stop_all` ends everything in it,
    /// so the tests that use it run one at a time, even under `cargo test`.
    static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// The longest a test waits for something it expects (a script to be
    /// ready, a group to be seen gone): generous, since a loaded machine
    /// only makes it slower (#157).
    const PATIENCE: Duration = Duration::from_secs(30);

    /// A shell leading its own group, with a thread that reaps it (as tokio
    /// reaps a server), its input, and the lines it writes.
    struct Started {
        id: i32,
        /// Dropping it ends a script that reads its input.
        input: std::process::ChildStdin,
        lines: mpsc::Receiver<String>,
    }

    impl Started {
        /// Waits until the script writes `line`, at most [`PATIENCE`].
        fn wait_for(&self, line: &str) {
            let got = self.lines.recv_timeout(PATIENCE);
            assert_eq!(
                got.as_deref().ok(),
                Some(line),
                "the script did not write {line:?} within {PATIENCE:?}"
            );
        }
    }

    /// Starts `script`, which writes `ready` once it is set up (its traps
    /// set, its background jobs started), and returns when it has (#157):
    /// no fixed sleep races the script's start.
    fn start(script: &str) -> Started {
        let mut child = Command::new("sh")
            .args(["-c", script])
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("sh");
        let id = i32::try_from(child.id()).expect("pid");
        let input = child.stdin.take().expect("stdin");
        let output = child.stdout.take().expect("stdout");
        let (send, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(output).lines().map_while(Result::ok) {
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        std::thread::spawn(move || child.wait());
        let started = Started { id, input, lines };
        started.wait_for("ready");
        assert!(
            alive(id),
            "the group of a script that said it is ready is gone"
        );
        started
    }

    /// [`start`], for a script that does not read its input.
    fn wrapper(script: &str) -> i32 {
        start(script).id
    }

    /// Waits until `done` holds, polling, at most [`PATIENCE`].
    async fn until(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + PATIENCE;
        while !done() {
            assert!(Instant::now() < deadline, "{what} within {PATIENCE:?}");
            tokio::time::sleep(POLL).await;
        }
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
        // Ready once every process is started: one that `sh` is still
        // starting when SIGTERM goes out can miss it, and then lives until
        // the SIGKILL after the grace (seen on macOS, #601).
        let id = wrapper("sleep 300 & sleep 300 & echo ready; wait");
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
        let id = wrapper("trap '' TERM; sleep 300 & echo ready; while :; do sleep 1; done");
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
        let id = wrapper("trap '' TERM; echo ready; while :; do sleep 1; done");
        let other = wrapper("echo ready; sleep 300");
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
        let a = wrapper("sleep 300 & echo ready; sleep 300");
        let b = wrapper("echo ready; sleep 300");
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
        let id = wrapper("trap '' TERM; sleep 300 & echo ready; while :; do sleep 1; done");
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
        let id = wrapper("trap '' TERM; echo ready; while :; do sleep 1; done");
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
        // `Drop`'s thread unregisters it at its next look (#673).
        until("the group is unregistered", || !registered_id(id)).await;
    }

    /// A group seen gone is unregistered, and its id is never signalled
    /// again, whatever has the number now.
    #[tokio::test]
    async fn con_003_a_group_seen_gone_is_never_signalled_again() {
        let _serial = SERIAL.lock().await;
        // The group ends when the test closes its input, not on a timer
        // (#157: a `sleep 0.1` could end before `wrapper`'s check).
        let Started { id, input, .. } = start("echo ready; read line");
        let group = group(id, owner());
        drop(input);
        until("the group ends once its input closes", || !alive(id)).await;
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

    /// Sets fake group `id` ([`fake`]).
    fn fake_set(id: i32, members: bool, leader: Option<bool>) {
        fake::lock(&fake::PROCS).insert(id, fake::Proc { members, leader });
    }

    fn fake_clear(ids: &[i32]) {
        let mut procs = fake::lock(&fake::PROCS);
        for id in ids {
            procs.remove(id);
        }
        fake::lock(&fake::SENT).retain(|(id, _)| !ids.contains(id));
    }

    /// The signals fake group `id` would have got, in order.
    fn fake_sent(id: i32) -> Vec<&'static str> {
        fake::lock(&fake::SENT)
            .iter()
            .filter(|(sent, _)| *sent == id)
            .map(|(_, signal)| *signal)
            .collect()
    }

    /// #140 re-verification (the architect's probe): in `stop_all`, group A
    /// empties and `settle` sees it gone while group B, which ignores
    /// SIGTERM, keeps `settle` waiting; then A's number is reused by a new
    /// group leader in callgate's session. A was seen gone, so it is never
    /// signalled again.
    #[tokio::test]
    async fn con_003_a_group_settle_sees_gone_is_not_signalled_after_reuse() {
        let _serial = SERIAL.lock().await;
        let (a, b) = (900_000_001, 900_000_002);
        fake_set(a, true, Some(true));
        fake_set(b, true, Some(true));
        let ga = group(a, owner());
        let gb = group(b, owner());
        let stopping = tokio::spawn(stop_all());
        // Each step waits for what `stop_all` did, not for a time (#157).
        until("stop_all sends SIGTERM to both", || {
            fake_sent(a) == ["TERM"] && fake_sent(b) == ["TERM"]
        })
        .await;
        // A's group empties (its leader reaped, no children left).
        fake_set(a, false, None);
        until("settle sees A gone", || !registered(ga.handle)).await;
        // `settle`, still waiting on B, saw it: not the SIGKILL pass.
        assert!(
            !fake_sent(b).contains(&"KILL"),
            "A was not unregistered until the SIGKILL pass"
        );
        // The number is reused by a new group leader in callgate's session.
        fake_set(a, true, Some(true));
        // B goes after SIGKILL.
        until("stop_all sends SIGKILL to B", || {
            fake_sent(b).contains(&"KILL")
        })
        .await;
        fake_set(b, false, None);
        stopping.await.unwrap();
        let sent = fake_sent(a);
        fake_clear(&[a, b]);
        drop((ga, gb));
        assert_eq!(
            sent,
            vec!["TERM"],
            "A was signalled after settle saw it gone"
        );
    }

    /// #385's children (condition 3 of the architect's 8109934029): the
    /// kill on an exit that runs no stop reaches a registered group, and
    /// once the group has left the registry (as `end` and `settle` make it
    /// leave, through `forget`), its number gets nothing. Unit tests never
    /// signal a real group this way; a fake one records it.
    #[tokio::test]
    async fn dx_001_after_a_group_has_left_the_kill_sends_nothing_to_its_number() {
        let _serial = SERIAL.lock().await;
        let a = 900_000_385;
        fake_set(a, true, Some(true));
        let ga = group(a, owner());
        kill_all_now();
        let while_registered = fake_sent(a);
        forget(ga.handle);
        kill_all_now();
        let after = fake_sent(a);
        fake_clear(&[a]);
        drop(ga);
        assert_eq!(while_registered, vec!["KILL-NOW"], "a registered group");
        assert_eq!(after, vec!["KILL-NOW"], "a group that left was signalled");
    }

    /// Rule 5 of #850 (8286965335): a group registered once an exit with no
    /// stop has begun is killed by its registration, since the exit's read may
    /// have been before it; and no other spawn begins. nextest gives each test
    /// a process of its own, so the registry closed here is closed for no
    /// other.
    #[tokio::test]
    async fn dx_001_850_a_group_registered_after_the_close_is_killed_at_once() {
        let _serial = SERIAL.lock().await;
        let (a, b) = (900_000_850, 900_000_851);
        fake_set(a, true, Some(true));
        fake_set(b, true, Some(true));
        let before = group(a, owner());
        let sent_before = fake_sent(a);
        let under_way = starting();
        start_no_more();
        let after = group(b, owner());
        let sent_after = fake_sent(b);
        let refused = starting().is_none();
        fake_clear(&[a, b]);
        drop((before, after));
        assert!(under_way.is_some(), "an open registry refused a spawn");
        assert_eq!(sent_before, Vec::<&str>::new(), "before the exit began");
        assert_eq!(sent_after, vec!["KILL-NOW"], "after it began");
        assert!(refused, "a spawn began after the close");
    }

    /// Rule 5 of #850 for a registry that is full: a group that found no slot
    /// is read by no exit, so its registration kills it once one has begun.
    #[tokio::test]
    async fn dx_001_850_a_group_that_found_no_slot_after_the_close_is_killed() {
        let _serial = SERIAL.lock().await;
        let id = 900_000_852;
        fake_set(id, true, Some(true));
        // Numbers no process has; nothing here reads the registry to kill.
        for n in 0..SLOTS {
            let _ = ENTERED.enter(1_900_000_000 + i32::try_from(n).expect("small"));
        }
        start_no_more();
        let late = group(id, owner());
        let sent = fake_sent(id);
        let mut entered = false;
        ENTERED.each(|number| entered |= number == id);
        fake_clear(&[id]);
        drop(late);
        assert!(!entered, "the full registry took the group");
        assert_eq!(sent, vec!["KILL-NOW"], "a group in no slot was left");
    }

    /// A leader reaped while children remain (ESRCH from `getpgid`) is
    /// still signalled, which #138's wrapper case needs.
    #[tokio::test]
    async fn con_003_a_group_whose_leader_was_reaped_is_still_signalled() {
        let _serial = SERIAL.lock().await;
        let a = 900_000_011;
        fake_set(a, true, None);
        let ga = group(a, owner());
        let h = ga.handle;
        terminate(h);
        fake_set(a, false, None);
        kill(h);
        let sent = fake_sent(a);
        fake_clear(&[a]);
        drop(ga);
        assert_eq!(sent, vec!["TERM"]);
    }

    /// A reused number that leads a group in another session is never
    /// signalled, and the registration is dropped, even if the number is
    /// then ours again.
    #[tokio::test]
    async fn con_003_another_sessions_group_is_never_signalled() {
        let _serial = SERIAL.lock().await;
        let a = 900_000_021;
        fake_set(a, true, Some(false));
        let ga = group(a, owner());
        let h = ga.handle;
        terminate(h);
        fake_set(a, true, Some(true));
        kill(h);
        let sent = fake_sent(a);
        let still = registered(h);
        fake_clear(&[a]);
        drop(ga);
        assert!(sent.is_empty(), "{sent:?}");
        assert!(!still);
    }

    /// A dropped group that `Drop`'s thread sees gone is not signalled after
    /// its number is reused.
    #[tokio::test]
    async fn con_003_a_dropped_group_seen_gone_is_not_signalled_after_reuse() {
        let _serial = SERIAL.lock().await;
        let a = 900_000_031;
        fake_set(a, true, Some(true));
        let ga = group(a, owner());
        let h = ga.handle;
        // Drop's thread polls `ours` and so sees the group gone.
        let dropped = Instant::now();
        drop(ga);
        fake_set(a, false, None);
        until("Drop's thread sees the group gone", || !registered(h)).await;
        // Its polling saw it, not the SIGKILL at the end of the grace (which
        // unregisters too).
        assert!(
            dropped.elapsed() < GRACE,
            "the group was not unregistered before the grace ran out"
        );
        fake_set(a, true, Some(true));
        // Room for a SIGKILL that should not come: Drop's thread ends just
        // after it sees the group gone, at most a grace after the drop.
        std::thread::sleep(GRACE + Duration::from_millis(300));
        let sent = fake_sent(a);
        let still = registered(h);
        fake_clear(&[a]);
        assert_eq!(sent, vec!["TERM"]);
        assert!(!still);
    }

    /// #157 (stress): a dropped group that ignores SIGTERM gets SIGKILL from
    /// Drop's thread when its grace runs out, which unregisters it, while
    /// `stop_owned` (started after the drop) still waits in `settle`. The
    /// owner waits for the group to go all the same, as for a group it
    /// killed itself; it does not return while the group is there.
    #[tokio::test]
    async fn con_003_stop_owned_waits_for_a_group_drops_thread_killed() {
        let _serial = SERIAL.lock().await;
        let a = 900_000_051;
        fake_set(a, true, Some(true));
        let mine = owner();
        drop(group(a, mine));
        // `stop_owned`'s grace runs out half a second after Drop's thread's,
        // so Drop's thread sends the SIGKILL.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let stopping = tokio::spawn(stop_owned(mine));
        let deadline = Instant::now() + Duration::from_secs(30);
        while fake_sent(a).len() < 2 {
            assert!(Instant::now() < deadline, "stop_owned sent no SIGTERM");
            tokio::time::sleep(POLL).await;
        }
        assert_eq!(
            fake_sent(a),
            ["TERM", "TERM"],
            "stop_owned did not start within Drop's grace"
        );
        while !fake_sent(a).contains(&"KILL") {
            assert!(Instant::now() < deadline, "no SIGKILL within 30 s");
            tokio::time::sleep(POLL).await;
        }
        // The group's processes have not exited: its owner is still waiting.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let waited = !stopping.is_finished();
        fake_set(a, false, None);
        stopping.await.expect("stop_owned");
        let sent = fake_sent(a);
        fake_clear(&[a]);
        assert!(
            waited,
            "stop_owned returned while the dropped group was still there: {sent:?}"
        );
    }

    /// #152 (the architect's ruling, "hidden member"): the count of a
    /// group's live members only shortens a wait; it never skips a signal.
    /// A group whose leader callgate has not reaped yet (it still leads the
    /// group, in callgate's session) but whose count is 0 (a member that
    /// `/proc` hides, one that changed uid, one forked between two scans)
    /// still gets SIGTERM and the final SIGKILL, and the stop does not wait
    /// out the grace for it.
    #[tokio::test]
    async fn con_003_a_group_counted_empty_still_gets_its_final_sigkill() {
        let _serial = SERIAL.lock().await;
        let a = 900_000_061;
        // No live member counted; the unreaped leader leads the group.
        fake_set(a, false, Some(true));
        let group = group(a, owner());
        let began = Instant::now();
        group.stop(std::future::ready(())).await;
        let took = began.elapsed();
        let sent = fake_sent(a);
        fake_clear(&[a]);
        assert_eq!(
            sent,
            ["TERM", "KILL"],
            "a group counted empty did not get both signals"
        );
        assert!(
            took < GRACE,
            "the stop waited {took:?} for a group counted empty"
        );
    }

    /// A stop does not wait out the grace for a group that is not ours:
    /// once `ours()` drops it, `settle` stops watching it (#140
    /// re-verification, non-blocking).
    #[tokio::test]
    async fn con_003_a_stop_does_not_wait_for_another_sessions_group() {
        let _serial = SERIAL.lock().await;
        let a = 900_000_041;
        fake_set(a, true, Some(false));
        let group = group(a, owner());
        let began = std::time::Instant::now();
        group.stop(std::future::ready(())).await;
        let took = began.elapsed();
        let sent = fake_sent(a);
        fake_clear(&[a]);
        assert!(sent.is_empty(), "{sent:?}");
        assert!(took < GRACE, "the stop waited {took:?}");
    }

    /// `sleep 300` leading a session of its own: `setsid(1)` where there is
    /// one (Linux), else perl's `POSIX::setsid` (macOS). Without `unsafe`,
    /// a test cannot call `setsid` between fork and exec itself.
    fn in_another_session() -> std::process::Child {
        let setsid = std::env::var_os("PATH").and_then(|path| {
            std::env::split_paths(&path)
                .map(|dir| dir.join("setsid"))
                .find(|candidate| candidate.is_file())
        });
        let mut command = match setsid {
            Some(setsid) => {
                let mut command = Command::new(setsid);
                command.args(["sleep", "300"]);
                command
            }
            None => {
                let mut command = Command::new("perl");
                command.args([
                    "-MPOSIX",
                    "-e",
                    "POSIX::setsid(); exec @ARGV",
                    "sleep",
                    "300",
                ]);
                command
            }
        };
        command.spawn().expect("a process in another session")
    }

    /// #140's design review, G1, on the real kernel (the fake-pid test
    /// above checks the same in the fake table): a registered group whose
    /// leader leads another session, as a reused pid would, is never
    /// signalled by `stop`, and is unregistered. `ours()` without the
    /// session and leader check would end it.
    #[tokio::test]
    async fn con_003_a_real_group_in_another_session_survives_a_stop() {
        let _serial = SERIAL.lock().await;
        let mut child = in_another_session();
        let id = i32::try_from(child.id()).expect("pid");
        let pid = rustix::process::Pid::from_raw(id);
        let leads_another = || {
            rustix::process::getpgid(pid).ok() == pid
                && rustix::process::getsid(pid).ok() != rustix::process::getsid(None).ok()
        };
        // It has called setsid once it leads a group in another session (#157).
        until(
            "the process leads a group in another session",
            leads_another,
        )
        .await;
        let group = group(id, owner());
        group.stop(std::future::ready(())).await;
        let survived = child.try_wait().expect("try_wait").is_none();
        let _ = child.kill();
        let _ = child.wait();
        assert!(survived, "another session's group was signalled");
        assert!(!registered_id(id), "it is still registered");
    }

    /// #140's design review, G3: `stop_all` goes on until the registry is
    /// empty, so a group registered while it runs (a server that started
    /// just then) is ended too. A single pass would leave it running.
    #[tokio::test]
    async fn con_003_stop_all_ends_a_group_registered_while_it_runs() {
        let _serial = SERIAL.lock().await;
        // Survives SIGTERM, so `stop_all` waits out the grace on it, and
        // says when it got it.
        let slow = start("trap 'echo term' TERM; echo ready; while :; do sleep 1; done");
        let slow_id = slow.id;
        let slow_group = group(slow_id, owner());
        // Started now, registered only once `stop_all` is under way (#157:
        // not after a fixed time).
        let late_id = wrapper("echo ready; sleep 300");
        let late = tokio::task::spawn_blocking(move || {
            slow.wait_for("term");
            group(late_id, owner())
        });
        stop_all().await;
        let late_group = late.await.expect("join");
        let slow = slow_id;
        let late_alive = alive(late_id);
        assert!(!alive(slow), "the first group is left");
        assert!(
            !late_alive && !registered_id(late_id),
            "a group registered while stop_all ran is left"
        );
        drop((slow_group, late_group));
    }

    /// A shell that ignores SIGTERM and starts children all the time, each
    /// of which would live 300 s and is ended by the shell at once. So a
    /// child that outlives the group's SIGKILL is one the signal missed.
    const FORKS: &str = "trap '' TERM; echo ready; \
        while :; do sleep 300 & kill -9 $!; wait $!; done 2>/dev/null";

    /// How many groups of [`FORKS`] a row ends. One SIGKILL left a process
    /// of about every second such group on a hosted macOS runner (#673:
    /// 51 of 96 dropped, 46 of 96 stopped).
    const FORKING: usize = 8;

    /// Fails if a group of `ids` has a live member, after ending it: what is
    /// left would run for 300 s.
    async fn none_left(ids: &[i32], how: &str) {
        let left: Vec<i32> = ids.iter().copied().filter(|id| alive(*id)).collect();
        for id in &left {
            until("what the test left ends", || {
                let _ = rustix::process::kill_process_group(
                    pid(*id).expect("a group's id"),
                    rustix::process::Signal::KILL,
                );
                !alive(*id)
            })
            .await;
        }
        assert!(
            left.is_empty(),
            "{} of {} {how} groups left a process running",
            left.len(),
            ids.len()
        );
    }

    /// #673: on macOS one SIGKILL to a group misses a child forked while the
    /// kernel sends it (`killpg` copies the group's pids, then signals
    /// each), and that child ran on. A stopped group has no live member once
    /// its stop returns, whatever it was starting.
    #[tokio::test]
    async fn con_003_a_stopped_group_that_forks_leaves_no_process() {
        let _serial = SERIAL.lock().await;
        let ids: Vec<i32> = (0..FORKING).map(|_| wrapper(FORKS)).collect();
        let stops: Vec<_> = ids
            .iter()
            .map(|id| tokio::spawn(group(*id, owner()).stop(std::future::ready(()))))
            .collect();
        for stop in stops {
            stop.await.expect("stop");
        }
        none_left(&ids, "stopped").await;
    }

    /// #673, for a group that is dropped: `Drop`'s thread ends all of it.
    /// The wait is only the row's patience: a missed child lives 300 s.
    #[tokio::test]
    async fn con_003_a_dropped_group_that_forks_leaves_no_process() {
        let _serial = SERIAL.lock().await;
        let ids: Vec<i32> = (0..FORKING).map(|_| wrapper(FORKS)).collect();
        let groups: Vec<ProcessGroup> = ids.iter().map(|id| group(*id, owner())).collect();
        drop(groups);
        let deadline = Instant::now() + 4 * GRACE;
        while ids.iter().any(|id| alive(*id)) && Instant::now() < deadline {
            tokio::time::sleep(POLL).await;
        }
        none_left(&ids, "dropped").await;
    }

    /// #673, without the kernel's race: a group that still has a live member
    /// after its SIGKILL gets another each [`POLL`], and none once it is
    /// gone, stopped or dropped.
    #[tokio::test]
    async fn con_003_a_group_with_a_member_left_gets_sigkill_again() {
        let _serial = SERIAL.lock().await;
        for (id, stopped) in [(900_000_071, true), (900_000_072, false)] {
            fake_set(id, true, Some(true));
            let group = group(id, owner());
            let handle = group.handle;
            let stopping = if stopped {
                Some(tokio::spawn(group.stop(std::future::ready(()))))
            } else {
                drop(group);
                None
            };
            let kills = || fake_sent(id).iter().filter(|sent| **sent == "KILL").count();
            // Not `until`: its patience is longer than the second grace.
            let deadline = Instant::now() + 2 * GRACE;
            while kills() < 3 && Instant::now() < deadline {
                tokio::time::sleep(POLL).await;
            }
            let again = kills();
            fake_set(id, false, None);
            until("the group is unregistered", || !registered(handle)).await;
            if let Some(stopping) = stopping {
                stopping.await.expect("stop");
            }
            let by_then = kills();
            // Its number is another group's now.
            fake_set(id, true, Some(true));
            tokio::time::sleep(5 * POLL).await;
            let later = kills();
            fake_clear(&[id]);
            assert!(again >= 3, "stopped: {stopped}: {again} SIGKILL");
            assert_eq!(later, by_then, "signalled after it was seen gone");
        }
    }

    /// #673: a group that has a live member when the grace after its
    /// SIGKILL ends is given up, and a warning names it.
    #[tokio::test]
    async fn con_003_a_group_left_alive_after_the_last_grace_is_warned_about() {
        let _serial = SERIAL.lock().await;
        let log = Log::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer({
                let log = log.clone();
                move || log.clone()
            })
            .finish();
        let _default = tracing::subscriber::set_default(subscriber);
        let (left, gone) = (900_000_081, 900_000_082);
        fake_set(left, true, Some(true));
        fake_set(gone, false, Some(true));
        let groups = [group(left, owner()), group(gone, owner())];
        let began = Instant::now();
        stop_all().await;
        let took = began.elapsed();
        let still = registered_id(left);
        fake_clear(&[left, gone]);
        drop(groups);
        let written = log.text();
        assert!(!still, "a group that was given up is still registered");
        assert!(took >= 2 * GRACE, "given up after {took:?}");
        let warned: Vec<&str> = written.lines().collect();
        assert_eq!(warned.len(), 1, "{written}");
        assert!(
            warned[0].contains("WARN") && warned[0].contains(&format!("group={left}")),
            "{written}"
        );
    }

    /// #673: what [`kill_all_now`]'s repeat stands on, asked of the real
    /// kernel. macOS answers SIGKILL to a group with `Ok` while a live member
    /// is in it, and with an error once only its unreaped leader is left, a
    /// zombie. If it ever answers `Ok` for the zombie, every exit with a
    /// server left waits half a second.
    ///
    /// The error is `EPERM` by the kernel's source (`killpg1`, for a POSIX
    /// `kill` that finds no process to signal); `ESRCH` would do as well.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn con_003_macos_answers_a_group_of_one_zombie_with_an_error() {
        use rustix::io::Errno;
        use rustix::process::{Signal, WaitId, WaitIdOptions, kill_process_group, waitid};

        for (script, live) in [
            ("exit 0", false),
            ("sleep 300 < /dev/null > /dev/null 2>&1 &", true),
        ] {
            let mut leader = Command::new("sh")
                .args(["-c", script])
                .process_group(0)
                .stdin(Stdio::null())
                .spawn()
                .expect("sh");
            let group = pid(i32::try_from(leader.id()).expect("pid")).expect("a pid");
            until("the leader exits", || {
                let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
                matches!(waitid(WaitId::Pid(group), options), Ok(Some(_)))
            })
            .await;
            let first = kill_process_group(group, Signal::KILL);
            // The `sleep` ends, and is reaped by the system.
            until("the group answers with an error", || {
                kill_process_group(group, Signal::KILL).is_err()
            })
            .await;
            let last = kill_process_group(group, Signal::KILL);
            // The leader was a zombie of the group all along.
            assert!(leader.try_wait().expect("wait").is_some());
            if live {
                assert_eq!(first, Ok(()), "with a live member");
            } else {
                assert!(first.is_err(), "with the zombie alone: {first:?}");
            }
            assert!(
                matches!(last, Err(Errno::PERM | Errno::SRCH)),
                "with the zombie alone: {last:?}"
            );
        }
    }

    /// What a subscriber wrote.
    #[derive(Clone, Default)]
    struct Log(std::sync::Arc<Mutex<Vec<u8>>>);

    impl Log {
        fn text(&self) -> String {
            String::from_utf8_lossy(&fake::lock(&self.0)).into_owned()
        }
    }

    impl std::io::Write for Log {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            fake::lock(&self.0).extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// #673, for the exit that runs no stop ([`kill_all_now`]): a group the
    /// kernel says still has a member gets SIGKILL again, one that has none
    /// does not, and a member that stays does not hold the exit for more than
    /// a second.
    #[tokio::test]
    async fn dx_001_the_kill_of_an_exit_is_sent_again_while_a_member_is_left() {
        let _serial = SERIAL.lock().await;
        let (gone, missed, stays) = (900_000_091, 900_000_092, 900_000_093);
        for id in [gone, missed] {
            fake_set(id, true, Some(true));
        }
        let groups = [group(gone, owner()), group(missed, owner())];
        fake::lock(&fake::MISSED).insert(missed, 2);
        kill_all_now();
        let sent = [fake_sent(gone).len(), fake_sent(missed).len()];
        for group in &groups {
            forget(group.handle);
        }
        fake_clear(&[gone, missed]);
        drop(groups);

        fake_set(stays, true, Some(true));
        let staying = group(stays, owner());
        fake::lock(&fake::MISSED).insert(stays, usize::MAX);
        kill_all_now();
        let stayed = fake_sent(stays).len();
        forget(staying.handle);
        fake_clear(&[stays]);
        fake::lock(&fake::MISSED).clear();
        drop(staying);
        // The group that ended got one more only while the other was sent
        // its own: the exit reads the registry again each time.
        assert_eq!(sent[1], 3, "the group with a member left");
        assert!(sent[0] >= 1, "the group that ended");
        // At most 1 s of them: the room `serve`'s early end has after its
        // deadline (#385, #488).
        let second = Duration::from_secs(1).as_millis() / POLL.as_millis();
        assert!(
            stayed > 3 && stayed as u128 <= second,
            "{stayed} SIGKILL to a member that stays"
        );
    }
}
