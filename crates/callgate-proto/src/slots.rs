//! A fixed registry of process numbers to kill at once on an exit that runs
//! no destructor and no stop (#385, criterion 4): a panic on `main`, or
//! `serve`'s early-end deadline. Each crate that starts children keeps one
//! for them (`callgate-mcp` for the stdio servers' process groups), and the
//! exit's kill reads it.
//!
//! - **Entering and leaving** are one compare-and-swap each. A number is
//!   entered right after its process starts, and leaves before the process
//!   is reaped: until then it is a zombie's at most, so the number cannot go
//!   to another process, and a kill sent to it reaches only ours.
//! - **The read takes no lock,** allocates nothing and awaits nothing. So a
//!   panic hook or a deadline's thread can run it whatever lock another
//!   thread holds.
//! - **Only a number above 1** is entered, and the read skips any other:
//!   `kill(-1, …)` signals every process the user may signal, and
//!   `kill(0, …)` our own group.
//! - **The exit closes the registry first** (#850): [`close`](Slots::close)
//!   sets a flag that is never cleared, and a spawn that begins after it
//!   starts nothing. Each spawn counts itself ([`begin_spawn`](Slots::begin_spawn))
//!   before it reads the flag, until its child is entered, and the exit
//!   waits for that count ([`wait_for_spawns`](Slots::wait_for_spawns)), for a bounded time,
//!   after it set the flag. So one side always sees the other: the exit
//!   finds the child entered, or the spawn finds the registry closed. A
//!   spawn the exit gave up on finds it closed once its child is entered,
//!   and kills the child itself.
//! - **A full registry** refuses the next number. That process still ends
//!   with the usual stop; only the exits above miss it.

use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// How many numbers one registry holds.
pub const SLOTS: usize = 1024;

/// The registry: [`SLOTS`] slots, 0 meaning empty.
#[derive(Debug)]
pub struct Slots {
    slots: [AtomicI32; SLOTS],
    /// Whether a registration has found no slot yet.
    full: AtomicBool,
    /// How many spawns have begun whose child is not entered yet.
    spawning: AtomicUsize,
    /// Whether an exit with no stop has begun: never cleared.
    closed: AtomicBool,
}

/// How often [`Slots::wait_for_spawns`] looks again.
const LOOK: Duration = Duration::from_millis(1);

/// A spawn under way ([`Slots::spawning`]), held until its child is entered or
/// the spawn has failed.
#[derive(Debug)]
#[must_use = "the spawn is counted only while this is held"]
pub struct Spawning<'a>(&'a Slots);

impl Drop for Spawning<'_> {
    fn drop(&mut self) {
        self.0.end_spawn();
    }
}

impl Slots {
    /// An empty registry, for a `static`.
    #[must_use]
    pub const fn new() -> Self {
        Slots {
            slots: [const { AtomicI32::new(0) }; SLOTS],
            full: AtomicBool::new(false),
            spawning: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
        }
    }

    /// Enters `id` into the first empty slot. False when `id` is 1 or less,
    /// or every slot is taken.
    pub fn enter(&self, id: i32) -> bool {
        id > 1
            && self.slots.iter().any(|slot| {
                slot.compare_exchange(0, id, Ordering::SeqCst, Ordering::Relaxed)
                    .is_ok()
            })
    }

    /// `id` leaves its slot: one slot that holds it is emptied, if any does.
    pub fn leave(&self, id: i32) {
        let _ = self.leave_slot(id);
    }

    /// [`leave`](Self::leave), with the slot `id` left, for
    /// [`enter_at`](Self::enter_at); `None` when no slot held it.
    pub fn leave_slot(&self, id: i32) -> Option<usize> {
        if id <= 1 {
            return None;
        }
        self.slots.iter().position(|slot| {
            slot.load(Ordering::Relaxed) == id
                && slot
                    .compare_exchange(id, 0, Ordering::SeqCst, Ordering::Relaxed)
                    .is_ok()
        })
    }

    /// Enters `id` into `slot` if it is empty, and otherwise as
    /// [`enter`](Self::enter) does: a child that left to be probed, and
    /// still runs, comes back to the slot it left, so a registry that filled
    /// meanwhile does not lose it. False when `id` is 1 or less, or every
    /// slot is taken.
    pub fn enter_at(&self, slot: usize, id: i32) -> bool {
        id > 1
            && (self.slots.get(slot).is_some_and(|slot| {
                slot.compare_exchange(0, id, Ordering::SeqCst, Ordering::Relaxed)
                    .is_ok()
            }) || self.enter(id))
    }

    /// Calls `send` with each number entered now that is above 1, whatever
    /// put it there. It takes no lock and allocates nothing.
    pub fn each(&self, mut send: impl FnMut(i32)) {
        for slot in &self.slots {
            let id = slot.load(Ordering::SeqCst);
            if id > 1 {
                send(id);
            }
        }
    }

    /// True for the first registration that found the registry full, so
    /// that it is logged once.
    pub fn first_full(&self) -> bool {
        !self.full.swap(true, Ordering::Relaxed)
    }

    /// Closes the registry, for an exit with no stop, before the exit reads
    /// it (#850, rule 1 of the architect's ruling 8286965335): from now on
    /// [`begin_spawn`](Self::begin_spawn) refuses. Never undone.
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }

    /// Whether [`close`](Self::close) has been called: a spawn that finds it
    /// so after it entered its child ends that child (#850, rule 5).
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Counts a spawn in flight, then reads the flag (#850, rule 2): false,
    /// with the count taken back, when the registry is closed, and the
    /// spawn then starts nothing. True means the spawn may go on, and calls
    /// [`end_spawn`](Self::end_spawn) once its child is entered or its spawn
    /// failed.
    ///
    /// The count goes up before the flag is read, and the exit sets the flag
    /// before it reads the count: one side always sees the other.
    pub fn begin_spawn(&self) -> bool {
        self.spawning.fetch_add(1, Ordering::SeqCst);
        if self.is_closed() {
            self.end_spawn();
            return false;
        }
        true
    }

    /// [`begin_spawn`](Self::begin_spawn), ended when what it gives is
    /// dropped, so no way out of a spawn leaves it counted. `None` when the
    /// registry is closed.
    pub fn spawning(&self) -> Option<Spawning<'_>> {
        // Lazily: a guard made for a refused spawn would end it twice.
        self.begin_spawn().then(|| Spawning(self))
    }

    /// The spawn [`begin_spawn`](Self::begin_spawn) counted has entered its
    /// child, or failed (#850, rule 3).
    pub fn end_spawn(&self) {
        self.spawning.fetch_sub(1, Ordering::SeqCst);
    }

    /// Waits until no spawn is in flight, at most `bound`, looking again
    /// every millisecond or faster, with no lock, allocation or await
    /// (#850, rule 4). Whether none was left.
    ///
    /// Only after [`close`](Self::close): a spawn can begin right after a
    /// wait on an open registry, so such a wait proves nothing, and a debug
    /// build refuses it.
    pub fn wait_for_spawns(&self, bound: Duration) -> bool {
        debug_assert!(
            self.is_closed(),
            "the wait for spawns needs a closed registry"
        );
        let began = Instant::now();
        while self.spawning.load(Ordering::SeqCst) > 0 {
            let left = bound.saturating_sub(began.elapsed());
            if left.is_zero() {
                return false;
            }
            std::thread::sleep(left.min(LOOK));
        }
        true
    }
}

impl Default for Slots {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::sync::atomic::Ordering;

    /// Every number the kill would be sent to now, in slot order.
    fn entered(slots: &Slots) -> Vec<i32> {
        let mut ids = Vec::new();
        slots.each(|id| ids.push(id));
        ids
    }

    #[test]
    fn dx_001_a_number_of_1_or_less_is_never_entered() {
        // Condition 1 of the architect's 8109934029 (#385): `kill(-1, …)`
        // signals every process the user may signal, and `kill(0, …)` our
        // own group, so neither can be entered.
        let slots = Slots::new();
        for id in [1, 0, -1, -385, i32::MIN] {
            assert!(!slots.enter(id), "{id} was entered");
        }
        assert_eq!(entered(&slots), Vec::<i32>::new());
        assert!(slots.enter(2), "2 is a number like any other");
        assert_eq!(entered(&slots), vec![2]);
    }

    #[test]
    fn dx_001_the_kill_skips_a_slot_of_1_or_less_whatever_put_it_there() {
        // The other side of condition 1: a slot written by anything but
        // `enter` still never sends a kill to 1 or less.
        let slots = Slots::new();
        for (slot, id) in [1, 0, -1, i32::MIN, 7, 1].into_iter().enumerate() {
            slots.slots[slot].store(id, Ordering::SeqCst);
        }
        assert_eq!(entered(&slots), vec![7]);
    }

    #[test]
    fn dx_001_a_full_registry_refuses_the_next_and_takes_one_after_a_leave() {
        // Item 5 of the design note (8109879593): a registration that finds
        // no slot is refused, and said once; a leave frees a slot for the
        // next.
        let slots = Slots::new();
        let last = 2 + i32::try_from(SLOTS).expect("slots") - 1;
        for id in 2..=last {
            assert!(slots.enter(id), "{id} found no slot");
        }
        let now = entered(&slots);
        assert_eq!(
            now.iter().collect::<BTreeSet<_>>().len(),
            SLOTS,
            "two numbers share a slot"
        );
        assert!(!slots.enter(5_000), "a full registry took one more");
        assert!(slots.first_full(), "the first refusal is not said");
        assert!(
            !slots.first_full(),
            "a full registry is said more than once"
        );
        slots.leave(10);
        assert!(slots.enter(5_000), "a leave freed no slot");
        let now = entered(&slots);
        assert_eq!(now.len(), SLOTS);
        assert!(now.contains(&5_000) && !now.contains(&10), "{now:?}");
    }

    #[test]
    fn dx_001_a_leave_clears_only_its_own_number() {
        let slots = Slots::new();
        assert!(slots.enter(41));
        assert!(slots.enter(43));
        slots.leave(42);
        slots.leave(1);
        assert_eq!(entered(&slots), vec![41, 43]);
        slots.leave(41);
        assert_eq!(entered(&slots), vec![43]);
        slots.leave(41);
        assert_eq!(entered(&slots), vec![43], "a second leave cleared another");
    }

    #[test]
    fn dx_001_entering_and_leaving_race_without_sharing_or_losing_a_slot() {
        // Item 8 of the design note: eight threads enter and leave their
        // own numbers 10,000 times each, all at once. While a thread is
        // entered, some slot holds its number (none was taken from it), and
        // at the end no slot is left holding one (none was lost).
        let slots = Slots::new();
        std::thread::scope(|scope| {
            for thread in 0..8 {
                let slots = &slots;
                scope.spawn(move || {
                    let id = 100 + thread;
                    for _ in 0..10_000 {
                        assert!(slots.enter(id), "{id} found no slot");
                        let held = slots
                            .slots
                            .iter()
                            .filter(|slot| slot.load(Ordering::SeqCst) == id)
                            .count();
                        assert_eq!(held, 1, "{id} is held by {held} slots");
                        slots.leave(id);
                    }
                });
            }
        });
        assert_eq!(entered(&slots), Vec::<i32>::new(), "a slot was lost");
    }

    #[test]
    fn dx_001_a_number_entered_again_takes_the_slot_it_left() {
        // The architect's condition 2 on the children (8109934029): a
        // child that is probed leaves, and enters again into the same slot
        // if it still runs, so a full registry cannot lose it meanwhile.
        // A slot before it is free too, so `enter` alone would take that one.
        let slots = Slots::new();
        assert!(slots.enter(41) && slots.enter(43) && slots.enter(45));
        let at = slots.leave_slot(43).expect("43 was entered");
        assert_eq!(at, 1);
        slots.leave(41);
        assert_eq!(entered(&slots), vec![45]);
        assert!(slots.enter_at(at, 43), "the slot it left was free");
        assert_eq!(
            slots.slots[at].load(Ordering::SeqCst),
            43,
            "43 is not back in the slot it left"
        );
        assert_eq!(
            slots.slots[0].load(Ordering::SeqCst),
            0,
            "43 took the first free slot instead"
        );
        assert_eq!(slots.leave_slot(42), None, "42 was never entered");
        assert_eq!(slots.leave_slot(1), None);
    }

    #[test]
    fn dx_001_a_slot_taken_meanwhile_sends_the_number_to_another() {
        // The slot was taken while the number was out: it enters any free
        // slot instead, and a full registry refuses it as `enter` does.
        let slots = Slots::new();
        assert!(slots.enter(41) && slots.enter(43));
        let at = slots.leave_slot(41).expect("41 was entered");
        assert!(slots.enter(50), "50 takes the slot 41 left");
        assert!(slots.enter_at(at, 41));
        assert_eq!(entered(&slots), vec![50, 43, 41]);
        assert!(!slots.enter_at(at, 1), "1 is never entered");
        let full = Slots::new();
        let last = 2 + i32::try_from(SLOTS).expect("slots") - 1;
        for id in 2..=last {
            assert!(full.enter(id));
        }
        let at = full.leave_slot(9).expect("9 was entered");
        assert!(full.enter(5_000));
        assert!(!full.enter_at(at, 9), "a full registry took one more");
    }

    // ---- the count of spawns in flight (#850, the ruling 8286965335) ----------------------

    use std::sync::Arc;
    use std::time::{Duration, Instant};

    #[test]
    fn dx_001_850_a_spawn_begun_before_the_close_is_waited_for() {
        // Rules 2 to 4: a spawn counted before the flag is set keeps the
        // exit's wait going until it has entered its child, so the exit's
        // read finds it. The spawn enters 100 ms after the close; the wait
        // returns true only after that, with the number in the registry.
        let slots = Arc::new(Slots::new());
        assert!(slots.begin_spawn(), "an open registry refused a spawn");
        let spawner = {
            let slots = Arc::clone(&slots);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(100));
                assert!(slots.enter(850), "the registry refused the child");
                slots.end_spawn();
            })
        };
        slots.close();
        assert!(slots.is_closed());
        let began = Instant::now();
        assert!(
            slots.wait_for_spawns(Duration::from_secs(30)),
            "the wait gave up on a spawn that entered its child"
        );
        assert!(
            entered(&slots).contains(&850),
            "the wait returned before the spawn entered its child, after {:?}",
            began.elapsed()
        );
        spawner.join().expect("the spawner");
    }

    #[test]
    fn dx_001_850_a_spawn_begun_after_the_close_starts_nothing() {
        // Rule 2: once the flag is set a spawn is refused and its count
        // taken back, so the wait has nothing to wait for.
        let slots = Slots::new();
        slots.close();
        assert!(!slots.begin_spawn(), "a closed registry let a spawn begin");
        assert!(!slots.begin_spawn(), "a second one too");
        let began = Instant::now();
        assert!(
            slots.wait_for_spawns(Duration::from_secs(30)),
            "a refused spawn was left counted"
        );
        assert!(
            began.elapsed() < Duration::from_secs(5),
            "the wait with nothing in flight took {:?} (a hang bound)",
            began.elapsed()
        );
        assert!(slots.is_closed(), "the flag was undone");
    }

    #[test]
    fn dx_001_850_a_spawns_guard_counts_it_once_whichever_way_it_ends() {
        // What the two spawn sites hold: one spawn under way while the guard
        // lives, none once it is dropped, and none for a refused spawn.
        let slots = Slots::new();
        let count = || slots.spawning.load(Ordering::SeqCst);
        let spawning = slots.spawning().expect("an open registry");
        assert_eq!(count(), 1);
        drop(spawning);
        assert_eq!(count(), 0, "the guard did not end its spawn");
        slots.close();
        assert!(
            slots.spawning().is_none(),
            "a closed registry let one begin"
        );
        assert_eq!(count(), 0, "a refused spawn changed the count");
    }

    #[test]
    fn dx_001_850_the_wait_ends_at_its_bound_with_a_spawn_that_never_ends() {
        // Rule 4: a spawn that never enters its child nor fails holds the
        // wait to its bound, and no longer; the wait says it gave up.
        let slots = Slots::new();
        assert!(slots.begin_spawn());
        slots.close();
        let bound = Duration::from_millis(250);
        let began = Instant::now();
        assert!(
            !slots.wait_for_spawns(bound),
            "the wait said no spawn was left"
        );
        let waited = began.elapsed();
        assert!(
            waited >= bound,
            "the wait ended after {waited:?}, before its bound"
        );
        assert!(
            waited < Duration::from_secs(5),
            "the wait ended after {waited:?} (a hang bound)"
        );
    }

    #[test]
    fn dx_001_850_a_spawn_and_an_exit_at_the_same_moment_see_each_other() {
        // Rules 2 to 4: a spawn and an exit that begin together end in one of
        // two ways: the spawn is refused, or the exit's read finds its child.
        // The order is the scheduler's, so many rounds, each with a registry
        // of its own, and the two a little further apart from round to round.
        const ROUNDS: usize = 4_000;
        fn meet(mine: &AtomicUsize, other: &AtomicUsize, round: usize, apart: usize) {
            mine.store(round + 1, Ordering::SeqCst);
            // Its turn given away, so two threads on one core go on too.
            while other.load(Ordering::SeqCst) <= round {
                std::thread::yield_now();
            }
            for _ in 0..apart {
                std::hint::spin_loop();
            }
        }
        let all: Vec<Slots> = (0..ROUNDS).map(|_| Slots::new()).collect();
        let (spawner, exit) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let missed = std::thread::scope(|scope| {
            let begun = scope.spawn(|| {
                let mut begun = Vec::new();
                for (round, slots) in all.iter().enumerate() {
                    meet(&spawner, &exit, round, round % 16);
                    let began = slots.begin_spawn();
                    if began {
                        assert!(slots.enter(850), "an empty registry refused it");
                        slots.end_spawn();
                    }
                    begun.push(began);
                }
                begun
            });
            let mut read = Vec::new();
            for (round, slots) in all.iter().enumerate() {
                meet(&exit, &spawner, round, round / 16 % 16);
                slots.close();
                assert!(slots.wait_for_spawns(Duration::from_secs(30)));
                read.push(entered(slots).contains(&850));
            }
            let begun = begun.join().expect("the spawner");
            begun
                .iter()
                .zip(&read)
                .filter(|(begun, read)| **begun && !**read)
                .count()
        });
        assert_eq!(
            missed, 0,
            "children started that the exit's read did not find"
        );
    }
}
