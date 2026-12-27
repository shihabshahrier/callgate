//! A fixed registry of process numbers to kill at once on an exit that runs
//! no destructor (#385). Its tests come first; the registry follows them.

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
}
