//! GAT-002 (#815): where a check for protected paths runs once it stopped at
//! its first count ([`CheckSlots`]). The checks here are made up, so a row
//! says when one ends, and no row waits for a time to pass.

use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Condvar, Mutex};
use std::task::Poll;

use tokio::sync::watch;

use super::*;

/// Which checks run now and which ever started, and the door they wait at.
struct Floor {
    /// Each start of a check, as `<name>` up to its second count and
    /// `<name> to its end`.
    started: watch::Sender<Vec<String>>,
    /// Checks at work now, and the most there were at once.
    at_work: Mutex<(usize, usize)>,
    open: Mutex<bool>,
    opened: Condvar,
}

impl Floor {
    fn room() -> Room {
        Room(Arc::new(Floor {
            started: watch::channel(Vec::new()).0,
            at_work: Mutex::new((0, 0)),
            open: Mutex::new(false),
            opened: Condvar::new(),
        }))
    }

    /// Lets every check that waits at the door end, and each after it.
    fn open(&self) {
        *self.open.lock().expect("the door") = true;
        self.opened.notify_all();
    }

    fn started(&self) -> Vec<String> {
        self.started.borrow().clone()
    }

    fn most_at_work(&self) -> usize {
        self.at_work.lock().expect("the count").1
    }

    /// A check's work: it has started, and waits at the door if `waits`.
    fn work(&self, name: String, waits: bool) {
        {
            let mut at_work = self.at_work.lock().expect("the count");
            at_work.0 += 1;
            at_work.1 = at_work.1.max(at_work.0);
        }
        self.started.send_modify(|started| started.push(name));
        if waits {
            let mut open = self.open.lock().expect("the door");
            while !*open {
                open = self.opened.wait(open).expect("the door");
            }
        }
        self.at_work.lock().expect("the count").0 -= 1;
    }
}

/// A row's floor, whose door opens when the row ends, also by a failure: a
/// check left waiting would keep the runtime from stopping.
struct Room(Arc<Floor>);

impl std::ops::Deref for Room {
    type Target = Arc<Floor>;

    fn deref(&self) -> &Arc<Floor> {
        &self.0
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        self.0.open();
    }
}

/// Longer than any start takes, so a row fails and does not hang.
const LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

/// How much work a made-up check has.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Size {
    /// Under the second count, and held there at the door.
    Short,
    /// The same, and it ends at once.
    Quick,
    /// Over the second count, and held at the door after it.
    Long,
    /// The same, and it gives no answer at its end, as a check that reached
    /// the third count (#846).
    Dear,
}

struct Made {
    name: String,
    size: Size,
    floor: Arc<Floor>,
    /// Whether the check saw that its call is gone when it ended.
    gone: AtomicBool,
}

impl PathCheck for Made {
    fn to_second_count(&self, ended: &AtomicBool) -> Option<bool> {
        self.floor.work(self.name.clone(), self.size == Size::Short);
        self.gone
            .store(ended.load(Ordering::SeqCst), Ordering::SeqCst);
        matches!(self.size, Size::Short | Size::Quick).then_some(false)
    }

    fn to_its_end(&self, ended: &AtomicBool) -> Option<bool> {
        self.floor.work(format!("{} to its end", self.name), true);
        self.gone
            .store(ended.load(Ordering::SeqCst), Ordering::SeqCst);
        (self.size != Size::Dear).then_some(false)
    }
}

fn made(floor: &Arc<Floor>, name: &str, size: Size) -> Arc<Made> {
    Arc::new(Made {
        name: name.to_owned(),
        size,
        floor: Arc::clone(floor),
        gone: AtomicBool::new(false),
    })
}

/// Calls that wait for their checks, polled by the row itself, so each has
/// gone as far as it can when the row looks.
#[derive(Default)]
struct Waiting<'a> {
    calls: Vec<Pin<Box<dyn Future<Output = Option<bool>> + Send + 'a>>>,
    answers: Vec<Option<bool>>,
}

impl<'a> Waiting<'a> {
    fn call(&mut self, offload: &'a CheckSlots, session: &'a str, check: Arc<Made>) {
        self.calls.push(offload.run(session, check));
    }

    /// Polls each call once, and keeps the answers that came.
    fn poll(&mut self, cx: &mut std::task::Context<'_>) {
        let answers = &mut self.answers;
        self.calls.retain_mut(|call| match call.as_mut().poll(cx) {
            Poll::Ready(answer) => {
                answers.push(answer);
                false
            }
            Poll::Pending => true,
        });
    }

    /// Goes on until what has started is `done`; then each call is polled
    /// again and again while the blocking threads get their turn, so
    /// whatever else could start has.
    async fn until(&mut self, floor: &Floor, done: impl Fn(&[String]) -> bool) {
        let mut started = floor.started.subscribe();
        loop {
            poll_fn(|cx| {
                self.poll(cx);
                Poll::Ready(())
            })
            .await;
            if done(&floor.started()) {
                break;
            }
            // A start, or an answer's way back to this task.
            let mut changed = std::pin::pin!(started.changed());
            let goes_on = poll_fn(|cx| {
                let before = self.calls.len();
                self.poll(cx);
                if self.calls.len() < before {
                    return Poll::Ready(());
                }
                changed.as_mut().poll(cx).map(|_| ())
            });
            assert!(
                tokio::time::timeout(LIMIT, goes_on).await.is_ok(),
                "no more than {:?} started",
                floor.started()
            );
        }
        for _ in 0..200 {
            poll_fn(|cx| {
                self.poll(cx);
                Poll::Ready(())
            })
            .await;
            tokio::task::yield_now().await;
        }
    }

    /// Every answer, once the last has come.
    async fn all(mut self) -> Vec<Option<bool>> {
        poll_fn(|cx| {
            self.poll(cx);
            if self.calls.is_empty() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        self.answers
    }
}

fn long(started: &[String]) -> usize {
    started.iter().filter(|name| name.ends_with("end")).count()
}

/// Row 10: half the cores, at least 1 and at most 4.
#[test]
fn gat_002_815_the_slots_are_half_the_cores() {
    for (cores, slots) in [(1, 1), (2, 1), (3, 1), (4, 2), (6, 3), (8, 4), (64, 4)] {
        assert_eq!(check_slots(cores), slots, "{cores} cores");
        let made = CheckSlots::of_cores(cores);
        assert_eq!(made.slots.available_permits(), slots, "{cores} cores");
        assert_eq!(made.slots(), Some(slots), "{cores} cores");
    }
}

/// Row 1: no check starts without a slot, and none that waits is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gat_002_815_no_check_starts_without_a_slot() {
    for slots in [1, 2, 4] {
        let (floor, offload) = (Floor::room(), CheckSlots::new(slots));
        let names: Vec<String> = (0..10).map(|i| format!("s{i}")).collect();
        let mut calls = Waiting::default();
        for name in &names {
            calls.call(&offload, name, made(&floor, name, Size::Short));
        }
        calls.until(&floor, |started| started.len() >= slots).await;
        assert_eq!(floor.started().len(), slots, "{slots} slots");
        floor.open();
        let answers = calls.all().await;
        assert_eq!(answers, vec![Some(false); 10], "{slots} slots");
        assert_eq!(floor.most_at_work(), slots, "{slots} slots");
    }
}

/// Row 7: a check over the second count never takes the last slot, so one
/// under it is answered while every other slot is held. It had run up to the
/// second count there before, and no further. With one slot there is no
/// reserve: the short check waits, and is not refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gat_002_815_a_slot_is_kept_for_checks_under_the_second_count() {
    for slots in [2, 4] {
        let (floor, offload) = (Floor::room(), CheckSlots::new(slots));
        let names: Vec<String> = (0..=slots).map(|i| format!("s{i}")).collect();
        let mut calls = Waiting::default();
        for name in &names {
            calls.call(&offload, name, made(&floor, name, Size::Long));
        }
        // Every one of them reached its second count, in any slot.
        calls
            .until(&floor, |started| {
                started.len() - long(started) > slots && long(started) >= slots - 1
            })
            .await;
        assert_eq!(long(&floor.started()), slots - 1, "{slots} slots");
        let quick = made(&floor, "quick", Size::Quick);
        assert_eq!(offload.run("other", quick).await, Some(false));
        assert_eq!(long(&floor.started()), slots - 1, "{slots} slots");
        assert!(calls.answers.is_empty(), "{slots} slots");
        floor.open();
        let answers = calls.all().await;
        assert_eq!(answers, vec![Some(false); slots + 1], "{slots} slots");
    }

    let (floor, offload) = (Floor::room(), CheckSlots::new(1));
    let mut calls = Waiting::default();
    calls.call(&offload, "a", made(&floor, "long", Size::Long));
    calls.until(&floor, |started| long(started) == 1).await;
    calls.call(&offload, "b", made(&floor, "quick", Size::Quick));
    calls.until(&floor, |_| true).await;
    assert_eq!(floor.started().len(), 2, "{:?}", floor.started());
    floor.open();
    let answers = calls.all().await;
    assert_eq!(answers, [Some(false); 2]);
}

/// Row 8: one check over the second count at a time for each asker, so two
/// of one session hold one slot and two of two sessions hold two. The one
/// that waits holds none, and is not refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gat_002_815_a_session_has_one_check_over_the_second_count_at_a_time() {
    for (sessions, at_once) in [(["a", "a"], 1), (["", ""], 1), (["a", "b"], 2)] {
        let (floor, offload) = (Floor::room(), CheckSlots::new(4));
        let mut calls = Waiting::default();
        for session in sessions {
            calls.call(&offload, session, made(&floor, "long", Size::Long));
        }
        calls
            .until(&floor, |started| {
                started.len() - long(started) == 2 && long(started) >= at_once
            })
            .await;
        assert_eq!(long(&floor.started()), at_once, "{sessions:?}");
        // Three slots short of the long ones are free for short checks.
        for i in 0..4 - at_once {
            let name = format!("short{i}");
            let short = made(&floor, &name, Size::Short);
            calls.call(&offload, "a", short);
        }
        calls
            .until(&floor, |started| {
                started
                    .iter()
                    .filter(|name| name.starts_with("short"))
                    .count()
                    == 4 - at_once
            })
            .await;
        floor.open();
        let answers = calls.all().await;
        assert_eq!(answers, vec![Some(false); 6 - at_once], "{sessions:?}");
    }
}

/// Row 8, two askers beside one that waits: a check that waits for its own
/// session's turn holds no place that another session's could use. With 4
/// slots, 3 of them for such checks, the two of one session and those of two
/// others run three at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gat_002_815_a_check_that_waits_for_its_turn_keeps_no_other_session_out() {
    let (floor, offload) = (Floor::room(), CheckSlots::new(4));
    let mut calls = Waiting::default();
    for _ in 0..2 {
        calls.call(&offload, "a", made(&floor, "long", Size::Long));
    }
    // One is past its second count, and the other waits for its turn.
    calls.until(&floor, |started| started.len() == 3).await;
    for session in ["b", "c"] {
        calls.call(&offload, session, made(&floor, "long", Size::Long));
    }
    calls
        .until(&floor, |started| started.len() == 7 && long(started) == 3)
        .await;
    floor.open();
    assert_eq!(calls.all().await, vec![Some(false); 4]);
}

/// The thread a preview holds is given back: another task that is ready
/// runs before the preview goes on.
#[tokio::test]
async fn gat_002_815_another_task_runs_when_the_thread_is_given_back() {
    let offload = CheckSlots::new(1);
    let ran = Arc::new(AtomicBool::new(false));
    let other = Arc::clone(&ran);
    let task = tokio::spawn(async move { other.store(true, Ordering::SeqCst) });
    assert!(!ran.load(Ordering::SeqCst), "one thread, held by this row");
    offload.give_back().await;
    assert!(ran.load(Ordering::SeqCst));
    task.await.expect("the other task");
}

/// Row 9: a call dropped while its check runs. The check is told, and its
/// slot is counted until it ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gat_002_815_a_dropped_calls_check_is_told_and_keeps_its_slot_until_it_ends() {
    for size in [Size::Short, Size::Long] {
        let (floor, offload) = (Floor::room(), CheckSlots::new(1));
        let dropped = made(&floor, "dropped", size);
        let mut calls = Waiting::default();
        calls.call(&offload, "a", dropped.clone());
        let held = if size == Size::Long { 2 } else { 1 };
        calls.until(&floor, |started| started.len() == held).await;
        drop(calls);

        let mut calls = Waiting::default();
        calls.call(&offload, "a", made(&floor, "next", Size::Long));
        calls.until(&floor, |_| true).await;
        assert_eq!(floor.started().len(), held, "{:?}", floor.started());
        floor.open();
        let answers = calls.all().await;
        assert_eq!(answers, [Some(false)]);
        assert!(dropped.gone.load(Ordering::SeqCst), "it was not told");
    }
}

/// Row 9: a call dropped while it waits for a slot, or after its first stop
/// in one while it waits for its session's turn, starts no check, and keeps
/// no place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gat_002_815_a_call_dropped_while_it_waits_starts_no_check() {
    for (slots, size) in [(1, Size::Short), (4, Size::Long)] {
        let (floor, offload) = (Floor::room(), CheckSlots::new(slots));
        let mut calls = Waiting::default();
        calls.call(&offload, "a", made(&floor, "first", size));
        let held = if size == Size::Long { 2 } else { 1 };
        calls.until(&floor, |started| started.len() == held).await;
        let mut waits = Waiting::default();
        waits.call(&offload, "a", made(&floor, "dropped", size));
        // A long one's check stops at its second count first, in a free slot.
        waits
            .until(&floor, |started| {
                size == Size::Short || started.len() == held + 1
            })
            .await;
        let before = floor.started();
        drop(waits);
        floor.open();
        let answers = calls.all().await;
        let next = made(&floor, "next", Size::Long);
        assert_eq!(offload.run("a", next).await, Some(false));
        assert_eq!(answers, [Some(false)]);
        let mut wanted = before;
        wanted.extend(["next".to_owned(), "next to its end".to_owned()]);
        assert_eq!(floor.started(), wanted);
    }
}

/// An asker is kept only while it has a check that holds its turn or waits
/// for it, whether that check is answered or dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gat_002_815_no_asker_is_kept_after_its_checks() {
    let (floor, offload) = (Floor::room(), CheckSlots::new(4));
    let mut calls = Waiting::default();
    let mut waits = Waiting::default();
    calls.call(&offload, "a", made(&floor, "first", Size::Long));
    calls.until(&floor, |started| long(started) == 1).await;
    waits.call(&offload, "a", made(&floor, "second", Size::Long));
    waits.until(&floor, |started| started.len() == 3).await;
    assert_eq!(offload.askers(), 1);
    drop(waits);
    assert_eq!(offload.askers(), 1, "the first still holds its turn");
    floor.open();
    assert_eq!(calls.all().await, [Some(false)]);
    assert_eq!(offload.askers(), 0);
}

/// #846: a check that gives no answer at its end, as one that reached the
/// third count, gives back all it held, as an answered one does: no asker is
/// kept, and every slot and every place for a long check can be taken at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gat_002_846_a_check_with_no_answer_at_its_end_gives_back_all_it_held() {
    for slots in [1, 2, 4] {
        let (floor, offload) = (Floor::room(), CheckSlots::new(slots));
        let long_places = offload.long.available_permits();
        let mut calls = Waiting::default();
        calls.call(&offload, "a", made(&floor, "dear", Size::Dear));
        calls.until(&floor, |started| long(started) == 1).await;
        assert_eq!(offload.askers(), 1, "{slots} slots: it holds its turn");
        assert_eq!(
            offload.slots.available_permits(),
            slots - 1,
            "{slots} slots"
        );
        floor.open();
        assert_eq!(calls.all().await, [None], "{slots} slots");
        assert_eq!(offload.askers(), 0, "{slots} slots: an asker is kept");
        assert_eq!(offload.slots.available_permits(), slots, "a slot is kept");
        assert_eq!(
            offload.long.available_permits(),
            long_places,
            "{slots} slots: a long check's place is kept"
        );
    }
}
