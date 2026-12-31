//! The tasks a journal keeps for its whole life (#385): its writer, and the
//! supervisor of its checkpoints. Neither can be done without, so each says
//! when it has ended, however it did, and a process waits for that with
//! [`Journal::tasks`](crate::Journal::tasks).

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::sync::watch;

/// A future that ends once a task has ended: `true` when the task panicked.
pub type TaskEnd = Pin<Box<dyn Future<Output = bool> + Send>>;

/// How a [`Watched`] task ended, for as many as wait: `None` while it runs,
/// then whether it panicked.
#[derive(Debug, Clone)]
pub(crate) struct Ended(watch::Receiver<Option<bool>>);

impl Ended {
    /// Ends once the task has.
    pub(crate) fn wait(&self) -> TaskEnd {
        let mut ended = self.0.clone();
        Box::pin(async move {
            // A sender gone with nothing said is an end too.
            ended
                .wait_for(Option::is_some)
                .await
                .is_ok_and(|ended| *ended == Some(true))
        })
    }
}

/// A task's future, and what is done at its end: whether it returns,
/// panics, is cancelled, or goes with its runtime.
///
/// A panic is known by the poll it left, not by whether the thread is
/// panicking: a task that is dropped while another panic unwinds did not
/// panic itself.
pub(crate) struct Watched {
    /// `None` once it is dropped.
    task: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    /// Set for the length of each poll, so still set after one that
    /// panicked.
    polling: bool,
    at_end: Box<dyn Fn() + Send>,
    ended: watch::Sender<Option<bool>>,
}

impl fmt::Debug for Watched {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Watched")
            .field("polling", &self.polling)
            .finish_non_exhaustive()
    }
}

impl Watched {
    /// `task`, with `at_end` called once it is gone. `at_end` runs in a
    /// `Drop`, during a panic too, so it must not panic.
    pub(crate) fn new(
        task: impl Future<Output = ()> + Send + 'static,
        at_end: impl Fn() + Send + 'static,
    ) -> (Self, Ended) {
        let (ended, end) = watch::channel(None);
        let watched = Self {
            task: Some(Box::pin(task)),
            polling: false,
            at_end: Box::new(at_end),
            ended,
        };
        (watched, Ended(end))
    }
}

impl Future for Watched {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.polling = true;
        let polled = match self.task.as_mut() {
            Some(task) => task.as_mut().poll(cx),
            None => Poll::Ready(()),
        };
        self.polling = false;
        polled
    }
}

impl Drop for Watched {
    fn drop(&mut self) {
        // The task's own state goes first, so nothing it held is held when
        // the end is dealt with. After a panic it holds nothing any more.
        self.task = None;
        (self.at_end)();
        self.ended.send_replace(Some(self.polling));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ends a task by dropping it while its thread unwinds from a panic of
    /// something else: it did not panic.
    #[test]
    fn jrn_001_a_task_dropped_by_another_panic_did_not_panic() {
        let (watched, ended) = Watched::new(std::future::pending(), || {});
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _watched = watched;
            panic!("not the task's");
        }));
        assert!(unwound.is_err());
        assert_eq!(*ended.0.borrow(), Some(false));
    }
}
