//! The tasks `serve` keeps for its whole life, and how it learns that one
//! ended before its stop (#385).
//!
//! Each such task is either recovered on purpose where it runs, or a member
//! of [`Lifetime`]: its end before the stop ends `serve`. A member is a name
//! and an [`Ended`], which resolves to whether the task panicked. A
//! `JoinHandle` becomes an [`Ended`] where the member is added
//! ([`Ended::watch`]), so the set never holds a `JoinError`, whose text
//! carries a panicked task's payload (#43).

use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::{mpsc, watch};
use tokio::task::{AbortHandle, JoinHandle};

/// The test hook `CALLGATE_TEST_HOLD_RUNTIME=<dir>` (#682): in builds with
/// test hooks, holds one of `runtime`'s blocking threads until `<dir>/go`
/// exists, at most 120 s, and returns once it is held and `<dir>/held` says
/// so. A command that waits for its runtime's threads when it ends then does
/// not exit. In other builds it does nothing.
#[doc(hidden)]
pub fn test_hold_runtime(runtime: &tokio::runtime::Handle) {
    #[cfg(feature = "test-hooks")]
    if let Some(dir) = std::env::var_os("CALLGATE_TEST_HOLD_RUNTIME") {
        let dir = std::path::PathBuf::from(dir);
        let (held, is_held) = std::sync::mpsc::channel();
        runtime.spawn_blocking(move || {
            std::fs::write(dir.join("held"), b"").expect("CALLGATE_TEST_HOLD_RUNTIME's directory");
            let _ = held.send(());
            let began = std::time::Instant::now();
            while !dir.join("go").exists() && began.elapsed() < std::time::Duration::from_secs(120)
            {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        });
        let _ = is_held.recv();
    }
    #[cfg(not(feature = "test-hooks"))]
    let _ = runtime;
}

/// The test hook `CALLGATE_TEST_WORKER_STACK=<bytes>` (#783): in builds
/// with test hooks, the size of the stack of each thread a command's
/// runtime starts, in place of the command's own, so a test runs `serve`'s
/// deepest paths on a smaller stack and a path that grew past it fails that
/// test. A value that is not a number of bytes panics: the test that set it
/// is wrong. In other builds it is `None`.
#[doc(hidden)]
#[must_use]
pub fn test_worker_stack() -> Option<usize> {
    #[cfg(feature = "test-hooks")]
    if let Some(bytes) = std::env::var_os("CALLGATE_TEST_WORKER_STACK") {
        let bytes = bytes.to_str().and_then(|bytes| bytes.parse().ok());
        return Some(bytes.expect("CALLGATE_TEST_WORKER_STACK is a number of bytes"));
    }
    None
}

/// How a task ended, once it has: `true` when it panicked.
#[derive(Clone, Debug)]
pub struct Ended(watch::Receiver<Option<bool>>);

impl Ended {
    /// The end of `ended`, a future that resolves to whether its task
    /// panicked: a task of its own awaits it. If that task is dropped
    /// without a value (its runtime shut down), the end reads as "ended
    /// early", not panicked, so nothing waits on it for good.
    pub fn of(ended: impl Future<Output = bool> + Send + 'static) -> Ended {
        let (sender, receiver) = watch::channel(None);
        tokio::spawn(async move {
            let panicked = ended.await;
            let _ = sender.send(Some(panicked));
        });
        Ended(receiver)
    }

    /// Watches `handle`: a task of its own awaits it and keeps only whether
    /// it panicked. The caller keeps the [`AbortHandle`] to stop the task,
    /// and waits for its end on the [`Ended`], never on the handle.
    pub fn watch<T: Send + 'static>(handle: JoinHandle<T>) -> (AbortHandle, Ended) {
        let abort = handle.abort_handle();
        let ended = Ended::of(async move {
            match handle.await {
                Ok(_) => false,
                Err(joined) => joined.is_panic(),
            }
        });
        (abort, ended)
    }

    /// Waits until the task has ended; `true` when it panicked. If the task
    /// that watches it is gone without saying (its runtime shut down), it
    /// counts as ended, not panicked.
    pub async fn wait(mut self) -> bool {
        match self.0.wait_for(Option::is_some).await {
            Ok(ended) => ended.unwrap_or(false),
            Err(_) => false,
        }
    }

    /// Whether the task has ended.
    pub fn has_ended(&self) -> bool {
        self.0.borrow().is_some()
    }
}

/// The members of `serve`'s set: each one's end before the stop ends
/// `serve` (#385). Members may join after the start (the health checks
/// start with the first server's lease), through [`Lifetime::add`].
#[derive(Clone, Debug)]
pub struct Lifetime {
    ends: mpsc::UnboundedSender<(&'static str, bool)>,
    names: Arc<Mutex<Vec<&'static str>>>,
}

/// The receiving side of a [`Lifetime`]: the first member's end.
#[derive(Debug)]
pub struct FirstEnd(mpsc::UnboundedReceiver<(&'static str, bool)>);

impl Lifetime {
    /// An empty set, and where its first end is read.
    pub fn new() -> (Lifetime, FirstEnd) {
        let (ends, first) = mpsc::unbounded_channel();
        (
            Lifetime {
                ends,
                names: Arc::new(Mutex::new(Vec::new())),
            },
            FirstEnd(first),
        )
    }

    /// Adds the task `name`, whose end `ended` resolves to: `true` when it
    /// panicked. Any future of `bool` joins the set (the journal's are
    /// plain futures); the set makes the [`Ended`] itself.
    pub fn add(&self, name: &'static str, ended: impl Future<Output = bool> + Send + 'static) {
        self.names
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(name);
        tracing::debug!(member = name, "a task kept for serve's life joined its set");
        let ended = Ended::of(ended);
        let ends = self.ends.clone();
        tokio::spawn(async move {
            let panicked = ended.wait().await;
            let _ = ends.send((name, panicked));
        });
    }

    /// The members' names, in the order they were added.
    pub fn names(&self) -> Vec<&'static str> {
        self.names
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl FirstEnd {
    /// The first member to end: its name, and whether it panicked. Pending
    /// for ever while none has, and once every [`Lifetime`] is dropped.
    pub async fn wait(&mut self) -> (&'static str, bool) {
        match self.0.recv().await {
            Some(first) => first,
            None => std::future::pending().await,
        }
    }
}

/// The line `serve` writes when member `name` ended before its stop: never
/// a `JoinError`'s text (#43).
pub fn ended_line(name: &str, panicked: bool) -> String {
    if panicked {
        format!(
            "{name} stopped: {}",
            callgate_proto::text::join_error_text(true)
        )
    } else {
        format!("{name} stopped: it ended early")
    }
}
