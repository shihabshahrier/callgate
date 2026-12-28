//! Test hooks for `serve`'s set (#385): each task it keeps for its whole
//! life can be made to panic as it starts, and one health check can panic
//! once. They act only in test-hooks builds, and only when their variable
//! is set; elsewhere each does nothing.

/// `CALLGATE_TEST_PANIC_MEMBER=<member>` (test-hooks builds only, #385):
/// the task called `member` panics as it starts, so its end ends `serve`.
/// The members: `http-listener`, `callback-listener`, `telemetry-exporter`
/// and `health-checks`.
#[doc(hidden)]
pub fn panic_member_if_asked(member: &str) {
    #[cfg(feature = "test-hooks")]
    if std::env::var("CALLGATE_TEST_PANIC_MEMBER").as_deref() == Ok(member) {
        panic!("the {member} test hook panics");
    }
    #[cfg(not(feature = "test-hooks"))]
    let _ = member;
}

/// `CALLGATE_TEST_PANIC_MEMBER=health-check` (test-hooks builds only, #385
/// row 10b): the process's first health check panics, and the later ones
/// run as usual.
pub(crate) fn panic_first_check_if_asked() {
    #[cfg(feature = "test-hooks")]
    {
        static PANICKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if std::env::var("CALLGATE_TEST_PANIC_MEMBER").as_deref() == Ok("health-check")
            && !PANICKED.swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            panic!("the health check's test hook panics");
        }
    }
}

/// `CALLGATE_TEST_HEALTH_MS=<ms>` (test-hooks builds only, #385 row 10b):
/// the health checks' interval, for a process that cannot set it through
/// [`Dispatcher::with_health_interval`](crate::Dispatcher::with_health_interval)
/// (`serve`). `None` when it is not set.
pub(crate) fn health_interval() -> Option<std::time::Duration> {
    #[cfg(feature = "test-hooks")]
    if let Some(ms) = std::env::var("CALLGATE_TEST_HEALTH_MS")
        .ok()
        .and_then(|ms| ms.parse::<u64>().ok())
    {
        return Some(std::time::Duration::from_millis(ms));
    }
    None
}
