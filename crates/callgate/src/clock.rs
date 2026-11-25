//! The host's clock (#206, ruling 1).
//!
//! Everything in `serve` that needs the time of day reads it through one
//! [`Clock`] (#266): run ids, the journal's `at_ms`, the worker's
//! `clock_ms`, approvals and their channels, budget windows and spans, so
//! under the test clock they agree. [`SystemClock`] is the one reader of the
//! system time in callgate, callgate-journal and callgate-exec. Policy
//! evaluation never reads a clock: the host reads it and passes facts (a
//! budget is spent, a window resets at) to the gate.
//!
//! Builds with the `test-hooks` feature read `CALLGATE_TEST_CLOCK=<file>`:
//! "now" is that file's content, as RFC 3339, on every reading, so a test
//! moves time by rewriting the file. Release builds have no such hook.

use std::sync::Arc;
use std::time::SystemTime;

pub use callgate_proto::clock::{Clock, now_ms};

/// The operating system's clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    // The one reader of the system time in callgate, callgate-journal and
    // callgate-exec; their clippy.toml refuses it everywhere else (#266).
    #[allow(clippy::disallowed_methods)]
    fn now(&self) -> Result<SystemTime, String> {
        Ok(SystemTime::now())
    }
}

/// The clock `serve` uses: the system's, or in test builds the file
/// `CALLGATE_TEST_CLOCK` names.
pub fn from_env() -> Arc<dyn Clock> {
    #[cfg(feature = "test-hooks")]
    if let Some(path) = std::env::var_os("CALLGATE_TEST_CLOCK") {
        return Arc::new(test_clock::FileClock::new(path.into()));
    }
    Arc::new(SystemClock)
}

/// Milliseconds since the Unix epoch.
pub fn unix_ms(at: SystemTime) -> i64 {
    match at.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(after) => i64::try_from(after.as_millis()).unwrap_or(i64::MAX),
        Err(before) => -i64::try_from(before.duration().as_millis()).unwrap_or(i64::MAX),
    }
}

/// `ms` since the Unix epoch as RFC 3339 in UTC, to the millisecond.
pub fn rfc3339_ms(ms: i64) -> String {
    match jiff::Timestamp::from_millisecond(ms) {
        Ok(at) => format!("{at:.3}"),
        Err(_) => ms.to_string(),
    }
}

#[cfg(feature = "test-hooks")]
mod test_clock {
    use std::path::PathBuf;
    use std::time::SystemTime;

    use super::Clock;

    /// "Now" is the RFC 3339 time in a file, read on every reading.
    #[derive(Debug)]
    pub(super) struct FileClock {
        path: PathBuf,
    }

    impl FileClock {
        pub(super) fn new(path: PathBuf) -> FileClock {
            FileClock { path }
        }
    }

    impl Clock for FileClock {
        fn now(&self) -> Result<SystemTime, String> {
            let text = std::fs::read_to_string(&self.path)
                .map_err(|error| format!("the test clock {}: {error}", self.path.display()))?;
            let at: jiff::Timestamp = text.trim().parse().map_err(|error| {
                format!(
                    "the test clock {} is not RFC 3339: {error}",
                    self.path.display()
                )
            })?;
            SystemTime::try_from(at).map_err(|error| {
                format!(
                    "the test clock {} is out of this system's range: {error}",
                    self.path.display()
                )
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gat_007_milliseconds_print_as_rfc_3339() {
        assert_eq!(rfc3339_ms(1_762_776_060_000), "2025-11-10T12:01:00.000Z");
        let now = SystemClock.now().expect("the system clock");
        assert!(unix_ms(now) > 1_700_000_000_000);
    }
}
