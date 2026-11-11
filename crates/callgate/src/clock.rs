//! The host's clock (#206, ruling 1).
//!
//! Everything in `serve` that needs the time of day reads it through one
//! [`Clock`]. Policy evaluation never does: the host reads the clock and
//! passes facts (a budget is spent, a window resets at) to the gate.
//!
//! Builds with the `test-hooks` feature read `CALLGATE_TEST_CLOCK=<file>`:
//! "now" is that file's content, as RFC 3339, on every reading, so a test
//! moves time by rewriting the file. Release builds have no such hook.

use std::fmt;
use std::sync::Arc;
use std::time::SystemTime;

/// A source of the time of day.
pub trait Clock: Send + Sync + fmt::Debug {
    /// Now, or why it cannot be read.
    fn now(&self) -> Result<SystemTime, String>;
}

/// The operating system's clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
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

/// Now on `clock`, in milliseconds since the Unix epoch; 0 when it cannot be
/// read or is before 1970.
pub fn now_ms(clock: &dyn Clock) -> u64 {
    clock
        .now()
        .ok()
        .and_then(|at| at.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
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
            Ok(SystemTime::from(at))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gat_007_milliseconds_print_as_rfc_3339() {
        assert_eq!(rfc3339_ms(1_762_776_060_000), "2025-11-10T12:01:00.000Z");
        let now = SystemTime::now();
        assert!(unix_ms(now) > 1_700_000_000_000);
    }
}
