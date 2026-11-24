//! The host's clock, as a trait only (#266).
//!
//! The facade's `callgate::clock` holds the one reader of the system time,
//! and `serve` passes that clock to every part that dates something: run
//! ids, the journal's `at_ms`, the worker's `clock_ms`, approvals, budgets
//! and spans. This crate holds the trait so the journal can take the host's
//! clock without reading the system time itself. Nothing here reads a
//! clock.

use std::fmt;
use std::time::SystemTime;

/// A source of the time of day.
pub trait Clock: Send + Sync + fmt::Debug {
    /// Now, or why it cannot be read.
    fn now(&self) -> Result<SystemTime, String>;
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

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[derive(Debug)]
    struct At(Result<SystemTime, String>);

    impl Clock for At {
        fn now(&self) -> Result<SystemTime, String> {
            self.0.clone()
        }
    }

    #[test]
    fn gat_007_now_ms_reads_the_clock_and_falls_back_to_zero() {
        let at = SystemTime::UNIX_EPOCH + Duration::from_millis(1_935_817_689_000);
        assert_eq!(now_ms(&At(Ok(at))), 1_935_817_689_000);
        assert_eq!(now_ms(&At(Err("unreadable".to_owned()))), 0);
        let before = SystemTime::UNIX_EPOCH - Duration::from_secs(1);
        assert_eq!(now_ms(&At(Ok(before))), 0);
    }
}
