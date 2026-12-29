//! How long datagrams waited in the socket, from the times the system
//! stamps them with.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

/// Turns the time of day at which a datagram arrived into the time it
/// waited.
///
/// The system stamps with the time of day, which someone can set while the
/// datagram waits. A wait that began before the socket was last seen empty
/// shows that, as does one that has yet to begin.
#[derive(Debug)]
pub(super) struct QueueTimer {
    created: Instant,
    /// When the socket was last empty, in nanoseconds after `created`.
    emptied: AtomicU64,
}

impl QueueTimer {
    pub(super) fn new() -> Self {
        Self {
            created: Instant::now(),
            emptied: AtomicU64::new(0),
        }
    }

    /// Notes that the socket had nothing to receive just now.
    pub(super) fn on_empty(&self) {
        let nanos = u64::try_from(self.created.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.emptied.store(nanos, Ordering::Relaxed);
    }

    /// How long a datagram waited that arrived at `arrived` and was received
    /// just now, or `None` if the time of day changed meanwhile.
    pub(super) fn waited(&self, arrived: SystemTime) -> Option<Duration> {
        let waited = SystemTime::now().duration_since(arrived).ok()?;
        let emptied = Duration::from_nanos(self.emptied.load(Ordering::Relaxed));
        let longest = self.created.elapsed().saturating_sub(emptied);
        (waited <= longest).then_some(waited)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::thread::sleep;

    use super::*;

    const STEP: Duration = Duration::from_millis(20);

    #[test]
    fn wait_is_measured_since_the_arrival() {
        let timer = QueueTimer::new();
        let arrived = SystemTime::now();
        sleep(STEP);
        assert!(timer.waited(arrived).unwrap() >= STEP);
    }

    #[test]
    fn impossible_waits_are_unknown() {
        let timer = QueueTimer::new();
        let hour = Duration::from_secs(3_600);
        // The time of day went back, then forward.
        assert_eq!(timer.waited(SystemTime::now() + hour), None);
        assert_eq!(timer.waited(SystemTime::now() - hour), None);

        let arrived = SystemTime::now();
        sleep(STEP);
        timer.on_empty();
        assert_eq!(timer.waited(arrived), None);
        assert!(timer.waited(SystemTime::now()).is_some());
    }
}
