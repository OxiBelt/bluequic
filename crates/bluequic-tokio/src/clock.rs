//! Tokio's clock as the transport counts it.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bluequic_core::Instant;
use tokio::time;

/// The clock of an endpoint and all its connections, which share its origin.
///
/// It follows `tokio::time`, so tests can pause it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Clock {
    origin: time::Instant,
}

impl Clock {
    pub(crate) fn new() -> Self {
        Self {
            origin: time::Instant::now(),
        }
    }

    pub(crate) fn now(self) -> Instant {
        Instant::from_origin(self.origin.elapsed())
    }

    /// The time of day at the origin, as Unix time.
    pub(crate) fn unix_time_of_origin(self) -> Duration {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        now.unwrap_or_default()
            .saturating_sub(self.origin.elapsed())
    }

    /// The instant on Tokio's clock, or one far away if it does not fit.
    pub(crate) fn to_tokio(self, instant: Instant) -> time::Instant {
        const FAR: Duration = Duration::from_secs(60 * 60 * 24 * 365);
        self.origin
            .checked_add(instant.since_origin())
            .unwrap_or_else(|| time::Instant::now() + FAR)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn follows_the_clock_of_tokio() {
        let clock = Clock::new();
        time::advance(Duration::from_secs(3)).await;
        let now = clock.now();
        assert_eq!(now.since_origin(), Duration::from_secs(3));
        assert_eq!(clock.to_tokio(now), time::Instant::now());
    }

    #[tokio::test]
    async fn knows_the_time_of_day_at_its_origin() {
        let before = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let clock = Clock::new();
        time::sleep(Duration::from_millis(30)).await;
        let origin = clock.unix_time_of_origin();
        let off = origin.abs_diff(before);
        assert!(off < Duration::from_millis(25), "{off:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_beyond_the_clock_is_far_away() {
        let clock = Clock::new();
        let never = clock.to_tokio(Instant::from_origin(Duration::MAX));
        assert!(never > time::Instant::now() + Duration::from_secs(3_600));
    }
}
