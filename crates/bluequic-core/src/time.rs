//! Time as the caller tells it.

use core::ops::{Add, AddAssign, Sub};
use core::time::Duration;

/// A point on the caller's monotonic clock.
///
/// The transport reads no clock: every call that depends on time takes the
/// current instant. An instant is a duration since an origin the caller
/// chooses (for example when it created the endpoint). Instants of one
/// endpoint and its connections must share an origin and must not go
/// backwards; an earlier instant than one already seen is treated as no time
/// having passed.
///
/// Arithmetic saturates, so no peer-influenced timeout can panic.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant(Duration);

impl Instant {
    /// The instant `elapsed` after the caller's origin.
    pub const fn from_origin(elapsed: Duration) -> Self {
        Self(elapsed)
    }

    /// The time since the caller's origin.
    pub const fn since_origin(self) -> Duration {
        self.0
    }

    /// The time from `earlier` to `self`, or zero if `earlier` is later.
    pub const fn saturating_duration_since(self, earlier: Self) -> Duration {
        self.0.saturating_sub(earlier.0)
    }
}

impl Add<Duration> for Instant {
    type Output = Self;

    fn add(self, rhs: Duration) -> Self {
        Self(self.0.saturating_add(rhs))
    }
}

impl AddAssign<Duration> for Instant {
    fn add_assign(&mut self, rhs: Duration) {
        *self = *self + rhs;
    }
}

impl Sub<Duration> for Instant {
    type Output = Self;

    fn sub(self, rhs: Duration) -> Self {
        Self(self.0.saturating_sub(rhs))
    }
}

impl Sub for Instant {
    type Output = Duration;

    fn sub(self, rhs: Self) -> Duration {
        self.saturating_duration_since(rhs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arithmetic_saturates() {
        let start = Instant::from_origin(Duration::from_secs(1));
        assert_eq!(start - Duration::from_secs(2), Instant::default());
        assert_eq!(Instant::default() - start, Duration::ZERO);
        assert_eq!((start + Duration::MAX).since_origin(), Duration::MAX);
    }
}
