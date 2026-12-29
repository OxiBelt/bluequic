//! Extensible priorities (RFC 9218).

/// The priority of a response (RFC 9218 §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Priority {
    urgency: u8,
    incremental: bool,
}

impl Priority {
    /// The lowest urgency, for work in the background that no user waits for.
    pub const BACKGROUND: u8 = 7;

    /// A priority. `urgency` goes from 0, the most urgent, to 7; higher values
    /// count as 7. `incremental` tells that the client can use a part of the
    /// response before the rest arrives, so that such responses should
    /// share the bandwidth.
    pub const fn new(urgency: u8, incremental: bool) -> Self {
        let urgency = if urgency > 7 { 7 } else { urgency };
        Self {
            urgency,
            incremental,
        }
    }

    /// The urgency, from 0 to 7. Lower values go first.
    pub const fn urgency(self) -> u8 {
        self.urgency
    }

    /// Whether the response is useful in parts.
    pub const fn is_incremental(self) -> bool {
        self.incremental
    }
}

impl Default for Priority {
    /// Urgency 3, not incremental.
    fn default() -> Self {
        Self::new(3, false)
    }
}
