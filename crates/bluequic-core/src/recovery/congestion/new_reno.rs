//! NewReno (RFC 9002 §7.3).

use core::time::Duration;

use super::pacer::rate_of;
use super::{Acked, Controller, MAX_WINDOW, Packet, Signal, initial_window, min_window};
#[cfg(feature = "qlog")]
use super::{Traits, classic_state};
use crate::time::Instant;

/// The state of NewReno. Sizes are in bytes.
#[derive(Clone, Debug)]
pub(super) struct NewReno {
    window: u64,
    /// The slow start threshold.
    threshold: u64,
    /// When the current or last recovery period started.
    recovery_start: Option<Instant>,
    /// Bytes acknowledged toward the next increase in congestion avoidance.
    acked: u64,
    max_datagram_size: u64,
}

impl NewReno {
    pub(super) fn new(max_datagram_size: u64) -> Self {
        Self {
            window: initial_window(max_datagram_size),
            threshold: u64::MAX,
            recovery_start: None,
            acked: 0,
            max_datagram_size,
        }
    }

    fn in_recovery(&self, sent: Instant) -> bool {
        self.recovery_start.is_some_and(|start| sent <= start)
    }
}

impl Controller for NewReno {
    fn window(&self) -> u64 {
        self.window
    }

    fn slow_start_threshold(&self) -> Option<u64> {
        Some(self.threshold).filter(|threshold| *threshold != u64::MAX)
    }

    fn pacing_rate(&self, smoothed_rtt: Duration) -> u64 {
        // 5/4 of the window for each round trip (RFC 9002 §7.7).
        rate_of(self.window * 5 / 4, smoothed_rtt)
    }

    fn set_max_datagram_size(&mut self, size: u64) {
        let had_initial = self.window == initial_window(self.max_datagram_size);
        self.max_datagram_size = size;
        if had_initial && self.threshold == u64::MAX {
            self.window = initial_window(size);
        }
        self.window = self.window.max(min_window(size));
    }

    fn on_ack(&mut self, ack: &Acked<'_>) {
        if ack.app_limited {
            return;
        }
        for Packet { sent, size, .. } in ack.packets {
            if self.in_recovery(*sent) {
                continue;
            }
            if self.window < self.threshold {
                self.window += size;
            } else {
                // One datagram for each window acknowledged (RFC 3465 §2.1).
                self.acked += size;
                if self.acked >= self.window {
                    self.acked -= self.window;
                    self.window += self.max_datagram_size;
                }
            }
            self.window = self.window.min(MAX_WINDOW);
        }
    }

    fn on_congestion(&mut self, signal: &Signal<'_>) -> bool {
        if self.in_recovery(signal.sent) {
            return false;
        }
        self.recovery_start = Some(signal.now);
        self.threshold = self.window / 2;
        self.window = self.threshold.max(min_window(self.max_datagram_size));
        self.acked = 0;
        true
    }

    fn on_persistent_congestion(&mut self, _now: Instant, _in_flight: u64) {
        self.window = min_window(self.max_datagram_size);
        self.recovery_start = None;
        self.acked = 0;
    }

    #[cfg(feature = "qlog")]
    fn traits(&self) -> Traits {
        Traits {
            name: "newreno",
            min_window: min_window(self.max_datagram_size),
            loss_reduction: 0.5,
        }
    }

    #[cfg(feature = "qlog")]
    fn state_name(&self, newest_acked: Option<Instant>) -> &'static str {
        let is_slow_start = self.window < self.threshold;
        classic_state(self.recovery_start, newest_acked, is_slow_start)
    }
}
