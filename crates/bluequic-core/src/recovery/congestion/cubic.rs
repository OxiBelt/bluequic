//! CUBIC (RFC 9438), with HyStart++ for the first slow start (RFC 9406).

use core::time::Duration;

use super::hystart::{CSS_GROWTH_DIVISOR, Growth, HyStart};
use super::pacer::rate_of;
use super::{Acked, Cause, Controller, MAX_WINDOW, Signal, initial_window, min_window};
#[cfg(feature = "qlog")]
use super::{Traits, classic_state};
use crate::time::Instant;

/// The multiplicative decrease (RFC 9438 §4.6).
const BETA: f64 = 0.7;
/// How aggressive the growth is, in datagrams per second³ (RFC 9438 §5.1).
const C: f64 = 0.4;
/// The additive increase that is as fast as that of Reno (RFC 9438 §4.3).
const ALPHA: f64 = 3.0 * (1.0 - BETA) / (1.0 + BETA);
/// The highest exponent of the time to wait at the smallest window.
const MAX_BACKOFF: u32 = 6;

/// A stage of congestion avoidance.
#[derive(Clone, Copy, Debug)]
struct Epoch {
    /// When it started, later by the time in which the window was not used.
    start: Instant,
    /// How many seconds it takes to come back to `w_max`.
    k: f64,
    /// The window that Reno would have.
    w_est: f64,
    /// Since when the application has not enough data to use the window.
    paused: Option<Instant>,
}

/// What a loss changes, to restore it if the packets were only late.
#[derive(Clone, Debug)]
struct State {
    window: f64,
    /// The slow start threshold, infinite at first.
    threshold: f64,
    /// The window before the last reduction, or a lower one if it went down
    /// repeatedly.
    w_max: f64,
    /// The window when `threshold` was set.
    prior: f64,
    epoch: Option<Epoch>,
    /// When the current or last recovery period started.
    recovery_start: Option<Instant>,
    /// Exists during the first slow start.
    hystart: Option<HyStart>,
}

/// The state of CUBIC. Sizes are in bytes, but fractions add up.
#[derive(Clone, Debug)]
pub(super) struct Cubic {
    state: State,
    undo: Option<State>,
    /// When the next datagram may leave although the window has reached its
    /// minimum, and how often that came in a row.
    held_until: Option<Instant>,
    holds: u32,
    max_datagram_size: f64,
}

impl Cubic {
    pub(super) fn new(max_datagram_size: u64) -> Self {
        Self {
            state: State {
                window: initial_window(max_datagram_size) as f64,
                threshold: f64::INFINITY,
                w_max: 0.0,
                prior: 0.0,
                epoch: None,
                recovery_start: None,
                hystart: Some(HyStart::new()),
            },
            undo: None,
            held_until: None,
            holds: 0,
            max_datagram_size: max_datagram_size as f64,
        }
    }

    /// The window that the cubic function gives after `t` seconds (RFC 9438
    /// §4.2).
    fn w_cubic(&self, epoch: &Epoch, t: f64) -> f64 {
        let t = t - epoch.k;
        C * t * t * t * self.max_datagram_size + self.state.w_max
    }

    /// Grows the window in congestion avoidance.
    fn avoid_congestion(&mut self, ack: &Acked<'_>, acked: f64) {
        let size = self.max_datagram_size;
        let mut epoch = match self.state.epoch {
            Some(epoch) => epoch,
            None => {
                let window = self.state.window;
                // After slow start or a timeout, this is the plateau.
                self.state.w_max = self.state.w_max.max(window);
                Epoch {
                    start: ack.now,
                    k: cube_root((self.state.w_max - window) / (C * size)),
                    w_est: window,
                    paused: None,
                }
            }
        };
        let state = &self.state;
        let window = state.window;
        // The part of a window that is acknowledged (erratum 9186).
        let part = (acked / window).min(1.0);
        let alpha = if epoch.w_est >= state.prior {
            1.0
        } else {
            ALPHA
        };
        epoch.w_est += alpha * part * size;

        let t = (ack.now - epoch.start).as_secs_f64();
        let window = if self.w_cubic(&epoch, t) < epoch.w_est {
            window.max(epoch.w_est)
        } else {
            let target = self.w_cubic(&epoch, t + ack.smoothed_rtt.as_secs_f64());
            window + (target.clamp(window, 1.5 * window) - window) * part
        };
        self.state.window = window.min(MAX_WINDOW as f64);
        self.state.epoch = Some(epoch);
    }

    /// Goes from the first slow start to congestion avoidance without a loss
    /// (RFC 9438 §4.10).
    fn end_slow_start(&mut self) {
        let state = &mut self.state;
        state.hystart = None;
        state.threshold = state.window;
        state.prior = state.window;
        state.epoch = None;
    }
}

impl Controller for Cubic {
    fn window(&self) -> u64 {
        self.state.window as u64
    }

    fn slow_start_threshold(&self) -> Option<u64> {
        let threshold = self.state.threshold;
        threshold.is_finite().then_some(threshold as u64)
    }

    fn pacing_rate(&self, smoothed_rtt: Duration) -> u64 {
        rate_of(self.window() * 5 / 4, smoothed_rtt)
    }

    fn held_until(&self) -> Option<Instant> {
        self.held_until
    }

    fn set_max_datagram_size(&mut self, size: u64) {
        let old = self.max_datagram_size;
        self.max_datagram_size = size as f64;
        // What would be restored has the old size.
        self.undo = None;
        let state = &mut self.state;
        // The cubic function counts in datagrams, so it starts again.
        state.epoch = None;
        let is_initial = state.window as u64 == initial_window(old as u64);
        if is_initial && state.threshold.is_infinite() {
            state.window = initial_window(size) as f64;
        }
        let was_below = state.window < 2.0 * old;
        let min = if was_below { size } else { min_window(size) };
        state.window = state.window.max(min as f64);
    }

    /// The time without enough data does not count (RFC 9438 §4.2, §5.8).
    fn set_app_limited(&mut self, now: Instant, app_limited: bool, _in_flight: u64) {
        let Some(epoch) = &mut self.state.epoch else {
            return;
        };
        if app_limited {
            epoch.paused.get_or_insert(now);
        } else if let Some(paused) = epoch.paused.take() {
            epoch.start += now.saturating_duration_since(paused);
        }
    }

    fn restart(&mut self) {
        // Nobody knows how long the path was not in use.
        self.state.epoch = None;
    }

    fn on_ack(&mut self, ack: &Acked<'_>) {
        let start = self.state.recovery_start;
        let counts = |sent: &Instant| start.is_none_or(|start| *sent > start);
        let packets = ack.packets.iter().filter(|packet| counts(&packet.sent));
        let acked: u64 = packets.map(|packet| packet.size).sum();

        let mut growth = Growth::Full;
        let newest = ack.packets.iter().map(|packet| packet.sent).max();
        if let Some(hystart) = &mut self.state.hystart
            && let Some(newest) = newest
        {
            growth = hystart.on_ack(ack.now, newest, ack.rtt);
        }
        if growth == Growth::Done {
            self.end_slow_start();
        }
        if acked == 0 {
            return;
        }
        // Something that left after the last mark arrived without one.
        self.holds = 0;
        if ack.app_limited {
            return;
        }
        let state = &mut self.state;
        if state.window < state.threshold {
            let acked = match growth {
                Growth::Conservative => acked / CSS_GROWTH_DIVISOR,
                _ => acked,
            };
            let window = state.window + acked as f64;
            state.window = window.min(state.threshold).min(MAX_WINDOW as f64);
        } else {
            self.avoid_congestion(ack, acked as f64);
        }
    }

    fn on_congestion(&mut self, signal: &Signal<'_>) -> bool {
        let start = self.state.recovery_start;
        if start.is_some_and(|start| signal.sent <= start) {
            return false;
        }
        let size = self.max_datagram_size;
        self.undo = matches!(signal.cause, Cause::Loss(_)).then(|| self.state.clone());
        let state = &mut self.state;
        let window = state.window;
        if matches!(signal.cause, Cause::Ecn(_)) && window <= size {
            // The window cannot tell to send less than this any more (RFC
            // 9438 §4.6, RFC 3168 §6.1.2).
            let wait = signal.pto.saturating_mul(1 << self.holds.min(MAX_BACKOFF));
            self.held_until = Some(signal.now + wait);
            self.holds += 1;
        }
        // Fast convergence (RFC 9438 §4.7).
        state.w_max = if window < state.w_max {
            window * (1.0 + BETA) / 2.0
        } else {
            window
        };
        state.prior = window;
        let min = match signal.cause {
            Cause::Loss(_) => 2.0 * size,
            Cause::Ecn(_) => size,
        };
        // A loss at the smallest window does not raise it.
        state.window = (window * BETA).max(min).min(window.max(size));
        state.threshold = (window * BETA).max(2.0 * size);
        state.epoch = None;
        state.recovery_start = Some(signal.now);
        state.hystart = None;
        true
    }

    /// RFC 9438 §4.9.2.
    fn on_spurious_loss(&mut self) {
        if let Some(undo) = self.undo.take()
            && self.state.window < self.state.prior
        {
            self.state = undo;
        }
    }

    /// RFC 9438 §4.8.
    fn on_persistent_congestion(&mut self, _now: Instant, _in_flight: u64) {
        self.undo = None;
        let state = &mut self.state;
        state.window = 2.0 * self.max_datagram_size;
        state.w_max = 0.0;
        state.epoch = None;
        state.recovery_start = None;
        state.hystart = None;
    }

    #[cfg(feature = "qlog")]
    fn traits(&self) -> Traits {
        Traits {
            name: "cubic",
            min_window: min_window(self.max_datagram_size as u64),
            loss_reduction: BETA,
        }
    }

    #[cfg(feature = "qlog")]
    fn state_name(&self, newest_acked: Option<Instant>) -> &'static str {
        let state = &self.state;
        let is_slow_start = state.window < state.threshold;
        let hystart = state.hystart.as_ref().filter(|_| is_slow_start);
        if hystart.is_some_and(HyStart::is_conservative) {
            return "conservative_slow_start";
        }
        classic_state(state.recovery_start, newest_acked, is_slow_start)
    }
}

/// The cube root of a number that is not negative. `core` has none.
fn cube_root(value: f64) -> f64 {
    if value <= 0.0 {
        return 0.0;
    }
    // A third of the exponent is near, and each step doubles the digits.
    let mut root = f64::from_bits(value.to_bits() / 3 + 0x2a9f_7893_0000_0000);
    for _ in 0..4 {
        root = (2.0 * root + value / (root * root)) / 3.0;
    }
    root
}

#[cfg(test)]
mod tests;
