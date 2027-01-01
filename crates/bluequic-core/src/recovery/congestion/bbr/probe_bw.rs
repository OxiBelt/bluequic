//! ProbeBW: the cycle in which BBR looks for more bandwidth
//! (draft-ietf-ccwg-bbr-07 §5.3.3).

use core::time::Duration;

use super::super::Acked;
use super::{BETA, Bbr, HEADROOM, Sample, State, UNLIMITED, is_inflight_too_high, scale};
use crate::time::Instant;

/// The most round trips between two probes, so that Reno and CUBIC get their
/// share of slow networks.
const MAX_ROUNDS: u64 = 63;

/// The state of the cycle.
#[derive(Clone, Copy, Debug)]
pub(super) struct Cycle {
    start: Instant,
    /// How long to wait before the next probe.
    pub(super) wait: Duration,
    rounds_since_probe: u64,
    /// Whether the acknowledgments of the last probe still arrive.
    pub(super) is_stopping: bool,
    /// Whether losses are the result of a probe.
    pub(super) checks_loss: bool,
    /// Whether the last probe lost too much, and whether this one ended
    /// early because of that.
    was_too_high: bool,
    was_precautionary: bool,
    /// How `inflight_longterm` grows: how often it got faster, how much has to
    /// arrive for each datagram, and how much did.
    up_rounds: u32,
    pub(super) acked_per_datagram: u64,
    up_acked: u64,
}

impl Default for Cycle {
    fn default() -> Self {
        Self {
            start: Instant::default(),
            wait: Duration::ZERO,
            rounds_since_probe: 0,
            is_stopping: false,
            checks_loss: false,
            was_too_high: false,
            was_precautionary: false,
            up_rounds: 0,
            acked_per_datagram: UNLIMITED,
            up_acked: 0,
        }
    }
}

impl Cycle {
    pub(super) const fn on_round(&mut self) {
        self.rounds_since_probe += 1;
    }
}

impl Bbr {
    pub(super) fn start_probe_down(&mut self, now: Instant) {
        let round = &mut self.loss_round;
        round.has_loss = false;
        round.losses = 0;
        round.bw_latest = 0;
        round.inflight_latest = 0;
        let random = self.next_random();
        self.cycle.rounds_since_probe = random & 1;
        self.cycle.wait =
            Duration::from_secs(2) + Duration::from_nanos((random >> 1) % 1_000_000_000);
        self.cycle.acked_per_datagram = UNLIMITED;
        self.cycle.start = now;
        self.cycle.is_stopping = true;
        self.start_round();
        self.state = State::ProbeDown;
    }

    pub(super) fn start_probe_refill(&mut self) {
        self.reset_short_term();
        self.cycle.up_rounds = 0;
        self.cycle.up_acked = 0;
        self.cycle.was_precautionary = false;
        self.cycle.is_stopping = false;
        self.start_round();
        self.state = State::ProbeRefill;
    }

    pub(super) fn start_probe_up(&mut self, sample: &Sample) {
        self.start_round();
        self.full_bw.reset(sample.rate);
        self.state = State::ProbeUp;
        self.raise_slope();
    }

    /// Advances the cycle with an ACK frame.
    pub(super) fn update_probe_bw(&mut self, ack: &Acked<'_>, sample: &Sample) {
        if !self.full_bw.reached || self.adapt_long_term_model(sample) {
            return;
        }
        match self.state {
            State::ProbeDown => {
                if !self.probe_if_due(ack.now) && self.is_time_to_cruise(ack.in_flight) {
                    self.state = State::ProbeCruise;
                }
            }
            State::ProbeCruise => {
                self.probe_if_due(ack.now);
            }
            State::ProbeRefill => {
                if self.rounds.is_start {
                    self.cycle.checks_loss = true;
                    self.start_probe_up(sample);
                }
            }
            State::ProbeUp => {
                if self.is_time_to_go_down(ack.in_flight, sample) {
                    self.cycle.was_too_high = false;
                    self.start_probe_down(ack.now);
                }
            }
            State::Startup | State::Drain | State::ProbeRtt => {}
        }
    }

    fn probe_if_due(&mut self, now: Instant) -> bool {
        // Not all the time if the network holds next to nothing.
        let inflight = self.target_inflight().max(self.min_pipe_window());
        let rounds = inflight / self.max_datagram_size;
        let is_due = now > self.cycle.start + self.cycle.wait
            || self.cycle.rounds_since_probe >= rounds.min(MAX_ROUNDS);
        if is_due {
            self.start_probe_refill();
        }
        is_due
    }

    /// What should be in flight, unless congestion reduced the window.
    fn target_inflight(&self) -> u64 {
        self.bdp(self.bw).min(self.window)
    }

    fn is_time_to_cruise(&self, in_flight: u64) -> bool {
        in_flight <= self.inflight_with_headroom() && in_flight <= self.inflight(self.max_bw())
    }

    fn is_time_to_go_down(&mut self, in_flight: u64, sample: &Sample) -> bool {
        if self.cycle.was_too_high && in_flight >= self.inflight_longterm {
            self.cycle.was_precautionary = true;
            return true;
        }
        if self.is_window_limited() && self.window >= self.inflight_longterm {
            // This limit, not the network, keeps the rate from growing.
            self.full_bw.reset(sample.rate);
            return false;
        }
        self.full_bw.now
    }

    fn is_window_limited(&self) -> bool {
        self.window_limited.contains(&true)
    }

    /// A limit that leaves room for others.
    pub(super) fn inflight_with_headroom(&self) -> u64 {
        if self.inflight_longterm == UNLIMITED {
            return UNLIMITED;
        }
        let headroom = scale(self.inflight_longterm, HEADROOM).max(self.max_datagram_size);
        (self.inflight_longterm.saturating_sub(headroom)).max(self.min_pipe_window())
    }

    fn raise_slope(&mut self) {
        let growth = 1 << self.cycle.up_rounds;
        self.cycle.up_rounds = (self.cycle.up_rounds + 1).min(30);
        self.cycle.acked_per_datagram = (self.window / growth).max(self.max_datagram_size);
    }

    fn raise_inflight_longterm(&mut self, sample: &Sample) {
        if !self.is_window_limited() || self.window < self.inflight_longterm {
            return;
        }
        let cycle = &mut self.cycle;
        cycle.up_acked += sample.newly_acked;
        let datagrams = cycle.up_acked / cycle.acked_per_datagram;
        cycle.up_acked -= datagrams * cycle.acked_per_datagram;
        self.inflight_longterm =
            (self.inflight_longterm).saturating_add(datagrams * self.max_datagram_size);
        if self.rounds.is_start {
            self.raise_slope();
        }
    }

    /// Learns from the results of a probe. Returns whether it started another
    /// one.
    fn adapt_long_term_model(&mut self, sample: &Sample) -> bool {
        if self.cycle.is_stopping && self.rounds.is_start {
            self.cycle.checks_loss = false;
            self.cycle.is_stopping = false;
            if self.state.is_probe_bw() {
                // Without a sample in this cycle, the old one still counts.
                // The pseudocode would forget the rate of the network.
                if !sample.app_limited && self.max_bw[1] > 0 {
                    self.max_bw = [self.max_bw[1], 0];
                }
                if self.cycle.was_precautionary && !self.cycle.was_too_high {
                    self.start_probe_refill();
                    return true;
                }
            }
        }
        if !is_inflight_too_high(sample) && self.inflight_longterm != UNLIMITED {
            self.inflight_longterm = self.inflight_longterm.max(sample.in_flight);
            if self.state == State::ProbeUp {
                self.raise_inflight_longterm(sample);
            }
        }
        false
    }

    /// Reacts to too many losses, at most once for each probe.
    pub(super) fn on_inflight_too_high(&mut self, now: Instant, sample: &Sample) {
        self.cycle.was_too_high = true;
        self.cycle.checks_loss = false;
        if !sample.app_limited {
            let target = scale(self.target_inflight(), BETA);
            self.inflight_longterm = sample.in_flight.max(target);
        }
        if self.state == State::ProbeUp {
            self.undo.state = Some(State::ProbeUp);
            self.start_probe_down(now);
        }
    }
}
