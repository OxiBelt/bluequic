//! BBR version 3 (draft-ietf-ccwg-bbr-07). It is an experiment.
//!
//! BBR estimates how fast the network delivers data and how long it takes
//! without a queue, and sends as much as fits. The names follow the draft
//! where that is possible.

use core::time::Duration;

#[cfg(feature = "qlog")]
use super::Traits;
use super::pacer::{bytes_in, rate_of};
use super::{Acked, Cause, Controller, MAX_WINDOW, Packet, Signal, initial_window};
use crate::time::Instant;

mod probe_bw;
mod sampler;

pub(crate) use sampler::Snapshot;
use sampler::{Sample, Sampler};

/// The highest loss rate in a round trip that is no sign of a full network.
const LOSS_THRESHOLD: f64 = 0.02;
/// The most that a round trip with losses reduces the short-term model by.
const BETA: f64 = 0.7;
/// The part of `inflight_longterm` that is left to others.
const HEADROOM: f64 = 0.15;
/// The part of the estimated rate that is used, to keep the queue short.
const PACING_MARGIN: f64 = 0.99;
const MIN_RTT_FILTER: Duration = Duration::from_secs(10);
const PROBE_RTT_DURATION: Duration = Duration::from_millis(200);
/// How many packets have to be lost in a round trip to end Startup.
const STARTUP_LOSSES: u64 = 6;
/// The length of the filter for `extra_acked`, in round trips.
const EXTRA_ACKED_ROUNDS: usize = 10;
const MAX_SEND_QUANTUM: u64 = 64 * 1024;
/// "Infinity" for bytes and rates.
const UNLIMITED: u64 = u64::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Startup,
    Drain,
    ProbeDown,
    ProbeCruise,
    ProbeRefill,
    ProbeUp,
    ProbeRtt,
}

impl State {
    const fn pacing_gain(self) -> f64 {
        match self {
            Self::Startup => 2.77,
            Self::Drain => 0.5,
            Self::ProbeDown => 0.9,
            Self::ProbeCruise | Self::ProbeRefill | Self::ProbeRtt => 1.0,
            Self::ProbeUp => 1.25,
        }
    }

    const fn window_gain(self) -> f64 {
        match self {
            Self::ProbeUp => 2.25,
            Self::ProbeRtt => 0.5,
            _ => 2.0,
        }
    }

    const fn is_probe_bw(self) -> bool {
        matches!(
            self,
            Self::ProbeDown | Self::ProbeCruise | Self::ProbeRefill | Self::ProbeUp
        )
    }

    /// Whether it sends more than before, to see what the network can do.
    const fn is_accelerating(self) -> bool {
        matches!(self, Self::Startup | Self::ProbeRefill | Self::ProbeUp)
    }
}

/// Looks for the rate at which more sending does not deliver more.
#[derive(Clone, Copy, Debug, Default)]
struct FullBandwidth {
    /// Whether this was ever so, and whether it is since the last reset.
    reached: bool,
    now: bool,
    baseline: u64,
    rounds: u32,
}

impl FullBandwidth {
    const fn reset(&mut self, baseline: u64) {
        self.now = false;
        self.baseline = baseline;
        self.rounds = 0;
    }
}

/// What to restore if lost packets were only late.
#[derive(Clone, Copy, Debug, Default)]
struct Undo {
    /// The state that a loss ended.
    state: Option<State>,
    bw_shortterm: u64,
    inflight_shortterm: u64,
    inflight_longterm: u64,
}

/// Counts round trips by acknowledged packets.
#[derive(Clone, Copy, Debug, Default)]
struct Rounds {
    count: u64,
    /// A packet that leaves once this much has arrived ends the round trip.
    next_delivered: u64,
    /// Whether the ACK frame in process ended one.
    is_start: bool,
}

/// The signs of congestion in a round trip.
#[derive(Clone, Copy, Debug, Default)]
struct LossRound {
    next_delivered: u64,
    is_start: bool,
    has_loss: bool,
    losses: u64,
    /// The most that arrived in the round trip, and the highest rate.
    bw_latest: u64,
    inflight_latest: u64,
}

/// The state of BBR. Sizes are in bytes and rates in bytes per second.
#[derive(Clone, Debug)]
pub(super) struct Bbr {
    state: State,
    window: u64,
    pacing_rate: u64,
    max_datagram_size: u64,
    sampler: Sampler,
    rounds: Rounds,
    has_rtt: bool,

    /// The highest rates of the last cycle of probing and the current one.
    max_bw: [u64; 2],
    bw_shortterm: u64,
    bw: u64,
    inflight_longterm: u64,
    inflight_shortterm: u64,
    loss_round: LossRound,
    undo: Undo,
    full_bw: FullBandwidth,

    /// The highest excess of each of the last round trips.
    extra_acked: [u64; EXTRA_ACKED_ROUNDS],
    extra_acked_start: Instant,
    extra_acked_delivered: u64,

    min_rtt: Option<Duration>,
    min_rtt_stamp: Instant,
    probe_rtt_window: u64,
    probe_rtt_done: Option<Instant>,
    probe_rtt_round_done: bool,
    idle_restart: bool,

    drain_start: u64,
    cycle: probe_bw::Cycle,
    /// Whether the window was full in the last round trip and in this one.
    window_limited: [bool; 2],

    /// The window before a recovery period or ProbeRTT.
    prior_window: u64,
    recovery_start: Option<Instant>,
    in_recovery: bool,
    random: u64,
}

impl Bbr {
    pub(super) fn new(max_datagram_size: u64) -> Self {
        let window = initial_window(max_datagram_size);
        Self {
            state: State::Startup,
            window,
            pacing_rate: startup_rate(window, Duration::from_millis(1)),
            max_datagram_size,
            sampler: Sampler::default(),
            rounds: Rounds::default(),
            has_rtt: false,
            max_bw: [0; 2],
            bw_shortterm: UNLIMITED,
            bw: 0,
            inflight_longterm: UNLIMITED,
            inflight_shortterm: UNLIMITED,
            loss_round: LossRound::default(),
            undo: Undo::default(),
            full_bw: FullBandwidth::default(),
            extra_acked: [0; EXTRA_ACKED_ROUNDS],
            extra_acked_start: Instant::default(),
            extra_acked_delivered: 0,
            min_rtt: None,
            min_rtt_stamp: Instant::default(),
            probe_rtt_window: UNLIMITED,
            probe_rtt_done: None,
            probe_rtt_round_done: false,
            idle_restart: false,
            drain_start: 0,
            cycle: probe_bw::Cycle::default(),
            window_limited: [false; 2],
            prior_window: 0,
            recovery_start: None,
            in_recovery: false,
            random: 0,
        }
    }

    fn max_bw(&self) -> u64 {
        self.max_bw[0].max(self.max_bw[1])
    }

    /// The smallest useful window, with which a peer that acknowledges every
    /// other packet does not stop the sender.
    const fn min_pipe_window(&self) -> u64 {
        4 * self.max_datagram_size
    }

    /// What is on the way at a rate if there is no queue. It is the initial
    /// window as long as there is no round-trip time.
    fn bdp(&self, bw: u64) -> u64 {
        match self.min_rtt {
            Some(rtt) => bytes_in(bw, rtt),
            None => initial_window(self.max_datagram_size),
        }
    }

    /// How much one call of the I/O layer may send (§5.6.3).
    fn send_quantum(&self) -> u64 {
        bytes_in(self.pacing_rate, Duration::from_millis(1))
            .min(MAX_SEND_QUANTUM)
            .max(2 * self.max_datagram_size)
    }

    fn quantization_budget(&self, inflight: u64) -> u64 {
        let inflight = inflight.max(self.send_quantum());
        let inflight = inflight.max(self.min_pipe_window());
        if self.state == State::ProbeUp {
            inflight.saturating_add(2 * self.max_datagram_size)
        } else {
            inflight
        }
    }

    /// The bytes in flight that keep the network busy at a rate.
    fn inflight(&self, bw: u64) -> u64 {
        self.quantization_budget(self.bdp(bw))
    }

    fn start_round(&mut self) {
        self.rounds.next_delivered = self.sampler.delivered;
    }

    // Recovery (§5.6.4.4).

    fn save_window(&mut self) {
        self.prior_window = if self.in_recovery || self.state == State::ProbeRtt {
            self.prior_window.max(self.window)
        } else {
            self.window
        };
    }

    fn restore_window(&mut self) {
        self.window = self.window.max(self.prior_window);
    }

    /// Remembers what a recovery period may change. The pseudocode does this
    /// again after a loss that ends a probe, but then nothing would be left to
    /// restore.
    fn save_state(&mut self) {
        self.save_window();
        self.undo = Undo {
            state: None,
            bw_shortterm: self.bw_shortterm,
            inflight_shortterm: self.inflight_shortterm,
            inflight_longterm: self.inflight_longterm,
        };
    }

    fn reset_short_term(&mut self) {
        self.bw_shortterm = UNLIMITED;
        self.inflight_shortterm = UNLIMITED;
    }

    // The model (§5.5).

    fn update_model(&mut self, ack: &Acked<'_>, sample: &Sample) {
        self.update_delivery_signals(sample);
        self.update_max_bw(sample);
        if self.loss_round.is_start {
            self.adapt_lower_bounds();
            self.loss_round.has_loss = false;
        }
        self.update_extra_acked(ack.now, sample);
        self.check_full_bw(sample);
        self.check_startup_done(sample);
        self.check_drain_done(ack);
        self.update_probe_bw(ack, sample);
        self.update_min_rtt(ack);
        self.check_probe_rtt(ack, sample);
        if self.loss_round.is_start {
            self.loss_round.bw_latest = sample.rate;
            self.loss_round.inflight_latest = sample.delivered;
            self.loss_round.losses = 0;
        }
        self.bw = self.max_bw().min(self.bw_shortterm);
    }

    fn update_delivery_signals(&mut self, sample: &Sample) {
        let round = &mut self.loss_round;
        round.bw_latest = round.bw_latest.max(sample.rate);
        round.inflight_latest = round.inflight_latest.max(sample.delivered);
        round.is_start = sample.prior_delivered >= round.next_delivered;
        if round.is_start {
            round.next_delivered = self.sampler.delivered;
        }
    }

    fn update_max_bw(&mut self, sample: &Sample) {
        self.rounds.is_start = sample.prior_delivered >= self.rounds.next_delivered;
        if self.rounds.is_start {
            self.start_round();
            self.rounds.count += 1;
            self.cycle.on_round();
        }
        if sample.rate > 0 && (sample.rate >= self.max_bw() || !sample.app_limited) {
            self.max_bw[1] = self.max_bw[1].max(sample.rate);
        }
    }

    /// Reacts to the signs of congestion of a round trip that did not probe.
    fn adapt_lower_bounds(&mut self) {
        if self.state.is_accelerating() || !self.loss_round.has_loss {
            return;
        }
        if self.bw_shortterm == UNLIMITED {
            self.bw_shortterm = self.max_bw();
        }
        if self.inflight_shortterm == UNLIMITED {
            self.inflight_shortterm = self.window;
        }
        let round = &self.loss_round;
        self.bw_shortterm = scale(self.bw_shortterm, BETA).max(round.bw_latest);
        self.inflight_shortterm = scale(self.inflight_shortterm, BETA).max(round.inflight_latest);
    }

    /// Estimates how many acknowledgments come at once (§5.5.9).
    fn update_extra_acked(&mut self, now: Instant, sample: &Sample) {
        let interval = now.saturating_duration_since(self.extra_acked_start);
        let mut expected = bytes_in(self.bw, interval);
        if self.extra_acked_delivered <= expected {
            self.extra_acked_delivered = 0;
            self.extra_acked_start = now;
            expected = 0;
        }
        self.extra_acked_delivered += sample.newly_acked;
        let extra = (self.extra_acked_delivered - expected).min(self.window);
        let index = (self.rounds.count % EXTRA_ACKED_ROUNDS as u64) as usize;
        if self.rounds.is_start {
            if self.full_bw.reached {
                self.extra_acked[index] = 0;
            } else {
                self.extra_acked = [0; EXTRA_ACKED_ROUNDS];
            }
        }
        self.extra_acked[index] = self.extra_acked[index].max(extra);
    }

    fn check_full_bw(&mut self, sample: &Sample) {
        let full_bw = &mut self.full_bw;
        if full_bw.now || !self.rounds.is_start || sample.app_limited {
            return;
        }
        if sample.rate >= scale(full_bw.baseline, 1.25) {
            full_bw.reset(sample.rate);
            return;
        }
        full_bw.rounds += 1;
        full_bw.now = full_bw.rounds >= 3;
        full_bw.reached |= full_bw.now;
    }

    // Startup and Drain (§5.3.1, §5.3.2).

    fn check_startup_done(&mut self, sample: &Sample) {
        let has_high_loss = !self.full_bw.reached
            && self.loss_round.is_start
            && self.in_recovery
            && self.loss_round.losses >= STARTUP_LOSSES
            && is_inflight_too_high(sample);
        if has_high_loss {
            self.undo.state = Some(State::Startup);
            self.full_bw.reached = true;
            let latest = self.loss_round.inflight_latest;
            self.inflight_longterm = self.bdp(self.bw).max(latest);
        }
        if self.state == State::Startup && self.full_bw.reached {
            self.state = State::Drain;
            self.drain_start = self.rounds.count;
        }
    }

    fn check_drain_done(&mut self, ack: &Acked<'_>) {
        if self.state == State::Drain
            && (ack.in_flight <= self.inflight(self.bw) || self.rounds.count > self.drain_start + 3)
        {
            self.start_probe_down(ack.now);
        }
    }

    // ProbeRTT (§5.3.4).

    fn update_min_rtt(&mut self, ack: &Acked<'_>) {
        let is_expired = self.is_min_rtt_expired(ack.now);
        if is_expired {
            self.probe_rtt_window = scale(self.bdp(self.bw), State::ProbeRtt.window_gain());
        }
        if is_expired && self.state != State::ProbeRtt && !self.idle_restart {
            self.save_window();
            self.state = State::ProbeRtt;
            self.probe_rtt_done = None;
            self.cycle.is_stopping = true;
            self.start_round();
        }
        if let Some(rtt) = ack.rtt
            && (is_expired || self.min_rtt.is_none_or(|min| rtt < min))
        {
            self.min_rtt = Some(rtt);
            self.min_rtt_stamp = ack.now;
        }
    }

    fn is_min_rtt_expired(&self, now: Instant) -> bool {
        self.min_rtt.is_some() && now > self.min_rtt_stamp + MIN_RTT_FILTER
    }

    fn check_probe_rtt(&mut self, ack: &Acked<'_>, sample: &Sample) {
        if self.state == State::ProbeRtt {
            // The low rates of this state say nothing about the network.
            self.sampler.set_app_limited(ack.in_flight);
            if self.probe_rtt_done.is_none() {
                if ack.in_flight <= self.probe_rtt_limit() {
                    self.probe_rtt_done = Some(ack.now + PROBE_RTT_DURATION);
                    self.probe_rtt_round_done = false;
                    self.start_round();
                }
            } else {
                self.probe_rtt_round_done |= self.rounds.is_start;
                if self.probe_rtt_round_done {
                    self.check_probe_rtt_done(ack.now);
                }
            }
        }
        if sample.delivered > 0 {
            self.idle_restart = false;
        }
    }

    fn check_probe_rtt_done(&mut self, now: Instant) {
        if self.probe_rtt_done.is_none_or(|done| now <= done) {
            return;
        }
        self.min_rtt_stamp = now;
        self.restore_window();
        self.reset_short_term();
        if self.full_bw.reached {
            self.start_probe_down(now);
            self.state = State::ProbeCruise;
        } else {
            self.state = State::Startup;
        }
    }

    fn probe_rtt_limit(&self) -> u64 {
        scale(self.bdp(self.bw), State::ProbeRtt.window_gain())
            .min(self.probe_rtt_window)
            .max(self.min_pipe_window())
    }

    // Loss (§5.5.10).

    /// Notes packets that were lost or marked.
    fn note_losses(&mut self, count: u64) {
        let round = &mut self.loss_round;
        round.losses = round.losses.saturating_add(count);
        if !round.has_loss {
            round.has_loss = true;
            round.next_delivered = self.sampler.delivered;
        }
    }

    fn on_lost_packet(&mut self, now: Instant, packet: &Packet) {
        self.sampler.lost = self.sampler.lost.saturating_add(packet.size);
        self.note_losses(1);
        if !self.cycle.checks_loss {
            return;
        }
        let mut sample = self.sampler.since(packet);
        if is_inflight_too_high(&sample) {
            sample.in_flight = inflight_at_loss(&sample, packet.size);
            self.on_inflight_too_high(now, &sample);
        }
    }

    /// Treats marked packets as lost ones. The draft leaves open what to do,
    /// but they must count as congestion (§3.7).
    fn on_marks(&mut self, now: Instant, count: u64) {
        let size = count.saturating_mul(self.max_datagram_size);
        self.sampler.lost = self.sampler.lost.saturating_add(size.min(MAX_WINDOW));
        self.note_losses(count);
        if !self.cycle.checks_loss {
            return;
        }
        let sample = self.sampler.newest().map(|p| self.sampler.since(p));
        if let Some(sample) = sample.filter(is_inflight_too_high) {
            self.on_inflight_too_high(now, &sample);
        }
    }

    // Control parameters (§5.6).

    fn set_pacing_rate(&mut self, gain: f64) {
        let rate = scale(self.bw, gain * PACING_MARGIN);
        if self.full_bw.reached || rate > self.pacing_rate {
            self.pacing_rate = rate.max(1);
        }
    }

    fn set_window(&mut self, sample: &Sample) {
        let extra = self.extra_acked.iter().max().copied().unwrap_or(0);
        let inflight = scale(self.bdp(self.bw), self.state.window_gain());
        let max_inflight = self.quantization_budget(inflight.saturating_add(extra));
        let grown = self.window + sample.newly_acked;
        if self.full_bw.reached {
            self.window = grown.min(max_inflight);
        } else if self.window < max_inflight
            || self.sampler.delivered < initial_window(self.max_datagram_size)
        {
            self.window = grown;
        }
        self.window = self.window.clamp(self.min_pipe_window(), MAX_WINDOW);
        if self.state == State::ProbeRtt {
            self.window = self.window.min(self.probe_rtt_limit());
        }
        let cap = match self.state {
            State::Startup | State::Drain => UNLIMITED,
            State::ProbeDown | State::ProbeRefill | State::ProbeUp => self.inflight_longterm,
            State::ProbeCruise | State::ProbeRtt => self.inflight_with_headroom(),
        };
        let cap = cap.min(self.inflight_shortterm);
        self.window = self.window.min(cap.max(self.min_pipe_window()));
    }

    /// SplitMix64: probes should only happen at different times.
    fn next_random(&mut self) -> u64 {
        self.random = self.random.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.random;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl Controller for Bbr {
    fn window(&self) -> u64 {
        self.window
    }

    fn slow_start_threshold(&self) -> Option<u64> {
        None
    }

    fn pacing_rate(&self, _smoothed_rtt: Duration) -> u64 {
        self.pacing_rate
    }

    fn set_max_datagram_size(&mut self, size: u64) {
        let old = self.max_datagram_size;
        self.max_datagram_size = size;
        if self.sampler.delivered == 0 && self.window == initial_window(old) {
            self.window = initial_window(size);
        }
        self.window = self.window.max(self.min_pipe_window());
    }

    fn set_seed(&mut self, seed: u64) {
        self.random = seed;
    }

    fn set_app_limited(&mut self, _now: Instant, app_limited: bool, in_flight: u64) {
        if app_limited {
            self.sampler.set_app_limited(in_flight);
        }
    }

    fn restart(&mut self) {
        // What was in flight does not arrive any more.
        self.sampler.set_app_limited(0);
    }

    fn on_sent(&mut self, now: Instant, size: u64, in_flight: u64) -> Snapshot {
        if in_flight <= size && self.sampler.is_app_limited() {
            self.idle_restart = true;
            self.extra_acked_start = now;
            if self.state.is_probe_bw() {
                self.set_pacing_rate(1.0);
            } else if self.state == State::ProbeRtt {
                self.check_probe_rtt_done(now);
            }
        }
        self.window_limited[1] |= in_flight + self.max_datagram_size > self.window;
        self.sampler.on_sent(now, size, in_flight)
    }

    fn on_acked(&mut self, now: Instant, packet: &Packet) {
        self.sampler.on_acked(now, packet);
    }

    fn on_late(&mut self, now: Instant, size: u64) {
        self.sampler.on_late(now, size);
    }

    fn on_ack(&mut self, ack: &Acked<'_>) {
        let Some((sample, sent)) = self.sampler.finish(ack.min_rtt) else {
            return;
        };
        if !self.has_rtt && ack.rtt.is_some() {
            self.has_rtt = true;
            let window = initial_window(self.max_datagram_size);
            self.pacing_rate = startup_rate(window, ack.smoothed_rtt);
        }
        self.update_model(ack, &sample);
        if self.in_recovery && self.recovery_start.is_some_and(|start| sent > start) {
            self.in_recovery = false;
            self.restore_window();
        }
        self.set_pacing_rate(self.state.pacing_gain());
        self.set_window(&sample);
        if self.rounds.is_start {
            self.window_limited = [self.window_limited[1], false];
        }
    }

    fn on_congestion(&mut self, signal: &Signal<'_>) -> bool {
        let is_new = self.recovery_start.is_none_or(|start| signal.sent > start);
        if is_new {
            self.save_state();
            self.recovery_start = Some(signal.now);
            self.in_recovery = true;
        }
        match signal.cause {
            Cause::Loss(packets) => {
                for packet in packets {
                    self.on_lost_packet(signal.now, packet);
                }
            }
            Cause::Ecn(count) => self.on_marks(signal.now, count),
        }
        is_new
    }

    /// §5.5.11.
    fn on_spurious_loss(&mut self) {
        self.in_recovery = false;
        self.restore_window();
        self.loss_round.has_loss = false;
        self.loss_round.losses = 0;
        self.full_bw.reset(0);
        let undo = self.undo;
        self.bw_shortterm = self.bw_shortterm.max(undo.bw_shortterm);
        self.inflight_shortterm = self.inflight_shortterm.max(undo.inflight_shortterm);
        self.inflight_longterm = self.inflight_longterm.max(undo.inflight_longterm);
        match undo.state {
            Some(State::Startup) if self.state != State::Startup => {
                self.full_bw.reached = false;
                if self.state != State::ProbeRtt {
                    self.state = State::Startup;
                }
            }
            Some(State::ProbeUp)
                if self.state != State::ProbeUp && self.state != State::ProbeRtt =>
            {
                self.start_probe_refill();
            }
            _ => {}
        }
        self.undo.state = None;
    }

    /// The counterpart of a retransmission timeout (§5.6.4.4).
    fn on_persistent_congestion(&mut self, now: Instant, in_flight: u64) {
        self.save_state();
        self.recovery_start = Some(now);
        self.in_recovery = true;
        self.window = in_flight + self.max_datagram_size;
    }

    #[cfg(feature = "qlog")]
    fn traits(&self) -> Traits {
        Traits {
            name: "bbr",
            min_window: self.min_pipe_window(),
            loss_reduction: BETA,
        }
    }

    /// The names of the draft. Recovery is no state of its own there.
    #[cfg(feature = "qlog")]
    fn state_name(&self, _newest_acked: Option<Instant>) -> &'static str {
        match self.state {
            State::Startup => "startup",
            State::Drain => "drain",
            State::ProbeDown => "probe_bw_down",
            State::ProbeCruise => "probe_bw_cruise",
            State::ProbeRefill => "probe_bw_refill",
            State::ProbeUp => "probe_bw_up",
            State::ProbeRtt => "probe_rtt",
        }
    }
}

/// Whether more than a tolerable part of what was in flight got lost.
fn is_inflight_too_high(sample: &Sample) -> bool {
    sample.lost as f64 > sample.in_flight as f64 * LOSS_THRESHOLD
}

/// How much was in flight when the losses exceeded the limit, which may have
/// been in the middle of the last lost packet.
fn inflight_at_loss(sample: &Sample, size: u64) -> u64 {
    let before = sample.in_flight.saturating_sub(size) as f64;
    let lost_before = sample.lost.saturating_sub(size) as f64;
    let prefix = (LOSS_THRESHOLD * before - lost_before) / (1.0 - LOSS_THRESHOLD);
    (before + prefix).max(0.0) as u64
}

/// The first pacing rate, before the rate of the network is known.
fn startup_rate(window: u64, rtt: Duration) -> u64 {
    scale(rate_of(window, rtt), State::Startup.pacing_gain())
}

fn scale(value: u64, factor: f64) -> u64 {
    (value as f64 * factor) as u64
}

#[cfg(test)]
mod tests;
