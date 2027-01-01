#![allow(clippy::unwrap_used)]

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use super::*;

mod steps;

const SIZE: u64 = 1200;

const fn ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

fn at(time: u64) -> Instant {
    Instant::from_origin(ms(time))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fate {
    Arrives,
    Lost,
    Marked,
}

/// A sender with a link, whose receiver acknowledges every packet. A loss
/// shows with the next packet that arrives.
struct Sim {
    bbr: Bbr,
    now: Instant,
    next_send: Instant,
    /// Bytes per second, the round-trip time without a queue, and the bytes
    /// that may wait.
    rate: u64,
    rtt: Duration,
    queue: u64,
    /// From how many waiting bytes on packets are marked.
    mark: u64,
    /// One of this many packets gets lost by chance; zero for none.
    loss: u64,
    has_data: bool,
    free_at: Instant,
    /// When the acknowledgment of each packet arrives.
    packets: VecDeque<(Instant, Packet, Fate)>,
    in_flight: u64,
    sent: u64,
    delivered: u64,
    lost: u64,
    /// The states so far, and when each began.
    states: Vec<(State, Instant)>,
    longest_queue: u64,
}

impl Sim {
    fn new(rate: u64, rtt: u64, queue: u64) -> Self {
        Self {
            bbr: Bbr::new(SIZE),
            now: at(1000),
            next_send: at(1000),
            rate,
            rtt: ms(rtt),
            queue,
            mark: u64::MAX,
            loss: 0,
            has_data: true,
            free_at: at(1000),
            packets: VecDeque::new(),
            in_flight: 0,
            sent: 0,
            delivered: 0,
            lost: 0,
            states: Vec::from([(State::Startup, at(1000))]),
            longest_queue: 0,
        }
    }

    fn send(&mut self) {
        self.in_flight += SIZE;
        self.sent += 1;
        let packet = Packet {
            sent: self.now,
            size: SIZE,
            snapshot: self.bbr.on_sent(self.now, SIZE, self.in_flight),
        };
        self.next_send = self.now + self.time(SIZE, self.bbr.pacing_rate);
        let start = self.free_at.max(self.now);
        let waiting = bytes_in(self.rate, start - self.now);
        let is_random = self.loss != 0 && self.sent.is_multiple_of(self.loss);
        let fate = if waiting + SIZE > self.queue || is_random {
            Fate::Lost
        } else {
            self.longest_queue = self.longest_queue.max(waiting);
            self.free_at = start + self.time(SIZE, self.rate);
            if waiting > self.mark {
                Fate::Marked
            } else {
                Fate::Arrives
            }
        };
        let arrives = self.free_at.max(self.now) + self.rtt;
        self.packets.push_back((arrives, packet, fate));
    }

    fn time(&self, size: u64, rate: u64) -> Duration {
        Duration::from_nanos(size * 1_000_000_000 / rate)
    }

    fn acknowledge(&mut self) {
        let mut lost = Vec::new();
        while let Some((_, packet, fate)) = self.packets.pop_front() {
            self.in_flight -= SIZE;
            if fate == Fate::Lost {
                lost.push(packet);
                continue;
            }
            self.delivered += SIZE;
            self.bbr.on_acked(self.now, &packet);
            if fate == Fate::Marked {
                self.congest(packet.sent, Cause::Ecn(1));
            }
            if let Some(last) = lost.last() {
                self.lost += lost.len() as u64;
                self.congest(last.sent, Cause::Loss(&lost));
            }
            self.finish(packet.sent);
            break;
        }
    }

    fn congest(&mut self, sent: Instant, cause: Cause<'_>) {
        self.bbr.on_congestion(&Signal {
            now: self.now,
            sent,
            cause,
            pto: ms(1000),
        });
    }

    fn finish(&mut self, sent: Instant) {
        let rtt = self.now - sent;
        self.bbr.on_ack(&Acked {
            now: self.now,
            packets: &[],
            app_limited: false,
            smoothed_rtt: rtt,
            rtt: Some(rtt),
            min_rtt: Some(self.rtt),
            in_flight: self.in_flight,
        });
        let state = self.bbr.state;
        if self.states.last().unwrap().0 != state {
            self.states.push((state, self.now));
        }
    }

    /// Runs until `stop` or for `time`.
    fn run(&mut self, time: u64, stop: impl Fn(&Self) -> bool) {
        let end = self.now + ms(time);
        while !stop(self) {
            let arrival = self.packets.iter().find(|(.., fate)| *fate != Fate::Lost);
            let arrival = arrival.map_or(end, |(arrives, ..)| *arrives);
            let may_send = self.has_data && self.in_flight + SIZE <= self.bbr.window;
            let send = self.next_send.max(self.now);
            if may_send && send <= arrival.min(end) {
                self.now = send;
                self.send();
            } else if arrival < end {
                self.now = arrival;
                self.acknowledge();
            } else {
                self.now = end;
                return;
            }
        }
    }

    fn run_for(&mut self, time: u64) {
        self.run(time, |_| false);
    }

    fn run_to(&mut self, state: State) {
        self.run(60_000, |sim| sim.bbr.state == state);
        assert_eq!(self.bbr.state, state, "{:?}", self.states);
    }

    /// The part of the rate that arrives in the next `time`.
    fn utilization(&mut self, time: u64) -> f64 {
        let before = self.delivered;
        self.run_for(time);
        let arrived = self.delivered - before;
        arrived as f64 * 1000.0 / time as f64 / self.rate as f64
    }
}

/// 10 Mbit/s and 40 ms, so that 50 kB are on the way.
const RATE: u64 = 1_250_000;
const BDP: u64 = 50_000;

fn sim(queue: u64) -> Sim {
    Sim::new(RATE, 40, queue)
}

fn states(sim: &Sim) -> Vec<State> {
    sim.states.iter().map(|(state, _)| *state).collect()
}

#[test]
fn it_finds_the_rate_and_keeps_the_queue_short() {
    let mut sim = sim(10 * BDP);
    sim.run_to(State::ProbeCruise);
    assert_eq!(
        states(&sim),
        [State::Startup, State::Drain, State::ProbeCruise]
    );
    // Startup doubles the rate in each round trip and needs three more.
    assert!(sim.now < at(1700), "{:?}", sim.now);
    assert!(sim.longest_queue < 2 * BDP, "{}", sim.longest_queue);
    assert_eq!(sim.bbr.max_bw(), RATE);
    assert_eq!(sim.bbr.pacing_rate, scale(RATE, 0.99));
    assert!(sim.bbr.min_rtt.unwrap() < ms(41));

    sim.longest_queue = 0;
    let utilization = sim.utilization(5000);
    assert!(utilization > 0.97, "{utilization}");
    // A probe sends 1.25 times as fast for up to four round trips.
    assert!(sim.longest_queue < BDP, "{}", sim.longest_queue);
    assert_eq!(sim.lost, 0);
    let expected = [
        State::ProbeRefill,
        State::ProbeUp,
        State::ProbeDown,
        State::ProbeCruise,
    ];
    assert_eq!(states(&sim)[3..7], expected);
}

/// §5.3.1.3 and §5.3.3.6.
#[test]
fn losses_end_startup_and_limit_probes() {
    let mut sim = sim(BDP / 5);
    sim.run_to(State::ProbeCruise);
    assert!(sim.now < at(1350), "{:?}", sim.now);
    let limit = sim.bbr.inflight_longterm;
    assert!((BDP..2 * BDP).contains(&limit), "{limit}");
    sim.lost = 0;
    sim.sent = 0;
    let utilization = sim.utilization(8000);
    assert!(utilization > 0.95, "{utilization}");
    assert!(sim.lost * 100 < sim.sent, "{} {}", sim.lost, sim.sent);
    // A probe leaves some room in between.
    let limit = sim.bbr.inflight_longterm;
    assert!((BDP..2 * BDP).contains(&limit), "{limit}");
    assert_eq!(sim.bbr.inflight_with_headroom(), limit - scale(limit, 0.15));
}

/// Each round trip with a loss lowers the rate by a little until the next
/// probe. With 1 %, a window that follows from the loss rate (RFC 9438 §5.2)
/// would use a third.
#[test]
fn random_losses_do_not_stop_it() {
    let mut sim = sim(4 * BDP);
    sim.loss = 100;
    let utilization = sim.utilization(20_000);
    assert!(sim.lost > 100);
    assert!(utilization > 0.6, "{utilization}");
}

#[test]
fn it_follows_the_rate_of_the_network() {
    let mut sim = sim(4 * BDP);
    sim.run_for(3000);
    sim.rate = 2 * RATE;
    sim.run_for(6000);
    let utilization = sim.utilization(2000);
    assert!(utilization > 0.9, "{utilization}");
    sim.rate = RATE;
    // The filter forgets the old rate after two cycles.
    sim.run_for(9000);
    assert_eq!(sim.bbr.max_bw(), RATE);
    sim.lost = 0;
    let utilization = sim.utilization(3000);
    assert!(utilization > 0.9 && sim.lost == 0, "{utilization}");
}

/// §5.3.4.
#[test]
fn it_empties_the_queue_every_ten_seconds() {
    let mut sim = sim(4 * BDP);
    sim.run_to(State::ProbeRtt);
    let start = sim.now;
    assert!((at(11_000)..at(11_100)).contains(&start), "{start:?}");
    let before = sim.bbr.prior_window;
    assert!(before > BDP);
    sim.run_for(100);
    assert!(sim.in_flight <= BDP / 2 + SIZE, "{}", sim.in_flight);
    // A longer path shows only now.
    sim.rtt = ms(60);
    sim.run_to(State::ProbeCruise);
    assert!(sim.now - start >= ms(200) && sim.now - start < ms(400));
    assert!(sim.bbr.window >= before, "{}", sim.bbr.window);
    assert_eq!(sim.bbr.max_bw(), RATE);
    sim.states.clear();
    sim.states.push((State::ProbeCruise, sim.now));
    sim.run_for(9500);
    assert!(!states(&sim).contains(&State::ProbeRtt));
}

/// §4.1.2.4 and §5.4.1.
#[test]
fn a_pause_changes_nothing_that_it_knows() {
    let mut sim = sim(4 * BDP);
    sim.run_for(3000);
    sim.has_data = false;
    sim.bbr.set_app_limited(sim.now, true, sim.in_flight);
    sim.run_for(12_000);
    assert_eq!(sim.in_flight, 0);
    let (window, states_before) = (sim.bbr.window, sim.states.len());
    // A packet now and then.
    for _ in 0..10 {
        sim.now += ms(500);
        sim.send();
        sim.bbr.set_app_limited(sim.now, true, sim.in_flight);
        sim.run_for(500);
    }
    assert_eq!(sim.bbr.max_bw(), RATE);
    assert!(sim.bbr.window >= window);
    // The pause emptied the queue, so ProbeRTT is not necessary.
    let later = states(&sim)[states_before..].to_vec();
    assert!(!later.contains(&State::ProbeRtt), "{later:?}");
    sim.has_data = true;
    let utilization = sim.utilization(3000);
    assert!(utilization > 0.9, "{utilization}");
}

/// §3.7: marks count as congestion.
#[test]
fn marks_limit_the_queue_like_losses() {
    let run = |mark| {
        let mut sim = sim(10 * BDP);
        sim.mark = mark;
        sim.run_for(1500);
        sim.longest_queue = 0;
        let utilization = sim.utilization(8000);
        assert!(utilization > 0.9, "{utilization}");
        assert_eq!(sim.lost, 0);
        sim
    };
    let (without, with) = (run(u64::MAX), run(6000));
    assert_eq!(without.bbr.inflight_longterm, UNLIMITED);
    assert!(with.bbr.inflight_longterm < 2 * BDP);
    assert!(with.longest_queue < without.longest_queue);
}

/// Loses the oldest packet in flight.
fn lose(sim: &mut Sim) -> Packet {
    let (_, packet, _) = sim.packets.pop_front().unwrap();
    sim.in_flight -= SIZE;
    sim.congest(packet.sent, Cause::Loss(&[packet]));
    packet
}

/// §5.5.10.3.
#[test]
fn a_loss_while_cruising_lowers_the_short_term_limits() {
    let mut sim = sim(4 * BDP);
    sim.run_to(State::ProbeCruise);
    let window = sim.bbr.window;
    lose(&mut sim);
    assert!(sim.bbr.in_recovery);
    sim.run_for(100);
    let bbr = &sim.bbr;
    assert!(!bbr.in_recovery);
    assert!(bbr.bw_shortterm <= RATE && bbr.bw_shortterm >= scale(RATE, 0.7));
    assert!(bbr.inflight_shortterm < window);
    assert_eq!(bbr.bw, bbr.bw_shortterm);
    // The next probe forgets them.
    sim.run_to(State::ProbeRefill);
    assert_eq!(sim.bbr.bw_shortterm, UNLIMITED);
    assert_eq!(sim.bbr.inflight_shortterm, UNLIMITED);
}

/// §5.5.11.
#[test]
fn late_packets_restore_what_their_loss_changed() {
    let mut sim = sim(4 * BDP);
    sim.run_to(State::ProbeUp);
    sim.run_for(20);
    let window = sim.bbr.window;
    for _ in 0..5 {
        lose(&mut sim);
    }
    assert_eq!(sim.bbr.state, State::ProbeDown);
    assert_ne!(sim.bbr.inflight_longterm, UNLIMITED);
    sim.run_for(5);
    sim.bbr.on_late(sim.now, 5 * SIZE);
    sim.bbr.on_spurious_loss();
    let bbr = &sim.bbr;
    assert_eq!(bbr.state, State::ProbeRefill);
    assert_eq!(bbr.inflight_longterm, UNLIMITED);
    assert_eq!(bbr.inflight_shortterm, UNLIMITED);
    assert!(bbr.window >= window && !bbr.in_recovery);
}

#[test]
fn late_packets_bring_startup_back() {
    let mut sim = sim(BDP / 5);
    sim.run_to(State::Drain);
    assert_eq!(sim.bbr.undo.state, Some(State::Startup));
    sim.bbr.on_spurious_loss();
    assert_eq!(sim.bbr.state, State::Startup);
    assert!(!sim.bbr.full_bw.reached);
    assert_eq!(sim.bbr.inflight_longterm, UNLIMITED);
}

/// §5.6.4.4.
#[test]
fn persistent_congestion_leaves_one_datagram_until_something_arrives() {
    let mut sim = sim(4 * BDP);
    sim.run_to(State::ProbeCruise);
    let window = sim.bbr.window;
    sim.packets.clear();
    sim.in_flight = 0;
    sim.bbr.on_persistent_congestion(sim.now, 0);
    assert_eq!(sim.bbr.window, SIZE);
    sim.run_for(200);
    assert!(sim.bbr.window >= window - SIZE, "{}", sim.bbr.window);
}

/// §5.3.3.8: connections should not probe in step.
#[test]
fn the_time_between_probes_is_random() {
    let wait = |seed| {
        let mut sim = sim(4 * BDP);
        sim.bbr.set_seed(seed);
        sim.run_to(State::ProbeCruise);
        sim.bbr.cycle.wait
    };
    let waits = [wait(1), wait(2), wait(3)];
    assert!(waits[0] != waits[1] && waits[1] != waits[2]);
    let range = Duration::from_secs(2)..Duration::from_secs(3);
    assert!(waits.iter().all(|wait| range.contains(wait)), "{waits:?}");
}

#[test]
fn the_first_window_and_rate_do_not_need_a_sample() {
    let mut bbr = Bbr::new(SIZE);
    assert_eq!(bbr.window(), 12_000);
    assert_eq!(bbr.pacing_rate(ms(333)), 33_240_000);
    bbr.set_max_datagram_size(1452);
    assert_eq!(bbr.window(), 14_520);
    bbr.window = 4 * SIZE;
    bbr.set_max_datagram_size(1500);
    assert_eq!(bbr.window(), 6000);
}

/// §5.5.10.2: 2 % of 100 packets are two.
#[test]
fn the_threshold_may_be_crossed_within_a_packet() {
    let sample = |lost, in_flight| Sample {
        lost,
        in_flight,
        ..Sample::default()
    };
    assert!(!is_inflight_too_high(&sample(2000, 100_000)));
    assert!(is_inflight_too_high(&sample(2001, 100_000)));
    // Of the last 1000 bytes, 20.4 were still acceptable.
    assert_eq!(inflight_at_loss(&sample(2960, 100_000), 1000), 99_020);
}

/// §4.1.1.2: data cannot arrive faster than it left.
#[test]
fn compressed_acknowledgments_do_not_raise_the_rate() {
    let mut sampler = Sampler::default();
    let packets: Vec<_> = (0..10)
        .map(|i| {
            let sent = at(10 * i);
            Packet {
                sent,
                size: SIZE,
                snapshot: sampler.on_sent(sent, SIZE, (i + 1) * SIZE),
            }
        })
        .collect();
    for packet in &packets[..9] {
        sampler.on_acked(at(100), packet);
    }
    let (sample, sent) = sampler.finish(Some(ms(50))).unwrap();
    // 9 packets in 100 ms.
    assert_eq!((sample.rate, sent), (108_000, at(80)));
    assert_eq!((sample.delivered, sample.newly_acked), (10_800, 10_800));
    // Less than a round trip says nothing.
    sampler.on_acked(at(101), &packets[9]);
    let (sample, _) = sampler.finish(Some(ms(200))).unwrap();
    assert_eq!((sample.rate, sample.newly_acked), (0, SIZE));
    assert!(sampler.finish(None).is_none());
}
