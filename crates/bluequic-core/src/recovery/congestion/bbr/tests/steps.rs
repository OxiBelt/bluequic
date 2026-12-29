//! Single steps of the pseudocode, from states that a simulation reaches only
//! by chance.

use super::super::super::Congestion;
use super::*;
use crate::config::CongestionControl;
use crate::recovery::rtt::Rtt;

/// A sender that knows the network: 1 MB/s and 100 ms, so 100 kB.
fn bbr(state: State) -> Bbr {
    let mut bbr = Bbr::new(SIZE);
    bbr.state = state;
    bbr.max_bw = [1_000_000; 2];
    bbr.bw = 1_000_000;
    bbr.min_rtt = Some(ms(100));
    bbr.window = 200_000;
    bbr.pacing_rate = 1_000_000;
    bbr.full_bw.reached = state != State::Startup;
    bbr
}

fn ack(now: u64, in_flight: u64) -> Acked<'static> {
    Acked {
        now: at(now),
        packets: &[],
        app_limited: false,
        smoothed_rtt: ms(100),
        rtt: None,
        min_rtt: Some(ms(100)),
        in_flight,
    }
}

const SAMPLE: Sample = Sample {
    rate: 1_000_000,
    delivered: 100_000,
    lost: 0,
    prior_delivered: 0,
    in_flight: 100_000,
    newly_acked: SIZE,
    app_limited: false,
};

#[test]
fn a_round_trip_with_losses_takes_three_tenths_at_most() {
    let mut bbr = bbr(State::ProbeCruise);
    bbr.loss_round.has_loss = true;
    bbr.loss_round.bw_latest = 500_000;
    bbr.loss_round.inflight_latest = 150_000;
    bbr.adapt_lower_bounds();
    assert_eq!(bbr.bw_shortterm, 700_000);
    assert_eq!(bbr.inflight_shortterm, 150_000);
    bbr.loss_round.bw_latest = 600_000;
    bbr.loss_round.inflight_latest = 0;
    bbr.adapt_lower_bounds();
    assert_eq!(bbr.bw_shortterm, 600_000);
    assert_eq!(bbr.inflight_shortterm, 105_000);
}

/// §5.3.1.3.
#[test]
fn startup_ends_only_after_six_losses_and_too_many_bytes() {
    let sample = Sample {
        lost: 6 * SIZE,
        ..SAMPLE
    };
    let run = |losses, sample: &Sample, latest| {
        let mut bbr = bbr(State::Startup);
        bbr.in_recovery = true;
        bbr.loss_round.is_start = true;
        bbr.loss_round.losses = losses;
        bbr.loss_round.inflight_latest = latest;
        bbr.check_startup_done(sample);
        (bbr.state, bbr.inflight_longterm)
    };
    assert_eq!(run(5, &sample, 0), (State::Startup, UNLIMITED));
    assert_eq!(run(6, &SAMPLE, 0), (State::Startup, UNLIMITED));
    assert_eq!(run(6, &sample, 0), (State::Drain, 100_000));
    assert_eq!(run(6, &sample, 120_000), (State::Drain, 120_000));
}

#[test]
fn the_pacing_rate_goes_down_only_after_startup() {
    let mut bbr = bbr(State::Startup);
    bbr.bw = 100_000;
    bbr.set_pacing_rate(2.77);
    assert_eq!(bbr.pacing_rate, 1_000_000);
    bbr.full_bw.reached = true;
    bbr.set_pacing_rate(1.0);
    assert_eq!(bbr.pacing_rate, 99_000);
}

/// The table of §5.6.1.
#[test]
fn each_state_has_its_window() {
    let window = |state, change: fn(&mut Bbr)| {
        let mut bbr = bbr(state);
        bbr.window = 1_000_000;
        change(&mut bbr);
        bbr.set_window(&SAMPLE);
        bbr.window
    };
    let set = |bbr: &mut Bbr| bbr.inflight_longterm = 100_000;
    assert_eq!(window(State::ProbeCruise, |_| {}), 200_000);
    assert_eq!(window(State::ProbeUp, |_| {}), 225_000 + 2 * SIZE);
    assert_eq!(window(State::ProbeRtt, |_| {}), 50_000);
    assert_eq!(window(State::Drain, set), 200_000);
    for state in [State::ProbeDown, State::ProbeRefill, State::ProbeUp] {
        assert_eq!(window(state, set), 100_000);
    }
    assert_eq!(window(State::ProbeCruise, set), 85_000);
    assert_eq!(
        window(State::ProbeCruise, |bbr| bbr.inflight_shortterm = 60_000),
        60_000
    );
    assert_eq!(
        window(State::ProbeCruise, |bbr| bbr.inflight_shortterm = 0),
        4 * SIZE
    );
    // A longer round trip in ProbeRTT does not keep the queue alive.
    assert_eq!(
        window(State::ProbeRtt, |bbr| bbr.probe_rtt_window = 30_000),
        30_000
    );
}

/// §5.5.5: a slow application says nothing about the network, unless the rate
/// is higher than what is known.
#[test]
fn samples_of_a_slow_application_only_raise_the_rate() {
    let mut bbr = bbr(State::ProbeCruise);
    bbr.max_bw = [1_000_000, 0];
    let sample = |rate, app_limited| Sample {
        rate,
        app_limited,
        ..SAMPLE
    };
    bbr.update_max_bw(&sample(500_000, true));
    assert_eq!(bbr.max_bw, [1_000_000, 0]);
    bbr.update_max_bw(&sample(400_000, false));
    assert_eq!(bbr.max_bw, [1_000_000, 400_000]);
    bbr.update_max_bw(&sample(2_000_000, true));
    assert_eq!(bbr.max_bw(), 2_000_000);
}

/// §5.3.3.6: after a probe that lost too much, the next one is short, and
/// another one follows at once if it worked.
#[test]
fn a_probe_after_losses_is_careful() {
    let mut bbr = bbr(State::ProbeUp);
    bbr.cycle.checks_loss = true;
    let lost = Sample {
        lost: 10_000,
        in_flight: 110_000,
        ..SAMPLE
    };
    bbr.on_inflight_too_high(at(1000), &lost);
    assert_eq!(bbr.state, State::ProbeDown);
    assert_eq!(bbr.inflight_longterm, 110_000);
    assert!(!bbr.cycle.checks_loss, "one reaction for each probe");

    bbr.state = State::ProbeUp;
    bbr.cycle.is_stopping = false;
    bbr.update_probe_bw(&ack(1100, 100_000), &SAMPLE);
    assert_eq!(bbr.state, State::ProbeUp);
    bbr.cycle.checks_loss = true;
    bbr.update_probe_bw(&ack(1200, 110_000), &SAMPLE);
    assert_eq!(bbr.state, State::ProbeDown);
    bbr.rounds.is_start = true;
    bbr.update_probe_bw(&ack(1300, 100_000), &SAMPLE);
    assert_eq!(bbr.state, State::ProbeRefill);
    assert!(!bbr.cycle.checks_loss);
}

/// §5.5.10.2: not less than CUBIC would leave, and not because of a slow
/// application.
#[test]
fn losses_with_little_in_flight_lower_the_limit_only_so_far() {
    let mut bbr = bbr(State::ProbeRefill);
    let sample = |in_flight, app_limited| Sample {
        in_flight,
        app_limited,
        ..SAMPLE
    };
    bbr.on_inflight_too_high(at(1000), &sample(10_000, true));
    assert_eq!(bbr.inflight_longterm, UNLIMITED);
    bbr.on_inflight_too_high(at(1000), &sample(10_000, false));
    assert_eq!(bbr.inflight_longterm, 70_000);
    assert_eq!(bbr.state, State::ProbeRefill);
}

/// §5.3.3.5: by 1, 2, 4 datagrams and so on in each round trip, if the limit
/// is what keeps the window small.
#[test]
fn a_probe_raises_the_limit_faster_and_faster() {
    let mut bbr = bbr(State::ProbeRefill);
    bbr.window = 48_000;
    bbr.inflight_longterm = 48_000;
    bbr.start_probe_up(&SAMPLE);
    assert_eq!(bbr.cycle.acked_per_datagram, 48_000);
    let whole = Sample {
        newly_acked: 48_000,
        in_flight: 0,
        ..SAMPLE
    };
    bbr.update_probe_bw(&ack(1000, 0), &whole);
    assert_eq!(bbr.inflight_longterm, 48_000, "the window was not full");
    bbr.window_limited = [false, true];
    bbr.rounds.is_start = true;
    let mut limit = 48_000;
    for growth in [1, 2, 4] {
        bbr.window = bbr.inflight_longterm;
        let window = Sample {
            newly_acked: bbr.window,
            ..whole
        };
        bbr.update_probe_bw(&ack(1100, 0), &window);
        limit += growth * SIZE;
        assert_eq!(bbr.inflight_longterm, limit);
        assert_eq!(bbr.state, State::ProbeUp);
    }
    // That the limit holds the rate back is no sign of a full network.
    bbr.window = limit;
    bbr.full_bw.now = true;
    let nothing = Sample {
        newly_acked: 0,
        ..whole
    };
    bbr.update_probe_bw(&ack(1150, 0), &nothing);
    assert!(!bbr.full_bw.now && bbr.state == State::ProbeUp);
    // More in flight without losses raises it at once.
    bbr.update_probe_bw(&ack(1200, 0), &SAMPLE);
    assert!(bbr.inflight_longterm >= 100_000);
}

/// §5.3.3.8: in small networks as often as Reno would lose a packet.
#[test]
fn small_networks_are_probed_after_a_few_round_trips() {
    // The network holds ten datagrams, or less than one: then the smallest
    // window counts.
    for (rtt, expected) in [(12, 9..=10), (1, 3..=4)] {
        let mut bbr = bbr(State::ProbeCruise);
        bbr.min_rtt = Some(ms(rtt));
        bbr.cycle = probe_bw::Cycle::default();
        bbr.start_probe_down(at(1000));
        bbr.state = State::ProbeCruise;
        let mut rounds = 0;
        while bbr.state == State::ProbeCruise {
            rounds += 1;
            bbr.cycle.on_round();
            bbr.update_probe_bw(&ack(1000 + rounds, 12_000), &SAMPLE);
        }
        assert!(expected.contains(&rounds), "{rounds}");
    }
}

/// The filter moves on after a probe, but never to nothing.
#[test]
fn a_cycle_without_a_sample_keeps_the_rate() {
    for (new, expected) in [(500_000, [500_000, 0]), (0, [1_000_000, 0])] {
        let mut bbr = bbr(State::ProbeDown);
        bbr.max_bw = [1_000_000, new];
        bbr.start_probe_down(at(1000));
        bbr.rounds.is_start = true;
        bbr.update_probe_bw(&ack(1001, 100_000), &SAMPLE);
        assert_eq!(bbr.max_bw, expected);
    }
}

/// The window from before a recovery period comes back once, not with each
/// later ACK frame.
#[test]
fn only_the_end_of_recovery_restores_the_window() {
    for in_recovery in [true, false] {
        let mut bbr = bbr(State::ProbeCruise);
        bbr.window = 50_000;
        bbr.prior_window = 90_000;
        bbr.recovery_start = Some(at(1000));
        bbr.in_recovery = in_recovery;
        let snapshot = bbr.on_sent(at(1100), SIZE, 40_000);
        let packet = Packet {
            sent: at(1100),
            size: SIZE,
            snapshot,
        };
        bbr.on_acked(at(1200), &packet);
        bbr.on_ack(&ack(1200, 40_000));
        assert!(!bbr.in_recovery);
        assert_eq!(bbr.window >= 90_000, in_recovery, "{}", bbr.window);
    }
}

/// The rate on return to a path says nothing until the network is full again.
#[test]
fn a_path_in_use_again_starts_with_too_little_data() {
    let mut bbr = bbr(State::ProbeCruise);
    bbr.on_sent(at(1000), SIZE, 100_000);
    bbr.restart();
    let snapshot = bbr.on_sent(at(9000), SIZE, SIZE);
    assert!(snapshot.app_limited && bbr.idle_restart);
}

#[test]
fn a_full_window_counts_for_two_round_trips() {
    let mut bbr = bbr(State::ProbeCruise);
    let mut now = 1000;
    let mut round = |bbr: &mut Bbr, in_flight| {
        now += 100;
        let snapshot = bbr.on_sent(at(now), SIZE, in_flight);
        let packet = Packet {
            sent: at(now),
            size: SIZE,
            snapshot,
        };
        bbr.on_acked(at(now + 100), &packet);
        bbr.on_ack(&ack(now + 100, in_flight - SIZE));
        bbr.window_limited
    };
    let window = bbr.window;
    assert_eq!(round(&mut bbr, window), [true, false]);
    assert_eq!(round(&mut bbr, 10_000), [false, false]);
}

/// The low rates of ProbeRTT do not count for the filter (§5.3.4.3).
#[test]
fn probe_rtt_counts_as_limited_by_the_application() {
    let mut bbr = bbr(State::ProbeRtt);
    assert!(!bbr.sampler.is_app_limited());
    bbr.check_probe_rtt(&ack(1000, 80_000), &SAMPLE);
    assert!(bbr.sampler.is_app_limited());
    assert_eq!(bbr.probe_rtt_done, None, "too much is in flight");
    bbr.check_probe_rtt(&ack(1010, 50_000), &SAMPLE);
    assert_eq!(bbr.probe_rtt_done, Some(at(1210)));
}

/// What was in flight when the data ran out left too rarely (§4.1.2.4).
#[test]
fn packets_in_flight_without_more_data_count_as_limited() {
    let mut congestion = Congestion::new(CongestionControl::Bbr, 1200);
    let first = congestion.on_sent(at(1000), SIZE);
    congestion.on_sent(at(1000), SIZE);
    congestion.set_app_limited(at(1000), true);
    let packet = Packet {
        sent: at(1000),
        size: SIZE,
        snapshot: first,
    };
    congestion.on_acked(at(1100), packet);
    congestion.finish_ack(at(1100), &Rtt::new(None), false);
    congestion.set_app_limited(at(1100), false);
    assert!(congestion.on_sent(at(1100), SIZE).app_limited);
    congestion.on_acked(at(1200), packet);
    congestion.finish_ack(at(1200), &Rtt::new(None), false);
    congestion.on_acked(at(1201), packet);
    congestion.finish_ack(at(1201), &Rtt::new(None), false);
    assert!(!congestion.on_sent(at(1201), SIZE).app_limited);
}
