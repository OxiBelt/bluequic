#![allow(clippy::unwrap_used)]
#![allow(clippy::float_cmp, reason = "the values are exact")]

use alloc::vec::Vec;

use super::super::{Packet, Snapshot};
use super::*;

const SIZE: u64 = 1200;
const RTT: Duration = Duration::from_millis(100);

fn at(ms: u64) -> Instant {
    Instant::from_origin(Duration::from_millis(ms))
}

fn packet(sent: Instant, size: u64) -> Packet {
    Packet {
        sent,
        size,
        snapshot: Snapshot::default(),
    }
}

fn signal(cubic: &mut Cubic, cause: Cause<'_>, ms: u64) -> bool {
    cubic.on_congestion(&Signal {
        now: at(ms),
        sent: at(ms) - RTT / 2,
        cause,
        pto: RTT,
    })
}

/// Acknowledges `size` bytes sent a round trip before.
fn ack(cubic: &mut Cubic, ms: u64, size: u64, app_limited: bool) {
    cubic.set_app_limited(at(ms), app_limited, 0);
    cubic.on_ack(&Acked {
        now: at(ms),
        packets: &[packet(at(ms) - RTT, size)],
        app_limited,
        smoothed_rtt: RTT,
        rtt: None,
        min_rtt: None,
        in_flight: 0,
    });
}

/// Acknowledges a full window in each round trip, one datagram at a time.
fn run(cubic: &mut Cubic, from: u64, to: u64) {
    let mut now = from as f64;
    while now < to as f64 {
        ack(cubic, now as u64, SIZE, false);
        now += 100.0 * SIZE as f64 / cubic.state.window;
    }
}

/// A connection with a window of `datagrams` just before a loss.
fn with_window(datagrams: u64) -> Cubic {
    let mut cubic = Cubic::new(SIZE);
    cubic.state.window = (datagrams * SIZE) as f64;
    cubic
}

#[test]
fn the_cube_root_is_precise() {
    for value in [1e-9, 0.001, 1.0, 2.0, 27.0, 1e6, 3.4e12] {
        let root = cube_root(value);
        assert!((root * root * root / value - 1.0).abs() < 1e-12, "{value}");
    }
    assert_eq!((cube_root(0.0), cube_root(-1.0)), (0.0, 0.0));
}

#[test]
fn a_loss_takes_three_tenths_once_per_round_trip() {
    let mut cubic = with_window(100);
    assert!(signal(&mut cubic, Cause::Loss(&[]), 1000));
    assert!(!signal(&mut cubic, Cause::Loss(&[]), 1050));
    assert_eq!(cubic.window(), 84_000);
    assert_eq!(cubic.slow_start_threshold(), Some(84_000));
    assert!(cubic.state.hystart.is_none());
    // Packets from before do not count.
    ack(&mut cubic, 1100, SIZE, false);
    assert_eq!(cubic.window(), 84_000);
}

/// RFC 9438 §4.2: with a long round trip and a large window, the window comes
/// back after `K` seconds, is flat around there, and then grows faster.
#[test]
fn the_window_follows_the_cubic_function() {
    let mut cubic = with_window(1000);
    signal(&mut cubic, Cause::Loss(&[]), 1000);
    run(&mut cubic, 1200, 1201);
    let k = cubic.state.epoch.unwrap().k;
    // The cube root of 300 / 0.4.
    assert!((k - 9.0856).abs() < 0.001, "{k}");
    let mut last = 1200;
    let mut windows = Vec::new();
    for seconds in [4.0, 9.0856, 14.0] {
        let end = 1200 + (seconds * 1000.0) as u64;
        run(&mut cubic, last, end);
        last = end;
        let t: f64 = seconds - k;
        let expected = 0.4 * t * t * t + 1000.0;
        let window = cubic.state.window / SIZE as f64;
        // The window aims at where the function is one round trip later.
        assert!(
            (window - expected).abs() < 8.0,
            "{seconds}: {window} {expected}"
        );
        windows.push(window);
    }
    assert!(windows[0] < 960.0 && windows[2] > 1040.0, "{windows:?}");
}

/// RFC 9438 §4.3: small windows grow as those of Reno do on average.
#[test]
fn small_windows_grow_like_reno() {
    let mut cubic = with_window(20);
    signal(&mut cubic, Cause::Loss(&[]), 1000);
    run(&mut cubic, 1200, 2200);
    // 14 datagrams and 10 round trips with 0.53 datagrams each.
    let window = cubic.state.window / SIZE as f64;
    assert!((18.5..20.0).contains(&window), "{window}");
    // Once it reached the old window, one datagram each.
    run(&mut cubic, 2200, 2600);
    let before = cubic.state.window;
    run(&mut cubic, 2600, 3600);
    let grown = (cubic.state.window - before) / SIZE as f64;
    assert!((9.0..11.5).contains(&grown), "{grown}");
}

/// How many packets an ACK frame acknowledges makes no difference (erratum
/// 9186).
#[test]
fn rare_acknowledgments_do_not_slow_the_growth() {
    let window = |packets: u64| {
        let mut cubic = with_window(1000);
        signal(&mut cubic, Cause::Loss(&[]), 1000);
        let mut now = 1200.0;
        while now < 5200.0 {
            ack(&mut cubic, now as u64, packets * SIZE, false);
            now += 100.0 * (packets * SIZE) as f64 / cubic.state.window;
        }
        cubic.state.window
    };
    let (often, rarely) = (window(1), window(100));
    assert!((often / rarely - 1.0).abs() < 0.01, "{often} {rarely}");

    // Half a window goes half the way to where the function is one round trip
    // later, which is 96 datagrams here.
    let grown = |parts: u64| {
        let mut cubic = with_window(1000);
        signal(&mut cubic, Cause::Loss(&[]), 1000);
        ack(&mut cubic, 1200, SIZE, false);
        let before = cubic.state.window;
        ack(&mut cubic, 2200, before as u64 / parts, false);
        (cubic.state.window - before) / SIZE as f64
    };
    let (half, full) = (grown(2), grown(1));
    assert!((96.0..97.0).contains(&full), "{full}");
    assert!((half * 2.0 - full).abs() < 0.01, "{half} {full}");
}

/// RFC 9438 §4.2, §5.8: time without enough data to send does not count.
#[test]
fn an_unused_window_does_not_grow() {
    let mut before = with_window(1000);
    signal(&mut before, Cause::Loss(&[]), 1000);
    run(&mut before, 1200, 3000);
    let growth = |mut cubic: Cubic, from| {
        assert_eq!(cubic.window(), before.window());
        cubic.set_app_limited(at(from), false, 0);
        run(&mut cubic, from + 100, from + 200);
        cubic.window() - before.window()
    };
    let expected = growth(before.clone(), 3000);
    assert!((10 * SIZE..20 * SIZE).contains(&expected), "{expected}");

    // A little to send all the time, or nothing at all.
    let mut busy = before.clone();
    for ms in (3000..60_000).step_by(100) {
        ack(&mut busy, ms, SIZE, true);
    }
    let mut idle = before.clone();
    idle.set_app_limited(at(3000), true, 0);
    for cubic in [busy, idle] {
        assert_eq!(growth(cubic, 60_000), expected);
    }

    // On another path meanwhile: a new plateau starts here.
    let mut away = before.clone();
    away.restart();
    let grown = growth(away, 60_000);
    assert!(grown <= expected, "{grown}");
}

/// RFC 9438 §4.7.
#[test]
fn a_second_loss_below_the_old_window_leaves_room_for_others() {
    let mut cubic = with_window(100);
    signal(&mut cubic, Cause::Loss(&[]), 1000);
    assert_eq!(cubic.state.w_max, 120_000.0);
    signal(&mut cubic, Cause::Loss(&[]), 2000);
    assert_eq!(cubic.state.w_max, 84_000.0 * 0.85);
}

/// RFC 9438 §4.6 and RFC 3168 §6.1.2.
#[test]
fn marks_reduce_the_window_further_than_losses() {
    let mut cubic = with_window(3);
    signal(&mut cubic, Cause::Loss(&[]), 1000);
    signal(&mut cubic, Cause::Loss(&[]), 2000);
    assert_eq!(cubic.window(), 2 * SIZE);
    assert_eq!(cubic.slow_start_threshold(), Some(2 * SIZE));
    signal(&mut cubic, Cause::Ecn(1), 3000);
    signal(&mut cubic, Cause::Ecn(1), 4000);
    assert_eq!((cubic.window(), cubic.held_until()), (SIZE, None));
    signal(&mut cubic, Cause::Ecn(1), 5000);
    assert_eq!((cubic.window(), cubic.held_until()), (SIZE, Some(at(5100))));
    signal(&mut cubic, Cause::Ecn(1), 6000);
    assert_eq!(cubic.held_until(), Some(at(6200)));
    signal(&mut cubic, Cause::Loss(&[]), 7000);
    assert_eq!(cubic.window(), SIZE, "a loss does not raise it");
    // Once something arrives without a mark, the wait is over. The window
    // grows if it was in use.
    assert_eq!(cubic.holds, 2);
    ack(&mut cubic, 7200, SIZE, true);
    assert_eq!((cubic.window(), cubic.holds), (SIZE, 0));
    ack(&mut cubic, 7200, SIZE, false);
    assert_eq!(cubic.window(), 2 * SIZE);
}

/// RFC 9438 §4.9.2.
#[test]
fn late_packets_restore_the_window() {
    let mut cubic = with_window(1000);
    signal(&mut cubic, Cause::Loss(&[]), 1000);
    run(&mut cubic, 1200, 3000);
    let before = cubic.clone();
    signal(&mut cubic, Cause::Loss(&[]), 3000);
    cubic.on_spurious_loss();
    assert_eq!(cubic.window(), before.window());
    assert_eq!(cubic.slow_start_threshold(), before.slow_start_threshold());
    // Not if the window is larger than before by now, or counted in datagrams
    // of another size.
    let mut grown = before.clone();
    signal(&mut grown, Cause::Loss(&[]), 3000);
    grown.state.window = 2.0 * before.state.window;
    grown.on_spurious_loss();
    assert_eq!(grown.window(), 2 * before.window());
    let mut resized = before;
    signal(&mut resized, Cause::Loss(&[]), 3000);
    let reduced = resized.window();
    resized.set_max_datagram_size(1452);
    resized.on_spurious_loss();
    assert_eq!(resized.window(), reduced);
    // Not after a mark, which was no mistake.
    signal(&mut cubic, Cause::Ecn(1), 5000);
    let reduced = cubic.window();
    cubic.on_spurious_loss();
    assert_eq!(cubic.window(), reduced);
}

/// RFC 9438 §4.8.
#[test]
fn persistent_congestion_starts_again_with_two_datagrams() {
    let mut cubic = with_window(100);
    signal(&mut cubic, Cause::Loss(&[]), 1000);
    cubic.on_persistent_congestion(at(1000), 0);
    assert_eq!(cubic.window(), 2 * SIZE);
    // Slow start up to the threshold, and then no way back to `w_max`.
    for _ in 0..67 {
        ack(&mut cubic, 2000, SIZE, false);
    }
    ack(&mut cubic, 2000, 2 * SIZE, false);
    assert_eq!(cubic.window(), 84_000);
    ack(&mut cubic, 2100, SIZE, false);
    assert_eq!(cubic.state.w_max, 84_000.0);
    assert_eq!(cubic.state.epoch.unwrap().k, 0.0);
}

#[test]
fn a_new_datagram_size_keeps_the_limits() {
    let mut cubic = Cubic::new(SIZE);
    cubic.set_max_datagram_size(1452);
    assert_eq!(cubic.window(), 14_520);
    let mut cubic = with_window(2);
    cubic.state.threshold = 0.0;
    cubic.set_max_datagram_size(1452);
    assert_eq!(cubic.window(), 2904);
    let mut cubic = with_window(1);
    cubic.set_max_datagram_size(1452);
    assert_eq!(cubic.window(), 1452);
}

/// RFC 9438 §4.10.
#[test]
fn a_growing_queue_ends_slow_start_without_a_loss() {
    let mut cubic = Cubic::new(SIZE);
    let mut now = 1000;
    for round in 0..12 {
        // The queue starts to grow in the fourth round.
        let rtt = 100 + 20 * u64::saturating_sub(round, 3);
        for _ in 0..10 {
            now += 10;
            cubic.on_ack(&Acked {
                now: at(now),
                packets: &[packet(at(now) - RTT, SIZE)],
                app_limited: false,
                smoothed_rtt: RTT,
                rtt: Some(Duration::from_millis(rtt)),
                min_rtt: None,
                in_flight: 0,
            });
        }
    }
    let threshold = cubic.slow_start_threshold().unwrap();
    // Five full rounds at most, and then a quarter.
    assert!((60_000..90_000).contains(&threshold), "{threshold}");
    assert!(cubic.window() >= threshold && cubic.state.recovery_start.is_none());
}
