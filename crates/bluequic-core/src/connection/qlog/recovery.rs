//! Events of loss detection and congestion control (§5.8, §7).

use core::time::Duration;

use super::packets::packet_type;
use super::{Connection, LaneView, Log, frames};
use crate::crypto::EncryptionLevel;
use crate::frame::SentFrame;
use crate::qlog::{Importance, Object, Value};
use crate::recovery::{Outcome, PACKET_THRESHOLD, PERSISTENT_CONGESTION_THRESHOLD, Space};
use crate::time::Instant;

/// What the last events told of recovery.
#[derive(Debug, Default)]
pub(super) struct RecoveryLog {
    metrics: Metrics,
    /// The path that the metrics are of.
    path: u64,
    ecn: Option<&'static str>,
    state: Option<&'static str>,
    /// When the last one of the acknowledged packets was sent.
    newest_acked: Option<Instant>,
    /// Which losses showed congestion since the last event.
    cause: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, Default)]
struct Metrics {
    rtt: Option<[Duration; 4]>,
    pto_count: Option<u32>,
    window: Option<u64>,
    in_flight: Option<u64>,
    threshold: Option<u64>,
    packets: Option<u64>,
    /// In bits per second.
    pacing_rate: Option<u64>,
}

impl Connection {
    /// Logs how recovery works (§7.1).
    pub(super) fn log_recovery_parameters(&mut self) {
        let Some(log) = &mut self.qlog else {
            return;
        };
        let state = &self.path.state;
        let traits = state.congestion.traits();
        let mtu = u32::from(self.path.mtu.current());
        let name = "quic:recovery_parameters_set";
        log.trace.event(name, Importance::Base, |data| {
            data.field("reordering_threshold", PACKET_THRESHOLD);
            // RFC 9002 §6.1.2.
            data.field("time_threshold", 1.125);
            data.field("timer_granularity", 1u8);
            data.field("initial_rtt", state.rtt.smoothed());
            data.field("max_datagram_size", mtu);
            data.field("initial_congestion_window", state.congestion.window());
            data.field("minimum_congestion_window", traits.min_window);
            data.field("loss_reduction_factor", traits.loss_reduction);
            let threshold = PERSISTENT_CONGESTION_THRESHOLD;
            data.field("persistent_congestion_threshold", threshold);
            data.field("congestion_controller", traits.name);
        });
    }

    /// Logs what became of sent packets of the current path.
    pub(in crate::connection) fn log_outcome(&mut self, space: Space, outcome: &Outcome) {
        let known = [Some(&self.path), self.other.as_ref()];
        let known = known.map(|path| path.map(|path| (path.state.generation, path.addresses)));
        let (id, current) = (self.control.id, self.path.addresses);
        let Some(log) = &mut self.qlog else {
            return;
        };
        let fates = &outcome.log;
        if !fates.acked.is_empty() {
            let tuple = log.tuple(id, &current);
            let name = "quic:packets_acked";
            log.trace.event(name, Importance::Extra, |data| {
                data.field("packet_number_space", space_name(space));
                data.array("packet_numbers", |out| {
                    for number in &fates.acked {
                        out.push(*number);
                    }
                });
                data.field("tuple", tuple.as_deref());
            });
        }
        for packet in &fates.lost {
            let level = match space {
                Space::Initial => EncryptionLevel::Initial,
                Space::Handshake => EncryptionLevel::Handshake,
                Space::Data if packet.zero_rtt => EncryptionLevel::ZeroRtt,
                Space::Data => EncryptionLevel::OneRtt,
            };
            let mut paths = known.iter().flatten();
            let tuple = match paths.find(|(generation, _)| *generation == packet.path) {
                Some((_, addresses)) => log.tuple(id, addresses),
                None => log.tuple(id, &current),
            };
            log.trace
                .event("quic:packet_lost", Importance::Core, |data| {
                    data.object("header", |out| {
                        out.field("packet_type", packet_type(level));
                        out.field("packet_number", packet.number);
                    });
                    data.field("is_mtu_probe_packet", packet.mtu_probe.then_some(true));
                    data.field("tuple", tuple.as_deref());
                    data.field(
                        "trigger",
                        if packet.is_late {
                            "time_threshold"
                        } else {
                            "reordering_threshold"
                        },
                    );
                });
        }
        let recovery = log.recovery.entry(id).or_default();
        recovery.newest_acked = recovery.newest_acked.max(fates.last_sent);
        // One call can process several ACK frames.
        if outcome.persistent_congestion {
            recovery.cause = Some("persistent_congestion");
        } else if fates.lost.iter().any(|packet| !packet.mtu_probe) {
            recovery.cause = recovery.cause.or(Some("packet_loss"));
        }
    }

    /// Logs which data goes again (§7.5).
    pub(in crate::connection) fn log_retransmits(&mut self, lost: &[SentFrame]) {
        let Some(log) = &mut self.qlog else {
            return;
        };
        if !lost.iter().any(frames::has_content) {
            return;
        }
        let name = "quic:marked_for_retransmit";
        log.trace.event(name, Importance::Extra, |data| {
            data.array("frames", |out| {
                for frame in lost.iter().filter(|frame| frames::has_content(frame)) {
                    out.object(|out| frames::write_sent(out, frame));
                }
            });
        });
    }

    /// Logs the state of recovery on all paths that are not abandoned.
    pub(super) fn log_recovery(&mut self) {
        // It is put back below.
        let Some(mut log) = self.qlog.take() else {
            return;
        };
        for view in self.open_views() {
            log_path(&mut log, &view);
        }
        let is_known = |id: u32| self.open_views().any(|view| view.control.id == id);
        log.recovery.retain(|id, _| is_known(*id));
        self.qlog = Some(log);
    }
}

fn log_path(log: &mut Log, view: &LaneView<'_>) {
    let path = &view.path.state;
    let (pto_count, packets) = view.recovery.for_log();
    let new = Metrics {
        rtt: path.rtt.for_log(),
        pto_count: Some(pto_count),
        window: Some(path.congestion.window()),
        in_flight: Some(path.congestion.in_flight()),
        threshold: path.congestion.slow_start_threshold(),
        packets: Some(packets),
        pacing_rate: Some(path.congestion.pacing_rate(&path.rtt).saturating_mul(8)),
    };
    let id = view.control.id;
    let tuple = log.tuple(id, &view.path.addresses);
    let recovery = log.recovery.entry(id).or_default();
    let old = core::mem::replace(&mut recovery.metrics, new);
    if new.differs(&old) {
        let name = "quic:recovery_metrics_updated";
        log.trace.event(name, Importance::Core, |data| {
            new.write(data, &old);
            data.field("tuple", tuple.as_deref());
        });
    }

    let is_same_path = core::mem::replace(&mut recovery.path, path.generation) == path.generation;
    let state = path.congestion.state_name(recovery.newest_acked);
    let cause = recovery.cause.take();
    if let Some(old) = changed(&mut recovery.state, state) {
        let name = "quic:congestion_state_updated";
        log.trace.event(name, Importance::Base, |data| {
            data.field("old", old).field("new", state);
            let is_congested = state == "recovery" || cause == Some("persistent_congestion");
            // Without a loss, only marked packets show congestion.
            let cause = cause.unwrap_or("ecn");
            data.field("trigger", (is_congested && is_same_path).then_some(cause));
            data.field("tuple", tuple.as_deref());
        });
    }
    let ecn = path.ecn.state_name();
    if let Some(old) = changed(&mut recovery.ecn, ecn) {
        let name = "quic:ecn_state_updated";
        log.trace.event(name, Importance::Extra, |data| {
            data.field("old", old).field("new", ecn);
            data.field("tuple", tuple.as_deref());
        });
    }
}

/// Replaces what the log told last. Returns that if it was something else.
fn changed(last: &mut Option<&'static str>, new: &'static str) -> Option<Option<&'static str>> {
    let old = last.replace(new);
    (old != Some(new)).then_some(old)
}

impl Metrics {
    fn differs(&self, old: &Self) -> bool {
        self.rtt.is_some() && self.rtt != old.rtt
            || self.pto_count != old.pto_count
            || self.window != old.window
            || self.in_flight != old.in_flight
            || self.threshold.is_some() && self.threshold != old.threshold
            || self.packets != old.packets
            || self.pacing_rate != old.pacing_rate
    }

    /// Writes the metrics that changed.
    fn write(&self, data: &mut Object<'_>, old: &Self) {
        fn field<T: Value + PartialEq>(
            data: &mut Object<'_>,
            name: &str,
            new: Option<T>,
            old: Option<T>,
        ) {
            data.field(name, new.filter(|new| Some(new) != old.as_ref()));
        }
        for (index, name) in ["min_rtt", "smoothed_rtt", "latest_rtt", "rtt_variance"]
            .into_iter()
            .enumerate()
        {
            let value = |metrics: &Self| metrics.rtt.map(|rtt| rtt[index]);
            field(data, name, value(self), value(old));
        }
        field(data, "pto_count", self.pto_count, old.pto_count);
        field(data, "congestion_window", self.window, old.window);
        field(data, "bytes_in_flight", self.in_flight, old.in_flight);
        field(data, "ssthresh", self.threshold, old.threshold);
        field(data, "packets_in_flight", self.packets, old.packets);
        field(data, "pacing_rate", self.pacing_rate, old.pacing_rate);
    }
}

pub(super) const fn space_name(space: Space) -> &'static str {
    match space {
        Space::Initial => "initial",
        Space::Handshake => "handshake",
        Space::Data => "application_data",
    }
}
