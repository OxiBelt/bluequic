//! Events of streams and datagrams (§5.12, §5.14 to §5.19).

use super::frames::stream_type;
use super::{Connection, LaneView};
use crate::crypto::EncryptionLevel;
use crate::qlog::{Importance, Object, Trace};
use crate::streams::{End, Part, StreamChange};
use crate::types::Side;

impl Connection {
    /// Logs what a call of the application did, which does not tell the time.
    pub(in crate::connection) fn log_stream_call(&mut self) {
        let Some(log) = &mut self.qlog else {
            return;
        };
        let changes = self.streams.log.take().into_iter();
        for change in changes.chain(self.datagrams.log.take()) {
            log_change(self.side, change, |name, importance, data| {
                log.trace.undated_event(name, importance, data);
            });
        }
    }

    /// Logs what else happened to streams.
    pub(super) fn log_streams(&mut self) {
        let Some(log) = &mut self.qlog else {
            return;
        };
        let changes = self.streams.log.take().into_iter();
        for change in changes.chain(self.datagrams.log.take()) {
            log_change(self.side, change, |name, importance, data| {
                log.trace.event(name, importance, data);
            });
        }
    }

    /// Logs whether and why data has to wait.
    pub(super) fn log_blocked(&mut self) {
        let logs = |trace: &Trace| trace.logs(Importance::Extra);
        if !self.qlog.as_ref().is_some_and(|log| logs(&log.trace)) {
            return;
        }
        let new = self.blocked_by();
        let Some(log) = &mut self.qlog else {
            return;
        };
        let old = core::mem::replace(&mut log.blocked, new);
        if old != new {
            let name = "quic:connection_data_blocked_updated";
            log.trace.event(name, Importance::Extra, |data| {
                data.field("old", blocked(old.is_some()));
                data.field("new", blocked(new.is_some()));
                // The one that is over, or the new one.
                data.field("reason", new.or(old));
            });
        }
    }

    /// Why the connection cannot send data that it has.
    fn blocked_by(&self) -> Option<&'static str> {
        if self.is_closed() {
            return None;
        }
        let levels = [
            EncryptionLevel::Initial,
            EncryptionLevel::ZeroRtt,
            EncryptionLevel::Handshake,
            EncryptionLevel::OneRtt,
        ];
        if levels.into_iter().any(|level| self.has_data(level)) {
            // One path that can send is enough. Otherwise the fastest one tells
            // why not.
            let turns = self.schedule();
            let paths = turns.iter().filter(|(_, carries_data)| *carries_data);
            let mut reasons = paths.filter_map(|(id, _)| {
                let view = self.open_views().find(|view| view.control.id == *id)?;
                Some(path_blocked_by(&view))
            });
            if let Some(Some(reason)) = reasons.next()
                && reasons.all(|reason| reason.is_some())
            {
                return Some(reason);
            }
        }
        let is_blocked = self.streams.is_flow_blocked();
        is_blocked.then_some("connection_flow_control")
    }
}

/// Why a path cannot send.
fn path_blocked_by(view: &LaneView<'_>) -> Option<&'static str> {
    let size = u64::from(view.path.mtu.current());
    if view.path.datagram_limit().is_none() {
        Some("amplification_protection")
    } else if !view.path.state.congestion.permits(size) {
        Some("congestion_control")
    } else {
        view.paced_until.map(|_| "pacing")
    }
}

/// Writes one change with `event`, a method of [`Trace`].
fn log_change(
    side: Side,
    change: StreamChange,
    event: impl FnOnce(&str, Importance, &mut dyn FnMut(&mut Object<'_>)),
) {
    match change {
        StreamChange::Opened(id, part) | StreamChange::Closed(id, part) => {
            let is_open = matches!(change, StreamChange::Opened(..));
            let name = "quic:stream_state_updated";
            event(name, Importance::Base, &mut |data| {
                data.field("stream_id", id);
                data.field("stream_type", stream_type(id.dir()));
                let (old, new) = if is_open {
                    ("idle", "open")
                } else {
                    ("open", "closed")
                };
                data.field("old", old).field("new", new);
                data.field("stream_side", side_name(part));
                let opener = if id.initiator() == side {
                    "local"
                } else {
                    "remote"
                };
                data.field("trigger", is_open.then_some(opener));
            });
        }
        StreamChange::Blocked(id, is_blocked) => {
            let name = "quic:stream_data_blocked_updated";
            event(name, Importance::Extra, &mut |data| {
                data.field("old", blocked(!is_blocked));
                data.field("new", blocked(is_blocked));
                data.field("stream_id", id);
                data.field("reason", "stream_flow_control");
            });
        }
        StreamChange::Moved {
            id,
            part,
            offset,
            len,
            end,
        } => {
            let name = "quic:stream_data_moved";
            event(name, Importance::Base, &mut |data| {
                let (from, to) = ends(part);
                data.field("stream_id", id).field("offset", offset);
                data.field("from", from).field("to", to);
                let end = end.map(|end| match end {
                    End::Fin => "fin_set",
                    End::Reset => "stream_reset",
                });
                data.field("additional_info", end);
                data.object("raw", |raw| {
                    raw.field("length", len);
                });
            });
        }
        StreamChange::DatagramMoved(part, len) => {
            let name = "quic:datagram_data_moved";
            event(name, Importance::Base, &mut |data| {
                let (from, to) = ends(part);
                data.field("from", from).field("to", to);
                data.object("raw", |raw| {
                    raw.field("length", len);
                });
            });
        }
        StreamChange::DatagramsBlocked(is_blocked) => {
            let name = "quic:datagram_data_blocked_updated";
            event(name, Importance::Extra, &mut |data| {
                data.field("old", blocked(!is_blocked));
                data.field("new", blocked(is_blocked));
            });
        }
        StreamChange::DatagramDropped(part, len, reason) => {
            let name = "quic:datagram_dropped";
            event(name, Importance::Base, &mut |data| {
                data.field("direction", side_name(part));
                data.object("raw", |raw| {
                    raw.field("length", len);
                });
                data.field("trigger", reason);
            });
        }
    }
}

/// Where data comes from and where it goes.
const fn ends(part: Part) -> (&'static str, &'static str) {
    match part {
        Part::Sending => ("application", "transport"),
        Part::Receiving => ("transport", "application"),
    }
}

const fn blocked(is_blocked: bool) -> &'static str {
    if is_blocked { "blocked" } else { "unblocked" }
}

const fn side_name(part: Part) -> &'static str {
    match part {
        Part::Sending => "sending",
        Part::Receiving => "receiving",
    }
}
