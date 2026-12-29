//! The frames of multiple paths (RFC 10069 §4).

use alloc::vec::Vec;

use super::super::receive::Opened;
use super::{Blocked, Known, MAX_PATHS, PathControl};
use crate::connection::{Connection, Event, PathEvent, PathId, PathStatus, ToEndpoint};
use crate::error::{TransportError, TransportErrorCode};
use crate::frame::{Frame, NewConnectionId, PathFrame, SentFrame};
use crate::recovery::{ReceivedPackets, Space};
use crate::time::Instant;

fn violation(reason: &'static str) -> TransportError {
    TransportError::new(TransportErrorCode::PROTOCOL_VIOLATION, reason)
}

impl Connection {
    /// Processes a frame, which may be about another path than the one it came
    /// on.
    pub(in crate::connection) fn on_multipath_frame(
        &mut self,
        now: Instant,
        waited: core::time::Duration,
        packet: Opened,
        frame: &PathFrame<'_>,
    ) -> Result<(), TransportError> {
        if self.multipath.is_none() {
            // Without the extension it is an unknown frame (RFC 9000 §12.4).
            let code = TransportErrorCode::FRAME_ENCODING_ERROR;
            let error = TransportError::new(code, "frame of multiple paths, not negotiated");
            return Err(error.with_frame_type(frame.ty()));
        }
        self.process_multipath_frame(now, waited, packet, frame)
            .map_err(|error| error.with_frame_type(frame.ty()))
    }

    fn process_multipath_frame(
        &mut self,
        now: Instant,
        waited: core::time::Duration,
        packet: Opened,
        frame: &PathFrame<'_>,
    ) -> Result<(), TransportError> {
        match *frame {
            PathFrame::Ack { path, ref ack } => match self.know_path(path)? {
                Some((id, Known::Path)) => self
                    .with_path(id, |path| path.on_ack(now, waited, packet, ack))
                    .unwrap_or(Ok(())),
                Some((_, Known::Unused)) => {
                    Err(violation("acknowledged a packet that was not sent"))
                }
                None => Ok(()),
            },
            PathFrame::Abandon { path, error_code } => {
                if let Some((id, _)) = self.know_path(path)?
                    && let Some(multipath) = &mut self.multipath
                {
                    // The rest of the packet still belongs to its path.
                    multipath.abandoned.push((id, error_code));
                }
                Ok(())
            }
            PathFrame::Status {
                path,
                sequence,
                status,
            } => {
                let Some((id, known)) = self.know_path(path)? else {
                    return Ok(());
                };
                let Some(ids) = self.ids_mut(id) else {
                    return Ok(());
                };
                let control = ids.control;
                if control.is_closing() || control.peer_sequence >= Some(sequence) {
                    return Ok(());
                }
                control.peer_sequence = Some(sequence);
                let old = core::mem::replace(&mut control.peer_status, status);
                if old != status && matches!(known, Known::Path) {
                    self.report_status(PathId(id), status);
                }
                Ok(())
            }
            PathFrame::NewConnectionId { path, ref new } => match self.know_path(path)? {
                Some((id, _)) => self.on_new_remote_id(id, new),
                None => Ok(()),
            },
            PathFrame::RetireConnectionId { path, sequence } => match self.know_path(path)? {
                Some((id, _)) => self.on_retired_id(id, sequence, packet),
                None => Ok(()),
            },
            PathFrame::MaxPathId(max) => self.on_max_path_id(max),
            PathFrame::PathsBlocked { max } => {
                // The limit goes up by itself when paths are gone.
                self.know_path(max).map(|_| ())
            }
            PathFrame::PathCidsBlocked {
                path,
                next_sequence,
            } => {
                // The peer gets what it has room for without asking.
                let id = self.know_path(path)?.map(|(id, _)| id);
                let ids = id.and_then(|id| self.ids_mut(id));
                if ids.is_some_and(|ids| next_sequence > ids.local.next_sequence()) {
                    return Err(violation("blocked by a connection ID that is too far off"));
                }
                Ok(())
            }
        }
    }

    /// Tells the application of a new status. If it did not see the last one
    /// yet, this replaces it, so a peer cannot pile them up.
    fn report_status(&mut self, path: PathId, new: PathStatus) {
        let latest = self.events.iter_mut().rev().take(MAX_PATHS as usize);
        for event in latest {
            if let Event::Path(PathEvent::StatusChanged { id, status }) = event
                && *id == path
            {
                *status = new;
                return;
            }
        }
        let event = PathEvent::StatusChanged {
            id: path,
            status: new,
        };
        self.events.push_back(Event::Path(event));
    }

    /// Processes a connection ID of the peer.
    pub(in crate::connection) fn on_new_remote_id(
        &mut self,
        id: u32,
        new: &NewConnectionId,
    ) -> Result<(), TransportError> {
        // They are unique in the connection (RFC 10069 §3.2.1).
        for ids in self.all_ids().filter(|ids| ids.control.id != id) {
            let mut known = ids.remote.known();
            if known.any(|(_, other, token)| other == new.id || token == Some(new.reset_token)) {
                return Err(violation("connection ID issued for two paths"));
            }
        }
        let Some(ids) = self.ids_mut(id) else {
            return Ok(());
        };
        if ids.control.is_closing() {
            return Ok(());
        }
        ids.remote.on_new(new)?;
        self.with_path(id, Self::replace_ids).unwrap_or(Ok(()))
    }

    /// The peer retired a connection ID of this endpoint.
    pub(in crate::connection) fn on_retired_id(
        &mut self,
        id: u32,
        sequence: u64,
        packet: Opened,
    ) -> Result<(), TransportError> {
        let Some(ids) = self.ids_mut(id) else {
            return Ok(());
        };
        if ids.control.is_closing() {
            return Ok(());
        }
        if let Some(retired) = ids.local.on_retire(sequence, &packet.dst_id)? {
            self.endpoint_events.push_back(ToEndpoint::Retired(retired));
            self.request_ids();
        }
        Ok(())
    }

    fn on_max_path_id(&mut self, max: u64) -> Result<(), TransportError> {
        let initial = self.peer.initial_max_path_id.unwrap_or(0);
        let max = u32::try_from(max).map_err(|_| violation("path ID limit of 2^32 or more"))?;
        if max < initial {
            return Err(violation("path ID limit below the first one"));
        }
        if let Some(multipath) = &mut self.multipath
            && max > multipath.peer_max
        {
            multipath.peer_max = max;
            self.prepare_unused();
        }
        Ok(())
    }

    /// Whether there are frames to send that [`Self::write_multipath_frames`]
    /// writes.
    pub(in crate::connection) fn has_multipath_frames(&self) -> bool {
        let has_ids = self.local_ids.has_pending() || self.remote_ids.has_pending();
        let Some(multipath) = &self.multipath else {
            return has_ids;
        };
        let is_due = |control: &PathControl, has_ids: bool| match &control.closing {
            Some(closing) => closing.is_pending && control.id <= multipath.peer_max,
            None => control.is_status_pending || has_ids,
        };
        let lanes = multipath.lanes.values().map(|lane| &lane.ids);
        let mut others = lanes.chain(multipath.unused.values());
        multipath.is_max_pending
            || multipath.blocked.is_some()
            || is_due(&self.control, has_ids)
            || others.any(|ids| {
                let has_ids = ids.local.has_pending() || ids.remote.has_pending();
                is_due(&ids.control, has_ids)
            })
    }

    /// Writes the frames about path IDs and connection IDs. They may go on any
    /// path.
    pub(in crate::connection) fn write_multipath_frames(
        &mut self,
        out: &mut Vec<u8>,
        limit: usize,
        sent: &mut Vec<SentFrame>,
    ) {
        if let Some(multipath) = &mut self.multipath {
            let max = multipath.local_max;
            if multipath.is_max_pending
                && Frame::Multipath(PathFrame::MaxPathId(max.into())).write_within(out, limit)
            {
                multipath.is_max_pending = false;
                sent.push(SentFrame::MaxPathId(max));
            }
            let frame = match multipath.blocked {
                Some(Blocked::PathId) => Some(PathFrame::PathsBlocked {
                    max: multipath.peer_max.into(),
                }),
                Some(Blocked::ConnectionIds(id)) => {
                    let ids = multipath.unused.get(&id);
                    ids.map(|ids| PathFrame::PathCidsBlocked {
                        path: id.into(),
                        next_sequence: ids.remote.next_sequence(),
                    })
                }
                None => None,
            };
            // The application asks again if these get lost.
            if frame.is_none_or(|frame| Frame::Multipath(frame).write_within(out, limit)) {
                multipath.blocked = None;
            }
        }
        let peer_max = self.multipath.as_ref().map(|multipath| multipath.peer_max);
        let is_multipath = peer_max.is_some();
        for ids in self.all_ids() {
            let control = ids.control;
            let path = is_multipath.then_some(control.id);
            if let Some(closing) = &mut control.closing {
                let frame = PathFrame::Abandon {
                    path: control.id.into(),
                    error_code: closing.error_code,
                };
                // The peer may abandon a path ID that it does not allow yet. The
                // answer waits until it does (RFC 10069 §4).
                let is_allowed = Some(control.id) <= peer_max;
                if closing.is_pending
                    && is_allowed
                    && Frame::Multipath(frame).write_within(out, limit)
                {
                    closing.is_pending = false;
                    sent.push(SentFrame::PathAbandon { path: control.id });
                }
                continue;
            }
            if control.is_status_pending {
                let frame = PathFrame::Status {
                    path: control.id.into(),
                    sequence: control.status_sequence,
                    status: control.status,
                };
                if Frame::Multipath(frame).write_within(out, limit) {
                    control.is_status_pending = false;
                    sent.push(SentFrame::PathStatus {
                        path: control.id,
                        sequence: control.status_sequence,
                    });
                }
            }
            ids.remote.write_frames(out, limit, path, sent);
            ids.local.write_frames(out, limit, path, sent);
        }
    }

    /// Notes the arrival of a frame that [`Self::write_multipath_frames`]
    /// wrote.
    pub(in crate::connection) fn on_multipath_acked(&mut self, frame: &SentFrame) {
        match *frame {
            SentFrame::PathAbandon { path } => {
                let ids = self.ids_mut(path);
                if let Some(closing) = ids.and_then(|ids| ids.control.closing.as_mut()) {
                    closing.is_acked = true;
                    closing.is_pending = false;
                }
            }
            SentFrame::NewConnectionId { path, sequence } => {
                if let Some(ids) = self.ids_mut(path) {
                    ids.local.on_ack(sequence);
                }
            }
            SentFrame::RetireConnectionId { path, sequence } => {
                if let Some(ids) = self.ids_mut(path) {
                    ids.remote.on_ack(sequence);
                }
            }
            _ => {}
        }
    }

    /// Has a lost frame sent again, if it still matters.
    pub(in crate::connection) fn on_multipath_lost(&mut self, frame: &SentFrame) {
        let path = match *frame {
            SentFrame::MaxPathId(max) => {
                if let Some(multipath) = &mut self.multipath {
                    multipath.is_max_pending |= multipath.local_max == max;
                }
                return;
            }
            SentFrame::PathAbandon { path }
            | SentFrame::PathStatus { path, .. }
            | SentFrame::NewConnectionId { path, .. }
            | SentFrame::RetireConnectionId { path, .. } => path,
            _ => return,
        };
        let Some(ids) = self.ids_mut(path) else {
            return;
        };
        match *frame {
            SentFrame::PathAbandon { .. } => {
                if let Some(closing) = &mut ids.control.closing {
                    closing.is_pending = !closing.is_acked;
                }
            }
            SentFrame::PathStatus { sequence, .. } => {
                ids.control.is_status_pending |= ids.control.status_sequence == sequence;
            }
            SentFrame::NewConnectionId { sequence, .. } => ids.local.on_loss(sequence),
            SentFrame::RetireConnectionId { sequence, .. } => ids.remote.on_loss(sequence),
            _ => {}
        }
    }

    /// The packets that arrived on a path.
    pub(super) fn received_mut(&mut self, id: u32) -> Option<&mut ReceivedPackets> {
        if id == self.control.id {
            return Some(&mut self.spaces[Space::Data as usize].received);
        }
        let lane = self.multipath.as_mut()?.lanes.get_mut(&id)?;
        Some(&mut lane.received)
    }

    /// Notes that the peer has an acknowledgment for packets of a path.
    pub(in crate::connection) fn on_path_ack_acked(&mut self, id: u32, largest: u64) {
        if let Some(received) = self.received_mut(id) {
            received.on_ack_acked(largest);
        }
    }

    /// When to acknowledge what arrived on abandoned paths. That goes on other
    /// ones.
    pub(in crate::connection) fn closing_ack_deadline(&self) -> Option<Instant> {
        let lanes = self.multipath.iter().flat_map(|m| m.lanes.values());
        let closing = lanes.filter(|lane| lane.ids.control.is_closing());
        closing.filter_map(|lane| lane.received.deadline()).min()
    }

    /// Writes the acknowledgments of abandoned paths (RFC 10069 §3.4.3).
    pub(in crate::connection) fn write_closing_acks(
        &mut self,
        now: Instant,
        out: &mut Vec<u8>,
        limit: usize,
        delay_exponent: u8,
        sent: &mut Vec<SentFrame>,
    ) {
        let lanes = self.multipath.iter_mut().flat_map(|m| m.lanes.values_mut());
        for lane in lanes.filter(|lane| lane.ids.control.is_closing()) {
            if lane.received.has_unacknowledged() {
                let path = Some(lane.ids.control.id);
                let received = &mut lane.received;
                received.write_ack(out, path, limit, now, delay_exponent, sent);
            }
        }
    }
}
