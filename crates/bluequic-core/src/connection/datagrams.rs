//! Datagrams of the application (RFC 9221).

use alloc::vec::Vec;

use super::{Connection, Event, LaneView};
use crate::cid::MAX_CID_LEN;
use crate::config::TransportConfig;
use crate::crypto::{EncryptionLevel, TAG_LEN};
use crate::datagrams::{self, SendDatagramError};
use crate::error::{TransportError, TransportErrorCode};
use crate::frame::SentFrame;

/// RFC 9221 §3 recommends this value: any frame that fits into a packet.
const MAX_FRAME: u64 = 65535;
/// The longest packet number.
const MAX_NUMBER_LEN: usize = 4;
/// Less than this remains for an ACK frame next to a datagram: too little to
/// be worth cutting the acknowledgment.
const ACK_ROOM: usize = 64;

/// The largest DATAGRAM frame that this endpoint receives, zero for none.
pub(super) fn max_frame_size(config: &TransportConfig) -> u64 {
    let buffer = u64::try_from(config.datagram_receive_buffer).unwrap_or(u64::MAX);
    buffer.min(MAX_FRAME)
}

/// Datagrams, which are sent once and may be lost, reordered or dropped by the
/// receiver. Congestion control delays them like other data. Whether the peer
/// receives any is known when its limits for streams are.
impl Connection {
    /// Queues a datagram, which goes out as soon as congestion control permits.
    ///
    /// The priority is on the scale of [`Self::set_priority`]: a datagram goes
    /// before data of streams with the same or a lower one. Those with the
    /// same priority are sent in order.
    ///
    /// One that no longer fits when its turn comes, because all paths that
    /// carry data take less than before, is dropped.
    pub fn send_datagram(&mut self, data: &[u8], priority: i32) -> Result<(), SendDatagramError> {
        if self.is_closed() {
            return Err(SendDatagramError::Closed);
        }
        let max = self.max_datagram_payload();
        if data.len() > max.ok_or(SendDatagramError::Unsupported)? {
            return Err(SendDatagramError::TooLarge);
        }
        let result = self.datagrams.push(data, priority);
        self.log_stream_call();
        result
    }

    /// The next datagram that arrived. After `None`, an
    /// [`Event::DatagramsReadable`] follows once there is another one.
    ///
    /// Those that arrived before the connection ended can still be read.
    pub fn read_datagram(&mut self) -> Option<Vec<u8>> {
        let data = self.datagrams.read();
        self.log_stream_call();
        data
    }

    /// The largest datagram that [`Self::send_datagram`] takes now, or `None`
    /// if the peer receives none. It changes with the path. With several, it
    /// is what each of them can carry, so a new path may lower it for a while.
    pub fn max_datagram_payload(&self) -> Option<usize> {
        let paths = self.open_views().filter(|view| view.control.is_open);
        let smallest = paths.map(|view| self.max_sent_frame(&view)).min();
        datagrams::largest_payload(smallest.unwrap_or_else(|| self.max_sent_frame(&self.view())))
    }

    /// The largest DATAGRAM frame that can be sent on a path, in a packet that
    /// has a UDP datagram for itself, whatever its packet number.
    fn max_sent_frame(&self, on: &LaneView<'_>) -> usize {
        let size = usize::from(on.path.mtu.current());
        let remote_id = on.remote_ids.get(on.path.remote_id);
        let id_len = remote_id.map_or(MAX_CID_LEN, |remote| remote.id.len());
        let mut header = 1 + id_len + MAX_NUMBER_LEN;
        if self.protection.can_seal(EncryptionLevel::ZeroRtt)
            && !self.protection.can_seal(EncryptionLevel::OneRtt)
        {
            // A long header also has a version, the lengths of both connection
            // IDs, the one of this endpoint, and its length (RFC 9000 §17.2.3).
            header += 4 + 2 + self.handshake_id.len() + 2;
        }
        let peer = usize::try_from(self.max_datagram_frame).unwrap_or(usize::MAX);
        peer.min(size.saturating_sub(header + TAG_LEN))
    }

    /// Whether another path that may carry data now has room for a frame of
    /// `size` bytes.
    fn fits_elsewhere(&self, size: usize) -> bool {
        let best = self.schedule();
        let mut best = best.iter().filter(|(_, is_best)| *is_best);
        best.any(|(id, _)| {
            let mut views = self.open_views();
            let view = views.find(|view| view.control.id == *id && *id != self.control.id);
            view.is_some_and(|view| size <= self.max_sent_frame(&view))
        })
    }

    /// Whether an acknowledgment should wait for the packet after the next one,
    /// because the next datagram needs the `room`. One that `is_due` waits only
    /// if the last one already took the place of the datagram, so the two take
    /// turns. An MTU probe may go between them.
    pub(super) fn acknowledgment_waits(&mut self, room: usize, is_due: bool) -> bool {
        let max = self.max_sent_frame(&self.view());
        let next = self.datagrams.next().map(|(_, frame)| frame);
        if next.is_some_and(|frame| frame > max) {
            // It may be the turn of another path.
            return false;
        }
        let is_postponed = core::mem::take(&mut self.datagrams.is_postponed);
        let next = next.filter(|frame| *frame <= room);
        next.is_some_and(|frame| is_postponed || (!is_due && frame + ACK_ROOM >= room.min(max)))
    }

    /// Fills a packet with datagrams and what streams have to send, up to a
    /// length of `limit`. `whole` is the room for the whole payload if there is
    /// nothing but an acknowledgment in it.
    pub(super) fn write_application_data(
        &mut self,
        out: &mut Vec<u8>,
        limit: usize,
        whole: Option<usize>,
        frames: &mut Vec<SentFrame>,
    ) {
        let start = out.len();
        if !self.streams.write_control_frames(out, limit, frames) {
            return;
        }
        let max = self.max_sent_frame(&self.view());
        while let Some((priority, size)) = self.datagrams.next() {
            if size > max {
                if self.fits_elsewhere(size) {
                    break;
                }
                // The paths carry less than when it was queued.
                self.datagrams.drop_next();
                continue;
            }
            self.streams.write_data(out, limit, Some(priority), frames);
            if out.len() + size > limit {
                if out.len() == start && whole.is_some_and(|whole| size <= whole) {
                    // It gets the next packet for itself. Otherwise data of
                    // streams could take its place again and again.
                    self.datagrams.is_postponed = true;
                    self.wake_datagram_sender();
                    return;
                }
                break;
            }
            if let Some(data) = self.datagrams.pop() {
                datagrams::write(&data, out);
            }
        }
        self.wake_datagram_sender();
        self.streams.write_data(out, limit, None, frames);
    }

    pub(super) fn wake_datagram_sender(&mut self) {
        if self.datagrams.wake_sender() {
            self.events.push_back(Event::DatagramsWritable);
        }
    }

    /// Forgets the datagrams of 0-RTT that the server refused.
    pub(super) fn drop_unsent_datagrams(&mut self) {
        self.datagrams.clear_outgoing();
        self.wake_datagram_sender();
    }

    /// Processes a DATAGRAM frame of `frame_size` bytes.
    pub(super) fn on_datagram_frame(
        &mut self,
        data: &[u8],
        frame_size: usize,
    ) -> Result<(), TransportError> {
        let max = max_frame_size(&self.config);
        if max == 0 || frame_size as u64 > max {
            return Err(TransportError::new(
                TransportErrorCode::PROTOCOL_VIOLATION,
                "datagram that this endpoint does not receive",
            ));
        }
        if self.datagrams.receive(data) {
            self.events.push_back(Event::DatagramsReadable);
        }
        Ok(())
    }
}
