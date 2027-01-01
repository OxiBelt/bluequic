//! Streams and flow control (RFC 9000 §2 to §4).

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

use crate::codec::VarInt;
use crate::error::{TransportError, TransportErrorCode};
use crate::frame::{Frame, SentFrame, stream_header_len, ty};
use crate::transport_parameters::TransportParameters;
use crate::types::{Dir, Side, StreamId};

mod api;
mod assembler;
#[cfg(feature = "qlog")]
mod log;
#[cfg(not(feature = "qlog"))]
#[path = "streams/log_off.rs"]
mod log;
mod recv;
mod schedule;
mod send;
mod send_buffer;
mod transmit;

pub(crate) use assembler::Assembler;
pub(crate) use log::{End, Part, StreamChange, StreamLog};
pub use recv::ReadError;
use recv::{Received, Recv};
use schedule::Schedule;
use send::Send;
pub use send::{ResetAtError, WriteError};
pub(crate) use send_buffer::SendBuffer;

/// The largest value of a flow control limit.
const MAX_LIMIT: u64 = VarInt::MAX.into_u64();

/// Something that happened to a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamEvent {
    /// The peer opened one or more streams of this kind; accept them.
    Opened {
        /// The direction of the streams.
        dir: Dir,
    },
    /// A stream whose last read was [`ReadError::Blocked`], or that was never
    /// read, has data, its end or a reset. Or a stream whose last read had an
    /// empty buffer has a reset.
    Readable {
        /// The stream.
        id: StreamId,
    },
    /// A stream whose last write was [`WriteError::Blocked`] may take data.
    Writable {
        /// The stream.
        id: StreamId,
    },
    /// The peer received everything of a finished stream, or what
    /// [`Connection::reset_at`](crate::Connection::reset_at) promised of one.
    Finished {
        /// The stream.
        id: StreamId,
    },
    /// The peer asked to stop sending. The stream was reset with the same
    /// code, unless it had one from an earlier reset.
    Stopped {
        /// The stream.
        id: StreamId,
        /// The application error code from the peer.
        error_code: VarInt,
    },
    /// The peer permits more streams, after opening one failed.
    Available {
        /// The direction of the streams.
        dir: Dir,
    },
}

/// The limits this endpoint sets.
#[derive(Clone, Copy, Debug)]
pub(crate) struct StreamConfig {
    /// How many streams of a kind the peer may have open, by [`Dir`]. One
    /// frame for the last of them opens all (RFC 9000 §3.2), so this bounds the
    /// state that a packet can create.
    pub(crate) max_concurrent: [u64; 2],
    /// The flow control window of a stream.
    pub(crate) stream_window: u64,
    /// The flow control window of the connection.
    pub(crate) window: u64,
    /// How many unacknowledged bytes of all streams are kept.
    pub(crate) send_buffer: u64,
    /// Whether the peer may send RESET_STREAM_AT frames.
    pub(crate) reset_stream_at: bool,
}

/// The streams of one kind that this endpoint opens.
#[derive(Debug, Default)]
struct Local {
    /// How many were opened.
    opened: u64,
    /// How many the peer permits.
    max: u64,
    /// Whether the application waits for the peer to permit more.
    waiting: bool,
    blocked_pending: bool,
}

/// The streams of one kind that the peer opens.
#[derive(Debug)]
struct Remote {
    opened: u64,
    accepted: u64,
    /// How many are gone.
    closed: u64,
    /// How many this endpoint permits.
    max: u64,
    max_pending: bool,
}

#[derive(Debug)]
pub(crate) struct Streams {
    side: Side,
    config: StreamConfig,
    send: BTreeMap<StreamId, Send>,
    recv: BTreeMap<StreamId, Recv>,
    /// By [`Dir`].
    local: [Local; 2],
    remote: [Remote; 2],
    /// The peer's initial limits of single streams.
    peer: PeerLimits,

    /// The limit of the connection from the peer, and how much of it is used.
    /// Writing uses it, not sending.
    max_data: u64,
    data_written: u64,
    /// The limit that the last DATA_BLOCKED reported.
    blocked_at: Option<u64>,
    blocked_pending: bool,
    /// How many bytes all send buffers hold.
    buffered: u64,
    /// Streams that wait for the limits above.
    waiting: BTreeSet<StreamId>,

    /// The limit of the connection the peer has, and how much of it the peer
    /// used and this endpoint processed.
    local_max_data: u64,
    data_received: u64,
    data_released: u64,
    max_data_pending: bool,

    schedule: Schedule,
    /// Streams with a frame other than STREAM to send.
    control: BTreeSet<StreamId>,
    events: VecDeque<StreamEvent>,
    pub(crate) log: StreamLog,
}

#[derive(Clone, Copy, Debug, Default)]
struct PeerLimits {
    /// Of a bidirectional stream the peer opens.
    bidi_local: u64,
    /// Of a bidirectional stream this endpoint opens.
    bidi_remote: u64,
    uni: u64,
    /// Whether it takes RESET_STREAM_AT frames.
    reset_stream_at: bool,
}

impl Streams {
    pub(crate) fn new(side: Side, config: StreamConfig) -> Self {
        let remote = |dir: Dir| Remote {
            opened: 0,
            accepted: 0,
            closed: 0,
            max: config.max_concurrent[dir as usize].min(StreamId::MAX_STREAMS),
            max_pending: false,
        };
        Self {
            side,
            config,
            send: BTreeMap::new(),
            recv: BTreeMap::new(),
            local: [Local::default(), Local::default()],
            remote: [remote(Dir::Bidi), remote(Dir::Uni)],
            peer: PeerLimits::default(),
            max_data: 0,
            data_written: 0,
            blocked_at: None,
            blocked_pending: false,
            buffered: 0,
            waiting: BTreeSet::new(),
            local_max_data: config.window.min(MAX_LIMIT),
            data_received: 0,
            data_released: 0,
            max_data_pending: false,
            schedule: Schedule::default(),
            control: BTreeSet::new(),
            events: VecDeque::new(),
            log: StreamLog::default(),
        }
    }

    /// Forgets all streams and limits, because the peer knows nothing of them.
    /// Whoever could not open a stream still hears when that is possible.
    pub(crate) fn start_again(&mut self) {
        for id in self.send.keys() {
            self.log.push(StreamChange::Closed(*id, Part::Sending));
        }
        for id in self.recv.keys() {
            self.log.push(StreamChange::Closed(*id, Part::Receiving));
        }
        let log = core::mem::take(&mut self.log);
        let waiting = self.local.each_ref().map(|local| local.waiting);
        *self = Self::new(self.side, self.config);
        self.log = log;
        for (local, waiting) in self.local.iter_mut().zip(waiting) {
            local.waiting = waiting;
            local.blocked_pending = waiting;
        }
    }

    /// Applies the limits of the peer's transport parameters: remembered ones
    /// for 0-RTT, then those of the handshake. Limits never go down.
    pub(crate) fn set_peer_limits(&mut self, params: &TransportParameters) {
        self.peer = PeerLimits {
            bidi_local: params.initial_max_stream_data_bidi_local,
            bidi_remote: params.initial_max_stream_data_bidi_remote,
            uni: params.initial_max_stream_data_uni,
            reset_stream_at: params.reset_stream_at,
        };
        self.on_max_data(params.initial_max_data);
        self.on_max_streams(Dir::Bidi, params.initial_max_streams_bidi);
        self.on_max_streams(Dir::Uni, params.initial_max_streams_uni);
        let ids: Vec<_> = self.send.keys().copied().collect();
        for id in ids {
            let max = self.initial_send_limit(id);
            self.raise_send_limit(id, max);
        }
    }

    fn initial_send_limit(&self, id: StreamId) -> u64 {
        match (id.dir(), id.initiator() == self.side) {
            (Dir::Uni, _) => self.peer.uni,
            (Dir::Bidi, true) => self.peer.bidi_remote,
            (Dir::Bidi, false) => self.peer.bidi_local,
        }
    }

    pub(crate) fn poll(&mut self) -> Option<StreamEvent> {
        self.events.pop_front()
    }

    /// Creates the state of a stream that either side opens.
    fn create(&mut self, id: StreamId) {
        let is_local = id.initiator() == self.side;
        if is_local || id.dir() == Dir::Bidi {
            self.send.insert(id, Send::new(self.initial_send_limit(id)));
            self.log.push(StreamChange::Opened(id, Part::Sending));
        }
        if !is_local || id.dir() == Dir::Bidi {
            let window = self.config.stream_window.min(MAX_LIMIT);
            self.recv.insert(id, Recv::new(window));
            self.log.push(StreamChange::Opened(id, Part::Receiving));
        }
    }

    /// Checks the stream of a received frame, and opens it if the peer may.
    ///
    /// `sends` says whether the frame belongs to a part on which the peer
    /// sends data.
    fn check_id(&mut self, id: StreamId, sends: bool, ty: u64) -> Result<(), TransportError> {
        self.open_from_peer(id, sends)
            .map_err(|error| error.with_frame_type(ty))
    }

    fn open_from_peer(&mut self, id: StreamId, sends: bool) -> Result<(), TransportError> {
        let state_error = |reason| {
            Err(TransportError::new(
                TransportErrorCode::STREAM_STATE_ERROR,
                reason,
            ))
        };
        let index = id.dir() as usize;
        if id.initiator() == self.side {
            if id.dir() == Dir::Uni && sends {
                return state_error("frame of a sender on a stream it cannot send on");
            }
            if id.index() >= self.local[index].opened {
                return state_error("frame for a stream that was not opened");
            }
            return Ok(());
        }
        if id.dir() == Dir::Uni && !sends {
            return state_error("frame of a receiver on a stream it cannot receive on");
        }
        if id.index() >= self.remote[index].max {
            return Err(TransportError::new(
                TransportErrorCode::STREAM_LIMIT_ERROR,
                "stream above the limit",
            ));
        }
        // A stream opens all lower ones of its kind (RFC 9000 §3.2).
        let first = self.remote[index].opened;
        if id.index() >= first {
            for index in first..=id.index() {
                if let Some(id) = StreamId::new(!self.side, id.dir(), index) {
                    self.create(id);
                }
            }
            self.remote[index].opened = id.index() + 1;
            let event = StreamEvent::Opened { dir: id.dir() };
            if self.events.back() != Some(&event) {
                self.events.push_back(event);
            }
        }
        Ok(())
    }

    /// Processes a frame about streams or flow control. Other frames change
    /// nothing.
    pub(crate) fn on_frame(&mut self, frame: &Frame<'_>) -> Result<(), TransportError> {
        match *frame {
            Frame::Stream {
                id,
                offset,
                data,
                fin,
            } => {
                self.check_id(id, true, ty::STREAM)?;
                self.receive(id, |recv, credit| recv.on_data(offset, data, fin, credit))
                    .map_err(|error| error.with_frame_type(ty::STREAM))
            }
            Frame::ResetStream {
                id,
                error_code,
                final_size,
            } => {
                self.check_id(id, true, ty::RESET_STREAM)?;
                self.receive(id, |recv, credit| {
                    recv.on_reset(error_code, final_size, 0, credit)
                })
                .map_err(|error| error.with_frame_type(ty::RESET_STREAM))
            }
            // This endpoint did not announce that it knows the frame.
            Frame::ResetStreamAt { .. } if !self.config.reset_stream_at => {
                Err(TransportError::new(
                    TransportErrorCode::FRAME_ENCODING_ERROR,
                    "unknown frame type",
                )
                .with_frame_type(ty::RESET_STREAM_AT))
            }
            Frame::ResetStreamAt {
                id,
                error_code,
                final_size,
                reliable_size,
            } => {
                self.check_id(id, true, ty::RESET_STREAM_AT)?;
                self.receive(id, |recv, credit| {
                    recv.on_reset(error_code, final_size, reliable_size, credit)
                })
                .map_err(|error| error.with_frame_type(ty::RESET_STREAM_AT))
            }
            Frame::StreamDataBlocked { id, .. } => self.check_id(id, true, ty::STREAM_DATA_BLOCKED),
            Frame::StopSending { id, error_code } => {
                self.check_id(id, false, ty::STOP_SENDING)?;
                self.on_stop_sending(id, error_code);
                Ok(())
            }
            Frame::MaxStreamData { id, max } => {
                self.check_id(id, false, ty::MAX_STREAM_DATA)?;
                self.raise_send_limit(id, max);
                Ok(())
            }
            Frame::MaxData(max) => {
                self.on_max_data(max);
                Ok(())
            }
            Frame::MaxStreams { dir, max } => {
                self.on_max_streams(dir, max);
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn receive(
        &mut self,
        id: StreamId,
        process: impl FnOnce(&mut Recv, u64) -> Result<Received, TransportError>,
    ) -> Result<(), TransportError> {
        // A stream that is not there any more had its final size: nothing the
        // frame says matters.
        let Some(recv) = self.recv.get_mut(&id) else {
            return Ok(());
        };
        let received = process(recv, self.local_max_data - self.data_received)?;
        if recv.wake() {
            self.events.push_back(StreamEvent::Readable { id });
        }
        if recv.is_discarded() {
            self.remove_recv(id);
        }
        self.data_received += received.consumed;
        self.release(received.released);
        Ok(())
    }

    /// Makes room in the window of the connection.
    fn release(&mut self, bytes: u64) {
        self.data_released += bytes;
        let window = self.config.window;
        let max = self.data_released.saturating_add(window).min(MAX_LIMIT);
        if max - self.local_max_data >= window.div_ceil(4).max(1) {
            self.local_max_data = max;
            self.max_data_pending = true;
        }
    }

    fn on_stop_sending(&mut self, id: StreamId, error_code: VarInt) {
        let Some(send) = self.send.get_mut(&id) else {
            return;
        };
        if send.on_stop(error_code) {
            self.reset_send(id, error_code);
            self.events
                .push_back(StreamEvent::Stopped { id, error_code });
        }
    }

    fn reset_send(&mut self, id: StreamId, error_code: VarInt) {
        if let Some(send) = self.send.get_mut(&id)
            && let Some(freed) = send.reset(error_code)
        {
            self.on_reset(id, freed);
        }
    }

    /// Sends a reset that a stream has prepared, which freed some bytes.
    fn on_reset(&mut self, id: StreamId, freed: usize) {
        if let Some(send) = self.send.get_mut(&id)
            && !send.has_pending_data()
        {
            self.schedule.remove(id, send);
        }
        self.control.insert(id);
        self.waiting.remove(&id);
        self.free(freed);
    }

    fn raise_send_limit(&mut self, id: StreamId, max: u64) {
        if let Some(send) = self.send.get_mut(&id)
            && send.on_max_data(max)
        {
            self.log.push(StreamChange::Blocked(id, false));
            self.events.push_back(StreamEvent::Writable { id });
        }
    }

    fn on_max_data(&mut self, max: u64) {
        self.max_data = self.max_data.max(max);
        self.wake_writers();
    }

    fn on_max_streams(&mut self, dir: Dir, max: u64) {
        let local = &mut self.local[dir as usize];
        if max > local.max {
            local.max = max;
            if core::mem::take(&mut local.waiting) {
                self.events.push_back(StreamEvent::Available { dir });
            }
        }
    }

    /// How much all streams together may write now.
    fn write_credit(&self) -> u64 {
        let flow_control = self.max_data - self.data_written;
        flow_control.min(self.config.send_buffer.saturating_sub(self.buffered))
    }

    /// Whether the peer's limit of the connection stops a write.
    #[cfg(feature = "qlog")]
    pub(crate) fn is_flow_blocked(&self) -> bool {
        self.max_data == self.data_written && !self.waiting.is_empty()
    }

    fn wake_writers(&mut self) {
        if self.write_credit() > 0 {
            while let Some(id) = self.waiting.pop_first() {
                self.events.push_back(StreamEvent::Writable { id });
            }
        }
    }

    /// Notes that send buffers hold less.
    fn free(&mut self, bytes: usize) {
        if bytes > 0 {
            self.buffered -= bytes as u64;
            self.wake_writers();
        }
    }

    fn remove_send(&mut self, id: StreamId) {
        if let Some(mut send) = self.send.remove(&id) {
            self.schedule.remove(id, &mut send);
            self.waiting.remove(&id);
            self.log.push(StreamChange::Closed(id, Part::Sending));
            self.on_part_removed(id);
        }
    }

    fn remove_recv(&mut self, id: StreamId) {
        if self.recv.remove(&id).is_some() {
            self.log.push(StreamChange::Closed(id, Part::Receiving));
            self.on_part_removed(id);
        }
    }

    /// Lets the peer open another stream if one of its streams is gone.
    fn on_part_removed(&mut self, id: StreamId) {
        if self.send.contains_key(&id) || self.recv.contains_key(&id) {
            return;
        }
        self.control.remove(&id);
        if id.initiator() == self.side {
            return;
        }
        let index = id.dir() as usize;
        let remote = &mut self.remote[index];
        remote.closed += 1;
        let concurrent = self.config.max_concurrent[index];
        let max = remote.closed.saturating_add(concurrent);
        let max = max.min(StreamId::MAX_STREAMS);
        if max - remote.max >= concurrent.div_ceil(8).max(1) {
            remote.max = max;
            remote.max_pending = true;
        }
    }
}

#[cfg(test)]
mod tests;
