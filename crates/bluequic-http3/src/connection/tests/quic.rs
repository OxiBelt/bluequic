//! A transport in memory.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use bluequic_core::{Dir, ReadError, Side, StreamEvent, StreamId, VarInt, WriteError};

use crate::transport::Transport;

/// What a stream sends.
#[derive(Debug, Default)]
pub(crate) struct Tx {
    /// Not delivered yet.
    data: VecDeque<u8>,
    is_finished: bool,
    reset: Option<VarInt>,
    /// The code with which the peer stopped the stream.
    stopped: Option<VarInt>,
    /// How many bytes it takes.
    pub(crate) credit: usize,
    is_blocked: bool,
    pub(crate) priority: i32,
    pub(crate) incremental: bool,
}

#[derive(Debug, Default)]
struct Rx {
    data: VecDeque<u8>,
    is_finished: bool,
    reset: Option<VarInt>,
    is_waiting: bool,
    /// The last read had an empty buffer.
    is_waiting_for_reset: bool,
}

/// The streams of one side.
#[derive(Debug)]
pub(crate) struct Quic {
    side: Side,
    pub(crate) events: VecDeque<StreamEvent>,
    pub(crate) sending: BTreeMap<StreamId, Tx>,
    receiving: BTreeMap<StreamId, Rx>,
    /// Codes for streams that this side stopped, not delivered yet.
    stops: Vec<(StreamId, VarInt)>,
    /// The codes of all streams that this side stopped or reset.
    pub(crate) stopped: BTreeMap<StreamId, VarInt>,
    pub(crate) resets: BTreeMap<StreamId, VarInt>,
    opened: [u64; 2],
    /// How many streams of each kind may be opened.
    pub(crate) limits: [u64; 2],
    is_limited: [bool; 2],
    accepted: [u64; 2],
    /// How many streams of the peer are known.
    seen: [u64; 2],
    /// The credit of new streams.
    pub(crate) initial_credit: usize,
}

fn id(side: Side, dir: Dir, index: u64) -> StreamId {
    StreamId::new(side, dir, index).unwrap()
}

impl Quic {
    pub(crate) fn new(side: Side) -> Self {
        Self {
            side,
            events: VecDeque::new(),
            sending: BTreeMap::new(),
            receiving: BTreeMap::new(),
            stops: Vec::new(),
            stopped: BTreeMap::new(),
            resets: BTreeMap::new(),
            opened: [0; 2],
            limits: [100, 10],
            is_limited: [false; 2],
            accepted: [0; 2],
            seen: [0; 2],
            initial_credit: 1 << 20,
        }
    }

    /// Permits a stream to send more.
    pub(crate) fn add_credit(&mut self, id: StreamId, credit: usize) {
        if let Some(tx) = self.sending.get_mut(&id) {
            tx.credit += credit;
            if credit > 0 && core::mem::take(&mut tx.is_blocked) {
                self.events.push_back(StreamEvent::Writable { id });
            }
        }
    }

    pub(crate) fn set_limit(&mut self, dir: Dir, limit: u64) {
        self.limits[dir as usize] = limit;
        if core::mem::take(&mut self.is_limited[dir as usize]) {
            self.events.push_back(StreamEvent::Available { dir });
        }
    }

    fn sender(&mut self, id: StreamId) -> Result<&mut Tx, WriteError> {
        let tx = self.sending.get_mut(&id).ok_or(WriteError::Closed)?;
        match tx.stopped {
            Some(code) => Err(WriteError::Stopped(code)),
            None if tx.is_finished || tx.reset.is_some() => Err(WriteError::Closed),
            None => Ok(tx),
        }
    }

    /// The streams that have something to deliver.
    pub(crate) fn pending(&self) -> Vec<StreamId> {
        let streams = self.sending.iter();
        let is_pending = |tx: &Tx| !tx.data.is_empty() || tx.is_finished || tx.reset.is_some();
        streams
            .filter(|(_, tx)| is_pending(tx))
            .map(|(id, _)| *id)
            .collect()
    }

    /// How many bytes of a stream are not delivered.
    pub(crate) fn queued(&self, id: StreamId) -> usize {
        self.sending[&id].data.len()
    }

    /// Notes the streams up to this one, which one frame opens all.
    fn see(&mut self, id: StreamId, index: u64) {
        let dir = id.dir();
        while self.seen[dir as usize] <= index {
            let new = self::id(!self.side, dir, self.seen[dir as usize]);
            self.seen[dir as usize] += 1;
            self.receiving.insert(
                new,
                Rx {
                    is_waiting: true,
                    ..Rx::default()
                },
            );
            if dir == Dir::Bidi {
                self.add_sender(new);
            }
            self.events.push_back(StreamEvent::Opened { dir });
        }
    }

    fn add_sender(&mut self, id: StreamId) {
        let tx = Tx {
            credit: self.initial_credit,
            incremental: true,
            ..Tx::default()
        };
        self.sending.insert(id, tx);
    }
}

/// Delivers up to `max` bytes of a stream, and its end if nothing is left.
pub(crate) fn deliver_stream(from: &mut Quic, to: &mut Quic, id: StreamId, max: usize) {
    let tx = from.sending.get_mut(&id).unwrap();
    if id.initiator() == from.side {
        to.see(id, id.index());
    }
    let rx = to.receiving.get_mut(&id);
    let end = max.min(tx.data.len());
    let data = tx.data.drain(..end);
    if let Some(rx) = rx {
        rx.data.extend(data);
        if let Some(code) = tx.reset {
            rx.data.clear();
            rx.reset = Some(code);
        }
        rx.is_finished = tx.is_finished && tx.data.is_empty();
        let is_ready = !rx.data.is_empty() || rx.is_finished || rx.reset.is_some();
        let is_awaited = rx.is_waiting || (rx.reset.is_some() && rx.is_waiting_for_reset);
        if is_ready && is_awaited {
            rx.is_waiting = false;
            rx.is_waiting_for_reset &= rx.reset.is_none();
            to.events.push_back(StreamEvent::Readable { id });
        }
    } else {
        drop(data);
    }
    if tx.reset.is_some() || (tx.is_finished && tx.data.is_empty()) {
        if tx.reset.is_none() {
            from.events.push_back(StreamEvent::Finished { id });
        }
        from.sending.remove(&id);
    }
}

/// Delivers what streams were stopped.
pub(crate) fn deliver_stops(from: &mut Quic, to: &mut Quic) -> bool {
    let stops = core::mem::take(&mut from.stops);
    let any = !stops.is_empty();
    for (id, error_code) in stops {
        if let Some(tx) = to.sending.get_mut(&id)
            && tx.stopped.is_none()
            && tx.reset.is_none()
        {
            tx.stopped = Some(error_code);
            tx.reset = Some(error_code);
            tx.data.clear();
            to.events.push_back(StreamEvent::Stopped { id, error_code });
        }
    }
    any
}

/// Delivers everything. Returns whether there was anything.
pub(crate) fn deliver(from: &mut Quic, to: &mut Quic) -> bool {
    let pending = from.pending();
    for id in &pending {
        deliver_stream(from, to, *id, usize::MAX);
    }
    // Events that calls caused count too.
    deliver_stops(from, to) | !pending.is_empty() | !from.events.is_empty()
}

impl Transport for Quic {
    fn open(&mut self, dir: Dir) -> Option<StreamId> {
        let opened = &mut self.opened[dir as usize];
        if *opened >= self.limits[dir as usize] {
            self.is_limited[dir as usize] = true;
            return None;
        }
        let new = id(self.side, dir, *opened);
        *opened += 1;
        self.add_sender(new);
        if dir == Dir::Bidi {
            let rx = Rx {
                is_waiting: true,
                ..Rx::default()
            };
            self.receiving.insert(new, rx);
        }
        Some(new)
    }

    fn accept(&mut self, dir: Dir) -> Option<StreamId> {
        let accepted = &mut self.accepted[dir as usize];
        (*accepted < self.seen[dir as usize]).then(|| {
            *accepted += 1;
            id(!self.side, dir, *accepted - 1)
        })
    }

    fn remote_stream_limit(&self, _: Dir) -> u64 {
        100
    }

    fn read(&mut self, id: StreamId, out: &mut [u8]) -> Result<usize, ReadError> {
        let rx = self.receiving.get_mut(&id).ok_or(ReadError::Closed)?;
        if let Some(code) = rx.reset {
            self.receiving.remove(&id);
            return Err(ReadError::Reset(code));
        }
        rx.is_waiting_for_reset = out.is_empty();
        if out.is_empty() {
            return Ok(0);
        }
        if rx.data.is_empty() {
            if rx.is_finished {
                self.receiving.remove(&id);
                return Ok(0);
            }
            rx.is_waiting = true;
            return Err(ReadError::Blocked);
        }
        let len = out.len().min(rx.data.len());
        for (out, byte) in out.iter_mut().zip(rx.data.drain(..len)) {
            *out = byte;
        }
        Ok(len)
    }

    fn stop(&mut self, id: StreamId, error_code: VarInt) -> Result<(), ReadError> {
        let rx = self.receiving.remove(&id).ok_or(ReadError::Closed)?;
        self.stopped.insert(id, error_code);
        if !rx.is_finished && rx.reset.is_none() {
            self.stops.push((id, error_code));
        }
        Ok(())
    }

    fn writable(&self, id: StreamId) -> Result<u64, WriteError> {
        let tx = self.sending.get(&id).ok_or(WriteError::Closed)?;
        match tx.stopped {
            Some(code) => Err(WriteError::Stopped(code)),
            None if tx.is_finished || tx.reset.is_some() => Err(WriteError::Closed),
            None => Ok(tx.credit as u64),
        }
    }

    fn write(&mut self, id: StreamId, data: &[u8]) -> Result<usize, WriteError> {
        let tx = self.sender(id)?;
        let len = data.len().min(tx.credit);
        if len == 0 && !data.is_empty() {
            tx.is_blocked = true;
            return Err(WriteError::Blocked);
        }
        tx.credit -= len;
        tx.data.extend(&data[..len]);
        Ok(len)
    }

    fn finish(&mut self, id: StreamId) -> Result<(), WriteError> {
        self.sender(id)?.is_finished = true;
        Ok(())
    }

    fn reset(&mut self, id: StreamId, error_code: VarInt) -> Result<(), WriteError> {
        let tx = self.sending.get_mut(&id).ok_or(WriteError::Closed)?;
        if tx.reset.is_some() {
            return Err(WriteError::Closed);
        }
        tx.reset = Some(error_code);
        tx.data.clear();
        self.resets.insert(id, error_code);
        Ok(())
    }

    fn set_priority(&mut self, id: StreamId, priority: i32) -> Result<(), WriteError> {
        let tx = self.sending.get_mut(&id).ok_or(WriteError::Closed)?;
        tx.priority = priority;
        Ok(())
    }

    fn set_incremental(&mut self, id: StreamId, incremental: bool) -> Result<(), WriteError> {
        let tx = self.sending.get_mut(&id).ok_or(WriteError::Closed)?;
        tx.incremental = incremental;
        Ok(())
    }
}
