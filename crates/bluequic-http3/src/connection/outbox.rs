//! Bytes that wait for the transport to take them.

use alloc::vec::Vec;

use bluequic_core::{Dir, StreamId, VarInt, WriteError};

use crate::codec::put_varint;
use crate::frame::put_frame;
use crate::qlog;
use crate::transport::Transport;

/// The bytes that a stream did not take yet.
#[derive(Debug)]
pub(super) struct Outbox(Vec<u8>);

impl Outbox {
    pub(super) const fn new() -> Self {
        Self(Vec::new())
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) const fn bytes(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }

    /// Writes as much as possible. If something is left, the transport has an
    /// event for when to go on.
    pub(super) fn flush(
        &mut self,
        quic: &mut dyn Transport,
        id: StreamId,
    ) -> Result<(), WriteError> {
        let mut written = 0;
        let result = loop {
            if written == self.0.len() {
                break Ok(());
            }
            match quic.write(id, &self.0[written..]) {
                Ok(len) => written += len,
                Err(WriteError::Blocked) => break Ok(()),
                Err(error) => break Err(error),
            }
        };
        self.0.drain(..written);
        result
    }
}

/// A unidirectional stream of this side that the connection cannot do without.
#[derive(Debug)]
pub(super) struct Critical {
    id: Option<StreamId>,
    outbox: Outbox,
}

impl Critical {
    pub(super) fn new(ty: u32) -> Self {
        let mut outbox = Outbox::new();
        put_varint(outbox.bytes(), VarInt::from_u32(ty));
        Self { id: None, outbox }
    }

    pub(super) const fn id(&self) -> Option<StreamId> {
        self.id
    }

    /// What waits to be sent, to add to.
    pub(super) const fn pending(&mut self) -> &mut Vec<u8> {
        self.outbox.bytes()
    }

    /// Opens the stream if it is not open. Returns whether it is.
    pub(super) fn open(&mut self, quic: &mut dyn Transport, priority: i32) -> bool {
        if self.id.is_none()
            && let Some(id) = quic.open(Dir::Uni)
        {
            self.id = Some(id);
            qlog::critical_stream_opened(quic, id, self.outbox.bytes());
            let _ = quic.set_priority(id, priority);
        }
        self.id.is_some()
    }

    /// Sends a frame, or keeps it until the stream is open.
    pub(super) fn send_frame(&mut self, quic: &mut dyn Transport, ty: u64, payload: &[u8]) {
        put_frame(self.pending(), ty, payload);
        if let Some(id) = self.id {
            qlog::control_frame_created(quic, id, ty, payload);
        }
        self.flush(quic);
    }

    /// Sends a frame whose payload is one integer.
    pub(super) fn send_integer(&mut self, quic: &mut dyn Transport, ty: u64, value: VarInt) {
        let mut payload = Vec::new();
        put_varint(&mut payload, value);
        self.send_frame(quic, ty, &payload);
    }

    /// Sends what waits. An error is left to the event that the transport has
    /// for it.
    pub(super) fn flush(&mut self, quic: &mut dyn Transport) {
        if let Some(id) = self.id {
            let _ = self.outbox.flush(quic, id);
        }
    }

    /// How many bytes would go to the transport at once.
    pub(super) fn writable(&self, quic: &dyn Transport) -> usize {
        match self.id {
            Some(id) if self.outbox.is_empty() => {
                let writable = quic.writable(id).unwrap_or(0);
                usize::try_from(writable).unwrap_or(usize::MAX)
            }
            _ => 0,
        }
    }
}
