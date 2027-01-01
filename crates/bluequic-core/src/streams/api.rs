//! What the application does with streams.

use super::*;

impl Streams {
    /// Opens a stream, unless the peer's limit is reached. A
    /// [`StreamEvent::Available`] follows a failure once it can succeed.
    pub(crate) fn open(&mut self, dir: Dir) -> Option<StreamId> {
        let local = &mut self.local[dir as usize];
        if local.opened >= local.max {
            local.blocked_pending |= !local.waiting && local.max < StreamId::MAX_STREAMS;
            local.waiting = true;
            return None;
        }
        let id = StreamId::new(self.side, dir, local.opened)?;
        local.opened += 1;
        self.create(id);
        Some(id)
    }

    /// The next stream the peer opened, in the order of their IDs.
    pub(crate) fn accept(&mut self, dir: Dir) -> Option<StreamId> {
        let remote = &mut self.remote[dir as usize];
        if remote.accepted == remote.opened {
            return None;
        }
        let id = StreamId::new(!self.side, dir, remote.accepted)?;
        remote.accepted += 1;
        Some(id)
    }

    pub(crate) fn read(&mut self, id: StreamId, out: &mut [u8]) -> Result<usize, ReadError> {
        let recv = self.recv.get_mut(&id).ok_or(ReadError::Closed)?;
        if recv.stopped().is_some() {
            return Err(ReadError::Closed);
        }
        let offset = recv.offset();
        let result = recv.read(out);
        let (len, end) = match result {
            Ok(0) if !out.is_empty() => (0, Some(End::Fin)),
            Err(ReadError::Reset(_)) => (0, Some(End::Reset)),
            Ok(len) => (len as u64, None),
            Err(_) => (0, None),
        };
        if len > 0 || end.is_some() {
            self.log.push(StreamChange::Moved {
                id,
                part: Part::Receiving,
                offset,
                len,
                end,
            });
        }
        if recv.max_data_pending {
            self.control.insert(id);
        }
        match result {
            Ok(0) if out.is_empty() => {}
            // What a reset discarded was released when it arrived.
            Ok(0) | Err(ReadError::Reset(_)) => self.remove_recv(id),
            Ok(len) => self.release(len as u64),
            Err(_) => {}
        }
        result
    }

    /// Asks the peer to stop sending on a stream, and discards its data.
    pub(crate) fn stop(&mut self, id: StreamId, error_code: VarInt) -> Result<(), ReadError> {
        let recv = self.recv.get_mut(&id).ok_or(ReadError::Closed)?;
        let released = recv.stop(error_code).ok_or(ReadError::Closed)?;
        if recv.stop_pending {
            self.control.insert(id);
        }
        // Until the final size is known, the stream counts toward the limit.
        if recv.is_discarded() && !recv.stop_pending {
            self.remove_recv(id);
        }
        self.release(released);
        Ok(())
    }

    /// Buffers as much of `data` as the limits permit, and returns how much.
    pub(crate) fn write(&mut self, id: StreamId, data: &[u8]) -> Result<usize, WriteError> {
        let credit = self.write_credit();
        let is_flow_blocked = self.max_data == self.data_written;
        let send = self.send.get_mut(&id).ok_or(WriteError::Closed)?;
        send.check_open()?;
        if data.is_empty() {
            return Ok(0);
        }
        if send.credit() == 0 {
            if !send.waiting {
                self.log.push(StreamChange::Blocked(id, true));
            }
            if send.block() {
                self.control.insert(id);
            }
            return Err(WriteError::Blocked);
        }
        if credit == 0 {
            self.waiting.insert(id);
            if is_flow_blocked && self.blocked_at != Some(self.max_data) {
                self.blocked_at = Some(self.max_data);
                self.blocked_pending = true;
            }
            return Err(WriteError::Blocked);
        }
        let max = usize::try_from(credit.min(send.credit())).unwrap_or(usize::MAX);
        let data = &data[..data.len().min(max)];
        self.log.push(StreamChange::Moved {
            id,
            part: Part::Sending,
            offset: send.data.end(),
            len: data.len() as u64,
            end: None,
        });
        send.data.write(data);
        self.data_written += data.len() as u64;
        self.buffered += data.len() as u64;
        self.schedule.insert(id, send);
        Ok(data.len())
    }

    /// Ends a stream after the data written so far.
    pub(crate) fn finish(&mut self, id: StreamId) -> Result<(), WriteError> {
        let send = self.send.get_mut(&id).ok_or(WriteError::Closed)?;
        send.check_open()?;
        send.finish();
        self.log.push(StreamChange::Moved {
            id,
            part: Part::Sending,
            offset: send.data.end(),
            len: 0,
            end: Some(End::Fin),
        });
        self.waiting.remove(&id);
        self.schedule.insert(id, send);
        Ok(())
    }

    /// Ends a stream at once, dropping data that was not delivered.
    pub(crate) fn reset(&mut self, id: StreamId, error_code: VarInt) -> Result<(), WriteError> {
        let send = self.send.get_mut(&id).ok_or(WriteError::Closed)?;
        let was_reset = send.is_reset();
        let freed = send.reset(error_code).ok_or(WriteError::Closed)?;
        self.on_application_reset(id, freed, was_reset);
        Ok(())
    }

    /// Ends a stream, but still delivers its beginning.
    pub(crate) fn reset_at(
        &mut self,
        id: StreamId,
        error_code: VarInt,
        reliable_size: u64,
    ) -> Result<(), ResetAtError> {
        if !self.supports_reset_at() {
            return Err(ResetAtError::Unsupported);
        }
        let send = self.send.get_mut(&id).ok_or(ResetAtError::Closed)?;
        let was_reset = send.is_reset();
        let freed = send.reset_at(error_code, reliable_size)?;
        self.on_application_reset(id, freed, was_reset);
        Ok(())
    }

    /// The application reset a stream, maybe not for the first time.
    fn on_application_reset(&mut self, id: StreamId, freed: usize, was_reset: bool) {
        if !was_reset && let Some(send) = self.send.get(&id) {
            self.log.push(StreamChange::Moved {
                id,
                part: Part::Sending,
                offset: send.bytes_written(),
                len: 0,
                end: Some(End::Reset),
            });
        }
        self.on_reset(id, freed);
    }

    /// Whether the peer takes RESET_STREAM_AT frames.
    pub(crate) fn supports_reset_at(&self) -> bool {
        self.peer.reset_stream_at
    }

    /// How much was written to a stream.
    pub(crate) fn bytes_written(&self, id: StreamId) -> Option<u64> {
        self.send.get(&id).map(Send::bytes_written)
    }

    /// Sets the priority of a stream; the default is 0, and data of streams
    /// with a higher one is sent first.
    pub(crate) fn set_priority(&mut self, id: StreamId, priority: i32) -> Result<(), WriteError> {
        let send = self.send.get_mut(&id).ok_or(WriteError::Closed)?;
        self.schedule.remove(id, send);
        send.priority = priority;
        self.schedule.insert(id, send);
        Ok(())
    }

    /// Sets whether a stream takes turns with others of its priority, which
    /// is the default, or goes in the order of the stream IDs.
    pub(crate) fn set_incremental(
        &mut self,
        id: StreamId,
        incremental: bool,
    ) -> Result<(), WriteError> {
        let send = self.send.get_mut(&id).ok_or(WriteError::Closed)?;
        self.schedule.remove(id, send);
        send.incremental = incremental;
        self.schedule.insert(id, send);
        Ok(())
    }

    /// How many bytes [`Self::write`] would take now.
    pub(crate) fn writable(&self, id: StreamId) -> Result<u64, WriteError> {
        let send = self.send.get(&id).ok_or(WriteError::Closed)?;
        send.check_open()?;
        Ok(self.write_credit().min(send.credit()))
    }

    /// How many streams of a kind the peer may have opened in total.
    pub(crate) fn remote_limit(&self, dir: Dir) -> u64 {
        self.remote[dir as usize].max
    }
}
