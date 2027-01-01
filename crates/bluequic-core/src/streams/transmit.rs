//! What streams put into packets, and what follows from its fate.

use super::*;

impl Streams {
    /// Puts a stream at the end of its priority if it has data to send.
    pub(super) fn schedule(&mut self, id: StreamId) {
        if let Some(send) = self.send.get_mut(&id)
            && send.turn.is_none()
            && send.has_pending_data()
        {
            let turn = self.next_turn;
            self.next_turn += 1;
            send.turn = Some(turn);
            self.schedule.insert((Reverse(send.priority), turn, id));
        }
    }

    /// Whether to call [`Self::write_control_frames`] and [`Self::write_data`].
    /// They may still write nothing, if all that was pending is a report that
    /// has become pointless.
    pub(crate) fn has_pending(&self) -> bool {
        self.max_data_pending
            || self.blocked_pending
            || self.local.iter().any(|local| local.blocked_pending)
            || self.remote.iter().any(|remote| remote.max_pending)
            || !self.control.is_empty()
            || !self.schedule.is_empty()
    }

    /// Writes all frames but STREAM up to a length of `limit`. Returns whether
    /// they fit.
    pub(crate) fn write_control_frames(
        &mut self,
        out: &mut Vec<u8>,
        limit: usize,
        sent: &mut Vec<SentFrame>,
    ) -> bool {
        self.write_connection_frames(out, limit, sent);
        while let Some(id) = self.control.first().copied() {
            if !self.write_control(id, out, limit, sent) {
                return false;
            }
            self.control.remove(&id);
        }
        true
    }

    fn write_connection_frames(
        &mut self,
        out: &mut Vec<u8>,
        limit: usize,
        sent: &mut Vec<SentFrame>,
    ) {
        if self.max_data_pending && Frame::MaxData(self.local_max_data).write_within(out, limit) {
            self.max_data_pending = false;
            sent.push(SentFrame::MaxData);
        }
        if self.blocked_pending {
            if self.data_written < self.max_data {
                self.blocked_pending = false;
            } else if (Frame::DataBlocked {
                limit: self.max_data,
            })
            .write_within(out, limit)
            {
                self.blocked_pending = false;
                sent.push(SentFrame::DataBlocked);
            }
        }
        for dir in [Dir::Bidi, Dir::Uni] {
            let remote = &mut self.remote[dir as usize];
            let max = remote.max;
            if remote.max_pending && (Frame::MaxStreams { dir, max }).write_within(out, limit) {
                remote.max_pending = false;
                sent.push(SentFrame::MaxStreams(dir));
            }
            let local = &mut self.local[dir as usize];
            if local.blocked_pending {
                let frame = Frame::StreamsBlocked {
                    dir,
                    limit: local.max,
                };
                if !local.waiting {
                    local.blocked_pending = false;
                } else if frame.write_within(out, limit) {
                    local.blocked_pending = false;
                    sent.push(SentFrame::StreamsBlocked(dir));
                }
            }
        }
    }

    /// Writes the control frames of a stream. Returns whether all fit.
    fn write_control(
        &mut self,
        id: StreamId,
        out: &mut Vec<u8>,
        limit: usize,
        sent: &mut Vec<SentFrame>,
    ) -> bool {
        if let Some(send) = self.send.get_mut(&id) {
            if let Some((frame, reliable_size)) = send.pending_reset(id) {
                if !frame.write_within(out, limit) {
                    return false;
                }
                send.on_reset_sent();
                sent.push(SentFrame::ResetStream { id, reliable_size });
            }
            if send.blocked_pending {
                if let Some(max) = send.blocked_limit() {
                    let frame = Frame::StreamDataBlocked { id, limit: max };
                    if !frame.write_within(out, limit) {
                        return false;
                    }
                    sent.push(SentFrame::StreamDataBlocked(id));
                }
                send.blocked_pending = false;
            }
        }
        let Some(recv) = self.recv.get_mut(&id) else {
            return true;
        };
        if let Some(error_code) = recv.stopped().filter(|_| recv.stop_pending) {
            if !(Frame::StopSending { id, error_code }).write_within(out, limit) {
                return false;
            }
            recv.stop_pending = false;
            sent.push(SentFrame::StopSending(id));
        }
        if recv.max_data_pending {
            let max = recv.max_data();
            if recv.needs_limit() {
                if !(Frame::MaxStreamData { id, max }).write_within(out, limit) {
                    return false;
                }
                sent.push(SentFrame::MaxStreamData(id));
            }
            recv.max_data_pending = false;
        }
        true
    }

    /// Writes data up to a length of `limit`: that of streams with a priority
    /// above this one, or of all.
    pub(crate) fn write_data(
        &mut self,
        out: &mut Vec<u8>,
        limit: usize,
        above: Option<i32>,
        sent: &mut Vec<SentFrame>,
    ) {
        while let Some(&key @ (Reverse(priority), _, id)) = self.schedule.first() {
            if above.is_some_and(|above| priority <= above) {
                return;
            }
            let Some(send) = self.send.get_mut(&id) else {
                self.schedule.remove(&key);
                continue;
            };
            let room = limit.saturating_sub(out.len());
            let header = stream_header_len(id, send.data.pending_offset(), room);
            // A frame without data is worth sending only for its FIN bit.
            let has_data = send.data.has_pending();
            if room < header + usize::from(has_data) {
                return;
            }
            let (range, fin) = send.take_pending(room - header);
            let len = (range.end - range.start) as usize;
            crate::frame::write_stream_header(out, id, range.start, Some(len), fin);
            send.data.copy(&range, out);
            sent.push(SentFrame::Stream { id, range, fin });
            unschedule(&mut self.schedule, id, send);
            self.schedule(id);
        }
    }

    /// Processes the acknowledgment of a frame this module wrote.
    pub(crate) fn on_ack(&mut self, frame: &SentFrame) {
        match frame {
            SentFrame::Stream { id, range, fin } => {
                let Some(send) = self.send.get_mut(id) else {
                    return;
                };
                let freed = send.on_ack(range.clone(), *fin);
                let is_delivered = send.is_delivered();
                if !send.has_pending_data() {
                    unschedule(&mut self.schedule, *id, send);
                }
                if is_delivered {
                    self.remove_send(*id);
                    self.events.push_back(StreamEvent::Finished { id: *id });
                }
                self.free(freed);
            }
            SentFrame::ResetStream { id, reliable_size } => {
                let Some(send) = self.send.get_mut(id) else {
                    return;
                };
                send.on_reset_acked(*reliable_size);
                if send.is_delivered() {
                    self.remove_send(*id);
                    if *reliable_size > 0 {
                        self.events.push_back(StreamEvent::Finished { id: *id });
                    }
                }
            }
            _ => {}
        }
    }

    /// Prepares what replaces a lost frame that this module wrote.
    pub(crate) fn on_loss(&mut self, frame: &SentFrame) {
        match frame {
            SentFrame::Stream { id, range, fin } => {
                if let Some(send) = self.send.get_mut(id) {
                    send.on_loss(range.clone(), *fin);
                    self.schedule(*id);
                }
            }
            SentFrame::ResetStream { id, reliable_size } => {
                if let Some(send) = self.send.get_mut(id)
                    && send.on_reset_lost(*reliable_size)
                {
                    self.control.insert(*id);
                }
            }
            SentFrame::StreamDataBlocked(id) => {
                if let Some(send) = self.send.get_mut(id) {
                    send.blocked_pending = true;
                    self.control.insert(*id);
                }
            }
            SentFrame::StopSending(id) => {
                if let Some(recv) = self.recv.get_mut(id) {
                    recv.stop_pending = true;
                    self.control.insert(*id);
                }
            }
            SentFrame::MaxStreamData(id) => {
                if let Some(recv) = self.recv.get_mut(id) {
                    recv.max_data_pending = true;
                    self.control.insert(*id);
                }
            }
            SentFrame::MaxData => self.max_data_pending = true,
            SentFrame::DataBlocked => self.blocked_pending = true,
            SentFrame::MaxStreams(dir) => self.remote[*dir as usize].max_pending = true,
            SentFrame::StreamsBlocked(dir) => self.local[*dir as usize].blocked_pending = true,
            _ => {}
        }
    }
}
