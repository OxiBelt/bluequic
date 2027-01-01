//! Building datagrams (RFC 9000 §12, §13, §14).

use alloc::vec::Vec;

use super::close::State;
use super::mtu::MIN_MTU;
use super::path::Addresses;
use super::{Connection, Role};
use crate::config::ServerConfig;
use crate::crypto::{EncryptionLevel, SealError, TAG_LEN};
use crate::datagram::{SocketId, Transmit};
use crate::error::{TransportError, TransportErrorCode};
use crate::frame::{Frame, SentFrame};
use crate::packet::{FIXED_BIT, LongHeader, LongType, PacketNumber, ShortHeader};
use crate::recovery::{Fingerprint, SentPacket, Snapshot, Space};
use crate::time::Instant;
use crate::token;

const MIN_DATAGRAM: usize = MIN_MTU as usize;
/// A packet with less room for its payload is not started.
const MIN_ROOM: usize = 48;
/// After how many packets that need no acknowledgment one asks for it, so
/// that this endpoint learns which acknowledgments the peer has (RFC 9000
/// §13.2.4).
const ACK_ONLY_LIMIT: u32 = 20;
/// The exponent of the ACK Delay field: the default that the transport
/// parameters of this endpoint leave.
pub(super) const ACK_DELAY_EXPONENT: u8 = 3;
/// For how many addresses besides that of the current path a token is good.
const MAX_TOKEN_ADDRESSES: usize = 7;
/// How much longer than the connection ID a short header packet is at least,
/// so that it looks like a stateless reset (RFC 9000 §10.3).
const RESET_MARGIN: usize = 22;

const LEVELS: [EncryptionLevel; 4] = [
    EncryptionLevel::Initial,
    EncryptionLevel::ZeroRtt,
    EncryptionLevel::Handshake,
    EncryptionLevel::OneRtt,
];

/// A packet whose payload is written but not protected.
struct OpenPacket {
    level: EncryptionLevel,
    number: u64,
    /// Where it starts, and where its packet number does.
    start: usize,
    number_offset: usize,
    frames: Vec<SentFrame>,
    is_ack_eliciting: bool,
    /// Whether the frames want a datagram of at least 1200 bytes.
    needs_expansion: bool,
    has_challenge: bool,
    /// Whether the datagram is marked for ECN.
    is_marked: bool,
    /// Set once the packet is protected.
    fingerprint: Fingerprint,
}

impl OpenPacket {
    /// Notes what the packet looks like, from the buffer that it ends.
    fn set_fingerprint(&mut self, out: &[u8]) {
        let bytes = out.get(self.number_offset..);
        if let Some(bytes) = bytes.and_then(|bytes| bytes.first_chunk()) {
            self.fingerprint = *bytes;
        }
    }
}

/// What the congestion controller permits now.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Permit {
    Data,
    /// Only what does not count toward the window, and probes.
    Nothing,
}

impl Connection {
    /// Writes the next datagrams to `out`, which it clears first, and says
    /// where to send them; `None` if there is nothing to send now.
    ///
    /// With `max_datagrams` above one, `out` may hold several datagrams for the
    /// same destination, see [`Transmit::segment_size`]. Call it until it
    /// returns `None`.
    pub fn poll_transmit(
        &mut self,
        now: Instant,
        out: &mut Vec<u8>,
        max_datagrams: usize,
    ) -> Option<Transmit> {
        self.poll_transmit_with(now, out, |_| max_datagrams.max(1))
    }

    /// Like [`Self::poll_transmit`], but asks `limit` how many datagrams a
    /// socket takes now. Zero means that the socket is busy: what would leave
    /// from there waits, or takes a path from another socket.
    ///
    /// While a socket is busy, [`Self::poll_timeout`] may stay in the past. Call
    /// this again when the socket can send.
    pub fn poll_transmit_with(
        &mut self,
        now: Instant,
        out: &mut Vec<u8>,
        mut limit: impl FnMut(SocketId) -> usize,
    ) -> Option<Transmit> {
        out.clear();
        self.log_start(now);
        #[cfg(feature = "extended-key-update")]
        if matches!(self.state, State::Active) {
            // After an error the connection is closing.
            let _ = self.start_due_exchange(now);
        }
        let transmit = match self.state {
            // An acknowledgment alone would waste a datagram.
            State::Active if self.is_waiting_to_start() => None,
            State::Active => self.poll_paths(now, out, &mut limit),
            State::Closing {
                is_pending: true, ..
            } => {
                if let Some((id, _)) = self.schedule().into_iter().find(|(_, is_best)| *is_best) {
                    self.select(id);
                }
                (limit(self.local_socket()) > 0)
                    .then(|| self.write_close(now, out))
                    .flatten()
            }
            _ => None,
        };
        if let Some(transmit) = &transmit {
            self.log_datagrams_sent(transmit);
        }
        self.select_first();
        self.check_wanted_path();
        self.update_reset_tokens();
        self.log_changes();
        transmit
    }

    /// Writes the next datagrams of the current path.
    pub(super) fn poll_active(
        &mut self,
        now: Instant,
        out: &mut Vec<u8>,
        limit: &mut dyn FnMut(SocketId) -> usize,
    ) -> Option<Transmit> {
        self.paced_until = None;
        let other = self.other.as_ref().map(|other| other.addresses.local);
        if other.is_none_or(|local| limit(local.socket) > 0)
            && let Some(transmit) = self.write_to_other_path(now, out)
        {
            return Some(transmit);
        }
        let max_datagrams = limit(self.local_socket());
        let ecn = self.path.state.ecn.codepoint();
        let addresses = self.path.addresses;
        let mut segment = None;
        let mut result = None;
        for index in 0..max_datagrams {
            if index > 0 && self.path.state.ecn.codepoint() != ecn {
                break;
            }
            let Some(limit) = self.path.datagram_limit() else {
                break;
            };
            if self.is_blocked() {
                break;
            }
            let has_probes = Space::ALL.iter().any(|s| self.recovery.probes(*s) > 0);
            // A smaller datagram gets through if the path got worse.
            let limit = if has_probes {
                limit.min(MIN_DATAGRAM)
            } else {
                limit
            };
            // All datagrams have the size of the first one.
            if segment.is_some_and(|segment| limit < segment) {
                break;
            }
            let limit = segment.unwrap_or(limit);

            let permit = self.congestion_permit(now, limit);
            if permit == Permit::Data && index == 0 && !has_probes {
                let size = self.write_mtu_probe(now, out);
                if size > 0 {
                    result = Some((size, None));
                    break;
                }
            }
            let size = self.write_datagram(now, out, limit, permit);
            if self.is_closed() {
                // The keys are used up or do not work.
                out.clear();
                return self.write_close(now, out);
            }
            if size == 0 {
                // After other datagrams, one of a larger size may be waiting for
                // the next batch.
                let lacks_data = permit == Permit::Data && index == 0;
                let congestion = &mut self.path.state.congestion;
                congestion.set_app_limited(now, lacks_data);
                break;
            }
            self.path.state.congestion.set_app_limited(now, false);
            let first = *segment.get_or_insert(size);
            result = Some((out.len(), Some(first)));
            if size < first {
                break;
            }
        }
        let (size, segment) = result?;
        Some(Transmit {
            ecn,
            segment_size: segment.filter(|segment| *segment < size),
            ..self.transmit_to(addresses, size)
        })
    }

    fn transmit_to(&self, to: Addresses, size: usize) -> Transmit {
        Transmit {
            // A client lets the system choose: its address may have changed.
            source_ip: to.local.ip.filter(|_| self.side.is_server()),
            socket: to.local.socket,
            ..Transmit::new(to.remote, size)
        }
    }

    /// Asks the congestion controller and the pacer for a datagram.
    fn congestion_permit(&mut self, now: Instant, size: usize) -> Permit {
        let state = &mut self.path.state;
        if !state.congestion.permits(size as u64) {
            return Permit::Nothing;
        }
        let Some(at) = state.congestion.pacing_delay(now, &state.rtt) else {
            return Permit::Data;
        };
        if LEVELS.into_iter().any(|level| self.has_data(level)) {
            self.paced_until = Some(at);
        }
        Permit::Nothing
    }

    /// Writes one datagram for the path in use of at most `limit` bytes, and
    /// returns its size, zero if there is nothing to send.
    fn write_datagram(
        &mut self,
        now: Instant,
        out: &mut Vec<u8>,
        limit: usize,
        permit: Permit,
    ) -> usize {
        let start = out.len();
        let mut open: Option<OpenPacket> = None;
        let mut needs_expansion = false;
        let mut has_challenge = false;
        let is_marked = self.path.state.ecn.codepoint().is_some();
        for level in LEVELS {
            let Some(mut packet) = self.write_packet(now, level, out, start + limit, permit) else {
                continue;
            };
            needs_expansion |= packet.needs_expansion;
            has_challenge |= packet.has_challenge;
            packet.is_marked = is_marked;
            let end = packet.start;
            if let Some(previous) = open.replace(packet)
                && !self.finish_packet(now, previous, &mut out[..end], false)
            {
                return 0;
            }
        }
        let Some(last) = open else {
            return 0;
        };
        let size = out.len() - start;
        let is_padded = needs_expansion && size < limit.min(MIN_DATAGRAM);
        if is_padded {
            // PADDING frames are zero, as is the space for the tag so far.
            out.resize(start + limit.min(MIN_DATAGRAM), 0);
        }
        if !self.finish_packet(now, last, out, is_padded) {
            return 0;
        }
        let size = out.len() - start;
        self.path.on_sent(size);
        if has_challenge {
            self.path.on_challenge_sent(now, size);
        }
        self.on_keys_discarded(now);
        if self.protection.is_seal_limit_near() {
            let code = TransportErrorCode::AEAD_LIMIT_REACHED;
            self.fail(now, TransportError::new(code, "the keys are used up"));
        }
        size
    }

    /// Whether there is anything for a packet of this level that counts toward
    /// the congestion window.
    pub(super) fn has_data(&self, level: EncryptionLevel) -> bool {
        if !self.protection.can_seal(level) {
            return false;
        }
        let has_crypto = self.spaces[Space::from(level) as usize]
            .crypto_out
            .has_pending();
        match level {
            EncryptionLevel::Initial | EncryptionLevel::Handshake => has_crypto,
            EncryptionLevel::ZeroRtt => self.streams.has_pending() || self.datagrams.has_pending(),
            EncryptionLevel::OneRtt => {
                self.path.challenge.is_some_and(|c| c.is_pending)
                    || self.has_response()
                    || (self.carries_data
                        && (has_crypto
                            || self.handshake_done_pending
                            || self.ping_pending
                            || self.is_immediate_ack_pending()
                            || self.tokens_pending > 0
                            || self.has_multipath_frames()
                            || self.streams.has_pending()
                            || self.datagrams.has_pending()))
            }
        }
    }

    #[cfg(not(feature = "ack-frequency"))]
    const fn is_immediate_ack_pending(&self) -> bool {
        false
    }

    /// Whether a PATH_RESPONSE should go to the path in use.
    fn has_response(&self) -> bool {
        let is_here = |(from, _): &(Addresses, _)| self.path.addresses.matches(from);
        self.responses.iter().any(is_here)
    }

    /// Writes a packet up to a length of `end` for `out`, if there is anything
    /// to send at this level.
    fn write_packet(
        &mut self,
        now: Instant,
        level: EncryptionLevel,
        out: &mut Vec<u8>,
        end: usize,
        permit: Permit,
    ) -> Option<OpenPacket> {
        if !self.protection.can_seal(level) {
            return None;
        }
        let space = Space::from(level);
        let is_probe = self.recovery.probes(space) > 0;
        let received = &self.spaces[space as usize].received;
        let carries_acks = level != EncryptionLevel::ZeroRtt;
        let is_due = |deadline: Option<Instant>| deadline.is_some_and(|at| at <= now);
        let is_ack_due = carries_acks && is_due(received.deadline());
        let is_closing_ack_due =
            level == EncryptionLevel::OneRtt && is_due(self.closing_ack_deadline());
        let sends_data = is_probe || (permit == Permit::Data && self.has_data(level));
        if !is_ack_due && !is_closing_ack_due && !sends_data {
            return None;
        }

        let path = (self.path.remote_id, self.path.spin.value);
        let mut packet = self.start_packet(level, out, end, path)?;
        let limit = end - TAG_LEN;
        let payload = out.len();
        let waits = level == EncryptionLevel::OneRtt
            && sends_data
            && self.carries_data
            && self.acknowledgment_waits(
                limit.saturating_sub(payload),
                is_ack_due || is_closing_ack_due,
            );
        let received = &mut self.spaces[space as usize].received;
        let exponent = ACK_DELAY_EXPONENT;
        if carries_acks && !waits && (is_ack_due || received.has_unacknowledged()) {
            let is_named = self.multipath.is_some() && level == EncryptionLevel::OneRtt;
            let path_id = is_named.then_some(self.control.id);
            received.write_ack(out, path_id, limit, now, exponent, &mut packet.frames);
        }
        if !waits && level == EncryptionLevel::OneRtt {
            // On any path (RFC 10069 §3.1), because the one that carries data
            // may be blocked.
            self.write_closing_acks(now, out, limit, exponent, &mut packet.frames);
        }
        let acks_end = out.len();
        if sends_data {
            self.write_data_frames(now, level, out, limit, payload, &mut packet);
        }
        let wants_ping = level == EncryptionLevel::OneRtt
            && ((self.ping_pending && self.carries_data && sends_data)
                || (self.ack_only >= ACK_ONLY_LIMIT && permit == Permit::Data));
        // An ACK frame leaves room for this in any datagram. Without it, a probe
        // may carry only frames that do not tell where a client is now (RFC
        // 9000 §9.1).
        let is_silent = out.len() == acks_end || (is_probe && out.len() < limit);
        if is_silent && (is_probe || wants_ping) {
            Frame::Ping.write(out);
        }
        packet.is_ack_eliciting = out.len() > acks_end;
        if packet.is_ack_eliciting && self.carries_data && level == EncryptionLevel::OneRtt {
            self.ping_pending = false;
        }
        if out.len() == payload {
            // What was pending has become pointless.
            out.truncate(packet.start);
            return None;
        }
        // RFC 9000 §14.1: a server need not expand mere acknowledgments.
        packet.needs_expansion |=
            level == EncryptionLevel::Initial && (self.side.is_client() || packet.is_ack_eliciting);
        self.reserve_tag(&packet, out);
        Some(packet)
    }

    fn write_data_frames(
        &mut self,
        now: Instant,
        level: EncryptionLevel,
        out: &mut Vec<u8>,
        limit: usize,
        payload: usize,
        packet: &mut OpenPacket,
    ) {
        let acks_end = out.len();
        if level == EncryptionLevel::ZeroRtt {
            self.write_application_data(out, limit, None, &mut packet.frames);
            return;
        }
        if level != EncryptionLevel::OneRtt {
            self.write_crypto(Space::from(level), out, limit, &mut packet.frames);
            return;
        }
        if !self.carries_data {
            #[cfg(feature = "ack-frequency")]
            self.write_immediate_ack(out, limit);
            self.write_path_frames(out, limit, self.path.addresses, packet);
            return;
        }
        self.write_crypto(Space::Data, out, limit, &mut packet.frames);
        if self.handshake_done_pending && Frame::HandshakeDone.write_within(out, limit) {
            self.handshake_done_pending = false;
            packet.frames.push(SentFrame::HandshakeDone);
        }
        self.write_path_frames(out, limit, self.path.addresses, packet);
        let frames = &mut packet.frames;
        #[cfg(feature = "ack-frequency")]
        self.write_ack_frequency(now, out, limit, frames);
        self.write_multipath_frames(out, limit, frames);
        self.write_tokens(now, out, limit, frames);
        let whole = (out.len() == acks_end).then_some(limit - payload);
        self.write_application_data(out, limit, whole, frames);
    }

    fn write_crypto(
        &mut self,
        space: Space,
        out: &mut Vec<u8>,
        limit: usize,
        frames: &mut Vec<SentFrame>,
    ) {
        let crypto = &mut self.spaces[space as usize].crypto_out;
        while crypto.has_pending() {
            let header = Frame::Crypto {
                offset: crypto.pending_offset(),
                data: &[],
            };
            let start = out.len();
            header.write(out);
            // The length is the last field; with data it takes two bytes.
            out.pop();
            let room = limit.saturating_sub(out.len() + 2).min(0x3fff);
            if room == 0 {
                out.truncate(start);
                return;
            }
            let range = crypto.take_pending(room);
            let len = (range.end - range.start) as u16;
            out.extend_from_slice(&(0x4000 | len).to_be_bytes());
            crypto.copy(&range, out);
            frames.push(SentFrame::Crypto(range));
        }
    }

    /// Writes the PATH_CHALLENGE and PATH_RESPONSE frames for a path.
    fn write_path_frames(
        &mut self,
        out: &mut Vec<u8>,
        limit: usize,
        to: Addresses,
        packet: &mut OpenPacket,
    ) {
        let index = self.responses.iter().position(|(from, _)| to.matches(from));
        if let Some(index) = index
            && Frame::PathResponse(self.responses[index].1).write_within(out, limit)
        {
            self.responses.remove(index);
            packet.needs_expansion = true;
        }
        let paths = [Some(&self.path), self.other.as_ref()];
        let mut paths = paths.into_iter().flatten();
        let path = paths.find(|path| path.addresses == to);
        if let Some(challenge) = path.and_then(|path| path.challenge)
            && challenge.is_pending
            && Frame::PathChallenge(challenge.data).write_within(out, limit)
        {
            packet.needs_expansion = true;
            packet.has_challenge = true;
        }
    }

    fn write_tokens(
        &mut self,
        now: Instant,
        out: &mut Vec<u8>,
        limit: usize,
        frames: &mut Vec<SentFrame>,
    ) {
        let Role::Server { config, .. } = &self.role else {
            return;
        };
        let config: &ServerConfig = config;
        while self.tokens_pending > 0 {
            let ip = self.path.addresses.remote.ip();
            // RFC 10069 §3.1.3: whichever address the client comes back from.
            let paths = self.open_views().map(|view| view.path);
            let others = paths.filter(|path| path.is_validated);
            let mut others: Vec<_> = others.map(|path| path.addresses.remote.ip()).collect();
            others.retain(|other| *other != ip);
            others.sort_unstable();
            others.dedup();
            others.truncate(MAX_TOKEN_ADDRESSES);
            let token = token::for_later(
                config,
                self.versions.current(),
                &*self.endpoint.random,
                ip,
                &others,
                now,
            );
            let Ok(token) = token else {
                // They only save a round trip: the connection goes on.
                self.tokens_pending = 0;
                return;
            };
            if !(Frame::NewToken { token: &token }).write_within(out, limit) {
                return;
            }
            self.tokens_pending -= 1;
            frames.push(SentFrame::NewToken);
        }
    }

    /// Writes a packet that finds out whether a larger datagram gets through
    /// (RFC 9000 §14.4). Returns its size, zero if none is due.
    fn write_mtu_probe(&mut self, now: Instant, out: &mut Vec<u8>) -> usize {
        if !self.is_confirmed || !self.path.is_validated || !self.control.is_open {
            return 0;
        }
        let Some(size) = self.path.mtu.next_probe(now) else {
            return 0;
        };
        if !self.path.state.congestion.permits(size.into()) {
            return 0;
        }
        let path = (self.path.remote_id, self.path.spin.value);
        let end = usize::from(size);
        let level = EncryptionLevel::OneRtt;
        let Some(mut packet) = self.start_packet(level, out, end, path) else {
            return 0;
        };
        Frame::Ping.write(out);
        #[cfg(feature = "ack-frequency")]
        if self.can_ask_for_acks() {
            // Its loss should not seem to come from the peer's delay (§8.3 of
            // the draft).
            Frame::ImmediateAck.write(out);
        }
        packet.is_ack_eliciting = true;
        packet.is_marked = self.path.state.ecn.codepoint().is_some();
        out.resize(end, 0);
        if !self.seal(now, &packet, out, self.path.addresses) {
            return 0;
        }
        packet.set_fingerprint(out);
        self.path.mtu.on_probe_sent(size);
        self.note_sent(now, packet, size, true, true);
        self.path.on_sent(end);
        end
    }

    /// Writes a datagram for the path that is not in use, which gets nothing
    /// but the frames of path validation (RFC 9000 §9.1).
    fn write_to_other_path(&mut self, now: Instant, out: &mut Vec<u8>) -> Option<Transmit> {
        let known = [Some(&self.path), self.other.as_ref()];
        let known = known.map(|path| path.map(|path| path.addresses));
        self.responses
            .retain(|(from, _)| known.iter().flatten().any(|to| to.matches(from)));
        if !self.protection.can_seal(EncryptionLevel::OneRtt) {
            return None;
        }
        let other = self.other.as_ref()?;
        let to = other.addresses;
        let has_challenge = other.challenge.is_some_and(|c| c.is_pending);
        let is_here = |(from, _): &(Addresses, _)| to.matches(from);
        if !has_challenge && !self.responses.iter().any(is_here) {
            return None;
        }
        let limit = other.datagram_limit()?.min(MIN_DATAGRAM);
        let path = (other.remote_id, other.spin.value);
        let mut packet = self.start_packet(EncryptionLevel::OneRtt, out, limit, path)?;
        self.write_path_frames(out, limit - TAG_LEN, to, &mut packet);
        packet.is_ack_eliciting = true;
        out.resize(limit, 0);
        if !self.seal(now, &packet, out, to) {
            out.clear();
            return None;
        }
        // Its fate says nothing about the path in use, and a challenge has a
        // timer of its own (§9.4).
        let path = &mut self.path.state;
        self.recovery.on_sent(Space::Data, None, false, path);
        if let Some(other) = &mut self.other {
            other.on_sent(limit);
            if packet.has_challenge {
                other.on_challenge_sent(now, limit);
            }
        }
        Some(self.transmit_to(to, limit))
    }

    /// Writes the datagram that tells the peer of the end (RFC 9000 §10.2.3).
    fn write_close(&mut self, now: Instant, out: &mut Vec<u8>) -> Option<Transmit> {
        let State::Closing {
            reason, is_pending, ..
        } = &mut self.state
        else {
            return None;
        };
        *is_pending = false;
        let reason = reason.clone();
        let limit = self.path.datagram_limit()?.min(MIN_DATAGRAM);
        let mut has_initial = false;
        // The peer may not have the keys of the later levels yet.
        for level in LEVELS {
            if level == EncryptionLevel::ZeroRtt || !self.protection.can_seal(level) {
                continue;
            }
            let path = (self.path.remote_id, self.path.spin.value);
            let Some(packet) = self.start_packet(level, out, limit, path) else {
                continue;
            };
            if !reason.frame(level).write_within(out, limit - TAG_LEN) {
                out.truncate(packet.start);
                continue;
            }
            has_initial |= level == EncryptionLevel::Initial;
            self.reserve_tag(&packet, out);
            let is_last = ![EncryptionLevel::Handshake, EncryptionLevel::OneRtt]
                .iter()
                .any(|later| *later > level && self.protection.can_seal(*later));
            if is_last && has_initial && self.side.is_client() {
                out.resize(limit.max(out.len()), 0);
            }
            if !self.seal(now, &packet, out, self.path.addresses) {
                out.truncate(packet.start);
                continue;
            }
            let space = Space::from(level);
            let path = &mut self.path.state;
            self.recovery.on_sent(space, None, false, path);
        }
        if out.is_empty() {
            return None;
        }
        self.path.on_sent(out.len());
        Some(self.transmit_to(self.path.addresses, out.len()))
    }

    /// Writes the header of a packet that ends at `end` or before, if there is
    /// room for one. `path` is the sequence number of the connection ID and
    /// the spin bit.
    fn start_packet(
        &mut self,
        level: EncryptionLevel,
        out: &mut Vec<u8>,
        end: usize,
        (remote_id, spin): (u64, bool),
    ) -> Option<OpenPacket> {
        let dst_cid = self.remote_ids.get(remote_id)?.id;
        let space = Space::from(level);
        self.skip_number(space);
        let start = out.len();
        let full = self.recovery.next_number(space);
        let number = PacketNumber::truncate(full, self.recovery.largest_acked(space));
        let long = |ty| {
            let token = match &self.role {
                Role::Client { token, .. } if ty == LongType::Initial => token.as_slice(),
                _ => &[],
            };
            LongHeader {
                version: self.versions.to_send(ty),
                ty,
                dst_cid,
                src_cid: self.handshake_id,
                token,
                number,
            }
        };
        let number_offset = match level {
            EncryptionLevel::Initial => long(LongType::Initial).write(out),
            EncryptionLevel::ZeroRtt => long(LongType::ZeroRtt).write(out),
            EncryptionLevel::Handshake => long(LongType::Handshake).write(out),
            EncryptionLevel::OneRtt => ShortHeader {
                dst_cid,
                spin,
                number,
            }
            .write(out),
        };
        if out.len() + MIN_ROOM + TAG_LEN > end {
            out.truncate(start);
            return None;
        }
        if self.quic_bit.is_cleared(&*self.endpoint.random) {
            out[start] &= !FIXED_BIT;
        }
        Some(OpenPacket {
            level,
            number: full,
            start,
            number_offset,
            frames: Vec::new(),
            is_ack_eliciting: false,
            needs_expansion: false,
            has_challenge: false,
            is_marked: false,
            fingerprint: Fingerprint::default(),
        })
    }

    /// A datagram with one packet that has any payload, for tests.
    #[cfg(all(test, feature = "testing"))]
    pub(super) fn write_any(
        &mut self,
        now: Instant,
        level: EncryptionLevel,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        let path = (self.path.remote_id, self.path.spin.value);
        let packet = self.start_packet(level, &mut out, MIN_DATAGRAM, path);
        let Some(packet) = packet else {
            return Vec::new();
        };
        out.extend_from_slice(payload);
        if level == EncryptionLevel::Initial {
            out.resize(MIN_DATAGRAM - TAG_LEN, 0);
        }
        self.reserve_tag(&packet, &mut out);
        assert!(self.seal(now, &packet, &mut out, self.path.addresses));
        let path = &mut self.path.state;
        self.recovery.on_sent(level.into(), None, false, path);
        out
    }

    /// Leaves out a packet number now and then (RFC 9000 §21.4).
    fn skip_number(&mut self, space: Space) {
        let next = self.recovery.next_number(space);
        if space != Space::Data || next < self.skip_at {
            return;
        }
        // Less often as the connection gets longer.
        let Ok(random) = self.random_u64() else {
            return;
        };
        self.recovery.skip_number(space);
        self.skip_at = next + 2 + random % (2 * next).clamp(64, 1 << 20);
    }

    /// Appends the space for the tag, after what is missing to a packet that
    /// can be protected.
    fn reserve_tag(&self, packet: &OpenPacket, out: &mut Vec<u8>) {
        // Header protection needs four bytes from the packet number on.
        let mut min = packet.number_offset + 4;
        if packet.level == EncryptionLevel::OneRtt {
            let id_len = self.endpoint.connection_id_len;
            min = min.max(packet.start + id_len + RESET_MARGIN - TAG_LEN);
        }
        out.resize(out.len().max(min) + TAG_LEN, 0);
    }

    /// Protects a packet that ends `out`. Closes the connection if that fails,
    /// and returns whether it went well.
    ///
    /// `to` is the path that it takes.
    fn seal(&mut self, now: Instant, packet: &OpenPacket, out: &mut [u8], to: Addresses) -> bool {
        if packet.level != EncryptionLevel::OneRtt {
            LongHeader::set_length(out, packet.number_offset);
        }
        let offset = packet.number_offset - packet.start;
        self.log_plaintext(packet.level, &out[packet.start..], offset);
        let (number, out) = (packet.number, &mut out[packet.start..]);
        let result = if packet.level == EncryptionLevel::OneRtt {
            let path = self.control.id;
            self.protection.seal_on_path(path, number, out, offset)
        } else {
            self.protection.seal(packet.level, number, out, offset)
        };
        let error = match result {
            Ok(()) => {
                self.log_sent(packet.level, packet.number, packet.is_ack_eliciting, to);
                return true;
            }
            Err(SealError::LimitReached) => TransportError::new(
                TransportErrorCode::AEAD_LIMIT_REACHED,
                "the keys are used up",
            ),
            Err(_) => TransportError::new(
                TransportErrorCode::INTERNAL_ERROR,
                "a packet could not be protected",
            ),
        };
        self.fail(now, error);
        false
    }

    /// Protects a packet that ends `out` and notes that it is sent.
    fn finish_packet(
        &mut self,
        now: Instant,
        mut packet: OpenPacket,
        out: &mut [u8],
        is_padded: bool,
    ) -> bool {
        if !self.seal(now, &packet, out, self.path.addresses) {
            return false;
        }
        packet.set_fingerprint(out);
        // The size of a datagram fits, so the one of a packet does.
        let size = u16::try_from(out.len() - packet.start).unwrap_or(u16::MAX);
        self.note_sent(now, packet, size, is_padded, false);
        true
    }

    fn note_sent(
        &mut self,
        now: Instant,
        packet: OpenPacket,
        size: u16,
        is_padded: bool,
        mtu_probe: bool,
    ) {
        if packet.is_ack_eliciting {
            if !self.sent_since_active {
                self.sent_since_active = true;
                self.active_at = self.active_at.max(now);
            }
            if packet.level == EncryptionLevel::OneRtt {
                self.ack_only = 0;
            }
        } else if packet.level == EncryptionLevel::OneRtt {
            self.ack_only += 1;
        }
        let marked = packet.is_marked;
        // PADDING counts as in flight too (RFC 9002 §2).
        let sent = (packet.is_ack_eliciting || is_padded).then_some(SentPacket {
            time: now,
            size,
            ack_eliciting: packet.is_ack_eliciting,
            marked,
            mtu_probe,
            zero_rtt: packet.level == EncryptionLevel::ZeroRtt,
            path: self.path.state.generation,
            fingerprint: packet.fingerprint,
            snapshot: Snapshot::default(),
            frames: packet.frames,
        });
        let space = Space::from(packet.level);
        self.recovery
            .on_sent(space, sent, marked, &mut self.path.state);
    }
}
