//! Processing received datagrams (RFC 9000 §5.2, §12, §13).

use alloc::vec::Vec;
use core::time::Duration;

use super::close::State;
use super::handshake::token_to_keep;
use super::path::Addresses;
use super::{Connection, ConnectionError, Datagram, Event, Role, Undecryptable};
use crate::cid::{ConnectionId, ResetToken};
use crate::crypto::{EncryptionLevel, OpenError};
use crate::datagram::EcnCodepoint;
use crate::error::{TransportError, TransportErrorCode};
use crate::frame::{Ack, Frame, Frames, SentFrame, ty};
use crate::packet::{InvariantHeader, LongType, Packet, PacketKind, PacketNumber, SPIN_BIT};
use crate::recovery::{AckPolicy, Arrival, Outcome, Space};
use crate::time::Instant;
use crate::types::Version;

/// How many packets wait for their keys. A server answers the ClientHello
/// long before this many 0-RTT packets arrive, unless its session waits.
const MAX_UNDECRYPTABLE: usize = 16;
/// How many PATH_CHALLENGE frames wait for their answer.
const MAX_RESPONSES: usize = 4;

/// What a packet's datagram tells about it.
#[derive(Clone, Copy, Debug)]
struct Meta {
    addresses: Addresses,
    ecn: Option<EcnCodepoint>,
    datagram_len: usize,
    /// How long it waited for its keys.
    waited: Duration,
    /// When it arrived, for the peer.
    #[cfg(feature = "receive-timestamps")]
    received_at: Instant,
    had_to_wait: bool,
}

/// An opened packet that is being processed.
#[derive(Clone, Copy, Debug)]
pub(super) struct Opened {
    pub(super) level: EncryptionLevel,
    pub(super) number: u64,
    pub(super) dst_id: ConnectionId,
    pub(super) key_generation: u64,
    /// The spin bit of a 1-RTT packet.
    spin: bool,
}

impl Connection {
    /// Processes a datagram. Returns whether any packet in it was genuine.
    pub(crate) fn on_datagram(&mut self, now: Instant, datagram: Datagram) -> bool {
        let meta = Meta {
            addresses: Addresses {
                remote: datagram.remote,
                local: datagram.local,
            },
            ecn: datagram.ecn,
            datagram_len: datagram.data.len(),
            waited: Duration::ZERO,
            #[cfg(feature = "receive-timestamps")]
            received_at: datagram.received_at.min(now),
            had_to_wait: false,
        };
        self.log_datagram_received(meta.datagram_len, meta.ecn);
        if matches!(self.state, State::Draining { .. } | State::Drained) {
            self.log_dropped(meta.addresses, None, meta.datagram_len, "general");
            return false;
        }
        let Ok(is_new_path) = self.select_for(&datagram.data, meta.addresses) else {
            let trigger = "connection_unknown";
            self.log_dropped(meta.addresses, None, meta.datagram_len, trigger);
            return false;
        };
        let is_genuine = self.on_datagram_of_path(now, meta, datagram.data, is_new_path);
        self.on_abandoned(now);
        self.select_first();
        self.end_paths(now);
        is_genuine
    }

    /// Processes a datagram on the current path. `is_new` is whether the
    /// client opens the path with it.
    fn on_datagram_of_path(
        &mut self,
        now: Instant,
        meta: Meta,
        mut data: Vec<u8>,
        is_new: bool,
    ) -> bool {
        if !self.accepts_from(&meta.addresses) {
            self.log_dropped(meta.addresses, None, meta.datagram_len, "rejected");
            return false;
        }
        if self.path.addresses.matches(&meta.addresses) {
            self.path.on_received(meta.datagram_len);
        } else if let Some(other) = &mut self.other
            && other.addresses.matches(&meta.addresses)
        {
            other.on_received(meta.datagram_len);
        }

        if let Ok(header @ InvariantHeader::Long { version, .. }) = InvariantHeader::parse(&data)
            && version == Version::NEGOTIATION
        {
            self.log_version_negotiation(meta.addresses, &header, meta.datagram_len);
            self.on_version_negotiation(now, &header);
            return false;
        }
        // Opening packets changes them.
        let token = data.last_chunk().map(|token| ResetToken::new(*token));

        let mut rest = data.as_mut_slice();
        let mut first_dst_id = None;
        let mut is_genuine = false;
        let id_len = self.endpoint.connection_id_len;
        while let Ok(packet) = Packet::parse(rest, id_len, self.config.grease_quic_bit) {
            let (bytes, next) = rest.split_at_mut(packet.len);
            rest = next;
            // RFC 9000 §12.2: other packets do not belong to the connection.
            if *first_dst_id.get_or_insert(packet.dst_cid) != packet.dst_cid {
                let trigger = "connection_unknown";
                self.log_dropped(meta.addresses, Some(&packet), packet.len, trigger);
                continue;
            }
            match self.on_packet(now, meta, &packet, bytes) {
                Ok(opened) => is_genuine |= opened,
                Err(error) => {
                    self.fail(now, error);
                    is_genuine = true;
                    break;
                }
            }
        }
        if !rest.is_empty() && !self.is_closed() {
            self.log_dropped(meta.addresses, None, rest.len(), "invalid");
        }
        if is_new {
            if !is_genuine {
                self.undo_path();
            } else if !self.is_closed()
                && let Err(error) = self.join_path(now)
            {
                self.fail(now, error);
            }
        }
        if !is_genuine {
            let is_token =
                |&(remote, expected)| remote == meta.addresses.remote && token == Some(expected);
            if self.reset_tokens.iter().any(is_token) {
                self.log_reset(meta.addresses, Some((meta.datagram_len, token)));
                self.on_reset(now);
                return false;
            }
        }
        self.on_datagram_while_closing();
        self.retry_undecryptable(now);
        is_genuine
    }

    /// Processes the packets whose keys arrived.
    pub(super) fn retry_undecryptable(&mut self, now: Instant) {
        // Those whose keys are still missing come back to the queue.
        for _ in 0..self.undecryptable.len() {
            let Some(mut waiting) = self.undecryptable.pop_front() else {
                return;
            };
            let meta = Meta {
                addresses: waiting.addresses,
                ecn: waiting.ecn,
                datagram_len: waiting.datagram_len,
                waited: now.saturating_duration_since(waiting.since),
                #[cfg(feature = "receive-timestamps")]
                received_at: waiting.received_at,
                had_to_wait: true,
            };
            let id_len = self.endpoint.connection_id_len;
            // They are of the handshake, or came right after it.
            if self.select(0)
                && let Ok(packet) =
                    Packet::parse(&waiting.packet, id_len, self.config.grease_quic_bit)
                && let Err(error) = self.on_packet(now, meta, &packet, &mut waiting.packet)
            {
                self.fail(now, error);
            }
        }
    }

    /// Processes one packet. Returns whether it was genuine.
    fn on_packet(
        &mut self,
        now: Instant,
        meta: Meta,
        packet: &Packet,
        bytes: &mut [u8],
    ) -> Result<bool, TransportError> {
        let mut initial_version = None;
        let src_id = match &packet.kind {
            PacketKind::Retry {
                version,
                src_cid,
                token,
            } => {
                if !self.versions.accepts_retry(*version) {
                    self.log_dropped(meta.addresses, Some(packet), packet.len, "unsupported");
                    return Ok(false);
                }
                let before = self.retry_src_id;
                self.on_retry(now, *src_cid, bytes, &bytes[token.clone()])?;
                let is_used = before != self.retry_src_id;
                self.log_retry(meta.addresses, packet, bytes, is_used);
                return Ok(false);
            }
            PacketKind::Long {
                version,
                ty,
                src_cid,
                token,
                ..
            } => {
                if !self.versions.accepts(self.side, *ty, *version) {
                    self.log_dropped(meta.addresses, Some(packet), packet.len, "unsupported");
                    return Ok(false);
                }
                if *ty == LongType::Initial {
                    initial_version = Some(*version);
                }
                let is_initial = *ty == LongType::Initial;
                let is_too_small = self.side.is_server() && meta.datagram_len < 1200;
                let has_token = self.side.is_client() && !token.is_empty();
                // RFC 9000 §14.1, §17.2.2, §7.2.
                if (is_initial && (is_too_small || has_token))
                    || self.peer_src_id.is_some_and(|id| id != *src_cid)
                {
                    self.log_dropped(meta.addresses, Some(packet), packet.len, "invalid");
                    return Ok(false);
                }
                Some(*src_cid)
            }
            PacketKind::Short { .. } => None,
        };
        let Some(level) = packet.level() else {
            return Ok(false);
        };
        let space = Space::from(level);
        // Each version has Initial keys of its own.
        let other_version = initial_version.filter(|version| *version != self.versions.current());
        if other_version.is_some_and(|version| !self.prepare_version(version)) {
            self.log_dropped(meta.addresses, Some(packet), packet.len, "unsupported");
            return Ok(false);
        }
        let received = &self.spaces[space as usize].received;

        let (path, pto) = (self.control.id, self.largest_pto());
        let number_offset = packet.number_offset();
        let header = if other_version.is_some() {
            self.protection
                .unprotect_other_initial_header(bytes, number_offset)
        } else {
            self.protection
                .unprotect_header(level, bytes, number_offset)
        };
        let opened = header.and_then(|header| {
            let (number, len) = (header.truncated_packet_number(), header.packet_number_len());
            let number = PacketNumber::from_truncated(number, len).expand(received.largest());
            let protection = &mut self.protection;
            let opened = protection.open_on_path(path, header, number, bytes, now, pto)?;
            Ok((number, opened))
        });
        let (number, opened) = match opened {
            Ok(opened) => opened,
            Err(OpenError::KeysNotReady) => {
                if self.undecryptable.len() < MAX_UNDECRYPTABLE && !self.is_closed() {
                    self.undecryptable.push_back(Undecryptable {
                        addresses: meta.addresses,
                        ecn: meta.ecn,
                        datagram_len: meta.datagram_len,
                        since: now - meta.waited,
                        #[cfg(feature = "receive-timestamps")]
                        received_at: meta.received_at,
                        packet: bytes.to_vec(),
                    });
                    // It can wait again, which is nothing new.
                    if !meta.had_to_wait {
                        self.log_buffered(meta.addresses, packet);
                    }
                } else {
                    let trigger = "keys_unavailable";
                    self.log_dropped(meta.addresses, Some(packet), packet.len, trigger);
                }
                return Ok(false);
            }
            Err(OpenError::Fatal(error)) => return Err(error),
            Err(error) => {
                let trigger = match error {
                    OpenError::KeysUnavailable => "keys_unavailable",
                    OpenError::AuthenticationFailed => "decryption_failure",
                    _ => "invalid",
                };
                self.log_dropped(meta.addresses, Some(packet), packet.len, trigger);
                return Ok(false);
            }
        };
        // Only now, or the time it takes would tell (RFC 9001 §9.5).
        if received.is_duplicate(number) {
            self.log_dropped(meta.addresses, Some(packet), packet.len, "duplicate");
            return Ok(true);
        }

        self.on_keys_discarded(now);
        #[cfg(feature = "extended-key-update")]
        {
            self.confirm_key_generation()?;
            self.note_key_generation(now);
        }
        if let Some(src_id) = src_id
            && self.peer_src_id.is_none()
        {
            self.peer_src_id = Some(src_id);
            self.remote_ids.set_handshake_id(src_id);
            if let Role::Client { restart, .. } = &mut self.role {
                *restart = None;
            }
        }
        if let Some(version) = initial_version {
            self.on_initial_version(version)?;
        }
        if level == EncryptionLevel::Handshake && self.side.is_server() {
            // Only who got the Initial packets has these keys (§8.1).
            self.path.is_validated = true;
        }
        let packet = Opened {
            level,
            number,
            dst_id: packet.dst_cid,
            key_generation: opened.key_generation,
            spin: bytes[0] & SPIN_BIT != 0,
        };
        self.log_received(
            meta.addresses,
            meta.had_to_wait,
            packet,
            number_offset,
            bytes,
            opened.payload.clone(),
        );
        self.on_payload(now, meta, packet, &bytes[opened.payload])?;
        Ok(true)
    }

    fn on_payload(
        &mut self,
        now: Instant,
        meta: Meta,
        packet: Opened,
        payload: &[u8],
    ) -> Result<(), TransportError> {
        let space = Space::from(packet.level);
        let (mut is_ack_eliciting, mut is_probing) = (false, true);
        #[cfg(feature = "ack-frequency")]
        let mut is_immediate = false;
        #[cfg(not(feature = "ack-frequency"))]
        let is_immediate = false;
        for frame in Frames::new(payload, packet.level)? {
            let frame = frame?;
            if self.on_close_frame(now, &frame) {
                return Ok(());
            }
            if self.is_closed() {
                // Nothing else matters any more.
                continue;
            }
            is_ack_eliciting |= frame.is_ack_eliciting();
            #[cfg(feature = "ack-frequency")]
            {
                is_immediate |= matches!(frame, Frame::ImmediateAck);
            }
            is_probing &= frame.is_probing();
            self.on_frame(now, meta, packet, &frame)?;
        }
        if self.is_closed() {
            return Ok(());
        }

        let is_newest = self.is_newest(packet.number);
        // The keys may be gone by now, and the space with them.
        if self.protection.can_seal(packet.level) || space == Space::Data {
            let policy = self.ack_policy();
            let arrival = Arrival {
                number: packet.number,
                // The delay to report includes the wait for the keys (§13.2.5).
                received: now - meta.waited,
                #[cfg(feature = "receive-timestamps")]
                timestamp: meta.received_at,
                ack_eliciting: is_ack_eliciting,
                ecn: meta.ecn,
                immediate: is_immediate,
            };
            let received = &mut self.spaces[space as usize].received;
            received.on_received(space, arrival, &policy);
        }
        self.active_at = self.active_at.max(now);
        self.sent_since_active = false;
        if packet.level == EncryptionLevel::OneRtt {
            self.on_path_activity(now, meta, packet, is_newest && !is_probing)?;
            if is_newest {
                self.on_spin(&meta.addresses, packet.spin);
            }
            self.repeat_probe(now)?;
        }
        self.read_crypto(now, packet.level)
    }

    /// When to acknowledge the peer's packets.
    fn ack_policy(&self) -> AckPolicy {
        #[cfg(feature = "ack-frequency")]
        if let Some(policy) = self.ack_frequency.policy {
            return AckPolicy {
                quiet: Some(self.path.state.rtt.smoothed()),
                ..policy
            };
        }
        AckPolicy::default()
    }

    /// Lets the spin bit of a path follow that of the peer's newest packet.
    fn on_spin(&mut self, addresses: &Addresses, value: bool) {
        for path in core::iter::once(&mut self.path).chain(&mut self.other) {
            if path.addresses.matches(addresses) {
                path.spin.on_received(value, self.side);
            }
        }
    }

    /// Learns from where the peer sent a 1-RTT packet.
    fn on_path_activity(
        &mut self,
        now: Instant,
        meta: Meta,
        packet: Opened,
        makes_path: bool,
    ) -> Result<(), TransportError> {
        if self.path.addresses.matches(&meta.addresses) || self.side.is_client() {
            let (path, from) = (&mut self.path.addresses, meta.addresses);
            // What a client gets at a socket it moved away from was on its
            // way before.
            let is_here = path.remote == from.remote && path.local.socket == from.local.socket;
            if makes_path && is_here {
                self.used_local_id = packet.dst_id;
                path.local.ip = from.local.ip.or(path.local.ip);
            }
            // The server followed this client here, so the connection IDs it
            // took on the way are older than this one.
            if is_here && self.side.is_client() && self.local_ids.on_used(&packet.dst_id) {
                self.unseen_ids = 0;
            }
            return Ok(());
        }
        if makes_path {
            self.on_peer_moved(now, meta.addresses, packet.dst_id, meta.datagram_len)
        } else {
            Ok(())
        }
    }

    /// Processes a CONNECTION_CLOSE frame. Returns whether it is one.
    fn on_close_frame(&mut self, now: Instant, frame: &Frame<'_>) -> bool {
        let error = match frame {
            Frame::ConnectionClose {
                code,
                frame_type,
                reason,
            } => {
                let reason = alloc::string::String::from_utf8_lossy(reason).into_owned();
                let mut error = TransportError::new(*code, reason);
                error.frame_type = Some(*frame_type).filter(|ty| *ty != 0);
                ConnectionError::ClosedByPeer(error)
            }
            Frame::ApplicationClose { code, reason } => ConnectionError::ClosedByApplication {
                code: *code,
                reason: reason.to_vec(),
            },
            _ => return false,
        };
        self.on_close(now, error);
        true
    }

    fn on_frame(
        &mut self,
        now: Instant,
        meta: Meta,
        packet: Opened,
        frame: &Frame<'_>,
    ) -> Result<(), TransportError> {
        let space = Space::from(packet.level);
        let not_for_server = |ty| {
            let code = TransportErrorCode::PROTOCOL_VIOLATION;
            Err(TransportError::new(code, "frame that only servers send").with_frame_type(ty))
        };
        match frame {
            Frame::Ack(ack) => {
                let ack = |path: &mut Self| path.on_ack(now, meta.waited, packet, ack);
                self.with_path(0, ack).unwrap_or(Ok(()))
            }
            Frame::Crypto { offset, data } => {
                self.settle_version();
                self.on_crypto(space, *offset, data)
            }
            Frame::NewToken { token } => {
                if self.side.is_server() {
                    return not_for_server(ty::NEW_TOKEN);
                }
                let token = token_to_keep(self.versions.current(), token);
                self.events.push_back(Event::NewToken(token));
                Ok(())
            }
            Frame::HandshakeDone => {
                if self.side.is_server() {
                    return not_for_server(ty::HANDSHAKE_DONE);
                }
                self.on_confirmed(now)
            }
            // These are about path 0, wherever they arrive (RFC 10069 §3.2).
            Frame::NewConnectionId(frame) => self.on_new_remote_id(0, frame),
            Frame::RetireConnectionId { sequence } => self.on_retired_id(0, *sequence, packet),
            Frame::PathChallenge(data) => {
                self.on_probe(now, meta.addresses, meta.datagram_len)?;
                if self.responses.len() == MAX_RESPONSES {
                    self.responses.pop_front();
                }
                self.responses.push_back((meta.addresses, *data));
                Ok(())
            }
            Frame::PathResponse(data) => self.on_path_response(now, *data),
            #[cfg(feature = "ack-frequency")]
            Frame::AckFrequency(frame) => self.on_ack_frequency(frame),
            #[cfg(feature = "ack-frequency")]
            Frame::ImmediateAck => self.check_ack_frequency_offered(ty::IMMEDIATE_ACK),
            Frame::Datagram { data, frame_size } => self
                .on_datagram_frame(data, *frame_size)
                .map_err(|error| error.with_frame_type(ty::DATAGRAM)),
            Frame::Multipath(frame) => self.on_multipath_frame(now, meta.waited, packet, frame),
            frame => self.streams.on_frame(frame),
        }
    }

    pub(super) fn on_ack(
        &mut self,
        now: Instant,
        waited: Duration,
        packet: Opened,
        ack: &Ack<'_>,
    ) -> Result<(), TransportError> {
        let space = Space::from(packet.level);
        let delay = if space == Space::Data {
            let micros = ack.delay.saturating_mul(1 << self.peer.ack_delay_exponent);
            let delay = Duration::from_micros(micros);
            if self.is_confirmed {
                delay.min(self.peer_max_ack_delay())
            } else {
                delay
            }
        } else {
            // Acknowledgments of the handshake are not delayed on purpose.
            Duration::ZERO
        };
        // Neither does the wait for the keys belong to the path (RFC 9002
        // §5.3).
        let delay = delay.saturating_add(waited);
        let context = self.timer_context(&self.view());
        let path = &mut self.path.state;
        let outcome = self
            .recovery
            .on_ack(space, ack, delay, now, path, &context)?;
        if space == Space::Handshake {
            self.is_known_to_server = true;
        }
        if packet.level == EncryptionLevel::OneRtt {
            let (largest, generation) = (ack.largest, packet.key_generation);
            let path = self.control.id;
            self.protection
                .on_ack_received_on_path(path, largest, generation, now)?;
        }
        #[cfg(feature = "receive-timestamps")]
        if space == Space::Data {
            self.on_receive_timestamps(now, ack, &outcome)?;
        }
        self.on_outcome(now, space, &outcome);
        Ok(())
    }

    /// Acts on what became of sent packets.
    pub(super) fn on_outcome(&mut self, now: Instant, space: Space, outcome: &Outcome) {
        self.log_outcome(space, outcome);
        for frame in &outcome.acked {
            match frame {
                SentFrame::Ack { largest, .. } if space != Space::Data => {
                    self.spaces[space as usize].received.on_ack_acked(*largest);
                }
                SentFrame::Ack { path, largest } => self.on_path_ack_acked(*path, *largest),
                SentFrame::Crypto(range) => {
                    let crypto = &mut self.spaces[space as usize].crypto_out;
                    crypto.on_ack(range.clone());
                }
                SentFrame::HandshakeDone => self.handshake_done_pending = false,
                #[cfg(feature = "ack-frequency")]
                SentFrame::AckFrequency { sequence } => self.ack_frequency.on_ack(*sequence),
                SentFrame::NewConnectionId { .. }
                | SentFrame::RetireConnectionId { .. }
                | SentFrame::PathAbandon { .. } => self.on_multipath_acked(frame),
                frame => self.streams.on_ack(frame),
            }
        }
        self.on_lost_frames(space, &outcome.lost);
        if self.path.mtu.on_outcome(outcome, now) {
            let size = self.path.mtu.current();
            self.path.state.congestion.set_max_datagram_size(size);
        }
    }

    /// Prepares what replaces lost frames.
    pub(super) fn on_lost_frames(&mut self, space: Space, lost: &[SentFrame]) {
        self.log_retransmits(lost);
        for frame in lost {
            match frame {
                SentFrame::Crypto(range) => {
                    let crypto = &mut self.spaces[space as usize].crypto_out;
                    crypto.on_loss(range.clone());
                }
                SentFrame::NewConnectionId { .. }
                | SentFrame::RetireConnectionId { .. }
                | SentFrame::PathAbandon { .. }
                | SentFrame::PathStatus { .. }
                | SentFrame::MaxPathId(_) => self.on_multipath_lost(frame),
                SentFrame::HandshakeDone => self.handshake_done_pending = true,
                SentFrame::NewToken => self.tokens_pending += 1,
                #[cfg(feature = "ack-frequency")]
                SentFrame::AckFrequency { sequence } => self.ack_frequency.on_loss(*sequence),
                frame => self.streams.on_loss(frame),
            }
        }
    }
}
