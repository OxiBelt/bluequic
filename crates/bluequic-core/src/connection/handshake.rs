//! The handshake as the transport sees it (RFC 9000 §7, RFC 9001 §4).

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::datagrams::max_frame_size;
use super::{
    ACTIVE_ID_LIMIT, Connection, ConnectionError, Event, Role, SpaceState, ZeroRtt, stream_config,
};
use crate::cid::ConnectionId;
use crate::config::{EndpointConfig, TransportConfig};
use crate::crypto::{EncryptionLevel, KeyChange, TAG_LEN};
use crate::error::{TransportError, TransportErrorCode};
use crate::packet::{InvariantHeader, supported_versions};
use crate::recovery::Space;
use crate::streams::Streams;
use crate::time::Instant;
use crate::transport_parameters::TransportParameters;
use crate::types::Version;

/// How many bytes of CRYPTO data may wait for those before them. RFC 9000
/// §7.5 wants at least 4096; certificate chains can be longer.
const CRYPTO_BUFFER: u64 = 64 * 1024;
/// With a longer token an Initial packet would have no room for its content.
const MAX_TOKEN: usize = 900;

/// The transport parameters both sides send, without the versions. A server
/// adds its own.
pub(crate) fn local_parameters(
    endpoint: &EndpointConfig,
    config: &TransportConfig,
    local_id: ConnectionId,
) -> TransportParameters {
    let idle_timeout = config.max_idle_timeout.unwrap_or_default().as_millis();
    let stream_window = config.stream_receive_window.into_u64();
    let max_streams = |streams: crate::VarInt| streams.into_u64().min(1 << 60);
    TransportParameters {
        max_idle_timeout: u64::try_from(idle_timeout)
            .unwrap_or(u64::MAX)
            .min((1 << 62) - 1),
        max_udp_payload_size: endpoint.max_udp_payload_size.max(1200).into(),
        initial_max_data: config.receive_window.into_u64(),
        initial_max_stream_data_bidi_local: stream_window,
        initial_max_stream_data_bidi_remote: stream_window,
        initial_max_stream_data_uni: stream_window,
        initial_max_streams_bidi: max_streams(config.max_concurrent_bidi_streams),
        initial_max_streams_uni: max_streams(config.max_concurrent_uni_streams),
        active_connection_id_limit: ACTIVE_ID_LIMIT as u64,
        initial_source_connection_id: Some(local_id),
        max_datagram_frame_size: max_frame_size(config),
        reset_stream_at: config.reset_stream_at,
        #[cfg(feature = "ack-frequency")]
        min_ack_delay: crate::ack_frequency::min_ack_delay(config),
        #[cfg(feature = "receive-timestamps")]
        max_receive_timestamps_per_ack: (config.receive_timestamps.as_ref())
            .map_or(0, |config| config.max_per_ack.into()),
        #[cfg(feature = "receive-timestamps")]
        receive_timestamps_exponent: (config.receive_timestamps.as_ref())
            .map_or(0, |config| config.exponent()),
        ..TransportParameters::default()
    }
}

fn parameter_error(reason: &'static str) -> TransportError {
    TransportError::new(TransportErrorCode::TRANSPORT_PARAMETER_ERROR, reason)
}

/// A token of a server with the version of QUIC it is good for, as the
/// application keeps it.
pub(super) fn token_to_keep(version: Version, token: &[u8]) -> Vec<u8> {
    [&version.0.to_be_bytes(), token].concat()
}

/// The token for a connection that starts in `version`, from what
/// [`token_to_keep`] returned. Empty if the token is for another version or
/// too long to be sent.
pub(super) fn token_to_send(version: Version, kept: &[u8]) -> Vec<u8> {
    match kept.split_first_chunk() {
        Some((of, token)) if *of == version.0.to_be_bytes() && token.len() <= MAX_TOKEN => {
            token.to_vec()
        }
        _ => Vec::new(),
    }
}

impl Connection {
    /// Prepares to send 0-RTT data if the session can.
    pub(super) fn offer_zero_rtt(&mut self) -> Result<(), TransportError> {
        let Some(encoded) = self.session.remembered_transport_parameters() else {
            return Ok(());
        };
        let remembered = TransportParameters::decode(!self.side, encoded)?;
        if let Some(keys) = self.session.zero_rtt_keys() {
            self.protection.install_zero_rtt_keys(keys);
            self.streams.set_peer_limits(&remembered);
            self.max_datagram_frame = remembered.max_datagram_frame_size;
            self.zero_rtt = ZeroRtt::Offered(Box::new(remembered));
        }
        Ok(())
    }

    /// Stores CRYPTO data (RFC 9000 §7.5).
    pub(super) fn on_crypto(
        &mut self,
        space: Space,
        offset: u64,
        data: &[u8],
    ) -> Result<(), TransportError> {
        let exceeded = |reason| {
            let code = TransportErrorCode::CRYPTO_BUFFER_EXCEEDED;
            TransportError::new(code, reason).with_frame_type(crate::frame::ty::CRYPTO)
        };
        let assembler = &mut self.spaces[space as usize].crypto_in;
        // The parser checked the sum.
        if offset + data.len() as u64 > assembler.offset() + CRYPTO_BUFFER {
            return Err(exceeded("too much handshake data out of order"));
        }
        assembler
            .insert(offset, data)
            .map_err(|_| exceeded("handshake data in too many pieces"))
    }

    /// Gives the session what arrived in order, and takes its answer.
    pub(super) fn read_crypto(
        &mut self,
        now: Instant,
        level: EncryptionLevel,
    ) -> Result<(), TransportError> {
        if self.is_waiting_to_start() {
            return Ok(());
        }
        #[cfg(feature = "extended-key-update")]
        if level == EncryptionLevel::OneRtt && self.holds_requests(now) {
            return Ok(());
        }
        let assembler = &mut self.spaces[Space::from(level) as usize].crypto_in;
        let mut data = alloc::vec![0; assembler.readable()];
        if data.is_empty() {
            return Ok(());
        }
        assembler.read(&mut data);
        self.session.read_handshake(level, &data)?;
        self.drive_handshake(now)
    }

    /// Takes everything the session has to say.
    pub(super) fn drive_handshake(&mut self, now: Instant) -> Result<(), TransportError> {
        loop {
            let mut data = Vec::new();
            let change = self.session.write_handshake(&mut data)?;
            let is_done = data.is_empty() && change.is_none();
            let space = Space::from(self.send_level);
            if !data.is_empty() {
                self.spaces[space as usize].crypto_out.write(&data);
                self.recovery.on_handshake_data(now);
            }
            if let Some(change) = change {
                self.send_level = match change {
                    KeyChange::Handshake(_) => EncryptionLevel::Handshake,
                    KeyChange::OneRtt { .. } => EncryptionLevel::OneRtt,
                    #[cfg(feature = "extended-key-update")]
                    KeyChange::ExtendedOneRtt(_) => EncryptionLevel::OneRtt,
                    #[cfg(feature = "extended-key-update")]
                    KeyChange::Extended { initiated, .. } => {
                        self.on_exchange(now, initiated);
                        EncryptionLevel::OneRtt
                    }
                };
                self.protection.install_keys(change)?;
                #[cfg(feature = "extended-key-update")]
                self.note_key_generation(now);
                self.on_keys_discarded(now);
            }
            if is_done {
                break;
            }
        }
        if self.side.is_server() {
            if let Some(keys) = self.session.zero_rtt_keys() {
                self.protection.install_zero_rtt_keys(keys);
            }
            // The client's parameters are final, and the server may send data
            // that needs their limits before the handshake is complete.
            self.read_peer_parameters()?;
        }
        if !self.is_complete && !self.session.is_handshaking() {
            self.on_complete(now)?;
        }
        Ok(())
    }

    fn read_peer_parameters(&mut self) -> Result<(), TransportError> {
        if self.has_peer_parameters {
            return Ok(());
        }
        let Some(encoded) = self.session.peer_transport_parameters() else {
            return Ok(());
        };
        let peer = TransportParameters::decode(!self.side, encoded)?;
        self.check_peer_ids(&peer)?;
        // RFC 9368 §4: this endpoint never followed a Version Negotiation
        // packet, so only the version in use can be right.
        if let Some(versions) = &peer.version_information
            && versions.chosen != self.version
        {
            return Err(TransportError::new(
                TransportErrorCode::VERSION_NEGOTIATION_ERROR,
                "the chosen version is not the one in use",
            ));
        }
        self.path.mtu.set_peer_max(peer.max_udp_payload_size);
        self.local_ids.set_limit(peer.active_connection_id_limit);
        if let Some(token) = peer.stateless_reset_token {
            self.remote_ids.set_handshake_token(token);
        }
        if let Some(preferred) = &peer.preferred_address {
            if self.remote_ids.is_zero_length() {
                return Err(parameter_error(
                    "preferred address of a server without connection IDs",
                ));
            }
            let (id, token) = (preferred.connection_id, preferred.stateless_reset_token);
            self.remote_ids.add_preferred(id, token);
        }
        #[cfg(feature = "receive-timestamps")]
        if self.config.report_receive_timestamps {
            let reporter = crate::receive_timestamps::Reporter::new(&peer, self.timestamp_basis);
            self.spaces[Space::Data as usize].received.reporter = reporter;
        }
        self.peer = peer;
        self.has_peer_parameters = true;
        if self.side.is_server() {
            self.apply_peer_limits();
        }
        Ok(())
    }

    /// Lets the application send what the peer permits.
    fn apply_peer_limits(&mut self) {
        self.streams.set_peer_limits(&self.peer);
        self.max_datagram_frame = self.peer.max_datagram_frame_size;
    }

    /// Checks that nobody changed the connection IDs of the handshake (RFC
    /// 9000 §7.3).
    fn check_peer_ids(&self, peer: &TransportParameters) -> Result<(), TransportError> {
        if peer.initial_source_connection_id.is_none()
            || peer.initial_source_connection_id != self.peer_src_id
        {
            return Err(parameter_error("wrong initial source connection ID"));
        }
        if self.side.is_client() {
            if peer.original_destination_connection_id != Some(self.original_dst_id) {
                return Err(parameter_error("wrong original destination connection ID"));
            }
            if peer.retry_source_connection_id != self.retry_src_id {
                return Err(parameter_error("wrong retry source connection ID"));
            }
        }
        Ok(())
    }

    /// The TLS handshake is complete (RFC 9001 §4.1.1).
    fn on_complete(&mut self, now: Instant) -> Result<(), TransportError> {
        self.is_complete = true;
        self.protection.on_handshake_complete();
        if self.side.is_client() {
            self.read_peer_parameters()?;
        }
        if !self.has_peer_parameters {
            return Err(TransportError::new(
                // The alert missing_extension (RFC 9001 §8.2).
                TransportErrorCode::crypto(109),
                "no transport parameters",
            ));
        }
        if self.side.is_client() {
            self.finish_zero_rtt()?;
            self.apply_peer_limits();
        }
        self.events.push_back(Event::Connected);
        self.request_ids();
        if self.side.is_server() {
            // A server confirms the handshake by completing it.
            self.handshake_done_pending = true;
            self.issue_tokens();
            self.on_confirmed(now)?;
        }
        Ok(())
    }

    fn finish_zero_rtt(&mut self) -> Result<(), TransportError> {
        let ZeroRtt::Offered(remembered) = core::mem::replace(&mut self.zero_rtt, ZeroRtt::None)
        else {
            return Ok(());
        };
        if self.session.zero_rtt_accepted() == Some(true) {
            // RFC 9000 §7.4.1.
            if !self.peer.permits_zero_rtt_under(&remembered) {
                return Err(TransportError::new(
                    TransportErrorCode::PROTOCOL_VIOLATION,
                    "0-RTT accepted with lower limits",
                ));
            }
            return Ok(());
        }
        self.protection.discard_zero_rtt_keys();
        self.recovery.discard_zero_rtt(&mut self.path.state);
        self.streams = Streams::new(self.side, stream_config(&self.config));
        self.events.push_back(Event::ZeroRttRejected);
        self.drop_unsent_datagrams();
        Ok(())
    }

    /// Both sides completed the handshake (RFC 9001 §4.1.2).
    pub(super) fn on_confirmed(&mut self, now: Instant) -> Result<(), TransportError> {
        if self.is_confirmed {
            return Ok(());
        }
        self.is_confirmed = true;
        self.protection.on_handshake_confirmed();
        #[cfg(feature = "extended-key-update")]
        self.extended.start_interval(now);
        self.on_keys_discarded(now);
        self.events.push_back(Event::HandshakeConfirmed);
        if self.side.is_client() {
            self.probe_preferred_address(now)?;
        }
        Ok(())
    }

    /// Abandons what belongs to discarded keys (RFC 9001 §4.9).
    pub(super) fn on_keys_discarded(&mut self, now: Instant) {
        while let Some(level) = self.protection.next_discarded() {
            // 0-RTT shares its packet number space with 1-RTT.
            if level != EncryptionLevel::ZeroRtt {
                let space = Space::from(level);
                self.recovery.discard(space, now, &mut self.path.state);
                self.spaces[space as usize] = SpaceState::default();
            }
        }
    }

    /// Lets a server send tokens for later connections.
    pub(super) fn issue_tokens(&mut self) {
        if let Role::Server(config) = &self.role {
            self.tokens_pending = config.tokens_per_connection;
        }
    }

    /// Processes a Retry packet (RFC 9000 §17.2.5.2).
    pub(super) fn on_retry(
        &mut self,
        now: Instant,
        src_id: ConnectionId,
        packet: &[u8],
        token: &[u8],
    ) -> Result<(), TransportError> {
        let Role::Client {
            crypto,
            token: current,
            ..
        } = &mut self.role
        else {
            return Ok(());
        };
        let is_expected = self.peer_src_id.is_none() && self.retry_src_id.is_none();
        if !is_expected || src_id == self.original_dst_id || token.len() > MAX_TOKEN {
            return Ok(());
        }
        let Some((body, tag)) = packet.split_last_chunk::<TAG_LEN>() else {
            return Ok(());
        };
        let expected = crypto.retry_integrity_tag(self.version, &self.original_dst_id, body);
        // The key of this tag is public: there is nothing to hide.
        if expected.as_ref() != Ok(tag) {
            return Ok(());
        }
        let keys = crypto
            .initial_keys(self.version, &src_id, self.side)
            .map_err(|_| {
                TransportError::new(TransportErrorCode::INTERNAL_ERROR, "no Initial keys")
            })?;
        *current = token.to_vec();
        self.retry_src_id = Some(src_id);
        self.remote_ids.set_handshake_id(src_id);
        self.protection.replace_initial_keys(keys);

        // Everything goes again, with new packet numbers.
        self.recovery
            .discard(Space::Initial, now, &mut self.path.state);
        self.spaces[Space::Initial as usize].crypto_out.resend_all();
        for frame in self.recovery.discard_zero_rtt(&mut self.path.state) {
            self.streams.on_loss(&frame);
        }
        Ok(())
    }

    /// Processes a Version Negotiation packet (RFC 9000 §6.2).
    pub(super) fn on_version_negotiation(&mut self, header: InvariantHeader<'_>) {
        let InvariantHeader::Long {
            dst_cid,
            src_cid,
            rest,
            ..
        } = header
        else {
            return;
        };
        let is_expected = self.side.is_client()
            && self.peer_src_id.is_none()
            && self.retry_src_id.is_none()
            && !self.is_closed();
        let is_answer =
            dst_cid == self.handshake_id.as_slice() && src_cid == self.original_dst_id.as_slice();
        if !is_expected || !is_answer {
            return;
        }
        if let Some(versions) = supported_versions(rest) {
            let supported: Vec<_> = versions.collect();
            if !supported.contains(&self.version) {
                self.abandon(ConnectionError::VersionMismatch { supported });
            }
        }
    }
}
