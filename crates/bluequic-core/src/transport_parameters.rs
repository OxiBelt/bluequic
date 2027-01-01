//! Transport parameters (RFC 9000 §18, RFC 9368 §3, RFC 9221 §3, RFC 9287 §3,
//! RFC 10069 §2.1 and draft-ietf-quic-reliable-stream-reset §3).

use alloc::vec::Vec;
use core::fmt;
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use core::time::Duration;

use crate::cid::{ConnectionId, ResetToken};
use crate::codec::{Reader, UnexpectedEnd, VarInt, put_varint, put_varint_bytes, varint_len};
use crate::error::{TransportError, TransportErrorCode};
use crate::types::{Side, StreamId, Version};

/// Transport parameter IDs (RFC 9000 §18.2, RFC 9368 §10.1, RFC 9221 §7.1,
/// RFC 9287 §5, RFC 10069 §2.1, draft-ietf-quic-reliable-stream-reset §8.1).
mod id {
    pub(super) const ORIGINAL_DESTINATION_CONNECTION_ID: u64 = 0x00;
    pub(super) const MAX_IDLE_TIMEOUT: u64 = 0x01;
    pub(super) const STATELESS_RESET_TOKEN: u64 = 0x02;
    pub(super) const MAX_UDP_PAYLOAD_SIZE: u64 = 0x03;
    pub(super) const INITIAL_MAX_DATA: u64 = 0x04;
    pub(super) const INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x05;
    pub(super) const INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x06;
    pub(super) const INITIAL_MAX_STREAM_DATA_UNI: u64 = 0x07;
    pub(super) const INITIAL_MAX_STREAMS_BIDI: u64 = 0x08;
    pub(super) const INITIAL_MAX_STREAMS_UNI: u64 = 0x09;
    pub(super) const ACK_DELAY_EXPONENT: u64 = 0x0a;
    pub(super) const MAX_ACK_DELAY: u64 = 0x0b;
    pub(super) const DISABLE_ACTIVE_MIGRATION: u64 = 0x0c;
    pub(super) const PREFERRED_ADDRESS: u64 = 0x0d;
    pub(super) const ACTIVE_CONNECTION_ID_LIMIT: u64 = 0x0e;
    pub(super) const INITIAL_SOURCE_CONNECTION_ID: u64 = 0x0f;
    pub(super) const RETRY_SOURCE_CONNECTION_ID: u64 = 0x10;
    pub(super) const VERSION_INFORMATION: u64 = 0x11;
    /// draft-ietf-quic-ack-frequency-14 §3.
    #[cfg(feature = "ack-frequency")]
    pub(super) const MIN_ACK_DELAY: u64 = 0xff04_de1b;
    /// Temporary values of draft-ietf-quic-receive-ts-04 §6.
    #[cfg(feature = "receive-timestamps")]
    pub(super) const MAX_RECEIVE_TIMESTAMPS_PER_ACK: u64 = 0x1fed_5311;
    #[cfg(feature = "receive-timestamps")]
    pub(super) const RECEIVE_TIMESTAMPS_EXPONENT: u64 = 0x1fed_5312;
    pub(super) const RESET_STREAM_AT: u64 = 0x1d;
    pub(super) const MAX_DATAGRAM_FRAME_SIZE: u64 = 0x20;
    pub(super) const GREASE_QUIC_BIT: u64 = 0x2ab2;
    pub(super) const INITIAL_MAX_PATH_ID: u64 = 0x3e;
}

/// The smallest `max_udp_payload_size` an endpoint may advertise.
const MIN_UDP_PAYLOAD_SIZE: u64 = 1200;
/// The largest valid `ack_delay_exponent`.
const MAX_ACK_DELAY_EXPONENT: u64 = 20;
/// The smallest invalid `max_ack_delay`, in milliseconds.
const MAX_ACK_DELAY_LIMIT: u64 = 1 << 14;
/// The smallest valid `active_connection_id_limit`.
const MIN_ACTIVE_CONNECTION_ID_LIMIT: u64 = 2;
/// The largest valid `receive_timestamps_exponent`.
#[cfg(feature = "receive-timestamps")]
pub(crate) const MAX_RECEIVE_TIMESTAMPS_EXPONENT: u8 = 20;

/// The transport parameters of one endpoint (RFC 9000 §18.2).
///
/// Each field has the name RFC 9000 gives the parameter. The default value is
/// what applies when a parameter is absent.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TransportParameters {
    /// The Destination Connection ID of the client's first Initial. Sent by
    /// a server only.
    pub original_destination_connection_id: Option<ConnectionId>,
    /// How long the endpoint keeps an idle connection, in milliseconds. Zero
    /// is no limit.
    pub max_idle_timeout: u64,
    /// The reset token of the connection ID of the handshake. Sent by a
    /// server only.
    pub stateless_reset_token: Option<ResetToken>,
    /// The largest UDP payload the endpoint receives.
    pub max_udp_payload_size: u64,
    /// The initial flow control limit of the connection.
    pub initial_max_data: u64,
    /// The initial limit of bidirectional streams the sender of the
    /// parameters opens.
    pub initial_max_stream_data_bidi_local: u64,
    /// The initial limit of bidirectional streams the receiver of the
    /// parameters opens.
    pub initial_max_stream_data_bidi_remote: u64,
    /// The initial limit of unidirectional streams the receiver of the
    /// parameters opens.
    pub initial_max_stream_data_uni: u64,
    /// How many bidirectional streams the receiver may open.
    pub initial_max_streams_bidi: u64,
    /// How many unidirectional streams the receiver may open.
    pub initial_max_streams_uni: u64,
    /// The exponent of the ACK Delay field, at most 20.
    pub ack_delay_exponent: u8,
    /// How long the endpoint may delay acknowledgments, in milliseconds.
    pub max_ack_delay: u64,
    /// Whether the peer must keep to its address of the handshake.
    pub disable_active_migration: bool,
    /// Where the server would rather have the connection. Sent by a server
    /// only.
    pub preferred_address: Option<PreferredAddress>,
    /// How many connection IDs of the peer the endpoint stores.
    pub active_connection_id_limit: u64,
    /// The Source Connection ID of the endpoint's first Initial.
    pub initial_source_connection_id: Option<ConnectionId>,
    /// The Source Connection ID of the Retry, if there was one. Sent by a
    /// server only.
    pub retry_source_connection_id: Option<ConnectionId>,
    /// The versions the endpoint chose and supports (RFC 9368 §3).
    pub version_information: Option<VersionInformation>,
    /// The shortest time by which the endpoint is willing to delay
    /// acknowledgments, in microseconds. It is present if the endpoint
    /// supports the ACK Frequency extension.
    #[cfg(feature = "ack-frequency")]
    pub min_ack_delay: Option<u64>,
    /// How many receive timestamps the endpoint takes in an acknowledgment.
    /// With zero, it does not support the Receive Timestamps extension.
    #[cfg(feature = "receive-timestamps")]
    pub max_receive_timestamps_per_ack: u64,
    /// The exponent of the receive timestamps that the endpoint gets, at most
    /// 20. It means nothing without `max_receive_timestamps_per_ack`.
    #[cfg(feature = "receive-timestamps")]
    pub receive_timestamps_exponent: u8,
    /// The largest DATAGRAM frame the endpoint receives, with its type and
    /// length; zero if it receives none (RFC 9221 §3).
    pub max_datagram_frame_size: u64,
    /// Whether the endpoint receives RESET_STREAM_AT frames
    /// (draft-ietf-quic-reliable-stream-reset §3).
    pub reset_stream_at: bool,
    /// Whether the endpoint takes packets with any value of the QUIC bit
    /// (RFC 9287 §3).
    pub grease_quic_bit: bool,
    /// The highest path ID the endpoint permits at first (RFC 10069 §2.1).
    /// Without the parameter it does not support multiple paths.
    pub initial_max_path_id: Option<u32>,
}

impl Default for TransportParameters {
    fn default() -> Self {
        Self {
            original_destination_connection_id: None,
            max_idle_timeout: 0,
            stateless_reset_token: None,
            max_udp_payload_size: 65527,
            initial_max_data: 0,
            initial_max_stream_data_bidi_local: 0,
            initial_max_stream_data_bidi_remote: 0,
            initial_max_stream_data_uni: 0,
            initial_max_streams_bidi: 0,
            initial_max_streams_uni: 0,
            ack_delay_exponent: 3,
            max_ack_delay: 25,
            disable_active_migration: false,
            preferred_address: None,
            active_connection_id_limit: MIN_ACTIVE_CONNECTION_ID_LIMIT,
            initial_source_connection_id: None,
            retry_source_connection_id: None,
            version_information: None,
            #[cfg(feature = "ack-frequency")]
            min_ack_delay: None,
            #[cfg(feature = "receive-timestamps")]
            max_receive_timestamps_per_ack: 0,
            #[cfg(feature = "receive-timestamps")]
            receive_timestamps_exponent: 0,
            max_datagram_frame_size: 0,
            reset_stream_at: false,
            grease_quic_bit: false,
            initial_max_path_id: None,
        }
    }
}

/// A server's preferred address (RFC 9000 §9.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreferredAddress {
    /// The IPv4 address, if there is one.
    pub ipv4: Option<SocketAddrV4>,
    /// The IPv6 address, if there is one.
    pub ipv6: Option<SocketAddrV6>,
    /// The connection ID with sequence number 1. Never empty.
    pub connection_id: ConnectionId,
    /// The reset token of that connection ID.
    pub stateless_reset_token: ResetToken,
}

/// The Version Information of an endpoint (RFC 9368 §3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionInformation {
    /// The version the sender uses for this connection.
    pub chosen: Version,
    /// From a client, the versions its first flight is compatible with, by
    /// descending preference. From a server, the versions its deployment
    /// supports.
    pub available: Vec<Version>,
}

/// Transport parameters with a value that no endpoint may send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidTransportParameters(&'static str);

use InvalidTransportParameters as Invalid;

impl fmt::Display for InvalidTransportParameters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl core::error::Error for InvalidTransportParameters {}

impl From<UnexpectedEnd> for Invalid {
    fn from(_: UnexpectedEnd) -> Self {
        Self("transport parameters end early")
    }
}

impl TransportParameters {
    /// Decodes the parameters that `sender` sent.
    ///
    /// Fails with TRANSPORT_PARAMETER_ERROR if a value is malformed or
    /// invalid, if a parameter this crate knows occurs twice, or if a client
    /// sent a parameter only servers may send. Unknown parameters are
    /// ignored. Comparing the connection IDs with those of the handshake
    /// (RFC 9000 §7.3) is up to the connection.
    pub fn decode(sender: Side, encoded: &[u8]) -> Result<Self, TransportError> {
        let code = TransportErrorCode::TRANSPORT_PARAMETER_ERROR;
        Self::decode_inner(sender, encoded)
            .map_err(|Invalid(reason)| TransportError::new(code, reason))
    }

    fn decode_inner(sender: Side, encoded: &[u8]) -> Result<Self, Invalid> {
        let mut params = Self::default();
        let mut seen = 0u32;
        #[cfg(feature = "receive-timestamps")]
        let mut timestamps_exponent = None;
        let mut reader = Reader::new(encoded);
        while !reader.is_empty() {
            let id = reader.varint()?;
            let value = reader.varint_bytes()?;
            let Some(index) = known_index(id) else {
                continue;
            };
            let bit = 1 << index;
            if seen & bit != 0 {
                return Err(Invalid("duplicate transport parameter"));
            }
            seen |= bit;
            if sender.is_client() && is_server_only(id) {
                return Err(Invalid("client sent a parameter of servers"));
            }
            #[cfg(feature = "receive-timestamps")]
            if id == id::RECEIVE_TIMESTAMPS_EXPONENT {
                timestamps_exponent = Some(value);
                continue;
            }
            params.set(sender, id, value)?;
        }
        // What depends on another parameter, in whatever order they came.
        #[cfg(feature = "ack-frequency")]
        if (params.min_ack_delay).is_some_and(|min| min > 1000 * params.max_ack_delay) {
            return Err(Invalid("min_ack_delay above max_ack_delay"));
        }
        #[cfg(feature = "receive-timestamps")]
        if let Some(value) = timestamps_exponent
            && params.max_receive_timestamps_per_ack > 0
        {
            // Without timestamps, the exponent does not matter whatever it is.
            let exponent = integer(value)?;
            if exponent > MAX_RECEIVE_TIMESTAMPS_EXPONENT.into() {
                return Err(Invalid("receive_timestamps_exponent above 20"));
            }
            params.receive_timestamps_exponent = exponent as u8;
        }
        Ok(params)
    }

    fn set(&mut self, sender: Side, id: u64, value: &[u8]) -> Result<(), Invalid> {
        match id {
            id::ORIGINAL_DESTINATION_CONNECTION_ID => {
                self.original_destination_connection_id = Some(connection_id(value)?);
            }
            id::MAX_IDLE_TIMEOUT => self.max_idle_timeout = integer(value)?,
            id::STATELESS_RESET_TOKEN => {
                let token = value
                    .try_into()
                    .map_err(|_| Invalid("bad reset token length"))?;
                self.stateless_reset_token = Some(ResetToken::new(token));
            }
            id::MAX_UDP_PAYLOAD_SIZE => {
                self.max_udp_payload_size = integer(value)?;
                if self.max_udp_payload_size < MIN_UDP_PAYLOAD_SIZE {
                    return Err(Invalid("max_udp_payload_size below 1200"));
                }
            }
            id::INITIAL_MAX_DATA => self.initial_max_data = integer(value)?,
            id::INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => {
                self.initial_max_stream_data_bidi_local = integer(value)?;
            }
            id::INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => {
                self.initial_max_stream_data_bidi_remote = integer(value)?;
            }
            id::INITIAL_MAX_STREAM_DATA_UNI => {
                self.initial_max_stream_data_uni = integer(value)?;
            }
            id::INITIAL_MAX_STREAMS_BIDI => {
                self.initial_max_streams_bidi = stream_count(value)?;
            }
            id::INITIAL_MAX_STREAMS_UNI => {
                self.initial_max_streams_uni = stream_count(value)?;
            }
            id::ACK_DELAY_EXPONENT => {
                let exponent = integer(value)?;
                if exponent > MAX_ACK_DELAY_EXPONENT {
                    return Err(Invalid("ack_delay_exponent above 20"));
                }
                self.ack_delay_exponent = exponent as u8;
            }
            id::MAX_ACK_DELAY => {
                self.max_ack_delay = integer(value)?;
                if self.max_ack_delay >= MAX_ACK_DELAY_LIMIT {
                    return Err(Invalid("max_ack_delay of 2^14 or more"));
                }
            }
            id::DISABLE_ACTIVE_MIGRATION => {
                if !value.is_empty() {
                    return Err(Invalid("disable_active_migration has a value"));
                }
                self.disable_active_migration = true;
            }
            id::PREFERRED_ADDRESS => self.preferred_address = Some(preferred_address(value)?),
            id::ACTIVE_CONNECTION_ID_LIMIT => {
                self.active_connection_id_limit = integer(value)?;
                if self.active_connection_id_limit < MIN_ACTIVE_CONNECTION_ID_LIMIT {
                    return Err(Invalid("active_connection_id_limit below 2"));
                }
            }
            id::INITIAL_SOURCE_CONNECTION_ID => {
                self.initial_source_connection_id = Some(connection_id(value)?);
            }
            id::RETRY_SOURCE_CONNECTION_ID => {
                self.retry_source_connection_id = Some(connection_id(value)?);
            }
            id::VERSION_INFORMATION => {
                self.version_information = Some(version_information(sender, value)?);
            }
            #[cfg(feature = "ack-frequency")]
            id::MIN_ACK_DELAY => self.min_ack_delay = Some(integer(value)?),
            #[cfg(feature = "receive-timestamps")]
            id::MAX_RECEIVE_TIMESTAMPS_PER_ACK => {
                self.max_receive_timestamps_per_ack = integer(value)?;
            }
            id::MAX_DATAGRAM_FRAME_SIZE => self.max_datagram_frame_size = integer(value)?,
            id::RESET_STREAM_AT => {
                if !value.is_empty() {
                    return Err(Invalid("reset_stream_at has a value"));
                }
                self.reset_stream_at = true;
            }
            id::GREASE_QUIC_BIT => {
                if !value.is_empty() {
                    return Err(Invalid("grease_quic_bit has a value"));
                }
                self.grease_quic_bit = true;
            }
            id::INITIAL_MAX_PATH_ID => {
                let max = u32::try_from(integer(value)?);
                let max = max.map_err(|_| Invalid("initial_max_path_id of 2^32 or more"))?;
                self.initial_max_path_id = Some(max);
            }
            _ => {}
        }
        Ok(())
    }

    /// Encodes the parameters for `sender` to send, leaving out those with
    /// their default value.
    ///
    /// Fails if [`Self::decode`] would refuse the result.
    pub fn encode(&self, sender: Side) -> Result<Vec<u8>, InvalidTransportParameters> {
        if self
            .integers()
            .into_iter()
            .chain(self.extension_integers())
            .any(|(_, value)| VarInt::from_u64(value).is_none())
        {
            return Err(Invalid("integer parameter of 2^62 or more"));
        }
        let encoded = self.encode_unchecked();
        Self::decode_inner(sender, &encoded)?;
        Ok(encoded)
    }

    fn encode_unchecked(&self) -> Vec<u8> {
        let defaults = Self::default();
        let mut out = Vec::new();
        for (id, value) in [
            (
                id::ORIGINAL_DESTINATION_CONNECTION_ID,
                &self.original_destination_connection_id,
            ),
            (
                id::INITIAL_SOURCE_CONNECTION_ID,
                &self.initial_source_connection_id,
            ),
            (
                id::RETRY_SOURCE_CONNECTION_ID,
                &self.retry_source_connection_id,
            ),
        ] {
            if let Some(value) = value {
                put_varint(&mut out, id);
                put_varint_bytes(&mut out, value.as_slice());
            }
        }
        let integers = self.integers().into_iter().zip(defaults.integers());
        let integers = integers
            .filter(|((_, value), (_, default))| value != default)
            .map(|(integer, _)| integer);
        for (id, value) in integers.chain(self.extension_integers()) {
            put_varint(&mut out, id);
            put_varint(&mut out, varint_len(value) as u64);
            put_varint(&mut out, value);
        }
        if let Some(token) = &self.stateless_reset_token {
            put_varint(&mut out, id::STATELESS_RESET_TOKEN);
            put_varint_bytes(&mut out, token.as_bytes());
        }
        for (id, is_set) in [
            (id::DISABLE_ACTIVE_MIGRATION, self.disable_active_migration),
            (id::RESET_STREAM_AT, self.reset_stream_at),
            (id::GREASE_QUIC_BIT, self.grease_quic_bit),
        ] {
            if is_set {
                put_varint(&mut out, id);
                put_varint(&mut out, 0);
            }
        }
        if let Some(preferred) = &self.preferred_address {
            put_varint(&mut out, id::PREFERRED_ADDRESS);
            put_varint_bytes(&mut out, &preferred.encode());
        }
        if let Some(versions) = &self.version_information {
            put_varint(&mut out, id::VERSION_INFORMATION);
            put_varint(&mut out, 4 * (versions.available.len() as u64 + 1));
            for version in core::iter::once(&versions.chosen).chain(&versions.available) {
                out.extend_from_slice(&version.0.to_be_bytes());
            }
        }
        if let Some(max) = self.initial_max_path_id {
            put_varint(&mut out, id::INITIAL_MAX_PATH_ID);
            put_varint(&mut out, varint_len(max.into()) as u64);
            put_varint(&mut out, max.into());
        }
        out
    }

    /// The integer parameters with their IDs.
    fn integers(&self) -> [(u64, u64); 12] {
        [
            (id::MAX_IDLE_TIMEOUT, self.max_idle_timeout),
            (id::MAX_UDP_PAYLOAD_SIZE, self.max_udp_payload_size),
            (id::INITIAL_MAX_DATA, self.initial_max_data),
            (
                id::INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
                self.initial_max_stream_data_bidi_local,
            ),
            (
                id::INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
                self.initial_max_stream_data_bidi_remote,
            ),
            (
                id::INITIAL_MAX_STREAM_DATA_UNI,
                self.initial_max_stream_data_uni,
            ),
            (id::INITIAL_MAX_STREAMS_BIDI, self.initial_max_streams_bidi),
            (id::INITIAL_MAX_STREAMS_UNI, self.initial_max_streams_uni),
            (id::ACK_DELAY_EXPONENT, u64::from(self.ack_delay_exponent)),
            (id::MAX_ACK_DELAY, self.max_ack_delay),
            (
                id::ACTIVE_CONNECTION_ID_LIMIT,
                self.active_connection_id_limit,
            ),
            (id::MAX_DATAGRAM_FRAME_SIZE, self.max_datagram_frame_size),
        ]
    }

    /// The integer parameters of extensions that are present, with their IDs.
    #[allow(clippy::unused_self, reason = "without the extensions there are none")]
    fn extension_integers(&self) -> impl Iterator<Item = (u64, u64)> {
        let integers = core::iter::empty();
        #[cfg(feature = "ack-frequency")]
        let integers = integers.chain(self.min_ack_delay.map(|min| (id::MIN_ACK_DELAY, min)));
        #[cfg(feature = "receive-timestamps")]
        let integers = integers.chain(
            [
                (
                    id::MAX_RECEIVE_TIMESTAMPS_PER_ACK,
                    self.max_receive_timestamps_per_ack,
                ),
                (
                    id::RECEIVE_TIMESTAMPS_EXPONENT,
                    self.receive_timestamps_exponent.into(),
                ),
            ]
            .into_iter()
            .filter(|(_, value)| self.max_receive_timestamps_per_ack > 0 && *value > 0),
        );
        integers
    }

    /// The integer parameters that qlog has no name for, with their IDs.
    #[cfg(feature = "qlog")]
    pub(crate) fn unnamed_integers(&self) -> impl Iterator<Item = (u64, u64)> {
        let max_path_id = self.initial_max_path_id.map(u64::from);
        let max_path_id = max_path_id.map(|max| (id::INITIAL_MAX_PATH_ID, max));
        self.extension_integers().chain(max_path_id)
    }

    /// The idle timeout of the sender of these parameters; `None` if it has
    /// none.
    pub fn idle_timeout(&self) -> Option<Duration> {
        (self.max_idle_timeout > 0).then(|| Duration::from_millis(self.max_idle_timeout))
    }

    /// Whether a server with these parameters may accept 0-RTT data that a
    /// client sent under the `remembered` parameters of an earlier connection
    /// (RFC 9000 §7.4.1).
    ///
    /// It may not if a limit went down that the client could have used
    /// already, or if an extension is gone. A lower `max_idle_timeout` or
    /// `max_udp_payload_size`, or a new `disable_active_migration`, would only
    /// degrade the connection; that is reason enough to refuse as well.
    pub fn permits_zero_rtt_under(&self, remembered: &Self) -> bool {
        // Every field is named here, so that none is added without a decision
        // whether 0-RTT relies on it.
        let Self {
            max_idle_timeout,
            max_udp_payload_size,
            initial_max_data,
            initial_max_stream_data_bidi_local,
            initial_max_stream_data_bidi_remote,
            initial_max_stream_data_uni,
            initial_max_streams_bidi,
            initial_max_streams_uni,
            disable_active_migration,
            active_connection_id_limit,
            max_datagram_frame_size,
            reset_stream_at,
            // These belong to one connection or concern acknowledgments, and
            // `remembered_for_zero_rtt` leaves them out.
            original_destination_connection_id: _,
            stateless_reset_token: _,
            ack_delay_exponent: _,
            max_ack_delay: _,
            preferred_address: _,
            initial_source_connection_id: _,
            retry_source_connection_id: _,
            version_information: _,
            initial_max_path_id: _,
            #[cfg(feature = "ack-frequency")]
                min_ack_delay: _,
            #[cfg(feature = "receive-timestamps")]
                max_receive_timestamps_per_ack: _,
            #[cfg(feature = "receive-timestamps")]
                receive_timestamps_exponent: _,
            // Like these, as no 0-RTT packet here varies the QUIC bit.
            grease_quic_bit: _,
        } = *remembered;
        // An idle timeout of zero is the longest one.
        let idle = |timeout: u64| timeout.wrapping_sub(1);
        self.active_connection_id_limit >= active_connection_id_limit
            && self.initial_max_data >= initial_max_data
            && self.initial_max_stream_data_bidi_local >= initial_max_stream_data_bidi_local
            && self.initial_max_stream_data_bidi_remote >= initial_max_stream_data_bidi_remote
            && self.initial_max_stream_data_uni >= initial_max_stream_data_uni
            && self.initial_max_streams_bidi >= initial_max_streams_bidi
            && self.initial_max_streams_uni >= initial_max_streams_uni
            && self.max_udp_payload_size >= max_udp_payload_size
            && idle(self.max_idle_timeout) >= idle(max_idle_timeout)
            && (disable_active_migration || !self.disable_active_migration)
            // RFC 9221 §3.
            && self.max_datagram_frame_size >= max_datagram_frame_size
            // draft-ietf-quic-reliable-stream-reset §3.
            && (self.reset_stream_at || !reset_stream_at)
    }

    /// These parameters of a server as a client may use them for 0-RTT on a
    /// later connection (RFC 9000 §7.4.1): those that belong to the old
    /// connection have their defaults.
    #[must_use]
    pub fn remembered_for_zero_rtt(&self) -> Self {
        let defaults = Self::default();
        Self {
            ack_delay_exponent: defaults.ack_delay_exponent,
            max_ack_delay: defaults.max_ack_delay,
            initial_source_connection_id: None,
            original_destination_connection_id: None,
            preferred_address: None,
            retry_source_connection_id: None,
            stateless_reset_token: None,
            version_information: None,
            initial_max_path_id: None,
            // Both concern acknowledgments, which 0-RTT packets never have, and
            // `min_ack_delay` must not be remembered.
            #[cfg(feature = "ack-frequency")]
            min_ack_delay: None,
            #[cfg(feature = "receive-timestamps")]
            max_receive_timestamps_per_ack: 0,
            #[cfg(feature = "receive-timestamps")]
            receive_timestamps_exponent: 0,
            // Only a server that is known to have it still may get such packets
            // before its parameters (RFC 9287 §3.1), and no client here sends
            // them.
            grease_quic_bit: false,
            ..self.clone()
        }
    }
}

/// A small number for each parameter this crate knows, to find duplicates.
const fn known_index(id: u64) -> Option<u32> {
    match id {
        0..=id::VERSION_INFORMATION => Some(id as u32),
        id::RESET_STREAM_AT => Some(18),
        id::MAX_DATAGRAM_FRAME_SIZE => Some(19),
        id::GREASE_QUIC_BIT => Some(23),
        id::INITIAL_MAX_PATH_ID => Some(24),
        #[cfg(feature = "ack-frequency")]
        id::MIN_ACK_DELAY => Some(20),
        #[cfg(feature = "receive-timestamps")]
        id::MAX_RECEIVE_TIMESTAMPS_PER_ACK => Some(21),
        #[cfg(feature = "receive-timestamps")]
        id::RECEIVE_TIMESTAMPS_EXPONENT => Some(22),
        _ => None,
    }
}

/// Whether only a server may send the parameter (RFC 9000 §18.2).
const fn is_server_only(id: u64) -> bool {
    matches!(
        id,
        id::ORIGINAL_DESTINATION_CONNECTION_ID
            | id::STATELESS_RESET_TOKEN
            | id::PREFERRED_ADDRESS
            | id::RETRY_SOURCE_CONNECTION_ID
    )
}

/// An integer that takes up its whole value.
fn integer(value: &[u8]) -> Result<u64, Invalid> {
    let mut reader = Reader::new(value);
    let integer = reader.varint()?;
    if reader.is_empty() {
        Ok(integer)
    } else {
        Err(Invalid("integer parameter with trailing bytes"))
    }
}

/// A stream limit, at most 2^60 (RFC 9000 §4.6).
fn stream_count(value: &[u8]) -> Result<u64, Invalid> {
    let count = integer(value)?;
    if count > StreamId::MAX_STREAMS {
        return Err(Invalid("stream limit above 2^60"));
    }
    Ok(count)
}

fn connection_id(value: &[u8]) -> Result<ConnectionId, Invalid> {
    ConnectionId::new(value).map_err(|_| Invalid("connection ID above 20 bytes"))
}

fn preferred_address(value: &[u8]) -> Result<PreferredAddress, Invalid> {
    let mut reader = Reader::new(value);
    let ipv4 = Ipv4Addr::from(reader.array::<4>()?);
    let ipv4 = SocketAddrV4::new(ipv4, u16::from_be_bytes(reader.array()?));
    let ipv6 = Ipv6Addr::from(reader.array::<16>()?);
    let ipv6 = SocketAddrV6::new(ipv6, u16::from_be_bytes(reader.array()?), 0, 0);
    let connection_id = connection_id(reader.u8_bytes()?)?;
    let stateless_reset_token = ResetToken::new(reader.array()?);
    if connection_id.is_empty() {
        return Err(Invalid("preferred address without a connection ID"));
    }
    if !reader.is_empty() {
        return Err(Invalid("preferred address with trailing bytes"));
    }
    // The all-zero address and port stand for no address of that family.
    let present = |unspecified: bool, port: u16| !(unspecified && port == 0);
    Ok(PreferredAddress {
        ipv4: present(ipv4.ip().is_unspecified(), ipv4.port()).then_some(ipv4),
        ipv6: present(ipv6.ip().is_unspecified(), ipv6.port()).then_some(ipv6),
        connection_id,
        stateless_reset_token,
    })
}

impl PreferredAddress {
    fn encode(&self) -> Vec<u8> {
        let ipv4 = self
            .ipv4
            .map_or(([0; 4], 0), |a| (a.ip().octets(), a.port()));
        let ipv6 = self
            .ipv6
            .map_or(([0; 16], 0), |a| (a.ip().octets(), a.port()));
        let mut out = Vec::new();
        out.extend_from_slice(&ipv4.0);
        out.extend_from_slice(&ipv4.1.to_be_bytes());
        out.extend_from_slice(&ipv6.0);
        out.extend_from_slice(&ipv6.1.to_be_bytes());
        out.push(self.connection_id.len() as u8);
        out.extend_from_slice(self.connection_id.as_slice());
        out.extend_from_slice(self.stateless_reset_token.as_bytes());
        out
    }
}

/// RFC 9368 §4 says which contents are a parsing failure.
fn version_information(sender: Side, value: &[u8]) -> Result<VersionInformation, Invalid> {
    let (versions, trailing) = value.as_chunks::<4>();
    let mut versions = versions.iter().map(|v| Version(u32::from_be_bytes(*v)));
    let chosen = versions
        .next()
        .filter(|_| trailing.is_empty())
        .ok_or(Invalid("malformed version information"))?;
    let available: Vec<_> = versions.collect();
    if chosen == Version::NEGOTIATION || available.contains(&Version::NEGOTIATION) {
        return Err(Invalid("version information names version zero"));
    }
    if sender.is_client() && !available.contains(&chosen) {
        return Err(Invalid("chosen version is not among the available ones"));
    }
    Ok(VersionInformation { chosen, available })
}

#[cfg(test)]
mod tests;
