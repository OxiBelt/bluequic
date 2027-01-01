//! The mount point of the cryptographic handshake and of packet protection
//! (RFC 9001).
//!
//! The transport calls these traits and names no TLS library. `bluequic-tls`
//! implements them with browntls; the `testing` feature has an implementation
//! without security for tests.
//!
//! # Division of work
//!
//! The implementation of [`Session`] runs TLS: it takes in-order handshake
//! bytes and returns handshake bytes and keys. The transport does what
//! RFC 9001 assigns to QUIC: it orders and retransmits CRYPTO data, chooses
//! which packets carry which [`EncryptionLevel`], numbers packets, and
//! discards keys. [`PacketProtection`] is the part of it that holds the keys.
//!
//! # A handshake
//!
//! 1. A client starts with [`ClientCrypto::start_session`], a server with
//!    [`ServerCrypto::start_session`]. Both derive the Initial keys with
//!    [`InitialCrypto::initial_keys`].
//! 2. The transport passes received CRYPTO data to
//!    [`Session::read_handshake`], in order for each level.
//! 3. After that, and when a session starts or resumes, it calls
//!    [`Session::write_handshake`] until a call appends nothing and returns
//!    no [`KeyChange`].
//! 4. The handshake is complete when [`Session::is_handshaking`] turns false.
//!
//! # Waiting for something outside
//!
//! A session may stop for an answer it cannot get by itself, such as a
//! certificate status response. It then returns `Ok` from
//! [`Session::read_handshake`], keeps handshaking and produces nothing, while
//! the transport goes on receiving, acknowledging and running its timers.
//! `Session` has [`Any`] as a supertrait, so whoever holds the answer can
//! downcast to the concrete session and give it the answer. The transport
//! then repeats step 3, where the session reports what the answer led to.
//!
//! # Several versions of QUIC
//!
//! A server that can go on in another version than the client started in
//! (RFC 9368 §2.3) has to read the ClientHello before it decides on the
//! version and on its transport parameters. Its session comes from
//! [`ServerCrypto::start_open_session`] and stops once it has the
//! ClientHello. [`Session::undecided_client_parameters`] then returns what the
//! decision needs. The transport calls [`Session::set_version`] if the version
//! changes, [`Session::set_transport_parameters`], and repeats step 3.
//!
//! A client learns of the change from the server's first packet, and calls
//! [`Session::set_version`] before the session reads what is in it.
//!
//! # 0-RTT
//!
//! A client that resumes has [`Session::zero_rtt_keys`] and
//! [`Session::remembered_transport_parameters`] from the start. Whether the
//! server took the data is [`Session::zero_rtt_accepted`].
//!
//! A server's session decides that by itself, since it is part of TLS: it
//! keeps the transport parameters it sent with the ticket, and accepts only if
//! [`TransportParameters::permits_zero_rtt_under`] holds for them.
//!
//! # Extended Key Update
//!
//! With the feature `extended-key-update`, a session may negotiate the
//! Extended Key Update of draft-ietf-tls-extended-key-update-14, which
//! draft-ietf-quic-extended-key-update-03 applies to QUIC. It tells the
//! transport by returning `KeyChange::ExtendedOneRtt` in place of
//! [`KeyChange::OneRtt`]. From then on, keys change only through an exchange
//! of TLS messages:
//!
//! 1. The transport calls `start_extended_key_update` and sends the request
//!    that [`Session::write_handshake`] returns, in 1-RTT packets.
//! 2. The peer's session answers in [`Session::read_handshake`]. Its next
//!    [`Session::write_handshake`] returns the response together with
//!    `KeyChange::Extended`, for the keys of the next generation.
//! 3. The session that asked reads the response, and its next
//!    [`Session::write_handshake`] returns `KeyChange::Extended` too.
//! 4. Each transport calls `confirm_extended_key_update` once it opened a
//!    packet that the peer protected with the new keys, before it passes on
//!    CRYPTO data from that packet. This completes the exchange.
//!
//! The session does what the drafts assign to TLS: it negotiates, resolves
//! requests that cross, refuses messages out of turn and derives the secrets.
//! A request before the last exchange was confirmed is out of turn, so a peer
//! cannot have the session compute many exchanges at once. A side that enables
//! Extended Key Update neither issues nor uses tickets for resumption, whether
//! or not the peer supports it. The transport decides when an exchange may
//! start, changes the keys, and refuses a peer that changes them without an
//! exchange.
//!
//! [`TransportParameters::permits_zero_rtt_under`]: crate::TransportParameters::permits_zero_rtt_under

use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::any::Any;
use core::fmt;

use crate::cid::{ConnectionId, ResetToken};
use crate::error::TransportError;
use crate::types::{Side, Version};

mod keys;
mod protection;

pub use keys::{
    DirectionalKeys, HeaderKey, KeyChange, KeyUpdate, Keys, PacketKey, PacketKeys, SAMPLE_LEN,
    TAG_LEN,
};
#[cfg(feature = "qlog")]
pub(crate) use protection::{KeysForLog, PhasesForLog};
pub use protection::{OpenError, OpenedPacket, PacketProtection, SealError, UnprotectedHeader};

/// The keys that protect a packet (RFC 9001 §2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EncryptionLevel {
    /// Initial packets, whose keys anyone on the path can derive.
    Initial,
    /// 0-RTT packets: early data from a client that resumes.
    ZeroRtt,
    /// Handshake packets.
    Handshake,
    /// 1-RTT packets.
    OneRtt,
}

/// A failure of a cryptographic operation.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptoError {
    /// Authentication failed: the packet or token is not genuine or was
    /// opened with the wrong key.
    AuthenticationFailed,
    /// The implementation does not support this QUIC version.
    UnsupportedVersion(Version),
    /// The server name is not one the implementation can verify.
    InvalidServerName,
    /// The operation is not available now, such as exporting keying material
    /// before the handshake is far enough.
    NotReady,
    /// Any other failure. The text must not hold secrets.
    Other(Cow<'static, str>),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthenticationFailed => f.write_str("authentication failed"),
            Self::UnsupportedVersion(version) => write!(f, "unsupported QUIC version {version}"),
            Self::InvalidServerName => f.write_str("invalid server name"),
            Self::NotReady => f.write_str("not available at this point of the handshake"),
            Self::Other(reason) => f.write_str(reason),
        }
    }
}

impl core::error::Error for CryptoError {}

/// What both sides need before a TLS session exists.
pub trait InitialCrypto: Send + Sync {
    /// Whether this configuration can protect packets of a QUIC version, and
    /// start sessions in it.
    ///
    /// The other methods fail with [`CryptoError::UnsupportedVersion`] for
    /// versions that it does not have.
    fn supports_version(&self, version: Version) -> bool;

    /// The Initial keys as `side` uses them (RFC 9001 §5.2).
    ///
    /// `client_dst_cid` is the Destination Connection ID of the client's
    /// first Initial packet or, after a Retry, of the Initial that answers
    /// it.
    fn initial_keys(
        &self,
        version: Version,
        client_dst_cid: &ConnectionId,
        side: Side,
    ) -> Result<Keys, CryptoError>;

    /// The Retry Integrity Tag (RFC 9001 §5.8) of `retry`, a whole Retry
    /// packet without its tag.
    ///
    /// `original_dst_cid` is the Destination Connection ID of the Initial
    /// that the Retry answers.
    fn retry_integrity_tag(
        &self,
        version: Version,
        original_dst_cid: &ConnectionId,
        retry: &[u8],
    ) -> Result<[u8; TAG_LEN], CryptoError>;

    /// Whether the 1-RTT keys of all sessions work on every path of a
    /// connection with several (RFC 10069 §2.4), see
    /// [`PacketKey::seal_in_place_on_path`].
    fn supports_multipath(&self) -> bool {
        false
    }
}

/// A client's TLS configuration.
pub trait ClientCrypto: InitialCrypto {
    /// Starts a handshake with `server_name`, offering `transport_parameters`
    /// (encoded, RFC 9000 §18) in the TLS extension of RFC 9001 §8.2.
    fn start_session(
        &self,
        version: Version,
        server_name: &str,
        transport_parameters: Vec<u8>,
    ) -> Result<Box<dyn Session>, CryptoError>;
}

/// A server's TLS configuration.
pub trait ServerCrypto: InitialCrypto {
    /// Prepares to accept a handshake, answering with `transport_parameters`
    /// (encoded, RFC 9000 §18).
    fn start_session(
        &self,
        version: Version,
        transport_parameters: Vec<u8>,
    ) -> Result<Box<dyn Session>, CryptoError>;

    /// Accepts a handshake of a client that started in `version`. The session
    /// waits for [`Session::set_transport_parameters`] once it has the
    /// ClientHello.
    fn start_open_session(&self, version: Version) -> Result<Box<dyn Session>, CryptoError>;
}

/// The TLS session of one connection.
///
/// See the [module documentation](self) for the order of the calls.
pub trait Session: Any + Send {
    /// Processes handshake bytes that arrived in CRYPTO frames at `level`.
    ///
    /// The bytes continue where the last call at this level ended. Calls may
    /// split messages anywhere. After an error the connection must close with
    /// it: a TLS alert is [`TransportErrorCode::crypto`], and what RFC 9001
    /// makes a PROTOCOL_VIOLATION is that.
    ///
    /// [`TransportErrorCode::crypto`]: crate::TransportErrorCode::crypto
    fn read_handshake(&mut self, level: EncryptionLevel, data: &[u8])
    -> Result<(), TransportError>;

    /// Appends handshake bytes to send to `out`, and returns the next keys
    /// once they exist.
    ///
    /// The bytes a call appends belong to the level that was current before
    /// the [`KeyChange`] it returns. The first level is
    /// [`EncryptionLevel::Initial`].
    ///
    /// It fails if an answer from outside that the session waited for ends the
    /// handshake. The error means what one of [`Self::read_handshake`] means.
    fn write_handshake(&mut self, out: &mut Vec<u8>) -> Result<Option<KeyChange>, TransportError>;

    /// Whether the TLS handshake has yet to complete (RFC 9001 §4.1.1).
    ///
    /// Handshake confirmation (§4.1.2) is the transport's to track.
    fn is_handshaking(&self) -> bool;

    /// The transport parameters the peer sent in this handshake, once
    /// received.
    ///
    /// They are authenticated only once the handshake completes. A session
    /// must not return parameters that the peer can still replace, as it can
    /// after a HelloRetryRequest.
    fn peer_transport_parameters(&self) -> Option<&[u8]>;

    /// The transport parameters that the client offers, while a session from
    /// [`ServerCrypto::start_open_session`] waits for
    /// [`Self::set_transport_parameters`]; `None` at any other time.
    ///
    /// They decide on the version of QUIC and nothing else, because
    /// [`Self::peer_transport_parameters`] may be different: what a client puts
    /// into the outer ClientHello of Encrypted Client Hello is for everyone to
    /// see.
    fn undecided_client_parameters(&self) -> Option<&[u8]>;

    /// Changes the version of QUIC. It applies to the Handshake and 1-RTT keys
    /// and to the tickets that a server issues. 0-RTT, and the ticket that the
    /// client resumes with, stay with the version that the session started in
    /// (RFC 9369 §4.1, §5).
    ///
    /// A client calls it before the session read anything, a server while
    /// [`Self::undecided_client_parameters`] returns some.
    fn set_version(&mut self, version: Version) -> Result<(), CryptoError>;

    /// Sets the transport parameters of a server and ends the wait of a session
    /// from [`ServerCrypto::start_open_session`]. An error means what one of
    /// [`Self::read_handshake`] means.
    fn set_transport_parameters(&mut self, encoded: Vec<u8>) -> Result<(), TransportError>;

    /// The server's transport parameters of an earlier connection, which apply
    /// to the 0-RTT data that a client sends (RFC 9000 §7.4.1).
    ///
    /// `None` on a server, and on a client that does not offer 0-RTT.
    fn remembered_transport_parameters(&self) -> Option<&[u8]>;

    /// The 0-RTT keys: a client's to send with, from the start of the
    /// session, or a server's to receive with, once it accepted 0-RTT.
    ///
    /// A session returns them once; later calls return `None`.
    fn zero_rtt_keys(&mut self) -> Option<DirectionalKeys>;

    /// Whether 0-RTT was accepted; `None` until that is decided.
    ///
    /// It is `Some(false)` also when the client did not offer 0-RTT.
    fn zero_rtt_accepted(&self) -> Option<bool>;

    /// The negotiated application protocol, once known (RFC 9001 §8.1).
    fn alpn_protocol(&self) -> Option<&[u8]>;

    /// On a server, the name the client asked for, once known.
    fn server_name(&self) -> Option<&str>;

    /// Fills `out` with keying material bound to this session (RFC 9846
    /// §7.5).
    fn export_keying_material(
        &self,
        out: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), CryptoError>;

    /// Starts an exchange for new keys: [`Self::write_handshake`] then returns
    /// the request.
    ///
    /// The transport calls this only once the handshake is confirmed, and not
    /// while an exchange it started goes on. If a request of the peer crosses
    /// this one, the session decides which of them counts. It fails with
    /// [`CryptoError::NotReady`] if TLS does not permit an exchange now. A
    /// session that returns `KeyChange::ExtendedOneRtt` implements this and
    /// the methods below.
    #[cfg(feature = "extended-key-update")]
    fn start_extended_key_update(&mut self) -> Result<(), CryptoError> {
        Err(CryptoError::NotReady)
    }

    /// Tells the session that the peer uses the keys of this generation: the
    /// transport opened the first packet protected with them. The exchange
    /// that brought them is complete, and the peer may ask for another one. An
    /// error closes the connection.
    #[cfg(feature = "extended-key-update")]
    fn confirm_extended_key_update(&mut self, generation: u64) -> Result<(), TransportError> {
        let _ = generation;
        Ok(())
    }

    /// Fills `out` with keying material from the exporter secret of one key
    /// generation (draft-ietf-tls-extended-key-update-14 §11).
    ///
    /// Generation 0 is that of the handshake. Its secret is not the one of
    /// [`Self::export_keying_material`]. A session keeps the secret of the
    /// generation that this side sends with and, until
    /// [`Self::discard_exporter`], of the one before it. On the side that
    /// answers, it may have the one of the next generation already, in place of
    /// the one before. It fails with [`CryptoError::NotReady`] for any other.
    #[cfg(feature = "extended-key-update")]
    fn export_generation_keying_material(
        &self,
        generation: u64,
        out: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), CryptoError> {
        let _ = (generation, out, label, context);
        Err(CryptoError::NotReady)
    }

    /// Drops the exporter secret of `generation`, which is one before the
    /// generation that this side sends with. The next exchange drops it too.
    ///
    /// Use [`Connection::discard_exporter`](crate::Connection::discard_exporter),
    /// which checks the generation.
    #[cfg(feature = "extended-key-update")]
    fn discard_exporter(&mut self, generation: u64) {
        let _ = generation;
    }
}

/// A cryptographically secure random source.
///
/// The transport draws connection IDs, PATH_CHALLENGE data and skipped packet
/// numbers from it, all of which an attacker must not predict.
pub trait RandomSource: Send + Sync {
    /// Fills `out` with random bytes.
    fn fill(&self, out: &mut [u8]) -> Result<(), CryptoError>;
}

/// The static key of an endpoint's stateless reset tokens (RFC 9000 §10.3.2).
pub trait ResetTokenKey: Send + Sync {
    /// The token of a connection ID this endpoint issued.
    ///
    /// The result depends on the key and the connection ID alone, so an
    /// endpoint that lost its state computes the same token. It must be a
    /// pseudorandom function: one token must tell nothing about another.
    fn reset_token(&self, cid: &ConnectionId) -> ResetToken;
}

/// The key of a server's address validation tokens (RFC 9000 §8.1.4).
pub trait AddressTokenKey: Send + Sync {
    /// Encrypts and authenticates `plaintext`, authenticates
    /// `associated_data`, and appends to `out` all that [`Self::open`] needs.
    ///
    /// The implementation handles nonces; equal inputs must not give equal
    /// tokens, or tokens would link connections (§8.1.3).
    fn seal(
        &self,
        plaintext: &[u8],
        associated_data: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), CryptoError>;

    /// Reverses [`Self::seal`].
    fn open(&self, sealed: &[u8], associated_data: &[u8]) -> Result<Vec<u8>, CryptoError>;
}
