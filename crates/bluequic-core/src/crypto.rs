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
//! then repeats step 3.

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
    fn write_handshake(&mut self, out: &mut Vec<u8>) -> Option<KeyChange>;

    /// Whether the TLS handshake has yet to complete (RFC 9001 §4.1.1).
    ///
    /// Handshake confirmation (§4.1.2) is the transport's to track.
    fn is_handshaking(&self) -> bool;

    /// The transport parameters the peer sent, once received.
    ///
    /// A client that offers 0-RTT gets those it remembered until the server's
    /// arrive (RFC 9000 §7.4.1). They are authenticated only once the
    /// handshake completes.
    fn peer_transport_parameters(&self) -> Option<&[u8]>;

    /// The 0-RTT keys: a client's to send with, from the start of the
    /// session, or a server's to receive with, once it accepted 0-RTT.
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
