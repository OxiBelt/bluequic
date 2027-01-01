//! A handshake and packet protection without any security, for tests.
//!
//! [`TestCrypto`] implements every trait of [`crypto`](crate::crypto) so that
//! the transport and the I/O layers can be tested without a TLS library. The
//! handshake is cleartext messages in the shape of a TLS 1.3 one, and the
//! "AEAD" leaves the payload readable and appends a checksum. The checksum
//! covers the key, the path, the packet number, the header and the payload, so a packet
//! opened with the wrong one of these fails as it would with a real AEAD.
//!
//! **Never use this module outside tests.** Anyone can forge its packets.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::cid::{ConnectionId, ResetToken};
use crate::crypto::{
    AddressTokenKey, ClientCrypto, CryptoError, InitialCrypto, Keys, RandomSource, ResetTokenKey,
    ServerCrypto, Session, TAG_LEN,
};
use crate::types::{Side, Version};

#[cfg(feature = "extended-key-update")]
mod extended;
mod keys;
mod session;

use keys::{checksum, keys};
pub use session::TestSession;

/// The keys of an exchange with this result, for tests of the key phases.
#[cfg(all(test, feature = "extended-key-update"))]
pub(crate) fn test_keys(secret: [u8; TAG_LEN], side: Side) -> crate::crypto::PacketKeys {
    keys::packet_keys(&secret, side)
}

/// The length of the nonce in front of a sealed address token.
const NONCE_LEN: usize = 8;
/// The first byte of a ticket.
const TICKET_MARK: u8 = 1;

/// The test implementation of the traits of [`crypto`](crate::crypto).
///
/// Its randomness is a counter-based generator with a fixed seed, so a test
/// that uses one instance from one thread is reproducible.
#[derive(Debug)]
pub struct TestCrypto {
    versions: Vec<Version>,
    alpn_protocols: Vec<Vec<u8>>,
    zero_rtt: bool,
    ticket: Option<Vec<u8>>,
    #[cfg(feature = "extended-key-update")]
    extended_key_update: bool,
    seed: u64,
    drawn: AtomicU64,
}

impl TestCrypto {
    /// Creates an instance whose randomness and keys depend on `seed`.
    pub fn new(seed: u64) -> Self {
        Self {
            versions: Vec::from([Version::V1, Version::V2]),
            alpn_protocols: Vec::new(),
            zero_rtt: false,
            ticket: None,
            #[cfg(feature = "extended-key-update")]
            extended_key_update: false,
            seed,
            drawn: AtomicU64::new(0),
        }
    }

    /// Sets the versions of QUIC that this TLS has. The default is all that the
    /// transport has.
    #[must_use]
    pub fn with_versions(mut self, versions: &[Version]) -> Self {
        self.versions = versions.to_vec();
        self
    }

    /// Sets the application protocols, by descending preference.
    ///
    /// If either side has any, the handshake fails unless both share one.
    #[must_use]
    pub fn with_alpn_protocols<P: AsRef<[u8]>>(mut self, protocols: &[P]) -> Self {
        self.alpn_protocols = protocols.iter().map(|p| p.as_ref().to_vec()).collect();
        self
    }

    /// Makes a server send a ticket after each handshake, and accept 0-RTT
    /// from clients that resume with one, unless its transport parameters
    /// went down since (RFC 9000 §7.4.1).
    #[must_use]
    pub fn with_zero_rtt(mut self) -> Self {
        self.zero_rtt = true;
        self
    }

    /// Makes a client resume and offer 0-RTT with a ticket from
    /// [`TestSession::ticket`]. It does so only in the version of QUIC that
    /// the ticket is from.
    #[must_use]
    pub fn with_ticket(mut self, ticket: &[u8]) -> Self {
        self.ticket = Some(ticket.to_vec());
        self
    }

    /// Makes sessions negotiate Extended Key Update if the peer does too. This
    /// side then has no part in resumption: it neither sends, keeps, offers
    /// nor accepts tickets.
    #[cfg(feature = "extended-key-update")]
    #[must_use]
    pub fn with_extended_key_update(mut self) -> Self {
        self.extended_key_update = true;
        self
    }

    /// Whether this side has a part in resumption
    /// (draft-ietf-tls-extended-key-update-14 §8).
    fn resumes(&self) -> bool {
        #[cfg(feature = "extended-key-update")]
        let is_exchanging = self.extended_key_update;
        #[cfg(not(feature = "extended-key-update"))]
        let is_exchanging = false;
        !is_exchanging
    }

    fn session(
        &self,
        side: Side,
        version: Version,
        server_name: &str,
        params: Vec<u8>,
    ) -> Result<Box<dyn Session>, CryptoError> {
        self.check(version)?;
        let session = TestSession::new(side, version, server_name, params, self);
        Ok(Box::new(session))
    }

    fn check(&self, version: Version) -> Result<(), CryptoError> {
        if self.supports_version(version) {
            Ok(())
        } else {
            Err(CryptoError::UnsupportedVersion(version))
        }
    }
}

impl InitialCrypto for TestCrypto {
    fn supports_version(&self, version: Version) -> bool {
        version.is_supported() && self.versions.contains(&version)
    }

    fn initial_keys(
        &self,
        version: Version,
        client_dst_cid: &ConnectionId,
        side: Side,
    ) -> Result<Keys, CryptoError> {
        self.check(version)?;
        let version = version.0.to_be_bytes();
        let secret = checksum(&[b"initial", &version, client_dst_cid.as_slice()]);
        Ok(keys(secret, side))
    }

    fn retry_integrity_tag(
        &self,
        version: Version,
        original_dst_cid: &ConnectionId,
        retry: &[u8],
    ) -> Result<[u8; TAG_LEN], CryptoError> {
        self.check(version)?;
        let version = version.0.to_be_bytes();
        let id = original_dst_cid.as_slice();
        Ok(checksum(&[b"retry", &version, id, retry]))
    }

    fn supports_multipath(&self) -> bool {
        true
    }
}

impl ClientCrypto for TestCrypto {
    fn start_session(
        &self,
        version: Version,
        server_name: &str,
        transport_parameters: Vec<u8>,
    ) -> Result<Box<dyn Session>, CryptoError> {
        if server_name.is_empty() {
            return Err(CryptoError::InvalidServerName);
        }
        self.session(Side::Client, version, server_name, transport_parameters)
    }
}

impl ServerCrypto for TestCrypto {
    fn start_session(
        &self,
        version: Version,
        transport_parameters: Vec<u8>,
    ) -> Result<Box<dyn Session>, CryptoError> {
        self.session(Side::Server, version, "", transport_parameters)
    }

    fn start_open_session(&self, version: Version) -> Result<Box<dyn Session>, CryptoError> {
        self.check(version)?;
        Ok(Box::new(TestSession::open(version, self)))
    }
}

impl RandomSource for TestCrypto {
    fn fill(&self, out: &mut [u8]) -> Result<(), CryptoError> {
        for chunk in out.chunks_mut(TAG_LEN) {
            let count = self.drawn.fetch_add(1, Ordering::Relaxed);
            let block = checksum(&[b"random", &self.seed.to_be_bytes(), &count.to_be_bytes()]);
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Ok(())
    }
}

impl ResetTokenKey for TestCrypto {
    fn reset_token(&self, cid: &ConnectionId) -> ResetToken {
        ResetToken::new(checksum(&[
            b"reset",
            &self.seed.to_be_bytes(),
            cid.as_slice(),
        ]))
    }
}

impl AddressTokenKey for TestCrypto {
    fn seal(
        &self,
        plaintext: &[u8],
        associated_data: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        let mut nonce = [0; NONCE_LEN];
        self.fill(&mut nonce)?;
        out.extend_from_slice(&nonce);
        out.extend_from_slice(plaintext);
        out.extend_from_slice(&self.token_tag(&nonce, plaintext, associated_data));
        Ok(())
    }

    fn open(&self, sealed: &[u8], associated_data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let (nonce, rest) = sealed
            .split_at_checked(NONCE_LEN)
            .ok_or(CryptoError::AuthenticationFailed)?;
        let (plaintext, tag) = rest
            .split_last_chunk::<TAG_LEN>()
            .ok_or(CryptoError::AuthenticationFailed)?;
        if *tag != self.token_tag(nonce, plaintext, associated_data) {
            return Err(CryptoError::AuthenticationFailed);
        }
        Ok(plaintext.to_vec())
    }
}

impl TestCrypto {
    fn token_tag(&self, nonce: &[u8], plaintext: &[u8], associated_data: &[u8]) -> [u8; TAG_LEN] {
        let seed = self.seed.to_be_bytes();
        checksum(&[b"token", &seed, nonce, associated_data, plaintext])
    }
}

#[cfg(test)]
mod tests;
