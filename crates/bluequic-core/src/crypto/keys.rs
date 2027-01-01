//! Packet and header protection keys (RFC 9001 §5).

use alloc::boxed::Box;
use core::fmt;

use super::CryptoError;

/// The length of the AEAD tag of every packet protection algorithm (RFC 9001
/// §5.3).
pub const TAG_LEN: usize = 16;

/// The length of the ciphertext sample of header protection (RFC 9001
/// §5.4.2).
pub const SAMPLE_LEN: usize = 16;

const NO_MULTIPATH: &str = "the key does not support multiple paths";

/// An AEAD key for one direction and one key phase (RFC 9001 §5.3).
pub trait PacketKey: Send + Sync {
    /// Encrypts `payload` in place and returns the tag to append.
    ///
    /// `header` is the associated data: the packet from its first byte
    /// through the packet number, before header protection. A packet number
    /// must never be used twice with one key.
    fn seal_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<[u8; TAG_LEN], CryptoError>;

    /// Decrypts `payload`, ciphertext followed by its tag, in place and
    /// returns the length of the plaintext at its start.
    ///
    /// On failure the contents of `payload` are unspecified and must not be
    /// used.
    fn open_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<usize, CryptoError>;

    /// Like [`Self::seal_in_place`], for a packet of one of several paths. Each
    /// has packet numbers of its own, so the path ID is part of the nonce (RFC
    /// 10069 §2.4). For path 0 this gives the same as without a path ID.
    ///
    /// Implement this and [`Self::open_in_place_on_path`] if
    /// [`InitialCrypto::supports_multipath`] is true. As provided, they fail
    /// for other paths than 0.
    ///
    /// [`InitialCrypto::supports_multipath`]: super::InitialCrypto::supports_multipath
    fn seal_in_place_on_path(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<[u8; TAG_LEN], CryptoError> {
        if path_id != 0 {
            return Err(CryptoError::Other(NO_MULTIPATH.into()));
        }
        self.seal_in_place(packet_number, header, payload)
    }

    /// Reverses [`Self::seal_in_place_on_path`], as [`Self::open_in_place`]
    /// does without a path ID.
    fn open_in_place_on_path(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<usize, CryptoError> {
        if path_id != 0 {
            return Err(CryptoError::Other(NO_MULTIPATH.into()));
        }
        self.open_in_place(packet_number, header, payload)
    }

    /// How many packets may be sealed with this key (RFC 9001 §6.6).
    fn confidentiality_limit(&self) -> u64;

    /// How many packets of the connection may fail to open under this AEAD,
    /// across all keys (RFC 9001 §6.6).
    fn integrity_limit(&self) -> u64;
}

/// A header protection key for one direction (RFC 9001 §5.4).
///
/// An implementation supplies the mask; how it applies to the header is the
/// same for every algorithm and provided here.
pub trait HeaderKey: Send + Sync {
    /// The mask for a sample of the ciphertext (§5.4.1).
    fn mask(&self, sample: &[u8; SAMPLE_LEN]) -> Result<[u8; 5], CryptoError>;

    /// Protects the first byte and the packet number of a packet.
    ///
    /// `packet_number` is the encoded packet number, one to four bytes, and
    /// may be followed by other bytes, which stay as they are.
    fn protect(
        &self,
        sample: &[u8; SAMPLE_LEN],
        first: &mut u8,
        packet_number: &mut [u8; 4],
    ) -> Result<(), CryptoError> {
        let mask = self.mask(sample)?;
        apply_mask(&mask, *first, first, packet_number);
        Ok(())
    }

    /// Reverses [`Self::protect`].
    ///
    /// `packet_number` is the four bytes from the start of the Packet Number
    /// field; those past its end, which the unprotected first byte tells,
    /// stay as they are.
    fn unprotect(
        &self,
        sample: &[u8; SAMPLE_LEN],
        first: &mut u8,
        packet_number: &mut [u8; 4],
    ) -> Result<(), CryptoError> {
        let mask = self.mask(sample)?;
        let unprotected = *first ^ (mask[0] & first_byte_bits(*first));
        apply_mask(&mask, unprotected, first, packet_number);
        Ok(())
    }
}

/// The protected bits of the first byte: four in a long header, five in a
/// short one. The header form bit itself is never protected.
const fn first_byte_bits(first: u8) -> u8 {
    if first & 0x80 == 0 { 0x1f } else { 0x0f }
}

/// Masks the first byte and as many packet number bytes as `unprotected`
/// encodes. No branch or memory access depends on that length (RFC 9001
/// §9.5).
fn apply_mask(mask: &[u8; 5], unprotected: u8, first: &mut u8, packet_number: &mut [u8; 4]) {
    *first ^= mask[0] & first_byte_bits(*first);
    let last = unprotected & 0x03;
    for (index, (byte, mask)) in (0u8..).zip(packet_number.iter_mut().zip(&mask[1..])) {
        // All ones while `index <= last`: the subtraction borrows otherwise.
        let active = (last.wrapping_sub(index) >> 7).wrapping_sub(1);
        *byte ^= mask & active;
    }
}

/// The keys of one direction at one encryption level.
pub struct DirectionalKeys {
    /// Header protection, which key updates leave as it is.
    pub header: Box<dyn HeaderKey>,
    /// Packet protection.
    pub packet: Box<dyn PacketKey>,
}

impl fmt::Debug for DirectionalKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DirectionalKeys(..)")
    }
}

/// The keys of both directions at one encryption level.
#[derive(Debug)]
pub struct Keys {
    /// Protects what this endpoint sends.
    pub local: DirectionalKeys,
    /// Protects what this endpoint receives.
    pub remote: DirectionalKeys,
}

/// The packet protection keys of one 1-RTT key phase after the first (RFC
/// 9001 §6).
pub struct PacketKeys {
    /// Protects what this endpoint sends.
    pub local: Box<dyn PacketKey>,
    /// Protects what this endpoint receives.
    pub remote: Box<dyn PacketKey>,
}

impl fmt::Debug for PacketKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PacketKeys(..)")
    }
}

/// The source of the keys of later key phases (RFC 9001 §6.1).
pub trait KeyUpdate: Send {
    /// The keys of the next phase. The first call returns those of the phase
    /// that follows the keys of [`KeyChange::OneRtt`].
    fn next_keys(&mut self) -> PacketKeys;
}

/// New keys from [`Session::write_handshake`](super::Session::write_handshake).
#[non_exhaustive]
pub enum KeyChange {
    /// The Handshake keys.
    Handshake(Keys),
    /// The first 1-RTT keys.
    ///
    /// A server gets them before the handshake completes. It may send with
    /// them at once but must not process 1-RTT packets until then (RFC 9001
    /// §5.7).
    OneRtt {
        /// Keys for both directions.
        keys: Keys,
        /// The keys of later phases.
        next: Box<dyn KeyUpdate>,
    },
    /// The 1-RTT keys, in place of [`Self::OneRtt`], if both sides negotiated
    /// Extended Key Update (draft-ietf-quic-extended-key-update-03 §3). No
    /// later phases follow from them: [`Self::Extended`] brings those.
    #[cfg(feature = "extended-key-update")]
    ExtendedOneRtt(Keys),
    /// The 1-RTT keys that an Extended Key Update established (§5). The
    /// encryption level and the header protection keys stay.
    #[cfg(feature = "extended-key-update")]
    Extended {
        /// The keys of the new generation.
        keys: PacketKeys,
        /// Whether this side sent the request that was answered. It then uses
        /// the keys at once. The other side waits until it opened a packet
        /// with them.
        initiated: bool,
    },
}

impl fmt::Debug for KeyChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Handshake(_) => "Handshake(..)",
            Self::OneRtt { .. } => "OneRtt(..)",
            #[cfg(feature = "extended-key-update")]
            Self::ExtendedOneRtt(_) => "ExtendedOneRtt(..)",
            #[cfg(feature = "extended-key-update")]
            Self::Extended { .. } => "Extended(..)",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FixedMask([u8; 5]);

    impl HeaderKey for FixedMask {
        fn mask(&self, _: &[u8; SAMPLE_LEN]) -> Result<[u8; 5], CryptoError> {
            Ok(self.0)
        }
    }

    const SAMPLE: [u8; SAMPLE_LEN] = [0; SAMPLE_LEN];

    /// RFC 9001 Appendix A.2: the client's Initial, a long header with a
    /// four-byte packet number.
    #[test]
    fn protects_the_rfc_9001_client_initial() {
        let key = FixedMask([0x43, 0x7b, 0x9a, 0xec, 0x36]);
        let (mut first, mut number) = (0xc3, [0, 0, 0, 2]);
        assert_eq!(key.protect(&SAMPLE, &mut first, &mut number), Ok(()));
        assert_eq!((first, number), (0xc0, [0x7b, 0x9a, 0xec, 0x34]));
        assert_eq!(key.unprotect(&SAMPLE, &mut first, &mut number), Ok(()));
        assert_eq!((first, number), (0xc3, [0, 0, 0, 2]));
    }

    /// RFC 9001 Appendix A.5: a short header with a three-byte packet number,
    /// followed by the first byte of the ciphertext.
    #[test]
    fn protects_the_rfc_9001_short_header() {
        let key = FixedMask([0xae, 0xfe, 0xfe, 0x7d, 0x03]);
        let (mut first, mut number) = (0x42, [0x00, 0xbf, 0xf4, 0x65]);
        assert_eq!(key.protect(&SAMPLE, &mut first, &mut number), Ok(()));
        assert_eq!((first, number), (0x4c, [0xfe, 0x41, 0x89, 0x65]));
        assert_eq!(key.unprotect(&SAMPLE, &mut first, &mut number), Ok(()));
        assert_eq!((first, number), (0x42, [0x00, 0xbf, 0xf4, 0x65]));
    }

    #[test]
    fn masks_only_the_encoded_packet_number() {
        let key = FixedMask([0xff; 5]);
        for form in [0x40, 0xc0] {
            for len in 1..=4u8 {
                let original = form | (len - 1);
                let (mut first, mut number) = (original, [0; 4]);
                assert_eq!(key.protect(&SAMPLE, &mut first, &mut number), Ok(()));
                let masked = number.iter().take_while(|byte| **byte == 0xff).count();
                assert_eq!(masked, usize::from(len));
                assert!(number[masked..].iter().all(|byte| *byte == 0));
                assert_eq!(first & 0xc0, form);
                assert_eq!(key.unprotect(&SAMPLE, &mut first, &mut number), Ok(()));
                assert_eq!((first, number), (original, [0; 4]));
            }
        }
    }
}
