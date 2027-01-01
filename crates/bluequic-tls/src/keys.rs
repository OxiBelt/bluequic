//! browntls's QUIC keys behind the traits of [`bluequic_core::crypto`].

use alloc::boxed::Box;
use core::fmt;

use bluequic_core::crypto::{
    CryptoError, DirectionalKeys, HeaderKey, KeyChange, KeyUpdate, Keys, PacketKey, PacketKeys,
    SAMPLE_LEN, TAG_LEN,
};
use bluequic_core::{ConnectionId, Side, Version};
use browntls::quic;
use browntls::{CipherSuite, crypto::CryptoProvider};

use crate::error::ConfigError;

struct Packet(Box<dyn quic::PacketKey>);

impl PacketKey for Packet {
    fn seal_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<[u8; TAG_LEN], CryptoError> {
        // Path 0 has the nonce of RFC 9001.
        self.seal_in_place_on_path(0, packet_number, header, payload)
    }

    fn open_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.open_in_place_on_path(0, packet_number, header, payload)
    }

    fn seal_in_place_on_path(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<[u8; TAG_LEN], CryptoError> {
        let tag = self
            .0
            .encrypt_in_place_for_path(path_id, packet_number, header, payload)
            .map_err(|_| CryptoError::Other("packet encryption failed".into()))?;
        tag.as_ref()
            .try_into()
            .map_err(|_| CryptoError::Other("AEAD tag of another length".into()))
    }

    fn open_in_place_on_path(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.0
            .decrypt_in_place_for_path(path_id, packet_number, header, payload)
            .map(<[u8]>::len)
            .map_err(|_| CryptoError::AuthenticationFailed)
    }

    fn confidentiality_limit(&self) -> u64 {
        self.0.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        self.0.integrity_limit()
    }
}

struct Header(Box<dyn quic::HeaderProtectionKey>);

impl HeaderKey for Header {
    fn mask(&self, sample: &[u8; SAMPLE_LEN]) -> Result<[u8; 5], CryptoError> {
        self.0
            .mask(sample)
            .map_err(|_| CryptoError::Other("header protection failed".into()))
    }
}

struct Update(quic::Secrets);

impl KeyUpdate for Update {
    fn next_keys(&mut self) -> PacketKeys {
        packet_keys(self.0.next_packet_keys())
    }
}

pub(crate) fn packet_keys(keys: quic::PacketKeySet) -> PacketKeys {
    PacketKeys {
        local: Box::new(Packet(keys.local)),
        remote: Box::new(Packet(keys.remote)),
    }
}

pub(crate) fn directional(keys: quic::DirectionalKeys) -> DirectionalKeys {
    DirectionalKeys {
        header: Box::new(Header(keys.header)),
        packet: Box::new(Packet(keys.packet)),
    }
}

fn both(keys: quic::Keys) -> Keys {
    Keys {
        local: directional(keys.local),
        remote: directional(keys.remote),
    }
}

/// The change that `conn` gave. If both sides negotiated Extended Key Update,
/// the secrets of later phases go here, unused.
pub(crate) fn key_change(change: quic::KeyChange, conn: &quic::Connection) -> KeyChange {
    #[cfg(not(feature = "extended-key-update"))]
    let _ = conn;
    match change {
        #[cfg(feature = "extended-key-update")]
        quic::KeyChange::OneRtt { keys, .. } if conn.is_extended_key_update_negotiated() => {
            KeyChange::ExtendedOneRtt(both(keys))
        }
        quic::KeyChange::Handshake { keys } => KeyChange::Handshake(both(keys)),
        quic::KeyChange::OneRtt { keys, next } => KeyChange::OneRtt {
            keys: both(keys),
            next: Box::new(Update(next)),
        },
    }
}

/// The browntls name of a QUIC version, which selects salts and labels.
pub(crate) fn quic_version(version: Version) -> Result<quic::Version, CryptoError> {
    match version {
        Version::V1 => Ok(quic::Version::V1),
        Version::V2 => Ok(quic::Version::V2),
        other => Err(CryptoError::UnsupportedVersion(other)),
    }
}

/// TLS_AES_128_GCM_SHA256, which protects Initial and Retry packets whatever
/// suite TLS negotiates (RFC 9001 §5.2, §5.8).
#[derive(Clone, Copy)]
pub(crate) struct InitialSuite(quic::Suite);

impl InitialSuite {
    pub(crate) fn new(provider: &CryptoProvider) -> Result<Self, ConfigError> {
        provider
            .cipher_suites
            .iter()
            .filter_map(browntls::SupportedCipherSuite::tls13)
            .find(|suite| suite.common.suite == CipherSuite::TLS13_AES_128_GCM_SHA256)
            .and_then(browntls::Tls13CipherSuite::quic_suite)
            .map(Self)
            .ok_or(ConfigError::InitialSuiteRequired)
    }

    /// The suite's SHA-256 HKDF and AES-128-GCM.
    pub(crate) fn suite(&self) -> quic::Suite {
        self.0
    }

    pub(crate) fn initial_keys(
        &self,
        version: Version,
        client_dst_cid: &ConnectionId,
        side: Side,
    ) -> Result<Keys, CryptoError> {
        let side = match side {
            Side::Client => quic::Side::Client,
            Side::Server => quic::Side::Server,
        };
        let version = quic_version(version)?;
        Ok(both(self.0.keys(client_dst_cid.as_slice(), side, version)))
    }

    pub(crate) fn retry_integrity_tag(
        &self,
        version: Version,
        original_dst_cid: &ConnectionId,
        retry: &[u8],
    ) -> Result<[u8; TAG_LEN], CryptoError> {
        let version = quic_version(version)?;
        quic::retry_integrity_tag(version, &self.0, original_dst_cid.as_slice(), retry)
            .ok()
            .and_then(|tag| tag.as_ref().try_into().ok())
            .ok_or_else(|| CryptoError::Other("computing the Retry tag failed".into()))
    }
}

impl fmt::Debug for InitialSuite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[cfg(all(test, feature = "native"))]
#[allow(clippy::unwrap_used)]
mod tests {
    use browntls::crypto::cipher::{AeadKey, Iv};
    use browntls::crypto::native::default_provider;
    use hex::decode;

    use super::*;

    /// RFC 9001 Appendix A.5.
    #[test]
    fn a_chacha20_short_header_packet_is_protected_as_in_the_rfc() {
        let suites = default_provider().cipher_suites;
        let suite = suites
            .iter()
            .find(|suite| suite.suite() == CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
        let aead = suite.unwrap().tls13().unwrap().quic_suite().unwrap().quic;
        let key = |hex| AeadKey::new(&decode(hex).unwrap());
        let packet_key = key("c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8");
        let header_key = key("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4");
        let iv = Iv::copy(&decode("e0459b3474bdd0e44a41c144").unwrap());
        let packet_key = Packet(aead.packet_key(packet_key, iv));
        let header_key = Header(aead.header_protection_key(header_key));

        let header = decode("4200bff4").unwrap();
        let mut payload = [1];
        let tag = packet_key
            .seal_in_place(654_360_564, &header, &mut payload)
            .unwrap();
        assert_eq!(payload, [0x65]);
        assert_eq!(hex::encode(tag), "5e5cd55c41f69080575d7999c25a5bfb");
        assert_eq!(header_key.mask(&tag).unwrap(), [0xae, 0xfe, 0xfe, 0x7d, 3]);

        let mut sealed = payload.to_vec();
        sealed.extend_from_slice(&tag);
        let len = packet_key.open_in_place(654_360_564, &header, &mut sealed);
        assert_eq!((len, sealed[0]), (Ok(1), 1));
    }

    /// RFC 10069 §2.4, with every suite of QUIC.
    #[test]
    fn the_nonce_of_a_path_is_that_of_the_rfc() {
        const NUMBER: u64 = 54_321;
        let key = |iv: &str, suite: quic::Suite| {
            let key = AeadKey::new(&[7; 32][..suite.quic.aead_key_len()]);
            Packet(suite.quic.packet_key(key, Iv::copy(&decode(iv).unwrap())))
        };
        let providers = [
            default_provider(),
            #[cfg(feature = "rustcrypto")]
            browntls::crypto::rustcrypto::default_provider(),
        ];
        let suites = providers
            .iter()
            .flat_map(|provider| &provider.cipher_suites);
        let suites = suites.filter_map(|suite| suite.tls13()?.quic_suite());
        let mut count = 0;
        for suite in suites {
            let on_path = key("6b26114b9cba2b63a9e8dd4f", suite);
            // Packet number 0 on path 0 leaves the IV as it is.
            let as_iv = key("6b2611489cba2b63a9e8097e", suite);
            let mut sealed = *b"data";
            let tag = on_path.seal_in_place_on_path(3, NUMBER, b"header", &mut sealed);
            let mut expected = *b"data";
            assert_eq!(tag, as_iv.seal_in_place(0, b"header", &mut expected));
            assert_eq!(sealed, expected);

            let sealed = [&sealed[..], &tag.unwrap()].concat();
            let open =
                |path| on_path.open_in_place_on_path(path, NUMBER, b"header", &mut sealed.clone());
            assert_eq!(open(3), Ok(4));
            for other in [0, 1, u32::MAX] {
                assert_eq!(open(other), Err(CryptoError::AuthenticationFailed));
            }
            count += 1;
        }
        assert_eq!(count, 3 * providers.len());
    }
}
