//! The key of connection IDs that a load balancer can route by.

use core::fmt;

use bluequic_core::crypto::CryptoError;
use bluequic_core::quic_lb::BlockCipher;
use browntls_crypto::aes::Aes128;
use browntls_crypto::cbc::AesCbcKey;

/// An AES-128 key that servers and load balancers share, for a
/// [`Config`](bluequic_core::quic_lb::Config) of QUIC-LB.
///
/// The AES of browntls does the work, whichever provider TLS uses.
pub struct LoadBalancerKey {
    cipher: Aes128,
    /// CBC over one block with a zero initialisation vector is the block
    /// cipher alone. `Aes128` only encrypts.
    cbc: AesCbcKey,
}

impl LoadBalancerKey {
    /// Takes the 16 bytes that the configuration agent gave to all.
    pub fn new(key: &[u8; 16]) -> Result<Self, CryptoError> {
        let cbc = AesCbcKey::new(key);
        Ok(Self {
            cipher: Aes128::new(key),
            cbc: cbc.map_err(|_| CryptoError::Other("the key does not work".into()))?,
        })
    }
}

impl BlockCipher for LoadBalancerKey {
    fn encrypt(&self, block: &mut [u8; 16]) {
        self.cipher.encrypt_block(block);
    }

    fn decrypt(&self, block: &mut [u8; 16]) {
        // Only a part of a block would be an error.
        let result = self.cbc.decrypt(&[0; 16], block);
        debug_assert!(result.is_ok());
    }
}

impl fmt::Debug for LoadBalancerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LoadBalancerKey(..)")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use alloc::sync::Arc;
    use alloc::vec::Vec;

    use bluequic_core::ConnectionIdGenerator;
    use bluequic_core::crypto::RandomSource;
    use bluequic_core::quic_lb::{Config, ConfigId, Decoder, Generator, ServerId};

    use super::*;

    /// Gives these bytes, so that they become the nonce.
    struct Fixed(Vec<u8>);

    impl RandomSource for Fixed {
        fn fill(&self, out: &mut [u8]) -> Result<(), CryptoError> {
            for (byte, fixed) in out.iter_mut().zip(self.0.iter().cycle()) {
                *byte = *fixed;
            }
            Ok(())
        }
    }

    fn bytes(text: &str) -> Vec<u8> {
        hex::decode(text).unwrap()
    }

    /// The connection ID that a server makes, and what a load balancer reads
    /// in it.
    fn encode(rotation: u8, server_id: &str, nonce: &str, key: &str) -> Vec<u8> {
        let (server_id, nonce) = (bytes(server_id), bytes(nonce));
        let key = LoadBalancerKey::new(&bytes(key).try_into().unwrap()).unwrap();
        let id = ConfigId::new(rotation).unwrap();
        let config = Config::new(id, server_id.len(), nonce.len(), Some(Arc::new(key))).unwrap();
        let server_id = ServerId::new(&server_id).unwrap();
        let mut decoder = Decoder::new();
        decoder.insert(config.clone());

        let len = config.min_connection_id_len();
        let random = Fixed(nonce);
        let generator = Generator::new(config, server_id, len, &random).unwrap();
        let id = generator.encode_length().generate(&random).unwrap();
        assert_eq!(decoder.server_id(id.as_slice()), Ok(server_id));
        id.as_slice().to_vec()
    }

    /// Appendix B.2 of the draft: with a decryption in three and four passes,
    /// and with a single one.
    #[test]
    fn gives_the_encrypted_test_vectors() {
        let key = "8f95f09245765f80256934e50c66207f";
        for (rotation, server_id, nonce, expected) in [
            (0, "ed793a", "ee080dbf", "0720b1d07b359d3c"),
            (
                1,
                "ed793a51d49b8f5fab65",
                "ee080dbf48",
                "2fcc381bc74cb4fbad2823a3d1f8fed2",
            ),
            (
                2,
                "ed793a51d49b8f5f",
                "ee080dbf48c0d1e5",
                "504dd2d05a7b0de9b2b9907afb5ecf8cc3",
            ),
            // The draft names configuration 3 for this one, but the first octet
            // that it prints is of configuration 0.
            (
                0,
                "ed793a51d49b8f5fab",
                "ee080dbf48c0d1e55d",
                "125779c9cc86beb3a3a4a3ca96fce4bfe0cdbc",
            ),
        ] {
            let id = encode(rotation, server_id, nonce, key);
            assert_eq!(hex::encode(id), expected);
        }
    }

    /// The worked example of §5.4.2.4.
    #[test]
    fn gives_the_worked_example() {
        let key = "fdf726a9893ec05c0632d3956680baf0";
        let id = encode(0, "31441a", "9c69c275", key);
        assert_eq!(hex::encode(id), "0767947d29be054a");
    }

    #[test]
    fn decrypts_what_it_encrypts() {
        let key = LoadBalancerKey::new(&[7; 16]).unwrap();
        for value in 0..=255 {
            let mut block = [value; 16];
            key.encrypt(&mut block);
            assert_ne!(block, [value; 16]);
            key.decrypt(&mut block);
            assert_eq!(block, [value; 16]);
        }
    }
}
