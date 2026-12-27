//! The cryptography of an endpoint outside TLS: randomness, stateless reset
//! tokens and address validation tokens.
//!
//! All of it comes from a browntls provider: its random source, and the
//! HKDF-SHA-256 and AES-128-GCM of TLS_AES_128_GCM_SHA256.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use bluequic_core::crypto::{AddressTokenKey, CryptoError, RandomSource, ResetTokenKey, TAG_LEN};
use bluequic_core::{ConnectionId, ResetToken};
use browntls::crypto::cipher::{AeadKey, Iv, NONCE_LEN};
use browntls::crypto::tls13::HkdfExpander;
use browntls::crypto::{CryptoProvider, SecureRandom};
use browntls::quic;

use crate::error::ConfigError;
use crate::keys::InitialSuite;

/// The shortest secret the keys accept, in bytes.
const MIN_SECRET_LEN: usize = 32;

/// The length of an AES-128 key.
const TOKEN_AEAD_KEY_LEN: usize = 16;

/// The random bytes in front of a sealed token.
const TOKEN_SALT_LEN: usize = 32;

/// The random source of a browntls provider.
#[derive(Clone, Copy, Debug)]
pub struct Random(&'static dyn SecureRandom);

impl Random {
    /// The random source of `provider`.
    pub fn new(provider: &CryptoProvider) -> Self {
        Self(provider.secure_random)
    }
}

impl RandomSource for Random {
    fn fill(&self, out: &mut [u8]) -> Result<(), CryptoError> {
        self.0
            .fill(out)
            .map_err(|_| CryptoError::Other("the random source failed".into()))
    }
}

/// Extracts a pseudorandom key from `secret` for the use `label` names.
fn expander(
    provider: &CryptoProvider,
    label: &[u8],
    secret: &[u8],
) -> Result<Box<dyn HkdfExpander>, ConfigError> {
    if secret.len() < MIN_SECRET_LEN {
        return Err(ConfigError::SecretTooShort);
    }
    let suite = InitialSuite::new(provider)?.suite().suite;
    Ok(suite.hkdf_provider.extract_from_secret(Some(label), secret))
}

/// The key of an endpoint's stateless reset tokens (RFC 9000 §10.3.2).
///
/// Keep the secret across restarts, and share it between servers that may
/// receive each other's packets: only then can a server that lost a
/// connection's state reset it.
pub struct ResetKey(Box<dyn HkdfExpander>);

impl ResetKey {
    /// Derives the key from `secret`, at least 32 random bytes.
    pub fn new(provider: &CryptoProvider, secret: &[u8]) -> Result<Self, ConfigError> {
        expander(provider, b"bluequic stateless reset", secret).map(Self)
    }
}

impl ResetTokenKey for ResetKey {
    fn reset_token(&self, cid: &ConnectionId) -> ResetToken {
        // Shorter than one hash, which HKDF always gives.
        ResetToken::new(browntls::crypto::tls13::expand(&*self.0, &[cid.as_slice()]))
    }
}

impl fmt::Debug for ResetKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ResetKey(..)")
    }
}

/// The key of a server's address validation tokens (RFC 9000 §8.1.4).
///
/// Every token is sealed with AES-128-GCM under a key of its own, derived with
/// a random 256-bit salt that the token starts with. So the number of tokens
/// under one secret has no practical limit, and servers can share the secret
/// without coordinating nonces.
pub struct TokenKey {
    expander: Box<dyn HkdfExpander>,
    aead: &'static dyn quic::Algorithm,
    random: Random,
}

impl TokenKey {
    /// Derives the key from `secret`, at least 32 random bytes.
    pub fn new(provider: &CryptoProvider, secret: &[u8]) -> Result<Self, ConfigError> {
        Ok(Self {
            expander: expander(provider, b"bluequic address token", secret)?,
            aead: InitialSuite::new(provider)?.suite().quic,
            random: Random::new(provider),
        })
    }

    /// The AEAD key of the token with this salt. It is used for one token, so
    /// the nonce can derive from the same salt.
    fn token_aead(&self, salt: &[u8]) -> Box<dyn quic::PacketKey> {
        let block = self.expander.expand_block(&[salt]);
        let (key, rest) = block.as_ref().split_at(TOKEN_AEAD_KEY_LEN);
        self.aead
            .packet_key(AeadKey::new(key), Iv::copy(&rest[..NONCE_LEN]))
    }
}

impl AddressTokenKey for TokenKey {
    fn seal(
        &self,
        plaintext: &[u8],
        associated_data: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        let mut salt = [0; TOKEN_SALT_LEN];
        self.random.fill(&mut salt)?;
        let start = out.len();
        out.extend_from_slice(&salt);
        out.extend_from_slice(plaintext);
        let sealed = self.token_aead(&salt).encrypt_in_place(
            0,
            associated_data,
            &mut out[start + TOKEN_SALT_LEN..],
        );
        match sealed {
            Ok(tag) => {
                out.extend_from_slice(tag.as_ref());
                Ok(())
            }
            Err(_) => {
                // Leaves no plaintext behind.
                out.truncate(start);
                Err(CryptoError::Other("token encryption failed".into()))
            }
        }
    }

    fn open(&self, sealed: &[u8], associated_data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let (salt, sealed) = sealed
            .split_at_checked(TOKEN_SALT_LEN)
            .filter(|(_, sealed)| sealed.len() >= TAG_LEN)
            .ok_or(CryptoError::AuthenticationFailed)?;
        let mut token = sealed.to_vec();
        let len = self
            .token_aead(salt)
            .decrypt_in_place(0, associated_data, &mut token)
            .map_err(|_| CryptoError::AuthenticationFailed)?
            .len();
        token.truncate(len);
        Ok(token)
    }
}

impl fmt::Debug for TokenKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenKey(..)")
    }
}

#[cfg(all(test, feature = "native"))]
#[allow(clippy::unwrap_used)]
mod tests {
    use browntls::crypto::native::default_provider;

    use super::*;

    const SECRET: [u8; 32] = [7; 32];

    #[test]
    fn short_secrets_are_refused() {
        let provider = default_provider();
        let short = &SECRET[1..];
        let error = Some(ConfigError::SecretTooShort);
        assert_eq!(ResetKey::new(&provider, short).err(), error);
        assert_eq!(TokenKey::new(&provider, short).err(), error);
    }

    #[test]
    fn reset_tokens_depend_on_the_key_and_the_connection_id_alone() {
        let provider = default_provider();
        let key = |secret| ResetKey::new(&provider, secret).unwrap();
        let cid = |id: &[u8]| ConnectionId::new(id).unwrap();
        let token = key(&SECRET).reset_token(&cid(&[1, 2]));
        assert_eq!(token, key(&SECRET).reset_token(&cid(&[1, 2])));
        assert_ne!(token, key(&SECRET).reset_token(&cid(&[1, 3])));
        assert_ne!(token, key(&[8; 32]).reset_token(&cid(&[1, 2])));
    }

    #[test]
    fn address_tokens_open_only_as_they_were_sealed() {
        let provider = default_provider();
        let key = TokenKey::new(&provider, &SECRET).unwrap();
        let (mut one, mut two) = (b"prefix".to_vec(), Vec::new());
        key.seal(b"192.0.2.1", b"address", &mut one).unwrap();
        key.seal(b"192.0.2.1", b"address", &mut two).unwrap();
        let one = one.strip_prefix(b"prefix").unwrap();
        assert_ne!(one, two, "equal tokens would link connections");

        // Another server with the same secret opens it.
        let other = TokenKey::new(&provider, &SECRET).unwrap();
        assert_eq!(other.open(one, b"address").unwrap(), b"192.0.2.1");
        let failed = Err(CryptoError::AuthenticationFailed);
        assert_eq!(key.open(one, b"other"), failed);
        let stranger = TokenKey::new(&provider, &[8; 32]).unwrap();
        assert_eq!(stranger.open(one, b"address"), failed);
        for index in 0..one.len() {
            let mut changed = one.to_vec();
            changed[index] ^= 1;
            assert_eq!(key.open(&changed, b"address"), failed);
            assert_eq!(key.open(&one[..index], b"address"), failed);
        }
    }

    #[test]
    fn random_bytes_differ() {
        let random = Random::new(&default_provider());
        let (mut one, mut two) = ([0; 32], [0; 32]);
        random.fill(&mut one).unwrap();
        random.fill(&mut two).unwrap();
        assert_ne!(one, two);
    }
}
