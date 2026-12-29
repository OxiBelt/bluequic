//! Connection IDs that a load balancer can route by (QUIC-LB,
//! draft-ietf-quic-load-balancers-22).
//!
//! A server puts its [`ServerId`] into every connection ID it issues. A load
//! balancer with the same [`Config`] reads it, so packets reach the server
//! also after the client's address changed.
//!
//! * [`Generator`] is the server's side: a [`ConnectionIdGenerator`] for
//!   [`Endpoint::set_connection_ids`].
//! * [`Decoder`] is the load balancer's. It finds the server ID; what to do
//!   with packets that have none (§4) is up to the load balancer.
//!
//! With a key, connection IDs look random to everyone else. Without one, an
//! observer can tell which server a connection goes to (§8), and connections
//! get one connection ID at a time.
//!
//! # Changing the configuration
//!
//! Load balancers get a new configuration first, under a [`ConfigId`] that no
//! connection uses any more (§3.1). Servers then call
//! [`Endpoint::set_connection_ids`] with a generator for it, and
//! [`Endpoint::renew_ids`] for each of their connections. A server that lost
//! its configuration uses [`Generator::unroutable`].
//!
//! A server ID that appears in connection IDs without a key must not be used
//! under a configuration with one (§8.7).
//!
//! [`Endpoint::set_connection_ids`]: crate::Endpoint::set_connection_ids
//! [`Endpoint::renew_ids`]: crate::Endpoint::renew_ids

use alloc::sync::Arc;
use core::fmt;

use crate::cid::{ConnectionId, MAX_CID_LEN};
use crate::cid_generator::ConnectionIdGenerator;
use crate::crypto::{CryptoError, RandomSource};

mod cipher;

/// The length of the server ID and the nonce together is at most this: a
/// connection ID without its first octet.
const MAX_PAYLOAD: usize = MAX_CID_LEN - 1;
/// The shortest nonce (§5.3).
const MIN_NONCE: usize = 4;
/// The configuration rotation bits of a connection ID that is not routable
/// (§3.2).
const UNROUTABLE: u8 = 0b111;
/// The shortest connection ID that is not routable (§3.2).
const MIN_UNROUTABLE: usize = 8;

/// AES-128 on one block (§5.4), with a key that servers and load balancers
/// share.
pub trait BlockCipher: Send + Sync {
    /// Encrypts a block in place.
    fn encrypt(&self, block: &mut [u8; 16]);

    /// Decrypts a block in place.
    fn decrypt(&self, block: &mut [u8; 16]);
}

/// Which configuration a connection ID was made with: 0 to 6 (§3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConfigId(u8);

impl ConfigId {
    /// How many there are.
    pub const COUNT: usize = 7;

    /// The configuration ID with this value, if there is one.
    pub const fn new(id: u8) -> Option<Self> {
        if id < UNROUTABLE {
            Some(Self(id))
        } else {
            None
        }
    }

    /// The value.
    pub const fn into_u8(self) -> u8 {
        self.0
    }
}

/// The identity of a server behind a load balancer: 1 to 15 bytes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServerId {
    // Bytes past `len` are zero. The length comes last, so that the order is
    // the one of the bytes.
    bytes: [u8; Self::MAX_LEN],
    len: u8,
}

impl ServerId {
    /// The longest server ID: the shortest nonce has to fit too.
    pub const MAX_LEN: usize = MAX_PAYLOAD - MIN_NONCE;

    /// Copies a server ID, or returns `None` if its length is not allowed.
    pub fn new(id: &[u8]) -> Option<Self> {
        let mut bytes = [0; Self::MAX_LEN];
        bytes.get_mut(..id.len())?.copy_from_slice(id);
        let len = id.len() as u8;
        (len > 0).then_some(Self { bytes, len })
    }

    /// The bytes of the server ID.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl fmt::Debug for ServerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerId(")?;
        for byte in self.as_slice() {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

/// Why a configuration cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidConfig {
    /// A server ID has 1 to 15 bytes, and the one of a server the length that
    /// the configuration names.
    ServerIdLength,
    /// A nonce has at least 4 bytes, and with the server ID at most 19.
    NonceLength,
    /// The connection IDs are too short for server ID and nonce, or longer
    /// than 20 bytes. Those that are not routable have at least 8.
    ConnectionIdLength,
}

impl fmt::Display for InvalidConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ServerIdLength => "the length of the server ID is wrong",
            Self::NonceLength => "the length of the nonce is wrong",
            Self::ConnectionIdLength => "the length of the connection IDs is wrong",
        })
    }
}

impl core::error::Error for InvalidConfig {}

/// What servers and load balancers agree on (§5.3).
#[derive(Clone)]
pub struct Config {
    id: ConfigId,
    server_id_len: usize,
    nonce_len: usize,
    cipher: Option<Arc<dyn BlockCipher>>,
}

impl Config {
    /// Creates a configuration. Without a `key`, everyone can read the server
    /// ID.
    ///
    /// Load balancers may know another split between server ID and nonce than
    /// a server, but the sum must be the same.
    pub fn new(
        id: ConfigId,
        server_id_len: usize,
        nonce_len: usize,
        key: Option<Arc<dyn BlockCipher>>,
    ) -> Result<Self, InvalidConfig> {
        if server_id_len == 0 || server_id_len > ServerId::MAX_LEN {
            return Err(InvalidConfig::ServerIdLength);
        }
        if !(MIN_NONCE..=MAX_PAYLOAD - server_id_len).contains(&nonce_len) {
            return Err(InvalidConfig::NonceLength);
        }
        Ok(Self {
            id,
            server_id_len,
            nonce_len,
            cipher: key,
        })
    }

    /// The configuration ID.
    pub const fn id(&self) -> ConfigId {
        self.id
    }

    /// The length of a connection ID with nothing but what this needs.
    pub const fn min_connection_id_len(&self) -> usize {
        1 + self.payload_len()
    }

    const fn payload_len(&self) -> usize {
        self.server_id_len + self.nonce_len
    }
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("id", &self.id)
            .field("server_id_len", &self.server_id_len)
            .field("nonce_len", &self.nonce_len)
            .field("has_key", &self.cipher.is_some())
            .finish()
    }
}

/// Makes the connection IDs of one server.
///
/// With a key, no nonce may be used twice under one configuration and server ID
/// (§8.6), so the nonces count up from a random one. Two generators, as of two
/// endpoints or before and after a restart, start at different random ones, and
/// their ranges may overlap. Two connections could then get the same
/// connection ID, and with a common reset key the same stateless reset token.
/// So with nonces of less than 8 bytes, give each generator a server ID of its
/// own, and take a new configuration after a restart.
///
/// Every connection ID takes a nonce, and clients decide how many they need:
/// each attempt to connect takes some, and so does each connection ID that a
/// client retires. Nonces of 4 bytes last only for small deployments. When
/// all are used, the connection IDs are no longer routable; §3.2 recommends
/// that such connection IDs have at least 8 bytes. [`remaining`] tells how many
/// nonces are left; change the configuration in time.
///
/// [`remaining`]: ConnectionIdGenerator::remaining
pub struct Generator {
    /// `None` if the connection IDs are not routable.
    routing: Option<(Config, ServerId)>,
    connection_id_len: usize,
    encodes_len: bool,
    /// The next nonce, and how many are left. Used with a key only.
    nonce: [u8; MAX_PAYLOAD],
    remaining: u64,
}

impl Generator {
    /// A generator for the server `server_id`.
    ///
    /// Connection IDs have `connection_id_len` bytes, which must be the
    /// [length](crate::EndpointConfig::connection_id_len) of those of the
    /// endpoint. What server ID and nonce leave is filled with random bytes.
    /// All servers of a configuration must use the same length.
    pub fn new(
        config: Config,
        server_id: ServerId,
        connection_id_len: usize,
        random: &dyn RandomSource,
    ) -> Result<Self, GeneratorError> {
        if server_id.as_slice().len() != config.server_id_len {
            return Err(InvalidConfig::ServerIdLength.into());
        }
        if !(config.min_connection_id_len()..=MAX_CID_LEN).contains(&connection_id_len) {
            return Err(InvalidConfig::ConnectionIdLength.into());
        }
        let mut nonce = [0; MAX_PAYLOAD];
        random.fill(&mut nonce[..config.nonce_len])?;
        // More than 2^64 are never used up.
        let bits = 8 * config.nonce_len as u32;
        let remaining = 1u64.checked_shl(bits).unwrap_or(u64::MAX);
        Ok(Self {
            routing: Some((config, server_id)),
            connection_id_len,
            encodes_len: false,
            nonce,
            remaining,
        })
    }

    /// A generator for a server without a configuration (§3.2). Load balancers
    /// route its connections by their addresses, so a peer gets one connection
    /// ID at a time.
    pub fn unroutable(connection_id_len: usize) -> Result<Self, InvalidConfig> {
        if !(MIN_UNROUTABLE..=MAX_CID_LEN).contains(&connection_id_len) {
            return Err(InvalidConfig::ConnectionIdLength);
        }
        Ok(Self {
            routing: None,
            connection_id_len,
            encodes_len: true,
            nonce: [0; MAX_PAYLOAD],
            remaining: u64::MAX,
        })
    }

    /// Has the first octet tell the length of the connection ID, for hardware
    /// that needs it (§3.3). Otherwise those bits are random. All servers of a
    /// configuration should do the same.
    #[must_use]
    pub fn encode_length(mut self) -> Self {
        self.encodes_len = true;
        self
    }

    fn first_octet(&self, config_bits: u8, encodes_len: bool, random: u8) -> u8 {
        // At most 19, which fits into five bits.
        let len = self.connection_id_len as u8 - 1;
        let low = if encodes_len { len } else { random & 0x1f };
        config_bits << 5 | low
    }

    /// Whether every nonce was used.
    fn is_exhausted(&self) -> bool {
        self.remaining == 0
    }
}

impl fmt::Debug for Generator {
    /// Leaves out the nonce, because the encryption is weaker against those who
    /// know it (§8.7).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Generator")
            .field("routing", &self.routing)
            .field("connection_id_len", &self.connection_id_len)
            .field("encodes_len", &self.encodes_len)
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}

impl ConnectionIdGenerator for Generator {
    fn connection_id_len(&self) -> usize {
        self.connection_id_len
    }

    fn generate(&mut self, random: &dyn RandomSource) -> Result<ConnectionId, CryptoError> {
        let mut bytes = [0; MAX_CID_LEN];
        let id = &mut bytes[..self.connection_id_len];
        random.fill(id)?;
        let routing = self.routing.as_ref().filter(|_| !self.is_exhausted());
        if let Some((config, server_id)) = routing {
            id[0] = self.first_octet(config.id.0, self.encodes_len, id[0]);
            let payload = &mut id[1..config.min_connection_id_len()];
            let (server_part, nonce_part) = payload.split_at_mut(config.server_id_len);
            server_part.copy_from_slice(server_id.as_slice());
            // Without a key the nonce stays random: a counter would link
            // connection IDs (§8.6).
            if let Some(cipher) = &config.cipher {
                let nonce = &mut self.nonce[..config.nonce_len];
                nonce_part.copy_from_slice(nonce);
                for byte in nonce.iter_mut().rev() {
                    *byte = byte.wrapping_add(1);
                    if *byte != 0 {
                        break;
                    }
                }
                self.remaining -= 1;
                cipher::encrypt(&**cipher, payload);
            }
        } else {
            id[0] = self.first_octet(UNROUTABLE, true, 0);
        }
        ConnectionId::new(id).map_err(|_| CryptoError::Other("connection ID too long".into()))
    }

    fn has_spares(&self) -> bool {
        // §3.2 and §8: with others the peer could migrate, but it would not
        // reach this server or be linked.
        let has_key = matches!(&self.routing, Some((config, _)) if config.cipher.is_some());
        has_key && !self.is_exhausted()
    }

    fn remaining(&self) -> Option<u64> {
        let (config, _) = self.routing.as_ref()?;
        config.cipher.as_ref().map(|_| self.remaining)
    }
}

/// Why there is no [`Generator`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum GeneratorError {
    /// The configuration does not fit.
    Config(InvalidConfig),
    /// The random source failed.
    Crypto(CryptoError),
}

impl fmt::Display for GeneratorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(error) => error.fmt(f),
            Self::Crypto(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for GeneratorError {}

impl From<InvalidConfig> for GeneratorError {
    fn from(error: InvalidConfig) -> Self {
        Self::Config(error)
    }
}

impl From<CryptoError> for GeneratorError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

/// Why a connection ID does not tell its server (§4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unroutable {
    /// There is no active configuration with the ID it names.
    NoConfig,
    /// It is too short for its configuration.
    TooShort,
}

impl fmt::Display for Unroutable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoConfig => "the connection ID names no active configuration",
            Self::TooShort => "the connection ID is too short for its configuration",
        })
    }
}

impl core::error::Error for Unroutable {}

/// Reads the server IDs in connection IDs, as a load balancer does.
#[derive(Clone, Debug, Default)]
pub struct Decoder {
    configs: [Option<Config>; ConfigId::COUNT],
}

impl Decoder {
    /// A decoder without any configuration.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a configuration, and returns the one it replaces.
    pub fn insert(&mut self, config: Config) -> Option<Config> {
        self.slot(config.id).replace(config)
    }

    /// Removes a configuration that no connection uses any more.
    pub fn remove(&mut self, id: ConfigId) -> Option<Config> {
        self.slot(id).take()
    }

    fn slot(&mut self, id: ConfigId) -> &mut Option<Config> {
        &mut self.configs[usize::from(id.0)]
    }

    /// The server that issued a Destination Connection ID.
    ///
    /// For a long header, `id` is the whole field. A short header does not tell
    /// the length of the connection ID, so there it can be everything after the
    /// first byte of the packet.
    ///
    /// Clients invent the connection ID of their first packets, and nothing
    /// tells those apart: the result may name a server that does not exist.
    /// Such a packet is not routable either (§4.1).
    pub fn server_id(&self, id: &[u8]) -> Result<ServerId, Unroutable> {
        let (first, rest) = id.split_first().ok_or(Unroutable::TooShort)?;
        let config = self.configs.get(usize::from(first >> 5));
        let config = config.and_then(Option::as_ref);
        let config = config.ok_or(Unroutable::NoConfig)?;
        let len = config.payload_len();
        let mut payload = [0; MAX_PAYLOAD];
        let payload = &mut payload[..len];
        payload.copy_from_slice(rest.get(..len).ok_or(Unroutable::TooShort)?);
        if let Some(cipher) = &config.cipher {
            cipher::decrypt(&**cipher, payload, config.server_id_len);
        }
        ServerId::new(&payload[..config.server_id_len]).ok_or(Unroutable::TooShort)
    }
}

#[cfg(test)]
pub(crate) mod tests;
