//! Who chooses the connection IDs that an endpoint issues.

use crate::cid::ConnectionId;
use crate::crypto::{CryptoError, RandomSource};

/// Chooses the connection IDs that an endpoint issues, instead of drawing them
/// at random, see [`Endpoint::set_connection_ids`].
///
/// This is for connection IDs that carry something, such as the server that a
/// load balancer should route to. An observer must learn nothing from them:
/// neither that two belong to the same connection (RFC 9000 §5.1), nor what
/// they carry.
///
/// [`Endpoint::set_connection_ids`]: crate::Endpoint::set_connection_ids
pub trait ConnectionIdGenerator: Send + Sync {
    /// The length of every connection ID, which never changes.
    fn connection_id_len(&self) -> usize;

    /// A new connection ID. `random` is the endpoint's random source.
    ///
    /// The endpoint asks again if it has issued this one already.
    fn generate(&mut self, random: &dyn RandomSource) -> Result<ConnectionId, CryptoError>;

    /// Whether a connection may have more than one connection ID at a time.
    ///
    /// If not, a peer gets one in the handshake, one for the
    /// [preferred address](crate::ServerConfig::preferred_address), and one
    /// each time [`Endpoint::renew_ids`] replaces them. A server then asks its
    /// clients not to migrate, which they cannot do without being linked.
    ///
    /// [`Endpoint::renew_ids`]: crate::Endpoint::renew_ids
    fn has_spares(&self) -> bool {
        true
    }

    /// How many more connection IDs there can be, if there is a limit that
    /// matters. Before it reaches zero, the endpoint needs another generator.
    fn remaining(&self) -> Option<u64> {
        None
    }
}
