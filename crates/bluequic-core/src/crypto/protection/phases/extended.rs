//! Key phases whose keys come from Extended Key Update
//! (draft-ietf-quic-extended-key-update-03 §5).

use core::time::Duration;

use super::{KeyPhases, Upcoming};
use crate::crypto::PacketKeys;
use crate::error::{TransportError, TransportErrorCode};
use crate::time::Instant;

/// The peer changed the Key Phase bit by itself (§5).
pub(super) const WITHOUT_EXCHANGE: &str = "key update without an Extended Key Update exchange";

impl KeyPhases {
    /// Whether keys change only through an exchange.
    pub(in crate::crypto::protection) fn needs_exchanges(&self) -> bool {
        !self.derives_keys()
    }

    /// The latest generation that the peer sent packets with.
    pub(in crate::crypto::protection) fn peer_generation(&self) -> u64 {
        if self.receiving.lowest.is_some() {
            self.generation
        } else {
            self.generation.saturating_sub(1)
        }
    }

    /// How many key updates happened.
    pub(in crate::crypto::protection) fn generation(&self) -> u64 {
        self.generation
    }

    /// From when on this side may start an exchange: three PTOs after the peer
    /// acknowledged the current keys, so that it has dropped the previous
    /// ones. `None` while it has not, or while the next keys wait for the
    /// peer to use them.
    pub(in crate::crypto::protection) fn exchange_permitted_at(
        &self,
        pto: Duration,
    ) -> Option<Instant> {
        if !matches!(self.upcoming, Upcoming::Exchanged(None)) {
            return None;
        }
        if self.generation == 0 {
            return Some(Instant::from_origin(Duration::ZERO));
        }
        self.acknowledged.map(|at| at + pto.saturating_mul(3))
    }

    /// Whether the current keys should be replaced before they reach their
    /// confidentiality limit.
    pub(in crate::crypto::protection) fn needs_exchange(&self) -> bool {
        !self.derives_keys() && self.nears_limit()
    }

    /// Takes the keys that an exchange established. The side that `initiated`
    /// it uses them at once, the other one when a packet of the peer does. An
    /// error closes the connection.
    pub(in crate::crypto::protection) fn on_exchange(
        &mut self,
        keys: PacketKeys,
        initiated: bool,
    ) -> Result<(), TransportError> {
        // The session allows no exchange before the last one is complete.
        let Upcoming::Exchanged(next @ None) = &mut self.upcoming else {
            return Err(TransportError::new(
                TransportErrorCode::INTERNAL_ERROR,
                "Extended Key Update out of turn",
            ));
        };
        *next = Some(keys);
        if initiated {
            self.update();
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "testing"))]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests;
