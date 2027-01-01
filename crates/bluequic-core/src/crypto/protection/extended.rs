//! Extended Key Update (draft-ietf-quic-extended-key-update-03).

use core::time::Duration;

use super::PacketProtection;
use crate::crypto::PacketKeys;
use crate::error::{TransportError, TransportErrorCode};
use crate::time::Instant;

impl PacketProtection {
    /// Whether both sides negotiated Extended Key Update, as far as the 1-RTT
    /// keys tell: then only an exchange of the TLS sessions changes them (§3),
    /// whose result comes with [`Self::install_keys`].
    pub fn uses_extended_key_update(&self) -> bool {
        self.one_rtt
            .as_ref()
            .is_some_and(|keys| keys.phases.needs_exchanges())
    }

    pub(super) fn on_exchange(
        &mut self,
        keys: PacketKeys,
        initiated: bool,
    ) -> Result<(), TransportError> {
        let one_rtt = self.one_rtt.as_mut().ok_or_else(|| {
            TransportError::new(
                TransportErrorCode::INTERNAL_ERROR,
                "Extended Key Update without 1-RTT keys",
            )
        })?;
        one_rtt.phases.on_exchange(keys, initiated)
    }

    /// How many key updates preceded the 1-RTT keys that this side sends with.
    pub fn key_generation(&self) -> u64 {
        self.one_rtt
            .as_ref()
            .map_or(0, |keys| keys.phases.generation())
    }

    /// The latest of these generations that the peer sent a packet with.
    pub fn peer_key_generation(&self) -> u64 {
        self.one_rtt
            .as_ref()
            .map_or(0, |keys| keys.phases.peer_generation())
    }

    /// From when on this side may start an exchange, if that is known: after
    /// the peer acknowledged the current keys (§5, Figure 1) and had three
    /// probe timeouts to drop the previous ones, as RFC 9001 §6.5 has it.
    pub fn extended_key_update_permitted_at(&self, pto: Duration) -> Option<Instant> {
        let keys = self.one_rtt.as_ref().filter(|_| self.confirmed)?;
        keys.phases.exchange_permitted_at(pto)
    }

    /// Whether the 1-RTT keys near their usage limit, so that an exchange
    /// should replace them (RFC 9001 §6.6).
    pub fn needs_extended_key_update(&self) -> bool {
        self.one_rtt
            .as_ref()
            .is_some_and(|keys| keys.phases.needs_exchange())
    }

    /// Pretends that the current 1-RTT keys sealed this many packets.
    #[cfg(all(test, feature = "testing"))]
    pub(crate) fn set_sealed(&mut self, packets: u64) {
        if let Some(keys) = &mut self.one_rtt {
            keys.phases.set_sealed(packets);
        }
    }
}
