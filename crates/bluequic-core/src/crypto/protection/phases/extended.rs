//! Key phases whose keys come from Extended Key Update
//! (draft-ietf-quic-extended-key-update-03 §5).

use alloc::boxed::Box;
use core::time::Duration;

use super::{KeyPhases, Source};
use crate::crypto::KeyUpdate;
use crate::error::{TransportError, TransportErrorCode};
use crate::time::Instant;

/// The peer changed the Key Phase bit by itself (§5).
pub(super) const WITHOUT_EXCHANGE: &str = "key update without an Extended Key Update exchange";
/// The peer had no acknowledgment that permits another exchange (§5, Figure
/// 1), so it did not know whether this side has the current keys. That is an
/// unexpected_message (draft-ietf-tls-extended-key-update-14 §14.3).
fn too_soon() -> TransportError {
    TransportError::new(
        TransportErrorCode::crypto(10),
        "Extended Key Update before the last one is complete",
    )
}

impl KeyPhases {
    /// Permits no more key updates but those from an exchange (§3).
    pub(in crate::crypto::protection) fn require_exchange(&mut self) {
        // This drops the secrets of the current keys.
        self.source = Source::Exchanged { after: None };
    }

    /// Whether the peer may change to the next keys.
    pub(super) fn may_follow(&self) -> bool {
        !matches!(self.source, Source::Exchanged { after: None })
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
        match (&self.source, self.acknowledged) {
            (Source::Exchanged { after: None }, _) if self.generation == 0 => {
                Some(Instant::from_origin(Duration::ZERO))
            }
            (Source::Exchanged { after: None }, Some(at)) => Some(at + pto.saturating_mul(3)),
            _ => None,
        }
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
        mut source: Box<dyn KeyUpdate>,
        initiated: bool,
    ) -> Result<(), TransportError> {
        // The peer may ask again once a packet under the current keys was
        // acknowledged to it. It opened that under the current keys, and so
        // sent its request, which arrived by now, under them too.
        let is_complete = self.generation == 0 || self.receiving.lowest.is_some();
        match &mut self.source {
            Source::Exchanged { after } if after.is_none() && is_complete => {
                self.next = source.next_keys();
                *after = Some(source.next_keys());
            }
            Source::Exchanged { .. } => return Err(too_soon()),
            Source::Derived(_) => {
                return Err(TransportError::new(
                    TransportErrorCode::INTERNAL_ERROR,
                    "Extended Key Update was not negotiated",
                ));
            }
        }
        if initiated {
            self.update();
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "testing"))]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests;
