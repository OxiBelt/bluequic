//! Extended Key Update in the cleartext handshake.
//!
//! A message has a byte for its subtype, as in
//! draft-ietf-tls-extended-key-update-14 §4, and a "key share", from which
//! anyone can compute the new keys.

use alloc::vec::Vec;

use super::keys::{checksum, packet_keys};
use super::session::{UNEXPECTED_MESSAGE, alert, malformed};
use crate::crypto::{CryptoError, KeyChange, TAG_LEN};
use crate::error::{TransportError, TransportErrorCode};
use crate::types::Side;

const REQUEST: u8 = 0;
const RESPONSE: u8 = 1;

/// The TLS alert illegal_parameter.
const ILLEGAL_PARAMETER: u8 = 47;

type Share = [u8; TAG_LEN];

/// The keys that an exchange established.
pub(super) struct NewKeys {
    secret: [u8; TAG_LEN],
    initiated: bool,
}

impl NewKeys {
    pub(super) fn into_change(self, side: Side) -> KeyChange {
        KeyChange::Extended {
            keys: packet_keys(&self.secret, side),
            initiated: self.initiated,
        }
    }
}

/// The body of a message to send, if there is one, and the keys after it.
pub(super) struct Answer {
    pub(super) body: Vec<u8>,
    pub(super) keys: Option<NewKeys>,
}

/// The exchanges of a session.
pub(super) struct Exchanges {
    is_enabled: bool,
    is_negotiated: bool,
    seed: u64,
    /// How many shares this side made.
    shares: u64,
    /// The share of the request that waits for a response.
    requested: Option<Share>,
    /// Whether a request that crossed that one was ignored.
    has_ignored: bool,
    /// Whether the peer has yet to use the keys of the last exchange.
    is_unconfirmed: bool,
    generation: u64,
    /// The secrets of the current generation and the one before it. Those of
    /// generation 0 come from the handshake.
    secret: Share,
    previous: Option<Share>,
}

impl Exchanges {
    pub(super) fn new(is_enabled: bool, seed: u64) -> Self {
        Self {
            is_enabled,
            is_negotiated: false,
            seed,
            shares: 0,
            requested: None,
            has_ignored: false,
            is_unconfirmed: false,
            generation: 0,
            secret: [0; TAG_LEN],
            previous: None,
        }
    }

    /// Offers or accepts the exchanges at the end of a message.
    pub(super) fn put_flag(&self, body: &mut Vec<u8>) {
        if self.is_enabled {
            body.push(1);
        }
    }

    /// Takes the peer's flag off the end of a message.
    pub(super) fn negotiate(&mut self, body: &mut &[u8]) {
        if let Some((1, rest)) = body.split_first() {
            *body = rest;
            self.is_negotiated = self.is_enabled;
        }
    }

    pub(super) fn is_negotiated(&self) -> bool {
        self.is_negotiated
    }

    fn new_share(&mut self, side: Side) -> Share {
        self.shares += 1;
        checksum(&[
            b"share",
            &self.seed.to_be_bytes(),
            &[side.is_client().into()],
            &self.shares.to_be_bytes(),
        ])
    }

    /// Starts an exchange.
    pub(super) fn request(&mut self, side: Side) -> Result<Answer, CryptoError> {
        if !self.is_negotiated || self.requested.is_some() || self.is_unconfirmed {
            return Err(CryptoError::NotReady);
        }
        let share = self.new_share(side);
        self.requested = Some(share);
        self.has_ignored = false;
        Ok(Answer {
            body: [&[REQUEST], share.as_slice()].concat(),
            keys: None,
        })
    }

    /// Processes the body of a message.
    pub(super) fn read(
        &mut self,
        side: Side,
        body: &[u8],
    ) -> Result<Option<Answer>, TransportError> {
        let unexpected = |reason| Err(alert(UNEXPECTED_MESSAGE, reason));
        if !self.is_negotiated {
            return unexpected("Extended Key Update was not negotiated");
        }
        let (subtype, share) = body.split_first().ok_or_else(malformed)?;
        // key_update_finish has no place in QUIC
        // (draft-ietf-quic-extended-key-update-03 §4).
        if !matches!(*subtype, REQUEST | RESPONSE) {
            return unexpected("unexpected Extended Key Update message");
        }
        if self.is_unconfirmed {
            return unexpected("a message before the last exchange is complete");
        }
        let share: Share = share
            .try_into()
            .map_err(|_| alert(ILLEGAL_PARAMETER, "key share of another length"))?;

        match (*subtype, self.requested) {
            (REQUEST, Some(own)) if own == share => unexpected("equal key shares"),
            (REQUEST, Some(_)) if self.has_ignored => unexpected("a second request"),
            // The request with the higher share counts.
            (REQUEST, Some(own)) if own > share => {
                self.has_ignored = true;
                Ok(None)
            }
            (REQUEST, _) => {
                let own = self.new_share(side);
                Ok(Some(Answer {
                    body: [&[RESPONSE], own.as_slice()].concat(),
                    keys: Some(self.advance(&share, &own, false)),
                }))
            }
            (_, Some(own)) => Ok(Some(Answer {
                body: Vec::new(),
                keys: Some(self.advance(&own, &share, true)),
            })),
            (_, None) => unexpected("a response without a request"),
        }
    }

    fn advance(&mut self, request: &Share, response: &Share, initiated: bool) -> NewKeys {
        let secret = checksum(&[b"extended", &self.secret, request, response]);
        self.requested = None;
        self.is_unconfirmed = true;
        self.generation += 1;
        self.previous = Some(core::mem::replace(&mut self.secret, secret));
        NewKeys { secret, initiated }
    }

    /// Notes that the peer uses the keys of `generation`.
    pub(super) fn confirm(&mut self, generation: u64) -> Result<(), TransportError> {
        if !self.is_unconfirmed || generation != self.generation {
            return Err(TransportError::new(
                TransportErrorCode::INTERNAL_ERROR,
                "the peer uses keys of another exchange",
            ));
        }
        self.is_unconfirmed = false;
        Ok(())
    }

    /// The exporter secret of a generation, given the secret of the handshake.
    pub(super) fn exporter_secret(
        &self,
        handshake: &Share,
        generation: u64,
    ) -> Result<Share, CryptoError> {
        let secret = match self.generation.checked_sub(generation) {
            Some(0) if self.is_negotiated => Some(&self.secret),
            Some(1) => self.previous.as_ref(),
            _ => None,
        };
        let secret = secret.ok_or(CryptoError::NotReady)?;
        Ok(checksum(&[b"exporter eku", handshake, secret]))
    }

    pub(super) fn discard_exporter(&mut self, generation: u64) {
        if self.generation.checked_sub(generation) == Some(1) {
            self.previous = None;
        }
    }
}
