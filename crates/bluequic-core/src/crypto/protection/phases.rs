//! 1-RTT packet protection keys across key updates (RFC 9001 §6).
//!
//! Sending and receiving keys move to the next generation together, whichever
//! side starts the update. The keys of the next generation always exist
//! before a packet can ask for them, so that opening a packet takes the same
//! steps whatever its Key Phase bit says (§6.3, §9.5).
//!
//! With Extended Key Update, the keys of the next generation come from an
//! exchange. Until there was one, a packet with the other Key Phase bit takes
//! the same step with the current keys.
//!
//! All paths of a connection share the keys, but each has packet numbers of
//! its own (RFC 10069 §2.4), so what depends on their order is kept per path.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use core::fmt;
use core::time::Duration;

use super::SealError;
use crate::crypto::{KeyUpdate, PacketKey, PacketKeys, TAG_LEN};
use crate::time::Instant;

#[cfg(feature = "extended-key-update")]
mod extended;

/// Packets kept back from the confidentiality limit so that the connection
/// can still be closed with AEAD_LIMIT_REACHED (RFC 9001 §6.6).
const CLOSE_RESERVE: u64 = 64;

/// A packet was protected with older keys than one with a lower number (RFC
/// 9001 §6.4).
const OLD_KEYS: &str = "older keys for a higher packet number";

/// Why a packet was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PhaseError {
    /// It did not authenticate; it is discarded.
    Authentication,
    /// It authenticated and shows that the peer broke the rules of key
    /// updates: KEY_UPDATE_ERROR, with this reason.
    KeyUpdate(&'static str),
}

/// The keys this side sends with.
struct Sending {
    key: Box<dyn PacketKey>,
    /// Packets protected with `key`.
    packets: u64,
    /// The first of them on each path.
    first: BTreeMap<u32, u64>,
}

impl Sending {
    fn new(key: Box<dyn PacketKey>) -> Self {
        Self {
            key,
            packets: 0,
            first: BTreeMap::new(),
        }
    }
}

/// The keys of one generation this side receives with.
struct Receiving {
    key: Box<dyn PacketKey>,
    /// The lowest and the highest packet number they opened on each path.
    opened: BTreeMap<u32, (u64, u64)>,
    /// Whether they opened any, also on paths that are gone.
    is_used: bool,
}

impl Receiving {
    fn new(key: Box<dyn PacketKey>) -> Self {
        Self {
            key,
            opened: BTreeMap::new(),
            is_used: false,
        }
    }

    fn on_opened(&mut self, path: u32, pn: u64) {
        self.is_used = true;
        let (lowest, highest) = self.opened.entry(path).or_insert((pn, pn));
        *lowest = pn.min(*lowest);
        *highest = pn.max(*highest);
    }

    fn lowest(&self, path: u32) -> Option<u64> {
        self.opened.get(&path).map(|range| range.0)
    }

    fn highest(&self, path: u32) -> Option<u64> {
        self.opened.get(&path).map(|range| range.1)
    }
}

#[derive(Clone, Copy)]
enum Choice {
    Previous,
    Current,
    Next,
}

/// The keys after the current ones.
pub(super) enum Upcoming {
    /// From the secrets of the current ones (RFC 9001 §6.1).
    Derived {
        next: PacketKeys,
        source: Box<dyn KeyUpdate>,
    },
    /// From an exchange of the TLS sessions, once there was one.
    #[cfg(feature = "extended-key-update")]
    Exchanged(Option<PacketKeys>),
}

impl Upcoming {
    pub(super) fn derived(mut source: Box<dyn KeyUpdate>) -> Self {
        Self::Derived {
            next: source.next_keys(),
            source,
        }
    }

    fn keys(&self) -> Option<&PacketKeys> {
        match self {
            Self::Derived { next, .. } => Some(next),
            #[cfg(feature = "extended-key-update")]
            Self::Exchanged(next) => next.as_ref(),
        }
    }

    /// Takes the keys for the next generation, if there are any.
    fn take(&mut self) -> Option<PacketKeys> {
        match self {
            Self::Derived { next, source } => Some(core::mem::replace(next, source.next_keys())),
            #[cfg(feature = "extended-key-update")]
            Self::Exchanged(next) => next.take(),
        }
    }
}

/// The 1-RTT packet protection of a connection.
pub(super) struct KeyPhases {
    /// How many key updates happened; its low bit is the Key Phase bit.
    generation: u64,
    sending: Sending,
    receiving: Receiving,
    /// Opens packets the peer sent before the last update.
    previous: Option<Receiving>,
    /// When `previous` goes. Unset until the peer used the current keys.
    previous_expires: Option<Instant>,
    upcoming: Upcoming,
    /// When the peer first acknowledged a packet of this generation.
    acknowledged: Option<Instant>,
}

/// The generations of 1-RTT keys that exist.
#[cfg(feature = "qlog")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PhasesForLog {
    pub(crate) generation: u64,
    /// Whether the peer's keys of the generation before are kept.
    pub(crate) has_previous: bool,
    /// Whether the peer uses the current generation.
    pub(crate) peer_follows: bool,
}

impl KeyPhases {
    #[cfg(feature = "qlog")]
    pub(super) fn for_log(&self) -> PhasesForLog {
        PhasesForLog {
            generation: self.generation,
            has_previous: self.previous.is_some(),
            peer_follows: self.receiving.is_used,
        }
    }

    /// Starts with the first 1-RTT keys, at key phase 0.
    pub(super) fn new(
        local: Box<dyn PacketKey>,
        remote: Box<dyn PacketKey>,
        upcoming: Upcoming,
    ) -> Self {
        Self {
            generation: 0,
            sending: Sending::new(local),
            receiving: Receiving::new(remote),
            previous: None,
            previous_expires: None,
            upcoming,
            acknowledged: None,
        }
    }

    /// The Key Phase bit of the packets sent now.
    pub(super) fn key_phase(&self) -> bool {
        self.generation & 1 == 1
    }

    /// Whether this side may start a key update: the current generation is
    /// known to the peer (RFC 9001 §6.1). The caller checks that the
    /// handshake is confirmed.
    fn peer_has_keys(&self) -> bool {
        self.generation == 0 || self.acknowledged.is_some()
    }

    /// Whether a key update may start at `now`. After an earlier one this also
    /// leaves the peer three PTOs to drop its old keys (RFC 9001 §6.5).
    pub(super) fn may_update(&self, now: Instant, pto: Duration) -> bool {
        self.derives_keys() && self.is_settled(now, pto)
    }

    fn is_settled(&self, now: Instant, pto: Duration) -> bool {
        self.generation == 0
            || self
                .acknowledged
                .is_some_and(|at| now >= at + pto.saturating_mul(3))
    }

    /// Whether this side can change the keys without the TLS session.
    fn derives_keys(&self) -> bool {
        matches!(self.upcoming, Upcoming::Derived { .. })
    }

    /// Moves both directions to the next generation. The old receiving keys
    /// stay until the peer follows, and three PTOs longer.
    ///
    /// Does nothing if there are no keys for it.
    pub(super) fn update(&mut self) {
        let Some(keys) = self.upcoming.take() else {
            return;
        };
        self.sending = Sending::new(keys.local);
        let old = core::mem::replace(&mut self.receiving, Receiving::new(keys.remote));
        self.previous = Some(old);
        self.previous_expires = None;
        self.acknowledged = None;
        self.generation += 1;
    }

    /// Starts a key update when the current keys near their confidentiality
    /// limit and the peer is ready for one (RFC 9001 §6.6).
    pub(super) fn update_for_limit(&mut self) {
        if self.derives_keys() && self.nears_limit() && self.peer_has_keys() {
            self.update();
        }
    }

    /// Whether the current keys should be replaced before they reach their
    /// confidentiality limit.
    fn nears_limit(&self) -> bool {
        let limit = self.sending.key.confidentiality_limit();
        self.sending.packets >= limit - limit / 4
    }

    /// Whether few packets are left under the current keys and no key update
    /// can replace them. `confirmed` is whether the handshake is.
    pub(super) fn is_limit_near(&self, confirmed: bool) -> bool {
        let limit = self.sending.key.confidentiality_limit();
        self.sending.packets >= limit.saturating_sub(CLOSE_RESERVE)
            && !(confirmed && self.derives_keys() && self.peer_has_keys())
    }

    /// Pretends that the current keys sealed this many packets.
    #[cfg(all(test, feature = "testing"))]
    pub(super) fn set_sealed(&mut self, packets: u64) {
        self.sending.packets = packets;
    }

    /// The integrity limit of the AEAD.
    pub(super) fn integrity_limit(&self) -> u64 {
        self.receiving.key.integrity_limit()
    }

    /// Protects the payload of packet `pn` of `path`.
    pub(super) fn seal(
        &mut self,
        path: u32,
        pn: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<[u8; TAG_LEN], SealError> {
        if self.sending.packets >= self.sending.key.confidentiality_limit() {
            return Err(SealError::LimitReached);
        }
        self.sending.packets += 1;
        self.sending.first.entry(path).or_insert(pn);
        self.sending
            .key
            .seal_in_place_on_path(path, pn, header, payload)
            .map_err(SealError::Crypto)
    }

    /// Opens packet `pn` of `path`, whose Key Phase bit is `phase`, and returns
    /// the length of the plaintext at the front of `payload` and the generation
    /// of the keys that opened it.
    pub(super) fn open(
        &mut self,
        (path, pn): (u32, u64),
        phase: bool,
        header: &[u8],
        payload: &mut [u8],
        (now, pto): (Instant, Duration),
    ) -> Result<(usize, u64), PhaseError> {
        // RFC 9001 §6.5: the bit alone does not tell the previous generation
        // from the next one; packet numbers do. On a path without packets of
        // the current generation it is most likely the previous one, which goes
        // before the peer should update again (RFC 10069 §2.5).
        let lowest = self.receiving.lowest(path);
        let older = lowest.is_none_or(|lowest| pn < lowest);
        let (mut choice, key) = match (&self.previous, self.upcoming.keys()) {
            _ if phase == self.key_phase() => (Choice::Current, &self.receiving.key),
            (Some(previous), _) if older => (Choice::Previous, &previous.key),
            (_, Some(next)) => (Choice::Next, &next.remote),
            // The peer may have changed the bit alone.
            (_, None) => (Choice::Next, &self.receiving.key),
        };
        // A peer that does not wait as long may have updated again already.
        let other = self.upcoming.keys().filter(|_| lowest.is_none());
        let other = other.filter(|_| matches!(choice, Choice::Previous));
        let other = other.map(|next| (&next.remote, payload.to_vec()));
        let mut result = key.open_in_place_on_path(path, pn, header, payload);
        if result.is_err()
            && let Some((key, copy)) = other
        {
            payload.copy_from_slice(&copy);
            choice = Choice::Next;
            result = key.open_in_place_on_path(path, pn, header, payload);
        }
        let len = result.map_err(|_| PhaseError::Authentication)?;
        let expiry = now + pto.saturating_mul(3);

        match choice {
            Choice::Current => {
                // RFC 9001 §6.4: no packet uses older keys than a packet with
                // a lower number.
                let previous = self.previous.as_ref().and_then(|p| p.highest(path));
                if previous.is_some_and(|highest| pn < highest) {
                    return Err(PhaseError::KeyUpdate(OLD_KEYS));
                }
                if self.previous.is_some() {
                    self.previous_expires.get_or_insert(expiry);
                }
                self.receiving.on_opened(path, pn);
            }
            Choice::Previous => {
                if let Some(previous) = &mut self.previous {
                    previous.on_opened(path, pn);
                }
                return Ok((len, self.generation - 1));
            }
            Choice::Next => {
                #[cfg(feature = "extended-key-update")]
                if self.upcoming.keys().is_none() {
                    return Err(PhaseError::KeyUpdate(extended::WITHOUT_EXCHANGE));
                }
                if (self.receiving.highest(path)).is_some_and(|highest| pn < highest) {
                    return Err(PhaseError::KeyUpdate(OLD_KEYS));
                }
                // RFC 9001 §6.2: a second update, although nothing was sent
                // under the keys of the first that could acknowledge it.
                if self.generation > 0 && self.sending.packets == 0 {
                    return Err(PhaseError::KeyUpdate(
                        "two key updates without an acknowledgment",
                    ));
                }
                self.update();
                self.previous_expires = Some(expiry);
                self.receiving.on_opened(path, pn);
            }
        }
        Ok((len, self.generation))
    }

    /// Notes an acknowledgment of packets of `path` up to `largest`, received in
    /// a packet opened with the keys of `generation`. An error is the reason of
    /// a KEY_UPDATE_ERROR.
    pub(super) fn on_ack_received(
        &mut self,
        (path, largest): (u32, u64),
        generation: u64,
        now: Instant,
    ) -> Result<(), &'static str> {
        let first = self.sending.first.get(&path);
        if first.is_none_or(|first| largest < *first) {
            return Ok(());
        }
        // RFC 9001 §6.2: the peer opened a packet of the new generation, so
        // it had to update its own keys before acknowledging it.
        if generation < self.generation {
            return Err("acknowledgment under keys older than those it acknowledges");
        }
        self.acknowledged.get_or_insert(now);
        Ok(())
    }

    /// Drops what is kept of the packet numbers of `path`.
    pub(super) fn forget_path(&mut self, path: u32) {
        self.sending.first.remove(&path);
        self.receiving.opened.remove(&path);
        if let Some(previous) = &mut self.previous {
            previous.opened.remove(&path);
        }
    }

    /// When [`Self::expire`] has something to do.
    pub(super) fn expiry(&self) -> Option<Instant> {
        self.previous_expires
    }

    /// Drops the previous receiving keys once their time is over.
    pub(super) fn expire(&mut self, now: Instant) {
        if self.previous_expires.is_some_and(|at| now >= at) {
            self.previous = None;
            self.previous_expires = None;
        }
    }
}

impl fmt::Debug for KeyPhases {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPhases")
            .field("generation", &self.generation)
            .field("sent", &self.sending.packets)
            .field("acknowledged", &self.acknowledged)
            .field("previous", &self.previous.is_some())
            .finish_non_exhaustive()
    }
}

#[cfg(all(test, feature = "testing"))]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests;
