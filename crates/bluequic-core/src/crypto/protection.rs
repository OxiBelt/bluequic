//! The packet protection state of a connection (RFC 9001 §4.9, §5, §6).

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use core::fmt;
use core::time::Duration;

use super::{
    CryptoError, DirectionalKeys, EncryptionLevel, HeaderKey, KeyChange, Keys, PacketKey,
    SAMPLE_LEN, TAG_LEN,
};
use crate::error::{TransportError, TransportErrorCode};
use crate::time::Instant;
use crate::types::Side;

#[cfg(feature = "extended-key-update")]
mod extended;
mod phases;

#[cfg(feature = "qlog")]
pub(crate) use phases::PhasesForLog;
use phases::{KeyPhases, PhaseError, Upcoming};

/// The length of the longest encoded packet number, which the position of the
/// header protection sample assumes (RFC 9001 §5.4.2).
const MAX_PN_LEN: usize = 4;

/// Why a received packet could not be opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// The keys may still come: the packet can be kept for later (RFC 9001
    /// §4.1.4, §5.7). It is unchanged.
    KeysNotReady,
    /// The keys are discarded or will never exist: the packet is dropped.
    KeysUnavailable,
    /// The packet is too short to hold a header protection sample: it is
    /// dropped (RFC 9001 §5.4.2).
    TooShort,
    /// The packet is not genuine: it is dropped.
    AuthenticationFailed,
    /// The connection must close with this error.
    Fatal(TransportError),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeysNotReady => f.write_str("the packet's keys are not available yet"),
            Self::KeysUnavailable => f.write_str("the packet's keys are not available any more"),
            Self::TooShort => f.write_str("the packet is too short to be protected"),
            Self::AuthenticationFailed => f.write_str("the packet failed authentication"),
            Self::Fatal(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for OpenError {}

/// Why a packet could not be protected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealError {
    /// There are no keys to send with at this level.
    NoKeys,
    /// The packet must be padded: header protection needs four bytes of
    /// packet number and payload together, besides the tag (RFC 9001 §5.4.2).
    TooShort,
    /// The keys have protected as many packets as they may (RFC 9001 §6.6).
    LimitReached,
    /// The packet number is not above the ones sent before in its packet
    /// number space. Another packet with a number would reuse the AEAD nonce
    /// (RFC 9000 §12.3, RFC 9001 §5.3).
    PacketNumberReused,
    /// The implementation of the keys failed.
    Crypto(CryptoError),
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoKeys => f.write_str("no keys to send with at this encryption level"),
            Self::TooShort => f.write_str("the packet is too short to be protected"),
            Self::LimitReached => f.write_str("the keys reached their usage limit"),
            Self::PacketNumberReused => f.write_str("the packet number was used before"),
            Self::Crypto(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for SealError {}

/// What removing header protection revealed. Nothing of it is authenticated
/// before [`PacketProtection::open`] succeeds.
#[derive(Clone, Copy)]
pub struct UnprotectedHeader {
    level: EncryptionLevel,
    first: u8,
    pn_offset: usize,
    truncated_pn: u32,
    /// Whether the keys were the second pair of Initial keys.
    is_other_initial: bool,
}

impl UnprotectedHeader {
    /// The encoded packet number: the low bits of the full one.
    pub fn truncated_packet_number(&self) -> u32 {
        self.truncated_pn
    }

    /// The length of the encoded packet number, 1 to 4 bytes.
    pub fn packet_number_len(&self) -> usize {
        usize::from(self.first & 0x03) + 1
    }

    /// The Key Phase bit of a short header.
    fn key_phase(&self) -> bool {
        self.first & KEY_PHASE != 0
    }

    /// Whether the reserved bits are zero, as they must be (RFC 9000 §17.2,
    /// §17.3.1).
    fn reserved_bits_valid(&self) -> bool {
        let reserved = if self.first & 0x80 == 0 { 0x18 } else { 0x0c };
        self.first & reserved == 0
    }
}

impl fmt::Debug for UnprotectedHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnprotectedHeader")
            .field("level", &self.level)
            .finish_non_exhaustive()
    }
}

/// The Key Phase bit of a short header (RFC 9000 §17.3.1).
const KEY_PHASE: u8 = 0x04;

/// An opened packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenedPacket {
    /// Where the plaintext payload is in the packet.
    pub payload: core::ops::Range<usize>,
    /// How many key updates preceded the keys that opened the packet, for
    /// [`PacketProtection::on_ack_received`]. Zero except for 1-RTT packets.
    pub key_generation: u64,
}

/// Keys that never change, for one direction.
struct SealingKeys {
    keys: DirectionalKeys,
    sealed: u64,
}

impl SealingKeys {
    fn new(keys: DirectionalKeys) -> Self {
        Self { keys, sealed: 0 }
    }

    fn seal(&mut self, pn: u64, header: &[u8], payload: &mut [u8]) -> Result<Tag, SealError> {
        if self.sealed >= self.keys.packet.confidentiality_limit() {
            return Err(SealError::LimitReached);
        }
        self.sealed += 1;
        self.keys
            .packet
            .seal_in_place(pn, header, payload)
            .map_err(SealError::Crypto)
    }
}

type Tag = [u8; TAG_LEN];

/// The keys of the Initial or the Handshake level.
struct LevelKeys {
    local: SealingKeys,
    remote: DirectionalKeys,
}

impl LevelKeys {
    fn new(keys: Keys) -> Self {
        Self {
            local: SealingKeys::new(keys.local),
            remote: keys.remote,
        }
    }
}

/// The 0-RTT keys, which a client only sends and a server only receives with
/// (RFC 9001 §5.6).
enum ZeroRttKeys {
    Client(SealingKeys),
    Server {
        keys: DirectionalKeys,
        /// When the keys go: set by the first 1-RTT packet (§4.9.3).
        expires: Option<Instant>,
    },
}

/// The 1-RTT keys. Header protection stays across key updates.
struct OneRttKeys {
    local_header: Box<dyn HeaderKey>,
    remote_header: Box<dyn HeaderKey>,
    phases: KeyPhases,
}

/// The packet protection of one connection.
///
/// It holds the keys of every encryption level from the
/// moment the TLS session provides them until RFC 9001 has them discarded. It
/// enforces what the RFC ties to the keys themselves:
///
/// * when keys may be used (§5.6, §5.7) and when they go (§4.9);
/// * key updates in both directions (§6);
/// * the AEAD usage limits (§6.6).
///
/// # Receiving
///
/// The encoded packet number, and its length, are only readable without
/// header protection, and the AEAD needs the full number. So opening a packet
/// takes two calls: [`Self::unprotect_header`], and then, with the
/// recovered number, [`Self::open`]. Between them the caller must
/// not act on the header, not even to drop a duplicate: that would tell an
/// attacker through timing what the header holds (§9.5).
///
/// Both calls change the packet. Whoever needs its original bytes, as the
/// detection of a stateless reset does (RFC 9000 §10.3.1), reads them first.
///
/// # Multiple paths
///
/// The 1-RTT packets of each path have a packet number space of their own (RFC
/// 10069 §2.4). [`Self::seal`], [`Self::open`] and [`Self::on_ack_received`]
/// mean the one of path 0; [`Self::seal_on_path`], [`Self::open_on_path`] and
/// [`Self::on_ack_received_on_path`] are for any. The probe timeout to give is
/// the largest of all paths (§2.5).
pub struct PacketProtection {
    side: Side,
    initial: Option<LevelKeys>,
    /// The Initial keys of another version of QUIC, to open packets with.
    other_initial: Option<LevelKeys>,
    zero_rtt: Option<ZeroRttKeys>,
    handshake: Option<LevelKeys>,
    one_rtt: Option<OneRttKeys>,
    /// Whether 0-RTT keys were ever installed.
    had_zero_rtt: bool,
    /// Whether the Handshake keys ever existed.
    past_initial: bool,
    complete: bool,
    confirmed: bool,
    /// Received packets that failed authentication, under any keys.
    failed: u64,
    /// The integrity limit was exceeded: nothing is opened any more.
    exhausted: bool,
    discarded: [bool; 3],
    /// The highest packet number sealed in each packet number space.
    highest_sealed: [Option<u64>; 3],
    /// The same for the paths other than 0.
    highest_on_paths: BTreeMap<u32, u64>,
}

impl PacketProtection {
    /// Starts with the Initial keys.
    pub fn new(side: Side, initial: Keys) -> Self {
        Self {
            side,
            initial: Some(LevelKeys::new(initial)),
            other_initial: None,
            zero_rtt: None,
            handshake: None,
            one_rtt: None,
            had_zero_rtt: false,
            past_initial: false,
            complete: false,
            confirmed: false,
            failed: 0,
            exhausted: false,
            discarded: [false; 3],
            highest_sealed: [None; 3],
            highest_on_paths: BTreeMap::new(),
        }
    }

    /// Replaces the Initial keys: a client's after a Retry, which changes the
    /// connection ID they derive from (RFC 9001 §5.2). Those of
    /// [`Self::add_initial_keys`] derive from it too and go.
    ///
    /// Does nothing once the Handshake keys exist, when a Retry is no longer
    /// valid (RFC 9000 §17.2.5.2).
    pub fn replace_initial_keys(&mut self, initial: Keys) {
        if !self.past_initial {
            self.initial = Some(LevelKeys::new(initial));
            self.other_initial = None;
        }
    }

    /// Adds the Initial keys of another version of QUIC, which open packets
    /// through [`Self::unprotect_other_initial_header`]. They replace others
    /// that were added before, and go with the Initial keys: without these,
    /// nothing is added.
    pub fn add_initial_keys(&mut self, keys: Keys) {
        if self.initial.is_some() {
            self.other_initial = Some(LevelKeys::new(keys));
        }
    }

    /// Exchanges the Initial keys with those of [`Self::add_initial_keys`]: a
    /// connection that changes its version sends with the new ones, and still
    /// opens packets with the old ones (RFC 9369 §4.1).
    pub fn switch_initial_keys(&mut self) {
        if self.other_initial.is_some() {
            core::mem::swap(&mut self.initial, &mut self.other_initial);
        }
    }

    /// Installs the 0-RTT keys: a client's to send with, a server's to
    /// receive with.
    ///
    /// Only the first call has an effect, so that discarded keys do not come
    /// back, and none once a client has 1-RTT keys, which rule out further
    /// 0-RTT packets (RFC 9001 §5.6).
    pub fn install_zero_rtt_keys(&mut self, keys: DirectionalKeys) {
        if self.had_zero_rtt {
            return;
        }
        self.had_zero_rtt = true;
        self.zero_rtt = match self.side {
            Side::Client if self.one_rtt.is_some() => None,
            Side::Client => Some(ZeroRttKeys::Client(SealingKeys::new(keys))),
            Side::Server => Some(ZeroRttKeys::Server {
                keys,
                expires: None,
            }),
        };
    }

    /// Installs keys the TLS session provided. A client's 0-RTT keys go when
    /// the 1-RTT keys come (RFC 9001 §4.9.3).
    ///
    /// An error closes the connection: the session broke the rules of Extended
    /// Key Update.
    pub fn install_keys(&mut self, change: KeyChange) -> Result<(), TransportError> {
        match change {
            KeyChange::Handshake(keys) => {
                self.past_initial = true;
                self.handshake = Some(LevelKeys::new(keys));
            }
            KeyChange::OneRtt { keys, next } => {
                self.install_one_rtt_keys(keys, Upcoming::derived(next));
            }
            #[cfg(feature = "extended-key-update")]
            KeyChange::ExtendedOneRtt(keys) => {
                self.install_one_rtt_keys(keys, Upcoming::Exchanged(None))
            }
            #[cfg(feature = "extended-key-update")]
            KeyChange::Extended { keys, initiated } => self.on_exchange(keys, initiated)?,
        }
        Ok(())
    }

    fn install_one_rtt_keys(&mut self, keys: Keys, upcoming: Upcoming) {
        self.one_rtt = Some(OneRttKeys {
            local_header: keys.local.header,
            remote_header: keys.remote.header,
            phases: KeyPhases::new(keys.local.packet, keys.remote.packet, upcoming),
        });
        if self.side.is_client() {
            self.discard(EncryptionLevel::ZeroRtt);
        }
    }

    /// Notes that the TLS handshake is complete (RFC 9001 §4.1.1), which 1-RTT
    /// packets must wait for to be opened (§5.7).
    pub fn on_handshake_complete(&mut self) {
        self.complete = true;
    }

    /// Notes that the handshake is confirmed (RFC 9001 §4.1.2): the Handshake
    /// keys go (§4.9.2), and key updates may start (§6).
    pub fn on_handshake_confirmed(&mut self) {
        self.confirmed = true;
        self.discard(EncryptionLevel::Initial);
        self.discard(EncryptionLevel::Handshake);
    }

    /// Drops the 0-RTT keys: a client's when the server refused 0-RTT, or a
    /// server's when it knows it has every 0-RTT packet (RFC 9001 §4.9.3).
    pub fn discard_zero_rtt_keys(&mut self) {
        self.discard(EncryptionLevel::ZeroRtt);
    }

    fn discard(&mut self, level: EncryptionLevel) {
        let (existed, flag) = match level {
            EncryptionLevel::Initial => {
                self.other_initial = None;
                (self.initial.take().is_some(), 0)
            }
            EncryptionLevel::ZeroRtt => (self.zero_rtt.take().is_some(), 1),
            EncryptionLevel::Handshake => (self.handshake.take().is_some(), 2),
            EncryptionLevel::OneRtt => return,
        };
        self.discarded[flag] |= existed;
    }

    /// A level whose keys were discarded since the last call that returned
    /// it.
    ///
    /// After Initial and Handshake the transport abandons what it still had in
    /// flight at the level, and its loss recovery state (RFC 9001 §4.9.1, RFC
    /// 9002 §6.4). After 0-RTT it does so only if the server refused 0-RTT:
    /// 0-RTT packets that it accepted are acknowledged in 1-RTT packets.
    pub fn next_discarded(&mut self) -> Option<EncryptionLevel> {
        const LEVELS: [EncryptionLevel; 3] = [
            EncryptionLevel::Initial,
            EncryptionLevel::ZeroRtt,
            EncryptionLevel::Handshake,
        ];
        let index = self.discarded.iter().position(|flag| *flag)?;
        self.discarded[index] = false;
        Some(LEVELS[index])
    }

    /// Whether packets can be sent at `level`.
    pub fn can_seal(&self, level: EncryptionLevel) -> bool {
        match level {
            EncryptionLevel::Initial => self.initial.is_some(),
            EncryptionLevel::ZeroRtt => matches!(self.zero_rtt, Some(ZeroRttKeys::Client(_))),
            EncryptionLevel::Handshake => self.handshake.is_some(),
            EncryptionLevel::OneRtt => self.one_rtt.is_some(),
        }
    }

    /// Protects a packet in place.
    ///
    /// `packet` is the whole packet: the header with the encoded packet
    /// number at `pn_offset`, the payload, and [`TAG_LEN`] bytes at the end
    /// for the tag, which a long header's Length field already counts. The
    /// Key Phase bit of a 1-RTT packet is set here.
    ///
    /// Packet numbers must increase in each packet number space, which 0-RTT
    /// and 1-RTT packets share (RFC 9000 §12.3). They go on after a Retry
    /// (§17.2.5.3). A packet must not be sent if this fails: its number may be
    /// used again.
    ///
    /// A 1-RTT packet may start a key update on its own when the keys near
    /// their usage limit, except where Extended Key Update is in use. A client's first Handshake packet discards the
    /// Initial keys (RFC 9001 §4.9.1).
    pub fn seal(
        &mut self,
        level: EncryptionLevel,
        packet_number: u64,
        packet: &mut [u8],
        pn_offset: usize,
    ) -> Result<(), SealError> {
        self.seal_packet(level, (0, packet_number), packet, pn_offset)
    }

    /// Protects a 1-RTT packet of a path in place, like [`Self::seal`].
    pub fn seal_on_path(
        &mut self,
        path_id: u32,
        packet_number: u64,
        packet: &mut [u8],
        pn_offset: usize,
    ) -> Result<(), SealError> {
        let number = (path_id, packet_number);
        self.seal_packet(EncryptionLevel::OneRtt, number, packet, pn_offset)
    }

    /// Seals a packet with the number `(path_id, packet_number)`. The path is 0
    /// except for 1-RTT packets.
    fn seal_packet(
        &mut self,
        level: EncryptionLevel,
        (path_id, packet_number): (u32, u64),
        packet: &mut [u8],
        pn_offset: usize,
    ) -> Result<(), SealError> {
        if pn_offset == 0 || packet.len() < pn_offset.saturating_add(MAX_PN_LEN + SAMPLE_LEN) {
            return Err(SealError::TooShort);
        }
        let space = match level {
            EncryptionLevel::Initial => 0,
            EncryptionLevel::Handshake => 1,
            EncryptionLevel::ZeroRtt | EncryptionLevel::OneRtt => 2,
        };
        let highest = match path_id {
            0 => self.highest_sealed[space],
            _ => self.highest_on_paths.get(&path_id).copied(),
        };
        if highest.is_some_and(|highest| packet_number <= highest) {
            return Err(SealError::PacketNumberReused);
        }
        if let (EncryptionLevel::OneRtt, Some(keys)) = (level, &mut self.one_rtt) {
            if self.confirmed {
                keys.phases.update_for_limit();
            }
            packet[0] &= !KEY_PHASE;
            if keys.phases.key_phase() {
                packet[0] |= KEY_PHASE;
            }
        }

        let pn_len = usize::from(packet[0] & 0x03) + 1;
        let (header, rest) = packet.split_at_mut(pn_offset + pn_len);
        let (payload, tag) = rest.split_at_mut(rest.len() - TAG_LEN);
        let (header_key, sealed) = match (level, &mut self.zero_rtt) {
            (EncryptionLevel::Initial | EncryptionLevel::Handshake, _) => {
                let keys = match level {
                    EncryptionLevel::Initial => &mut self.initial,
                    _ => &mut self.handshake,
                };
                let local = &mut keys.as_mut().ok_or(SealError::NoKeys)?.local;
                let sealed = local.seal(packet_number, header, payload)?;
                (&local.keys.header, sealed)
            }
            (EncryptionLevel::ZeroRtt, Some(ZeroRttKeys::Client(local))) => {
                let sealed = local.seal(packet_number, header, payload)?;
                (&local.keys.header, sealed)
            }
            (EncryptionLevel::ZeroRtt, _) => return Err(SealError::NoKeys),
            (EncryptionLevel::OneRtt, _) => {
                let keys = self.one_rtt.as_mut().ok_or(SealError::NoKeys)?;
                let sealed = keys.phases.seal(path_id, packet_number, header, payload)?;
                (&keys.local_header, sealed)
            }
        };
        tag.copy_from_slice(&sealed);
        if path_id == 0 {
            self.highest_sealed[space] = Some(packet_number);
        } else {
            self.highest_on_paths.insert(path_id, packet_number);
        }

        let (first, pn, sample) = header_parts(packet, pn_offset).ok_or(SealError::TooShort)?;
        header_key
            .protect(&sample, first, pn)
            .map_err(SealError::Crypto)?;
        if level == EncryptionLevel::Handshake && self.side.is_client() {
            self.discard(EncryptionLevel::Initial);
        }
        Ok(())
    }

    /// Whether the 1-RTT keys are nearly used up and no key update can
    /// replace them.
    ///
    /// The connection should then close with
    /// [`TransportErrorCode::AEAD_LIMIT_REACHED`], for which a few packets are
    /// left (RFC 9001 §6.6).
    pub fn is_seal_limit_near(&self) -> bool {
        self.one_rtt
            .as_ref()
            .is_some_and(|keys| keys.phases.is_limit_near(self.confirmed))
    }

    /// The keys that open packets of `level`: header and packet protection.
    fn remote_header(&self, level: EncryptionLevel) -> Result<&dyn HeaderKey, OpenError> {
        let missing = |may_come: bool| {
            if may_come {
                OpenError::KeysNotReady
            } else {
                OpenError::KeysUnavailable
            }
        };
        match level {
            EncryptionLevel::Initial => match &self.initial {
                Some(keys) => Ok(&*keys.remote.header),
                None => Err(missing(false)),
            },
            EncryptionLevel::ZeroRtt => match &self.zero_rtt {
                Some(ZeroRttKeys::Server { keys, .. }) => Ok(&*keys.header),
                // The ClientHello decides on 0-RTT and brings the Handshake
                // keys. A client never opens 0-RTT packets (§5.6).
                _ => Err(missing(self.side.is_server() && !self.past_initial)),
            },
            EncryptionLevel::Handshake => match &self.handshake {
                Some(keys) => Ok(&*keys.remote.header),
                None => Err(missing(!self.past_initial)),
            },
            EncryptionLevel::OneRtt => match &self.one_rtt {
                Some(keys) if self.complete => Ok(&*keys.remote_header),
                _ => Err(missing(true)),
            },
        }
    }

    /// Removes the header protection of a received packet in place.
    ///
    /// `packet` is one packet, without others coalesced behind it, and
    /// `pn_offset` is where its Packet Number field starts.
    pub fn unprotect_header(
        &self,
        level: EncryptionLevel,
        packet: &mut [u8],
        pn_offset: usize,
    ) -> Result<UnprotectedHeader, OpenError> {
        if self.exhausted {
            return Err(OpenError::Fatal(integrity_limit_exceeded()));
        }
        let key = self.remote_header(level)?;
        unprotect(key, level, packet, pn_offset)
    }

    /// Does what [`Self::unprotect_header`] does, for an Initial packet and
    /// with the keys of [`Self::add_initial_keys`].
    pub fn unprotect_other_initial_header(
        &self,
        packet: &mut [u8],
        pn_offset: usize,
    ) -> Result<UnprotectedHeader, OpenError> {
        if self.exhausted {
            return Err(OpenError::Fatal(integrity_limit_exceeded()));
        }
        let keys = self.other_initial.as_ref();
        let keys = keys.ok_or(OpenError::KeysUnavailable)?;
        let level = EncryptionLevel::Initial;
        let header = unprotect(&*keys.remote.header, level, packet, pn_offset)?;
        Ok(UnprotectedHeader {
            is_other_initial: true,
            ..header
        })
    }

    /// Opens a packet whose header protection is removed.
    ///
    /// `packet` is the one [`Self::unprotect_header`] returned `header` for,
    /// and `packet_number` the full number recovered from it. `pto` is the
    /// current probe timeout, by which old keys are kept for a while.
    ///
    /// A server's first Handshake packet discards the Initial keys (RFC 9001
    /// §4.9.1).
    pub fn open(
        &mut self,
        header: UnprotectedHeader,
        packet_number: u64,
        packet: &mut [u8],
        now: Instant,
        pto: Duration,
    ) -> Result<OpenedPacket, OpenError> {
        self.open_on_path(0, header, packet_number, packet, now, pto)
    }

    /// Opens a packet of a path, like [`Self::open`]. Only 1-RTT packets have
    /// other paths than 0.
    pub fn open_on_path(
        &mut self,
        path_id: u32,
        header: UnprotectedHeader,
        packet_number: u64,
        packet: &mut [u8],
        now: Instant,
        pto: Duration,
    ) -> Result<OpenedPacket, OpenError> {
        let level = header.level;
        if path_id != 0 && level != EncryptionLevel::OneRtt {
            return Err(OpenError::KeysUnavailable);
        }
        // The keys may be gone if another packet was opened in between.
        self.remote_header(level)?;
        let start = header.pn_offset + header.packet_number_len();
        let (associated, payload) = packet
            .split_at_mut_checked(start)
            .ok_or(OpenError::TooShort)?;

        let result = match (level, &self.zero_rtt) {
            (EncryptionLevel::OneRtt, _) => {
                let keys = self.one_rtt.as_mut().ok_or(OpenError::KeysNotReady)?;
                let number = (path_id, packet_number);
                let phase = header.key_phase();
                keys.phases
                    .open(number, phase, associated, payload, (now, pto))
            }
            (EncryptionLevel::ZeroRtt, Some(ZeroRttKeys::Server { keys, .. })) => {
                open_with(&*keys.packet, packet_number, associated, payload)
            }
            (EncryptionLevel::ZeroRtt, _) => return Err(OpenError::KeysUnavailable),
            (EncryptionLevel::Initial | EncryptionLevel::Handshake, _) => {
                let keys = match level {
                    EncryptionLevel::Initial if header.is_other_initial => &self.other_initial,
                    EncryptionLevel::Initial => &self.initial,
                    _ => &self.handshake,
                };
                let keys = keys.as_ref().ok_or(OpenError::KeysUnavailable)?;
                open_with(&*keys.remote.packet, packet_number, associated, payload)
            }
        };
        let (len, key_generation) = match result {
            Ok(opened) => opened,
            Err(PhaseError::Authentication) => return Err(self.on_forged_packet()),
            Err(PhaseError::KeyUpdate(reason)) => return Err(key_update_error(reason)),
        };

        // RFC 9000 §17.2: only now, or the bits could be probed.
        if !header.reserved_bits_valid() {
            return Err(OpenError::Fatal(TransportError::new(
                TransportErrorCode::PROTOCOL_VIOLATION,
                "reserved header bits are set",
            )));
        }
        match level {
            EncryptionLevel::Handshake if self.side.is_server() => {
                self.discard(EncryptionLevel::Initial);
            }
            EncryptionLevel::OneRtt => {
                if let Some(ZeroRttKeys::Server { expires, .. }) = &mut self.zero_rtt {
                    expires.get_or_insert(now + pto.saturating_mul(3));
                }
            }
            _ => {}
        }
        Ok(OpenedPacket {
            payload: start..start + len,
            key_generation,
        })
    }

    /// Counts a packet that failed authentication against the integrity limit
    /// of the AEAD in use (RFC 9001 §6.6).
    fn on_forged_packet(&mut self) -> OpenError {
        self.failed = self.failed.saturating_add(1);
        // The AEAD TLS selected, as soon as it is known.
        let limit = if let Some(keys) = &self.one_rtt {
            keys.phases.integrity_limit()
        } else if let Some(keys) = self.handshake.as_ref().or(self.initial.as_ref()) {
            keys.remote.packet.integrity_limit()
        } else {
            u64::MAX
        };
        if self.failed > limit {
            self.exhausted = true;
            return OpenError::Fatal(integrity_limit_exceeded());
        }
        OpenError::AuthenticationFailed
    }

    /// Notes an ACK frame that arrived in a 1-RTT packet and acknowledges
    /// packets up to `largest_acknowledged`.
    ///
    /// `key_generation` is that of the packet that carried the frame, from
    /// [`OpenedPacket`]. The next key update waits for such an
    /// acknowledgment (RFC 9001 §6.1). An error closes the connection.
    pub fn on_ack_received(
        &mut self,
        largest_acknowledged: u64,
        key_generation: u64,
        now: Instant,
    ) -> Result<(), TransportError> {
        self.on_ack_received_on_path(0, largest_acknowledged, key_generation, now)
    }

    /// Notes a PATH_ACK frame for packets of a path, like
    /// [`Self::on_ack_received`]. It may have arrived on another path.
    pub fn on_ack_received_on_path(
        &mut self,
        path_id: u32,
        largest_acknowledged: u64,
        key_generation: u64,
        now: Instant,
    ) -> Result<(), TransportError> {
        match &mut self.one_rtt {
            Some(keys) => keys
                .phases
                .on_ack_received((path_id, largest_acknowledged), key_generation, now)
                .map_err(|reason| {
                    TransportError::new(TransportErrorCode::KEY_UPDATE_ERROR, reason)
                }),
            None => Ok(()),
        }
    }

    /// Drops what is kept of the packet numbers of a path that is closed.
    ///
    /// No packet may be sealed on it again: its numbers would start over and
    /// reuse nonces. Path IDs are not used twice (RFC 10069 §3.4).
    pub fn forget_path(&mut self, path_id: u32) {
        self.highest_on_paths.remove(&path_id);
        if let Some(keys) = &mut self.one_rtt {
            keys.phases.forget_path(path_id);
        }
    }

    /// Starts a key update (RFC 9001 §6.1) and returns whether it did.
    ///
    /// It does not before the handshake is confirmed, nor before three probe
    /// timeouts have passed since the peer acknowledged the previous update
    /// (§6.5), nor where Extended Key Update is in use.
    pub fn update_keys(&mut self, now: Instant, pto: Duration) -> bool {
        match &mut self.one_rtt {
            Some(keys) if self.confirmed && keys.phases.may_update(now, pto) => {
                keys.phases.update();
                true
            }
            _ => false,
        }
    }

    /// Which keys exist, for the log.
    #[cfg(feature = "qlog")]
    pub(crate) fn keys_for_log(&self) -> KeysForLog {
        KeysForLog {
            initial: self.initial.is_some(),
            zero_rtt: self.zero_rtt.is_some(),
            handshake: self.handshake.is_some(),
            one_rtt: self.one_rtt.as_ref().map(|keys| keys.phases.for_log()),
        }
    }

    /// When [`Self::handle_timeout`] next has keys to discard.
    pub fn poll_timeout(&self) -> Option<Instant> {
        let zero_rtt = match &self.zero_rtt {
            Some(ZeroRttKeys::Server { expires, .. }) => *expires,
            _ => None,
        };
        let phases = self.one_rtt.as_ref().and_then(|keys| keys.phases.expiry());
        [zero_rtt, phases].into_iter().flatten().min()
    }

    /// Discards the keys that were only kept for packets that arrive late.
    pub fn handle_timeout(&mut self, now: Instant) {
        if let Some(ZeroRttKeys::Server {
            expires: Some(at), ..
        }) = &self.zero_rtt
            && *at <= now
        {
            self.discard(EncryptionLevel::ZeroRtt);
        }
        if let Some(keys) = &mut self.one_rtt {
            keys.phases.expire(now);
        }
    }
}

/// Which keys a [`PacketProtection`] has.
#[cfg(feature = "qlog")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct KeysForLog {
    pub(crate) initial: bool,
    pub(crate) zero_rtt: bool,
    pub(crate) handshake: bool,
    pub(crate) one_rtt: Option<PhasesForLog>,
}

impl fmt::Debug for PacketProtection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacketProtection")
            .field("side", &self.side)
            .field("initial", &self.initial.is_some())
            .field("zero_rtt", &self.zero_rtt.is_some())
            .field("handshake", &self.handshake.is_some())
            .field("one_rtt", &self.one_rtt.as_ref().map(|keys| &keys.phases))
            .field("complete", &self.complete)
            .field("confirmed", &self.confirmed)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

/// The first byte, the four bytes from the Packet Number field on, and the
/// sample behind them (RFC 9001 §5.4.2).
#[allow(clippy::type_complexity)]
fn header_parts(
    packet: &mut [u8],
    pn_offset: usize,
) -> Option<(&mut u8, &mut [u8; MAX_PN_LEN], [u8; SAMPLE_LEN])> {
    let (first, rest) = packet.split_first_mut()?;
    let from_pn = rest.get_mut(pn_offset.checked_sub(1)?..)?;
    let (pn, rest) = from_pn.split_first_chunk_mut()?;
    Some((first, pn, *rest.first_chunk()?))
}

fn unprotect(
    key: &dyn HeaderKey,
    level: EncryptionLevel,
    packet: &mut [u8],
    pn_offset: usize,
) -> Result<UnprotectedHeader, OpenError> {
    let (first, pn, sample) = header_parts(packet, pn_offset).ok_or(OpenError::TooShort)?;
    key.unprotect(&sample, first, pn)
        .map_err(|_| OpenError::AuthenticationFailed)?;
    // The shift drops the bytes after the packet number.
    let unused = 8 * (3 - u32::from(*first & 0x03));
    Ok(UnprotectedHeader {
        level,
        first: *first,
        pn_offset,
        truncated_pn: u32::from_be_bytes(*pn) >> unused,
        is_other_initial: false,
    })
}

fn open_with(
    key: &dyn PacketKey,
    packet_number: u64,
    header: &[u8],
    payload: &mut [u8],
) -> Result<(usize, u64), PhaseError> {
    match key.open_in_place(packet_number, header, payload) {
        Ok(len) => Ok((len, 0)),
        Err(_) => Err(PhaseError::Authentication),
    }
}

fn integrity_limit_exceeded() -> TransportError {
    TransportError::new(
        TransportErrorCode::AEAD_LIMIT_REACHED,
        "too many packets failed authentication",
    )
}

fn key_update_error(reason: &'static str) -> OpenError {
    OpenError::Fatal(TransportError::new(
        TransportErrorCode::KEY_UPDATE_ERROR,
        reason,
    ))
}

#[cfg(all(test, feature = "testing"))]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests;
