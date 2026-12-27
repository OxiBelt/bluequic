//! Parsing version 1 packets up to their header protection.

use core::ops::Range;

use super::{FIXED_BIT, LONG_FORM};
use crate::cid::ConnectionId;
use crate::codec::{Reader, UnexpectedEnd};
use crate::crypto::{EncryptionLevel, SAMPLE_LEN, TAG_LEN};
use crate::types::Version;

/// The longest encoding of a packet number.
const MAX_NUMBER_LEN: usize = 4;

/// A packet that is not valid in version 1. Its receiver drops it and the
/// rest of its datagram, whose packet boundaries are unknown. The datagram may
/// still be a stateless reset (RFC 9000 §10.3), which can be shorter than any
/// valid packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InvalidPacket;

impl From<UnexpectedEnd> for InvalidPacket {
    fn from(_: UnexpectedEnd) -> Self {
        Self
    }
}

/// The long header packets with a packet number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LongType {
    Initial,
    ZeroRtt,
    Handshake,
}

impl LongType {
    /// The Long Packet Type bits (RFC 9000 §17.2, Table 5).
    pub(super) const fn bits(self) -> u8 {
        match self {
            Self::Initial => 0x00,
            Self::ZeroRtt => 0x10,
            Self::Handshake => 0x20,
        }
    }
}

/// The type of a version 1 packet and the fields only that type has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PacketKind {
    Long {
        ty: LongType,
        src_cid: ConnectionId,
        /// Where the token of an Initial is; empty in other packets.
        token: Range<usize>,
        /// Where the packet number starts.
        number_offset: usize,
    },
    Retry {
        src_cid: ConnectionId,
        /// Where the token is. The integrity tag follows it and ends the
        /// packet.
        token: Range<usize>,
    },
    Short {
        /// Where the packet number starts.
        number_offset: usize,
    },
}

/// One version 1 packet of a datagram, whose header protection is in place.
///
/// Offsets count from the start of the packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Packet {
    pub(crate) kind: PacketKind,
    pub(crate) dst_cid: ConnectionId,
    /// The length of the packet. Another one may follow it in the datagram
    /// (RFC 9000 §12.2).
    pub(crate) len: usize,
}

impl Packet {
    /// Parses the packet at the start of `input`, the rest of a datagram.
    ///
    /// `local_cid_len` is the length of the connection IDs this endpoint
    /// issues, which a short header does not tell.
    ///
    /// A successful result has room for the header protection sample and an
    /// AEAD tag after the packet number, except for a Retry.
    pub(crate) fn parse(input: &[u8], local_cid_len: usize) -> Result<Self, InvalidPacket> {
        let mut reader = Reader::new(input);
        let first = reader.u8()?;
        if first & FIXED_BIT == 0 {
            return Err(InvalidPacket);
        }
        let offset = |reader: &Reader<'_>| input.len() - reader.remaining();
        let (kind, dst_cid, len) = if first & LONG_FORM == 0 {
            let dst_cid = connection_id(reader.bytes(local_cid_len)?)?;
            let number_offset = offset(&reader);
            (PacketKind::Short { number_offset }, dst_cid, input.len())
        } else {
            if Version(reader.u32()?) != Version::V1 {
                return Err(InvalidPacket);
            }
            let dst_cid = connection_id(reader.u8_bytes()?)?;
            let src_cid = connection_id(reader.u8_bytes()?)?;
            let ty = match first & 0x30 {
                0x00 => LongType::Initial,
                0x10 => LongType::ZeroRtt,
                0x20 => LongType::Handshake,
                _ => {
                    let start = offset(&reader);
                    let end = input.len().checked_sub(TAG_LEN).ok_or(InvalidPacket)?;
                    // A Retry without a token is discarded (§17.2.5.2).
                    if start >= end {
                        return Err(InvalidPacket);
                    }
                    let token = start..end;
                    return Ok(Self {
                        kind: PacketKind::Retry { src_cid, token },
                        dst_cid,
                        len: input.len(),
                    });
                }
            };
            let mut token = 0..0;
            if ty == LongType::Initial {
                let len = reader.varint_bytes()?.len();
                let end = offset(&reader);
                token = end - len..end;
            }
            let payload_len = usize::try_from(reader.varint()?).map_err(|_| InvalidPacket)?;
            let number_offset = offset(&reader);
            reader.bytes(payload_len)?;
            let kind = PacketKind::Long {
                ty,
                src_cid,
                token,
                number_offset,
            };
            (kind, dst_cid, offset(&reader))
        };
        let packet = Self { kind, dst_cid, len };
        // The sample starts where a packet number of four bytes would end
        // (RFC 9001 §5.4.2), and it is as long as a tag.
        let needed = packet.number_offset() + MAX_NUMBER_LEN + SAMPLE_LEN;
        if len < needed {
            Err(InvalidPacket)
        } else {
            Ok(packet)
        }
    }

    /// Where the packet number starts; the length of the packet for a Retry.
    pub(crate) const fn number_offset(&self) -> usize {
        match self.kind {
            PacketKind::Long { number_offset, .. } | PacketKind::Short { number_offset } => {
                number_offset
            }
            PacketKind::Retry { .. } => self.len,
        }
    }

    /// The keys that protect the packet; `None` for a Retry.
    pub(crate) const fn level(&self) -> Option<EncryptionLevel> {
        match self.kind {
            PacketKind::Long { ty, .. } => Some(match ty {
                LongType::Initial => EncryptionLevel::Initial,
                LongType::ZeroRtt => EncryptionLevel::ZeroRtt,
                LongType::Handshake => EncryptionLevel::Handshake,
            }),
            PacketKind::Retry { .. } => None,
            PacketKind::Short { .. } => Some(EncryptionLevel::OneRtt),
        }
    }
}

/// Version 1 drops packets with longer connection IDs (RFC 9000 §17.2).
fn connection_id(id: &[u8]) -> Result<ConnectionId, InvalidPacket> {
    ConnectionId::new(id).map_err(|_| InvalidPacket)
}
