//! Writing packet headers.

use alloc::vec::Vec;

use super::parse::retry_bits;
use super::{FIXED_BIT, LONG_FORM, LongType, PacketNumber, SPIN_BIT};
use crate::cid::ConnectionId;
use crate::codec::put_varint_bytes;
use crate::types::Version;

/// The largest value of the two-byte Length field that [`LongHeader`] uses.
const MAX_LENGTH: usize = 0x3fff;

/// The header of an Initial, 0-RTT or Handshake packet (RFC 9000 §17.2).
#[derive(Clone, Copy, Debug)]
pub(crate) struct LongHeader<'a> {
    pub(crate) version: Version,
    pub(crate) ty: LongType,
    pub(crate) dst_cid: ConnectionId,
    pub(crate) src_cid: ConnectionId,
    /// Sent in an Initial only.
    pub(crate) token: &'a [u8],
    pub(crate) number: PacketNumber,
}

impl LongHeader<'_> {
    /// Appends the unprotected header with a Length to be set by
    /// [`set_length`](Self::set_length), and returns the offset of the packet
    /// number in `out`.
    pub(crate) fn write(&self, out: &mut Vec<u8>) -> usize {
        let first = LONG_FORM | FIXED_BIT | self.ty.bits(self.version) | self.number.length_bits();
        write_invariant(out, first, self.version, &self.dst_cid, &self.src_cid);
        if self.ty == LongType::Initial {
            put_varint_bytes(out, self.token);
        }
        out.extend_from_slice(&[0x40, 0]);
        let number_offset = out.len();
        self.number.write(out);
        number_offset
    }

    /// Sets the Length of the packet that ends `out`, once its payload and the
    /// space for its tag are there.
    ///
    /// `number_offset` is what [`write`](Self::write) returned. A packet is
    /// never longer than a datagram, whose size the transport keeps within
    /// what the field holds.
    pub(crate) fn set_length(out: &mut [u8], number_offset: usize) {
        let len = out.len() - number_offset;
        debug_assert!(len <= MAX_LENGTH, "a packet of {len} bytes");
        let field = 0x4000 | len.min(MAX_LENGTH) as u16;
        out[number_offset - 2..number_offset].copy_from_slice(&field.to_be_bytes());
    }
}

/// The header of a 1-RTT packet (RFC 9000 §17.3.1). Packet protection sets the
/// Key Phase bit.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ShortHeader {
    pub(crate) dst_cid: ConnectionId,
    pub(crate) spin: bool,
    pub(crate) number: PacketNumber,
}

impl ShortHeader {
    /// Appends the unprotected header and returns the offset of the packet
    /// number in `out`.
    pub(crate) fn write(&self, out: &mut Vec<u8>) -> usize {
        let mut first = FIXED_BIT | self.number.length_bits();
        if self.spin {
            first |= SPIN_BIT;
        }
        out.push(first);
        out.extend_from_slice(self.dst_cid.as_slice());
        let number_offset = out.len();
        self.number.write(out);
        number_offset
    }
}

/// Appends a Retry packet without its integrity tag (RFC 9000 §17.2.5).
pub(crate) fn write_retry(
    out: &mut Vec<u8>,
    version: Version,
    dst_cid: &ConnectionId,
    src_cid: &ConnectionId,
    token: &[u8],
) {
    // The low four bits are unused.
    let first = LONG_FORM | FIXED_BIT | retry_bits(version);
    write_invariant(out, first, version, dst_cid, src_cid);
    out.extend_from_slice(token);
}

/// Appends a Version Negotiation packet (RFC 8999 §6, RFC 9000 §17.2.1).
///
/// The connection IDs are those of the packet it answers, exchanged. They may
/// be longer than versions 1 and 2 allow. `random` fills the unused bits.
pub(crate) fn write_version_negotiation(
    out: &mut Vec<u8>,
    random: u8,
    dst_cid: &[u8],
    src_cid: &[u8],
    versions: &[Version],
) {
    // With the fixed bit set, demultiplexers recognise the packet as QUIC.
    out.push(LONG_FORM | FIXED_BIT | random);
    out.extend_from_slice(&Version::NEGOTIATION.0.to_be_bytes());
    for id in [dst_cid, src_cid] {
        // Both come from a header that had their length in one byte.
        out.push(id.len() as u8);
        out.extend_from_slice(id);
    }
    for version in versions {
        out.extend_from_slice(&version.0.to_be_bytes());
    }
}

fn write_invariant(
    out: &mut Vec<u8>,
    first: u8,
    version: Version,
    dst_cid: &ConnectionId,
    src_cid: &ConnectionId,
) {
    out.push(first);
    out.extend_from_slice(&version.0.to_be_bytes());
    for id in [dst_cid, src_cid] {
        out.push(id.len() as u8);
        out.extend_from_slice(id.as_slice());
    }
}
