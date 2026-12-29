//! Packet headers (RFC 8999, RFC 9000 §17).
//!
//! Parsing has two steps. [`InvariantHeader`] reads what every QUIC version
//! has (RFC 8999), which is all a server needs to answer an unknown version.
//! [`Packet`] reads a packet of versions 1 and 2, which differ only in the type
//! bits of long headers (RFC 9369 §3.2), up to the header protection.

mod invariant;
mod number;
mod parse;
mod write;

pub(crate) use invariant::{InvariantHeader, supported_versions};
pub(crate) use number::PacketNumber;
pub(crate) use parse::{LongType, Packet, PacketKind};
pub(crate) use write::{LongHeader, ShortHeader, write_retry, write_version_negotiation};

/// Set in the first byte of a long header (RFC 8999 §5.1).
const LONG_FORM: u8 = 0x80;
/// Set in the first byte of every packet of versions 1 and 2 except Version
/// Negotiation (RFC 9000 §17.2).
pub(crate) const FIXED_BIT: u8 = 0x40;
/// The spin bit of a short header (RFC 9000 §17.4), which has no protection.
pub(crate) const SPIN_BIT: u8 = 0x20;

#[cfg(test)]
mod tests;
