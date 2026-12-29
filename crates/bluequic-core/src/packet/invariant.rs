//! What every version of QUIC has in common (RFC 8999).

use super::LONG_FORM;
use crate::codec::{Reader, UnexpectedEnd};
use crate::types::Version;

/// The version-independent part of the first packet of a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InvariantHeader<'a> {
    /// A long header (RFC 8999 §5.1).
    Long {
        version: Version,
        /// Up to 255 bytes: versions 1 and 2 limit connection IDs to 20.
        dst_cid: &'a [u8],
        src_cid: &'a [u8],
        /// What follows the Source Connection ID.
        rest: &'a [u8],
    },
    /// A short header (RFC 8999 §5.2): a Destination Connection ID of a
    /// length only its issuer knows, and version-specific bytes.
    Short { rest: &'a [u8] },
}

impl<'a> InvariantHeader<'a> {
    pub(crate) fn parse(datagram: &'a [u8]) -> Result<Self, UnexpectedEnd> {
        let mut reader = Reader::new(datagram);
        if reader.u8()? & LONG_FORM == 0 {
            return Ok(Self::Short {
                rest: reader.take_rest(),
            });
        }
        Ok(Self::Long {
            version: Version(reader.u32()?),
            dst_cid: reader.u8_bytes()?,
            src_cid: reader.u8_bytes()?,
            rest: reader.take_rest(),
        })
    }
}

/// The versions a Version Negotiation packet lists, from the bytes after its
/// connection IDs (RFC 8999 §6). `None` if they are not a whole number of
/// versions, at least one.
pub(crate) fn supported_versions(rest: &[u8]) -> Option<impl Iterator<Item = Version> + '_> {
    let (versions, trailing) = rest.as_chunks::<4>();
    (trailing.is_empty() && !versions.is_empty())
        .then(|| versions.iter().map(|v| Version(u32::from_be_bytes(*v))))
}
