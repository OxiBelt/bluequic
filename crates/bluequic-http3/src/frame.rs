//! The layout of frames (RFC 9114 §7), and reading them from a stream.

use alloc::vec::Vec;

use bluequic_core::{ReadError, StreamId, VarInt};

use crate::codec::{put_varint, read_varint};
use crate::transport::Transport;

/// Frame types (RFC 9114 §11.2.1).
pub(crate) mod ty {
    pub(crate) const DATA: u64 = 0x00;
    pub(crate) const HEADERS: u64 = 0x01;
    pub(crate) const CANCEL_PUSH: u64 = 0x03;
    pub(crate) const SETTINGS: u64 = 0x04;
    pub(crate) const PUSH_PROMISE: u64 = 0x05;
    pub(crate) const GOAWAY: u64 = 0x07;
    pub(crate) const MAX_PUSH_ID: u64 = 0x0d;
    /// For a request stream (RFC 9218 §7.2).
    pub(crate) const PRIORITY_UPDATE: u64 = 0xf0700;
    /// For a push.
    pub(crate) const PRIORITY_UPDATE_PUSH: u64 = 0xf0701;

    /// Whether HTTP/2 used the type for a frame that HTTP/3 does not have.
    pub(crate) const fn is_from_http2(ty: u64) -> bool {
        matches!(ty, 0x02 | 0x06 | 0x08 | 0x09)
    }
}

/// Stream types (RFC 9114 §6.2, RFC 9204 §4.2).
pub(crate) mod stream_ty {
    pub(crate) const CONTROL: u32 = 0x00;
    pub(crate) const PUSH: u32 = 0x01;
    pub(crate) const QPACK_ENCODER: u32 = 0x02;
    pub(crate) const QPACK_DECODER: u32 = 0x03;
}

/// A number that fits the variable-length encoding. The numbers this crate
/// makes are lengths in memory and constants, far below 2^62.
fn varint(value: u64) -> VarInt {
    debug_assert!(value <= VarInt::MAX.into_u64());
    VarInt::from_u64(value).unwrap_or(VarInt::MAX)
}

/// Appends the type and length of a frame.
pub(crate) fn put_header(out: &mut Vec<u8>, ty: u64, len: usize) {
    put_varint(out, varint(ty));
    put_varint(out, varint(len as u64));
}

/// Appends a frame.
pub(crate) fn put_frame(out: &mut Vec<u8>, ty: u64, payload: &[u8]) {
    put_header(out, ty, payload.len());
    out.extend_from_slice(payload);
}

/// Appends a frame whose payload is one integer.
pub(crate) fn put_integer_frame(out: &mut Vec<u8>, ty: u64, value: VarInt) {
    let mut payload = Vec::new();
    put_varint(&mut payload, value);
    put_frame(out, ty, &payload);
}

/// Why reading from a stream stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Interrupted {
    /// Nothing more is there yet.
    Blocked,
    /// The stream ended.
    End,
    /// The peer reset the stream.
    Reset(VarInt),
    /// The transport has no such stream.
    Closed,
}

/// Reads at least one byte. The buffer must have room.
pub(crate) fn read(
    quic: &mut dyn Transport,
    id: StreamId,
    out: &mut [u8],
) -> Result<usize, Interrupted> {
    match quic.read(id, out) {
        Ok(0) => Err(Interrupted::End),
        Ok(len) => Ok(len),
        Err(ReadError::Blocked) => Err(Interrupted::Blocked),
        Err(ReadError::Reset(code)) => Err(Interrupted::Reset(code)),
        Err(ReadError::Closed) => Err(Interrupted::Closed),
    }
}

/// Reads an integer from a stream and nothing behind it.
#[derive(Debug, Default)]
pub(crate) struct VarIntReader {
    bytes: [u8; 8],
    len: usize,
}

impl VarIntReader {
    /// Whether a part of the integer was read.
    pub(crate) const fn is_partial(&self) -> bool {
        self.len > 0
    }

    pub(crate) fn read(
        &mut self,
        quic: &mut dyn Transport,
        id: StreamId,
    ) -> Result<VarInt, Interrupted> {
        loop {
            if let Some((value, _)) = read_varint(&self.bytes[..self.len]) {
                self.len = 0;
                return Ok(value);
            }
            let end = match self.len {
                0 => 1,
                _ => 1 << (self.bytes[0] >> 6),
            };
            self.len += read(quic, id, &mut self.bytes[self.len..end])?;
        }
    }
}

/// Reads the type and length of a frame.
#[derive(Debug)]
pub(crate) struct HeaderReader {
    ty: Option<VarInt>,
    varint: VarIntReader,
}

impl HeaderReader {
    pub(crate) const fn new() -> Self {
        Self {
            ty: None,
            varint: VarIntReader {
                bytes: [0; 8],
                len: 0,
            },
        }
    }

    pub(crate) const fn is_partial(&self) -> bool {
        self.ty.is_some() || self.varint.is_partial()
    }

    pub(crate) fn read(
        &mut self,
        quic: &mut dyn Transport,
        id: StreamId,
    ) -> Result<(u64, u64), Interrupted> {
        let ty = match self.ty {
            Some(ty) => ty,
            None => *self.ty.insert(self.varint.read(quic, id)?),
        };
        let len = self.varint.read(quic, id)?;
        self.ty = None;
        Ok((ty.into_u64(), len.into_u64()))
    }
}

impl Default for HeaderReader {
    fn default() -> Self {
        Self::new()
    }
}

/// How much to read at once.
pub(crate) const CHUNK: usize = 4096;

/// Reads `left` more bytes to the end of `payload`. The buffer grows with what
/// arrives, not with what the peer announces.
pub(crate) fn read_payload(
    quic: &mut dyn Transport,
    id: StreamId,
    payload: &mut Vec<u8>,
    left: &mut u64,
) -> Result<(), Interrupted> {
    while *left > 0 {
        let start = payload.len();
        let chunk = CHUNK.min(usize::try_from(*left).unwrap_or(CHUNK));
        payload.resize(start + chunk, 0);
        let result = read(quic, id, &mut payload[start..]);
        payload.truncate(start + result.unwrap_or(0));
        *left -= result? as u64;
    }
    Ok(())
}

/// Reads up to `left` bytes of a frame into the caller's buffer.
pub(crate) fn read_part(
    quic: &mut dyn Transport,
    id: StreamId,
    out: &mut [u8],
    left: &mut u64,
) -> Result<usize, Interrupted> {
    let end = out.len().min(usize::try_from(*left).unwrap_or(usize::MAX));
    let len = read(quic, id, &mut out[..end])?;
    *left -= len as u64;
    Ok(len)
}

/// Discards the next `left` bytes.
pub(crate) fn skip(
    quic: &mut dyn Transport,
    id: StreamId,
    left: &mut u64,
) -> Result<(), Interrupted> {
    let mut buffer = [0; CHUNK];
    while *left > 0 {
        read_part(quic, id, &mut buffer, left)?;
    }
    Ok(())
}
