//! Frames (RFC 9000 §19, RFC 9221 §4, draft-ietf-quic-reliable-stream-reset
//! §4).

use alloc::vec::Vec;

use crate::cid::{ConnectionId, ResetToken};
use crate::codec::{Reader, UnexpectedEnd, VarInt, put_varint, put_varint_bytes, varint_len};
use crate::crypto::EncryptionLevel;
use crate::error::{TransportError, TransportErrorCode};
use crate::types::{Dir, StreamId};

mod ack;
mod parse;
mod sent;
#[cfg(feature = "receive-timestamps")]
mod timestamps;

pub(crate) use ack::{Ack, EcnCounts, write_ack};
pub(crate) use parse::Frames;
pub(crate) use sent::SentFrame;
#[cfg(feature = "receive-timestamps")]
pub(crate) use timestamps::{MAX_TIMESTAMP, Timestamps, write_ack_with_timestamps};

/// Frame types (RFC 9000 §12.4, Table 3).
pub(crate) mod ty {
    pub(crate) const PADDING: u64 = 0x00;
    pub(crate) const PING: u64 = 0x01;
    pub(crate) const ACK: u64 = 0x02;
    pub(crate) const ACK_ECN: u64 = 0x03;
    pub(crate) const RESET_STREAM: u64 = 0x04;
    pub(crate) const STOP_SENDING: u64 = 0x05;
    pub(crate) const CRYPTO: u64 = 0x06;
    pub(crate) const NEW_TOKEN: u64 = 0x07;
    /// The first of eight types, whose low bits are the flags below.
    pub(crate) const STREAM: u64 = 0x08;
    pub(crate) const STREAM_LAST: u64 = 0x0f;
    pub(crate) const STREAM_FIN: u64 = 0x01;
    pub(crate) const STREAM_LEN: u64 = 0x02;
    pub(crate) const STREAM_OFF: u64 = 0x04;
    pub(crate) const MAX_DATA: u64 = 0x10;
    pub(crate) const MAX_STREAM_DATA: u64 = 0x11;
    pub(crate) const MAX_STREAMS_BIDI: u64 = 0x12;
    pub(crate) const MAX_STREAMS_UNI: u64 = 0x13;
    pub(crate) const DATA_BLOCKED: u64 = 0x14;
    pub(crate) const STREAM_DATA_BLOCKED: u64 = 0x15;
    pub(crate) const STREAMS_BLOCKED_BIDI: u64 = 0x16;
    pub(crate) const STREAMS_BLOCKED_UNI: u64 = 0x17;
    pub(crate) const NEW_CONNECTION_ID: u64 = 0x18;
    pub(crate) const RETIRE_CONNECTION_ID: u64 = 0x19;
    pub(crate) const PATH_CHALLENGE: u64 = 0x1a;
    pub(crate) const PATH_RESPONSE: u64 = 0x1b;
    pub(crate) const CONNECTION_CLOSE: u64 = 0x1c;
    pub(crate) const APPLICATION_CLOSE: u64 = 0x1d;
    pub(crate) const HANDSHAKE_DONE: u64 = 0x1e;
    /// draft-ietf-quic-ack-frequency-14 §11.2.
    #[cfg(feature = "ack-frequency")]
    pub(crate) const IMMEDIATE_ACK: u64 = 0x1f;
    #[cfg(feature = "ack-frequency")]
    pub(crate) const ACK_FREQUENCY: u64 = 0xaf;
    /// draft-ietf-quic-receive-ts-04 §4. ACK frames with receive timestamps.
    #[cfg(feature = "receive-timestamps")]
    pub(crate) const ACK_RECEIVE_TIMESTAMPS: u64 = 0x0317_8307;
    #[cfg(feature = "receive-timestamps")]
    pub(crate) const ACK_RECEIVE_TIMESTAMPS_ECN: u64 = 0x0317_8308;
    /// draft-ietf-quic-reliable-stream-reset §4.
    pub(crate) const RESET_STREAM_AT: u64 = 0x24;
    /// RFC 9221 §4. The data extends to the end of the packet.
    pub(crate) const DATAGRAM: u64 = 0x30;
    pub(crate) const DATAGRAM_LEN: u64 = 0x31;
}

/// A frame, borrowing its data from the packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Frame<'a> {
    /// One or more PADDING frames in a row.
    Padding,
    Ping,
    Ack(Ack<'a>),
    ResetStream {
        id: StreamId,
        error_code: VarInt,
        final_size: u64,
    },
    ResetStreamAt {
        id: StreamId,
        error_code: VarInt,
        final_size: u64,
        /// How much of the stream is still delivered; at most the final size.
        reliable_size: u64,
    },
    StopSending {
        id: StreamId,
        error_code: VarInt,
    },
    Crypto {
        offset: u64,
        data: &'a [u8],
    },
    NewToken {
        token: &'a [u8],
    },
    Stream {
        id: StreamId,
        offset: u64,
        data: &'a [u8],
        fin: bool,
    },
    MaxData(u64),
    MaxStreamData {
        id: StreamId,
        max: u64,
    },
    MaxStreams {
        dir: Dir,
        max: u64,
    },
    DataBlocked {
        limit: u64,
    },
    StreamDataBlocked {
        id: StreamId,
        limit: u64,
    },
    StreamsBlocked {
        dir: Dir,
        limit: u64,
    },
    NewConnectionId(NewConnectionId),
    RetireConnectionId {
        sequence: u64,
    },
    PathChallenge([u8; 8]),
    PathResponse([u8; 8]),
    /// CONNECTION_CLOSE of type 0x1c, from the transport.
    ConnectionClose {
        code: TransportErrorCode,
        /// The type of the offending frame; 0 if unknown.
        frame_type: u64,
        reason: &'a [u8],
    },
    /// CONNECTION_CLOSE of type 0x1d, from the application.
    ApplicationClose {
        code: VarInt,
        reason: &'a [u8],
    },
    HandshakeDone,
    #[cfg(feature = "ack-frequency")]
    AckFrequency(AckFrequency),
    #[cfg(feature = "ack-frequency")]
    ImmediateAck,
    Datagram {
        data: &'a [u8],
        /// The size of the frame with its type and length, which
        /// `max_datagram_frame_size` limits.
        frame_size: usize,
    },
}

/// An ACK_FREQUENCY frame (draft-ietf-quic-ack-frequency-14 §4).
#[cfg(feature = "ack-frequency")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AckFrequency {
    pub(crate) sequence: u64,
    /// How many ack-eliciting packets may arrive without an acknowledgment.
    pub(crate) threshold: u64,
    /// In microseconds.
    pub(crate) max_ack_delay: u64,
    /// How much reordering calls for an acknowledgment at once; zero for none.
    pub(crate) reordering: u64,
}

/// A NEW_CONNECTION_ID frame (RFC 9000 §19.15).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NewConnectionId {
    pub(crate) sequence: u64,
    pub(crate) retire_prior_to: u64,
    pub(crate) id: ConnectionId,
    pub(crate) reset_token: ResetToken,
}

impl Frame<'_> {
    /// Whether a packet with this frame must be acknowledged (RFC 9000
    /// §13.2.1, RFC 9002 §2).
    pub(crate) const fn is_ack_eliciting(&self) -> bool {
        !matches!(
            self,
            Self::Padding
                | Self::Ack(_)
                | Self::ConnectionClose { .. }
                | Self::ApplicationClose { .. }
        )
    }

    /// Whether the frame may be in a packet that only probes a path (RFC 9000
    /// §9.1).
    pub(crate) const fn is_probing(&self) -> bool {
        matches!(
            self,
            Self::Padding
                | Self::PathChallenge(_)
                | Self::PathResponse(_)
                | Self::NewConnectionId(_)
        )
    }

    /// Appends the frame unless `out` would become longer than `limit`.
    /// Returns whether it did.
    #[must_use]
    pub(crate) fn write_within(&self, out: &mut Vec<u8>, limit: usize) -> bool {
        let len = out.len();
        self.write(out);
        let fits = out.len() <= limit;
        if !fits {
            out.truncate(len);
        }
        fits
    }

    /// Appends the frame.
    ///
    /// ACK frames are written by [`write_ack`] from the ranges themselves,
    /// so this writes nothing for one.
    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        match *self {
            Self::Padding => put_varint(out, ty::PADDING),
            Self::Ping => put_varint(out, ty::PING),
            Self::Ack(_) => debug_assert!(false, "ACK frames have a writer of their own"),
            Self::ResetStream {
                id,
                error_code,
                final_size,
            } => {
                let fields = [id.into_u64(), error_code.into_u64(), final_size];
                put_fields(out, ty::RESET_STREAM, &fields);
            }
            Self::ResetStreamAt {
                id,
                error_code,
                final_size,
                reliable_size,
            } => {
                let (id, error_code) = (id.into_u64(), error_code.into_u64());
                let fields = [id, error_code, final_size, reliable_size];
                put_fields(out, ty::RESET_STREAM_AT, &fields);
            }
            Self::StopSending { id, error_code } => {
                put_fields(
                    out,
                    ty::STOP_SENDING,
                    &[id.into_u64(), error_code.into_u64()],
                );
            }
            Self::Crypto { offset, data } => {
                put_fields(out, ty::CRYPTO, &[offset]);
                put_varint_bytes(out, data);
            }
            Self::NewToken { token } => {
                put_varint(out, ty::NEW_TOKEN);
                put_varint_bytes(out, token);
            }
            Self::Stream {
                id,
                offset,
                data,
                fin,
            } => {
                write_stream_header(out, id, offset, Some(data.len()), fin);
                out.extend_from_slice(data);
            }
            Self::MaxData(max) => put_fields(out, ty::MAX_DATA, &[max]),
            Self::MaxStreamData { id, max } => {
                put_fields(out, ty::MAX_STREAM_DATA, &[id.into_u64(), max]);
            }
            Self::MaxStreams { dir, max } => {
                let ty = by_dir(dir, ty::MAX_STREAMS_BIDI, ty::MAX_STREAMS_UNI);
                put_fields(out, ty, &[max]);
            }
            Self::DataBlocked { limit } => put_fields(out, ty::DATA_BLOCKED, &[limit]),
            Self::StreamDataBlocked { id, limit } => {
                put_fields(out, ty::STREAM_DATA_BLOCKED, &[id.into_u64(), limit]);
            }
            Self::StreamsBlocked { dir, limit } => {
                let ty = by_dir(dir, ty::STREAMS_BLOCKED_BIDI, ty::STREAMS_BLOCKED_UNI);
                put_fields(out, ty, &[limit]);
            }
            Self::NewConnectionId(frame) => {
                let fields = [frame.sequence, frame.retire_prior_to];
                put_fields(out, ty::NEW_CONNECTION_ID, &fields);
                out.push(frame.id.len() as u8);
                out.extend_from_slice(frame.id.as_slice());
                out.extend_from_slice(frame.reset_token.as_bytes());
            }
            Self::RetireConnectionId { sequence } => {
                put_fields(out, ty::RETIRE_CONNECTION_ID, &[sequence]);
            }
            Self::PathChallenge(data) => {
                put_varint(out, ty::PATH_CHALLENGE);
                out.extend_from_slice(&data);
            }
            Self::PathResponse(data) => {
                put_varint(out, ty::PATH_RESPONSE);
                out.extend_from_slice(&data);
            }
            Self::ConnectionClose {
                code,
                frame_type,
                reason,
            } => {
                put_fields(out, ty::CONNECTION_CLOSE, &[code.into_u64(), frame_type]);
                put_varint_bytes(out, reason);
            }
            Self::ApplicationClose { code, reason } => {
                put_fields(out, ty::APPLICATION_CLOSE, &[code.into_u64()]);
                put_varint_bytes(out, reason);
            }
            Self::HandshakeDone => put_varint(out, ty::HANDSHAKE_DONE),
            #[cfg(feature = "ack-frequency")]
            Self::AckFrequency(frame) => {
                let fields = [
                    frame.sequence,
                    frame.threshold,
                    frame.max_ack_delay,
                    frame.reordering,
                ];
                put_fields(out, ty::ACK_FREQUENCY, &fields);
            }
            #[cfg(feature = "ack-frequency")]
            Self::ImmediateAck => put_varint(out, ty::IMMEDIATE_ACK),
            // Always with a length: what follows the last frame of a packet may
            // be padding.
            Self::Datagram { data, .. } => {
                put_varint(out, ty::DATAGRAM_LEN);
                put_varint_bytes(out, data);
            }
        }
    }
}

const fn by_dir(dir: Dir, bidi: u64, uni: u64) -> u64 {
    match dir {
        Dir::Bidi => bidi,
        Dir::Uni => uni,
    }
}

fn put_fields(out: &mut Vec<u8>, ty: u64, fields: &[u64]) {
    put_varint(out, ty);
    for field in fields {
        put_varint(out, *field);
    }
}

/// Appends a STREAM frame up to its data (RFC 9000 §19.8).
///
/// With a `len` of `None` the data extends to the end of the packet.
pub(crate) fn write_stream_header(
    out: &mut Vec<u8>,
    id: StreamId,
    offset: u64,
    len: Option<usize>,
    fin: bool,
) {
    let mut ty = ty::STREAM;
    if fin {
        ty |= ty::STREAM_FIN;
    }
    if len.is_some() {
        ty |= ty::STREAM_LEN;
    }
    if offset > 0 {
        ty |= ty::STREAM_OFF;
    }
    put_fields(out, ty, &[id.into_u64()]);
    if offset > 0 {
        put_varint(out, offset);
    }
    if let Some(len) = len {
        put_varint(out, len as u64);
    }
}

/// An upper bound of the bytes in front of the data of a STREAM frame with a
/// length of at most `len`.
pub(crate) const fn stream_header_len(id: StreamId, offset: u64, len: usize) -> usize {
    let offset_len = if offset > 0 { varint_len(offset) } else { 0 };
    1 + varint_len(id.into_u64()) + offset_len + varint_len(len as u64)
}

/// Whether this crate knows a frame type.
pub(crate) const fn is_known(ty: u64) -> bool {
    match ty {
        0..=ty::HANDSHAKE_DONE | ty::RESET_STREAM_AT | ty::DATAGRAM | ty::DATAGRAM_LEN => true,
        #[cfg(feature = "ack-frequency")]
        ty::IMMEDIATE_ACK | ty::ACK_FREQUENCY => true,
        #[cfg(feature = "receive-timestamps")]
        ty::ACK_RECEIVE_TIMESTAMPS | ty::ACK_RECEIVE_TIMESTAMPS_ECN => true,
        _ => false,
    }
}

/// Whether a frame type may be in a packet of this level (RFC 9000 §12.4,
/// Table 3 with erratum 7365, and §12.5). Extensions are for application data
/// only (RFC 9221 §5, draft-ietf-quic-reliable-stream-reset §4).
pub(crate) const fn is_permitted(ty: u64, level: EncryptionLevel) -> bool {
    match level {
        EncryptionLevel::OneRtt => true,
        EncryptionLevel::Initial | EncryptionLevel::Handshake => matches!(
            ty,
            ty::PADDING | ty::PING | ty::ACK | ty::ACK_ECN | ty::CRYPTO | ty::CONNECTION_CLOSE
        ),
        EncryptionLevel::ZeroRtt => match ty {
            ty::ACK
            | ty::ACK_ECN
            | ty::CRYPTO
            | ty::NEW_TOKEN
            | ty::RETIRE_CONNECTION_ID
            | ty::PATH_RESPONSE
            | ty::HANDSHAKE_DONE => false,
            // The client cannot know yet that the server supports them.
            #[cfg(feature = "ack-frequency")]
            ty::IMMEDIATE_ACK | ty::ACK_FREQUENCY => false,
            #[cfg(feature = "receive-timestamps")]
            ty::ACK_RECEIVE_TIMESTAMPS | ty::ACK_RECEIVE_TIMESTAMPS_ECN => false,
            _ => true,
        },
    }
}

#[cfg(test)]
mod tests;
