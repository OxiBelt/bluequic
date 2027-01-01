//! Parsing the frames of a packet.

use super::{
    Ack, Dir, EcnCounts, EncryptionLevel, Frame, NewConnectionId, PathFrame, PathStatus, Reader,
    ResetToken, StreamId, TransportError, TransportErrorCode, UnexpectedEnd, VarInt, is_known,
    is_multipath, is_permitted, ty, varint_len,
};
use crate::cid::ConnectionId;

/// The frames of a packet's payload.
///
/// An iterator that ends after the first error.
#[derive(Debug)]
pub(crate) struct Frames<'a> {
    reader: Reader<'a>,
    level: EncryptionLevel,
}

/// Why a frame could not be parsed, before its type is known to the error.
struct Malformed(TransportErrorCode, &'static str);

impl From<UnexpectedEnd> for Malformed {
    fn from(_: UnexpectedEnd) -> Self {
        Self::encoding("frame ends early")
    }
}

impl Malformed {
    const fn encoding(reason: &'static str) -> Self {
        Self(TransportErrorCode::FRAME_ENCODING_ERROR, reason)
    }

    const fn violation(reason: &'static str) -> Self {
        Self(TransportErrorCode::PROTOCOL_VIOLATION, reason)
    }
}

impl<'a> Frames<'a> {
    /// Starts on the decrypted payload of a packet of this level.
    ///
    /// A packet without frames is a PROTOCOL_VIOLATION (RFC 9000 §12.4).
    pub(crate) fn new(payload: &'a [u8], level: EncryptionLevel) -> Result<Self, TransportError> {
        if payload.is_empty() {
            return Err(TransportError::new(
                TransportErrorCode::PROTOCOL_VIOLATION,
                "packet without frames",
            ));
        }
        Ok(Self {
            reader: Reader::new(payload),
            level,
        })
    }

    /// How many bytes are left to parse.
    #[cfg(feature = "qlog")]
    pub(crate) const fn remaining(&self) -> usize {
        self.reader.remaining()
    }

    fn parse(&mut self) -> Result<Frame<'a>, TransportError> {
        let before = self.reader.remaining();
        let Ok(ty) = self.reader.varint() else {
            let code = TransportErrorCode::FRAME_ENCODING_ERROR;
            return Err(TransportError::new(code, "frame type ends early"));
        };
        let result = if before - self.reader.remaining() != varint_len(ty) {
            Err(Malformed::violation(
                "frame type is not in its shortest encoding",
            ))
        } else if is_known(ty) && !is_permitted(ty, self.level) {
            Err(Malformed::violation(
                "frame is not permitted in this packet",
            ))
        } else {
            parse_body(&mut self.reader, ty)
        };
        result.map_err(|Malformed(code, reason)| {
            TransportError::new(code, reason).with_frame_type(ty)
        })
    }
}

impl<'a> Iterator for Frames<'a> {
    type Item = Result<Frame<'a>, TransportError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.reader.is_empty() {
            return None;
        }
        let frame = self.parse();
        if frame.is_err() {
            self.reader.take_rest();
        }
        Some(frame)
    }
}

fn parse_body<'a>(r: &mut Reader<'a>, ty: u64) -> Result<Frame<'a>, Malformed> {
    Ok(match ty {
        ty::PADDING => {
            r.skip_zeros();
            Frame::Padding
        }
        ty::PING => Frame::Ping,
        ty::ACK | ty::ACK_ECN => Frame::Ack(ack(r, ty == ty::ACK_ECN)?),
        #[cfg(feature = "receive-timestamps")]
        ty::ACK_RECEIVE_TIMESTAMPS | ty::ACK_RECEIVE_TIMESTAMPS_ECN => Frame::Ack(
            ack_with_timestamps(r, ty == ty::ACK_RECEIVE_TIMESTAMPS_ECN)?,
        ),
        ty::RESET_STREAM => Frame::ResetStream {
            id: stream_id(r)?,
            error_code: error_code(r)?,
            final_size: r.varint()?,
        },
        ty::RESET_STREAM_AT => {
            let id = stream_id(r)?;
            let error_code = error_code(r)?;
            let final_size = r.varint()?;
            let reliable_size = r.varint()?;
            if reliable_size > final_size {
                return Err(Malformed::encoding("reliable size above the final size"));
            }
            Frame::ResetStreamAt {
                id,
                error_code,
                final_size,
                reliable_size,
            }
        }
        ty::STOP_SENDING => Frame::StopSending {
            id: stream_id(r)?,
            error_code: error_code(r)?,
        },
        ty::CRYPTO => {
            let offset = r.varint()?;
            let data = r.varint_bytes()?;
            check_end(offset, data)?;
            Frame::Crypto { offset, data }
        }
        ty::NEW_TOKEN => {
            let token = r.varint_bytes()?;
            if token.is_empty() {
                return Err(Malformed::encoding("empty token"));
            }
            Frame::NewToken { token }
        }
        ty::STREAM..=ty::STREAM_LAST => {
            let id = stream_id(r)?;
            let offset = match ty & ty::STREAM_OFF {
                0 => 0,
                _ => r.varint()?,
            };
            let data = match ty & ty::STREAM_LEN {
                0 => r.take_rest(),
                _ => r.varint_bytes()?,
            };
            check_end(offset, data)?;
            Frame::Stream {
                id,
                offset,
                data,
                fin: ty & ty::STREAM_FIN != 0,
            }
        }
        ty::MAX_DATA => Frame::MaxData(r.varint()?),
        ty::MAX_STREAM_DATA => Frame::MaxStreamData {
            id: stream_id(r)?,
            max: r.varint()?,
        },
        ty::MAX_STREAMS_BIDI | ty::MAX_STREAMS_UNI => Frame::MaxStreams {
            dir: dir(ty == ty::MAX_STREAMS_UNI),
            max: stream_count(r)?,
        },
        ty::DATA_BLOCKED => Frame::DataBlocked { limit: r.varint()? },
        ty::STREAM_DATA_BLOCKED => Frame::StreamDataBlocked {
            id: stream_id(r)?,
            limit: r.varint()?,
        },
        ty::STREAMS_BLOCKED_BIDI | ty::STREAMS_BLOCKED_UNI => Frame::StreamsBlocked {
            dir: dir(ty == ty::STREAMS_BLOCKED_UNI),
            limit: stream_count(r)?,
        },
        ty::NEW_CONNECTION_ID => Frame::NewConnectionId(new_connection_id(r)?),
        ty::RETIRE_CONNECTION_ID => Frame::RetireConnectionId {
            sequence: r.varint()?,
        },
        ty::PATH_CHALLENGE => Frame::PathChallenge(r.array()?),
        ty::PATH_RESPONSE => Frame::PathResponse(r.array()?),
        ty::CONNECTION_CLOSE => Frame::ConnectionClose {
            code: transport_code(r)?,
            frame_type: r.varint()?,
            reason: r.varint_bytes()?,
        },
        ty::APPLICATION_CLOSE => Frame::ApplicationClose {
            code: error_code(r)?,
            reason: r.varint_bytes()?,
        },
        ty::HANDSHAKE_DONE => Frame::HandshakeDone,
        #[cfg(feature = "ack-frequency")]
        ty::IMMEDIATE_ACK => Frame::ImmediateAck,
        #[cfg(feature = "ack-frequency")]
        ty::ACK_FREQUENCY => Frame::AckFrequency(super::AckFrequency {
            sequence: r.varint()?,
            threshold: r.varint()?,
            max_ack_delay: r.varint()?,
            reordering: r.varint()?,
        }),
        ty::DATAGRAM | ty::DATAGRAM_LEN => {
            let after_type = r.remaining();
            let data = match ty {
                ty::DATAGRAM => r.take_rest(),
                _ => r.varint_bytes()?,
            };
            Frame::Datagram {
                data,
                frame_size: varint_len(ty) + after_type - r.remaining(),
            }
        }
        ty if is_multipath(ty) => Frame::Multipath(path_frame(r, ty)?),
        _ => return Err(Malformed::encoding("unknown frame type")),
    })
}

fn path_frame<'a>(r: &mut Reader<'a>, ty: u64) -> Result<PathFrame<'a>, Malformed> {
    // The Path Identifier, or the maximum in the two frames without one.
    let path = r.varint()?;
    let status = |r: &mut Reader<'_>, status| -> Result<_, Malformed> {
        Ok(PathFrame::Status {
            path,
            sequence: r.varint()?,
            status,
        })
    };
    Ok(match ty {
        ty::PATH_ACK | ty::PATH_ACK_ECN => PathFrame::Ack {
            path,
            ack: ack(r, ty == ty::PATH_ACK_ECN)?,
        },
        #[cfg(feature = "receive-timestamps")]
        ty::PATH_ACK_RECEIVE_TIMESTAMPS | ty::PATH_ACK_RECEIVE_TIMESTAMPS_ECN => {
            let ack = ack_with_timestamps(r, ty == ty::PATH_ACK_RECEIVE_TIMESTAMPS_ECN)?;
            PathFrame::Ack { path, ack }
        }
        ty::PATH_ABANDON => PathFrame::Abandon {
            path,
            error_code: transport_code(r)?,
        },
        ty::PATH_STATUS_BACKUP => status(r, PathStatus::Backup)?,
        ty::PATH_STATUS_AVAILABLE => status(r, PathStatus::Available)?,
        ty::PATH_NEW_CONNECTION_ID => PathFrame::NewConnectionId {
            path,
            new: new_connection_id(r)?,
        },
        ty::PATH_RETIRE_CONNECTION_ID => PathFrame::RetireConnectionId {
            path,
            sequence: r.varint()?,
        },
        ty::MAX_PATH_ID => PathFrame::MaxPathId(path),
        ty::PATHS_BLOCKED => PathFrame::PathsBlocked { max: path },
        ty::PATH_CIDS_BLOCKED => PathFrame::PathCidsBlocked {
            path,
            next_sequence: r.varint()?,
        },
        _ => return Err(Malformed::encoding("unknown frame type")),
    })
}

fn ack<'a>(r: &mut Reader<'a>, has_ecn: bool) -> Result<Ack<'a>, Malformed> {
    let largest = r.varint()?;
    let delay = r.varint()?;
    let count = r.varint()?;
    let first_range = r.varint()?;
    let start = *r;
    // A count larger than the packet fails at the end of the input.
    for _ in 0..count {
        r.varint()?;
        r.varint()?;
    }
    let ranges = start.until(r);
    let ecn = if has_ecn {
        Some(EcnCounts {
            ect0: r.varint()?,
            ect1: r.varint()?,
            ce: r.varint()?,
        })
    } else {
        None
    };
    Ack::new(largest, delay, first_range, ranges, ecn)
        .map_err(|_| Malformed::encoding("ACK range below packet number zero"))
}

#[cfg(feature = "receive-timestamps")]
fn ack_with_timestamps<'a>(r: &mut Reader<'a>, has_ecn: bool) -> Result<Ack<'a>, Malformed> {
    let mut ack = ack(r, has_ecn)?;
    ack.timestamps = Some(timestamps(r, ack.largest)?);
    Ok(ack)
}

/// The Receive Timestamps fields (draft-ietf-quic-receive-ts-04 §4.1).
#[cfg(feature = "receive-timestamps")]
fn timestamps<'a>(r: &mut Reader<'a>, largest: u64) -> Result<super::Timestamps<'a>, Malformed> {
    let ranges = r.varint()?;
    let start = *r;
    let mut count = 0;
    // Counts larger than the packet fail at the end of the input.
    for _ in 0..ranges {
        let first = largest.checked_sub(r.varint()?);
        let more = r.varint()?;
        if first.and_then(|first| first.checked_sub(more)).is_none() {
            return Err(Malformed::encoding(
                "timestamp of a packet number below zero",
            ));
        }
        for _ in 0..=more {
            r.varint()?;
            count += 1;
        }
    }
    Ok(super::Timestamps::new(largest, count, start.until(r)))
}

fn new_connection_id(r: &mut Reader<'_>) -> Result<NewConnectionId, Malformed> {
    let sequence = r.varint()?;
    let retire_prior_to = r.varint()?;
    if retire_prior_to > sequence {
        return Err(Malformed::encoding(
            "Retire Prior To above the sequence number",
        ));
    }
    let id = r.u8_bytes()?;
    let id = match ConnectionId::new(id) {
        Ok(id) if !id.is_empty() => id,
        _ => return Err(Malformed::encoding("invalid connection ID length")),
    };
    Ok(NewConnectionId {
        sequence,
        retire_prior_to,
        id,
        reset_token: ResetToken::new(r.array()?),
    })
}

const fn dir(uni: bool) -> Dir {
    if uni { Dir::Uni } else { Dir::Bidi }
}

/// `Reader::varint` returns values below 2^62 only, so the conversions of the
/// next three functions do not fail.
fn stream_id(r: &mut Reader<'_>) -> Result<StreamId, Malformed> {
    StreamId::from_u64(r.varint()?).ok_or(UnexpectedEnd.into())
}

fn error_code(r: &mut Reader<'_>) -> Result<VarInt, Malformed> {
    VarInt::from_u64(r.varint()?).ok_or(UnexpectedEnd.into())
}

fn transport_code(r: &mut Reader<'_>) -> Result<TransportErrorCode, Malformed> {
    TransportErrorCode::from_u64(r.varint()?).ok_or(UnexpectedEnd.into())
}

/// A stream count, of which there can be at most 2^60 (RFC 9000 §4.6).
fn stream_count(r: &mut Reader<'_>) -> Result<u64, Malformed> {
    let count = r.varint()?;
    if count > StreamId::MAX_STREAMS {
        return Err(Malformed::encoding("stream count above 2^60"));
    }
    Ok(count)
}

/// Data must end at or below offset 2^62 - 1 (RFC 9000 §19.6, §19.8).
fn check_end(offset: u64, data: &[u8]) -> Result<(), Malformed> {
    if offset + data.len() as u64 > VarInt::MAX.into_u64() {
        return Err(Malformed::encoding("data beyond offset 2^62 - 1"));
    }
    Ok(())
}
