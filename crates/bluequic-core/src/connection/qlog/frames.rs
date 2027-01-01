//! The frames of a packet (§8.13).

use core::time::Duration;

use super::packets::write_token;
use super::{application_error, hidden, transport_error};
use crate::codec::{Reader, VarInt};
use crate::crypto::EncryptionLevel;
use crate::frame::{Ack, Frame, Frames, PathFrame, SentFrame, ty};
use crate::qlog::{Array, Hex, Object};
use crate::types::Dir;

/// What the content of frames depends on.
#[derive(Clone, Copy, Debug)]
pub(super) struct FrameContext {
    pub(super) level: EncryptionLevel,
    /// The exponent of the ACK Delay fields.
    pub(super) ack_delay_exponent: u8,
    pub(super) logs_tokens: bool,
}

/// Writes the frames of a payload, up to the first that is invalid.
pub(super) fn write(out: &mut Array<'_>, payload: &[u8], context: FrameContext) {
    let Ok(mut frames) = Frames::new(payload, context.level) else {
        return;
    };
    loop {
        let start = payload.len() - frames.remaining();
        let Some(Ok(frame)) = frames.next() else {
            return;
        };
        let bytes = &payload[start..payload.len() - frames.remaining()];
        out.object(|out| write_frame(out, &frame, bytes, context));
    }
}

fn write_frame(out: &mut Object<'_>, frame: &Frame<'_>, bytes: &[u8], context: FrameContext) {
    let ty = Reader::new(bytes).varint().unwrap_or_default();
    let Some(name) = type_name(ty) else {
        out.field("frame_type", "unknown");
        out.field("frame_type_value", ty);
        let is_secret = matches!(frame, Frame::Multipath(PathFrame::NewConnectionId { .. }));
        out.object("raw", |out| {
            out.field("length", bytes.len() as u64);
            out.field("data", hidden(bytes, !is_secret || context.logs_tokens));
        });
        return;
    };
    out.field("frame_type", name);
    match frame {
        // The run has as many frames as bytes.
        Frame::Padding => {
            out.object("raw", |out| {
                out.field("length", bytes.len() as u64);
            });
        }
        Frame::Ping | Frame::HandshakeDone => {}
        Frame::Ack(ack) => write_ack(out, ack, context.ack_delay_exponent),
        Frame::ResetStream {
            id,
            error_code,
            final_size,
        } => {
            out.field("stream_id", id);
            frame_error(out, *error_code);
            out.field("final_size", *final_size);
        }
        Frame::ResetStreamAt {
            id,
            error_code,
            final_size,
            reliable_size,
        } => {
            out.field("stream_id", id);
            frame_error(out, *error_code);
            out.field("final_size", *final_size);
            out.field("reliable_size", *reliable_size);
        }
        Frame::StopSending { id, error_code } => {
            out.field("stream_id", id);
            frame_error(out, *error_code);
        }
        Frame::Crypto { offset, data } => {
            out.field("offset", *offset);
            payload_len(out, data.len() as u64);
        }
        Frame::NewToken { token } => {
            out.object("token", |out| {
                write_token(out, Some("new_token"), token, context.logs_tokens);
            });
        }
        Frame::Stream {
            id,
            offset,
            data,
            fin,
        } => write_stream(out, id.into_u64(), *offset, data.len() as u64, *fin),
        Frame::MaxData(max) => {
            out.field("maximum", *max);
        }
        Frame::MaxStreamData { id, max } => {
            out.field("stream_id", id).field("maximum", *max);
        }
        Frame::MaxStreams { dir, max } => {
            out.field("stream_type", stream_type(*dir));
            out.field("maximum", *max);
        }
        Frame::DataBlocked { limit } => {
            out.field("limit", *limit);
        }
        Frame::StreamDataBlocked { id, limit } => {
            out.field("stream_id", id).field("limit", *limit);
        }
        Frame::StreamsBlocked { dir, limit } => {
            out.field("stream_type", stream_type(*dir));
            out.field("limit", *limit);
        }
        Frame::NewConnectionId(frame) => {
            out.field("sequence_number", frame.sequence);
            out.field("retire_prior_to", frame.retire_prior_to);
            out.field("connection_id_length", frame.id.len() as u64);
            out.field("connection_id", frame.id);
            let token = hidden(frame.reset_token.as_bytes(), context.logs_tokens);
            out.field("stateless_reset_token", token);
        }
        Frame::RetireConnectionId { sequence } => {
            out.field("sequence_number", *sequence);
        }
        Frame::PathChallenge(data) | Frame::PathResponse(data) => {
            out.field("data", Hex(data));
        }
        Frame::ConnectionClose {
            code,
            frame_type,
            reason,
        } => {
            out.field("error_space", "transport");
            transport_error(out, "error", *code);
            out.text("reason", "reason_bytes", reason);
            // 0 stands for a frame that the sender does not know, not for
            // PADDING.
            let name = type_name(*frame_type).filter(|_| *frame_type != ty::PADDING);
            out.field("trigger_frame_type", name.unwrap_or("unknown"));
            if name.is_none() {
                out.field("trigger_frame_type_value", *frame_type);
            }
        }
        Frame::ApplicationClose { code, reason } => {
            out.field("error_space", "application");
            frame_error(out, *code);
            out.text("reason", "reason_bytes", reason);
        }
        Frame::Datagram { data, .. } => payload_len(out, data.len() as u64),
        // Their types have no name. A new kind of frame belongs here only if its
        // bytes hold no secret, because they are logged.
        Frame::Multipath(_) => {}
        #[cfg(feature = "ack-frequency")]
        Frame::AckFrequency(_) | Frame::ImmediateAck => {}
    }
}

fn write_ack(out: &mut Object<'_>, ack: &Ack<'_>, exponent: u8) {
    let micros = ack.delay.saturating_mul(1 << exponent);
    out.field("ack_delay", Duration::from_micros(micros));
    out.array("acked_ranges", |out| {
        for range in ack.ranges() {
            out.array(|out| {
                out.push(*range.start());
                out.push(Some(*range.end()).filter(|end| end != range.start()));
            });
        }
    });
    if let Some(ecn) = ack.ecn {
        out.field("ect1", ecn.ect1);
        out.field("ect0", ecn.ect0);
        out.field("ce", ecn.ce);
    }
}

fn write_stream(out: &mut Object<'_>, id: u64, offset: u64, len: u64, fin: bool) {
    out.field("stream_id", id).field("offset", offset);
    out.field("fin", fin.then_some(true));
    payload_len(out, len);
}

fn payload_len(out: &mut Object<'_>, len: u64) {
    out.object("raw", |out| {
        out.field("payload_length", len);
    });
}

fn frame_error(out: &mut Object<'_>, code: VarInt) {
    application_error(out, "error", code);
}

pub(super) const fn stream_type(dir: Dir) -> &'static str {
    match dir {
        Dir::Bidi => "bidirectional",
        Dir::Uni => "unidirectional",
    }
}

/// Whether [`write_sent`] writes something for the frame.
pub(super) const fn has_content(frame: &SentFrame) -> bool {
    matches!(
        frame,
        SentFrame::Crypto(_)
            | SentFrame::Stream { .. }
            | SentFrame::RetireConnectionId { path: 0, .. }
            | SentFrame::HandshakeDone
    )
}

/// Writes a frame that is lost, as far as it is remembered. Limits are sent
/// again with their new value, so there is no content to tell.
pub(super) fn write_sent(out: &mut Object<'_>, frame: &SentFrame) {
    match frame {
        SentFrame::Crypto(range) => {
            out.field("frame_type", "crypto")
                .field("offset", range.start);
            payload_len(out, range.end - range.start);
        }
        SentFrame::Stream { id, range, fin } => {
            out.field("frame_type", "stream");
            let len = range.end - range.start;
            write_stream(out, id.into_u64(), range.start, len, *fin);
        }
        SentFrame::RetireConnectionId { path: 0, sequence } => {
            out.field("frame_type", "retire_connection_id");
            out.field("sequence_number", *sequence);
        }
        SentFrame::HandshakeDone => {
            out.field("frame_type", "handshake_done");
        }
        _ => {}
    }
}

/// The name of a frame type. Those of extensions that qlog does not know have
/// none.
fn type_name(ty: u64) -> Option<&'static str> {
    Some(match ty {
        ty::PADDING => "padding",
        ty::PING => "ping",
        ty::ACK | ty::ACK_ECN => "ack",
        ty::RESET_STREAM => "reset_stream",
        ty::RESET_STREAM_AT => "reset_stream_at",
        ty::STOP_SENDING => "stop_sending",
        ty::CRYPTO => "crypto",
        ty::NEW_TOKEN => "new_token",
        ty::STREAM..=ty::STREAM_LAST => "stream",
        ty::MAX_DATA => "max_data",
        ty::MAX_STREAM_DATA => "max_stream_data",
        ty::MAX_STREAMS_BIDI | ty::MAX_STREAMS_UNI => "max_streams",
        ty::DATA_BLOCKED => "data_blocked",
        ty::STREAM_DATA_BLOCKED => "stream_data_blocked",
        ty::STREAMS_BLOCKED_BIDI | ty::STREAMS_BLOCKED_UNI => "streams_blocked",
        ty::NEW_CONNECTION_ID => "new_connection_id",
        ty::RETIRE_CONNECTION_ID => "retire_connection_id",
        ty::PATH_CHALLENGE => "path_challenge",
        ty::PATH_RESPONSE => "path_response",
        ty::CONNECTION_CLOSE | ty::APPLICATION_CLOSE => "connection_close",
        ty::HANDSHAKE_DONE => "handshake_done",
        ty::DATAGRAM | ty::DATAGRAM_LEN => "datagram",
        _ => return None,
    })
}
