//! Answers to clients that have no connection (RFC 9000 §5.2.2, §8.1).

use alloc::vec::Vec;

use super::Incoming;
use crate::cid::ConnectionId;
use crate::config::ServerConfig;
use crate::crypto::{EncryptionLevel, PacketProtection, TAG_LEN};
use crate::datagram::Transmit;
use crate::error::TransportErrorCode;
use crate::frame::Frame;
use crate::packet::{self, LongHeader, LongType, PacketNumber};
use crate::time::Instant;
use crate::token;
use crate::types::Side;

fn transmit(incoming: &Incoming, size: usize) -> Transmit {
    Transmit {
        source_ip: incoming.local.ip,
        socket: incoming.local.socket,
        ..Transmit::new(incoming.remote, size)
    }
}

/// Writes an Initial packet that closes the connection before it exists.
pub(super) fn write_refusal(
    server: &ServerConfig,
    incoming: &Incoming,
    code: TransportErrorCode,
    out: &mut Vec<u8>,
) -> Option<Transmit> {
    let header = LongHeader {
        version: incoming.version,
        ty: LongType::Initial,
        dst_cid: incoming.src_id,
        // As good as any: nobody will answer.
        src_cid: incoming.dst_id,
        token: &[],
        number: PacketNumber::truncate(0, None),
    };
    let number_offset = header.write(out);
    let frame = Frame::ConnectionClose {
        code,
        frame_type: 0,
        reason: &[],
    };
    frame.write(out);
    out.resize(out.len() + TAG_LEN, 0);
    LongHeader::set_length(out, number_offset);
    let keys = (server.crypto).initial_keys(incoming.version, &incoming.dst_id, Side::Server);
    let mut protection = PacketProtection::new(Side::Server, keys.ok()?);
    let sealed = protection.seal(EncryptionLevel::Initial, 0, out, number_offset);
    sealed.ok()?;
    Some(transmit(incoming, out.len()))
}

/// Writes a Retry packet.
pub(super) fn write_retry(
    server: &ServerConfig,
    incoming: &Incoming,
    src_id: ConnectionId,
    now: Instant,
    out: &mut Vec<u8>,
) -> Option<Transmit> {
    // The client would discard it (§17.2.5.1).
    if src_id == incoming.dst_id {
        return None;
    }
    let (remote, dst_id) = (incoming.remote, &incoming.dst_id);
    // Whatever the client can do besides (RFC 9369 §4.1).
    let version = incoming.version;
    let token = token::for_retry(server, version, remote, dst_id, &src_id, now).ok()?;
    packet::write_retry(out, version, &incoming.src_id, &src_id, &token);
    let tag = server.crypto.retry_integrity_tag(version, dst_id, out);
    out.extend_from_slice(&tag.ok()?);
    Some(transmit(incoming, out.len()))
}
