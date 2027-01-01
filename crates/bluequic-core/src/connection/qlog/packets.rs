//! Events of packets and datagrams (§5.4 to §5.11).

use core::ops::Range;

use super::frames::{self, FrameContext};
use super::{Addresses, Connection, hidden, push_version, version};
use crate::cid::ResetToken;
use crate::codec::Reader;
use crate::connection::receive::Opened;
use crate::crypto::{EncryptionLevel, TAG_LEN};
use crate::datagram::{EcnCodepoint, Transmit};
use crate::packet::{InvariantHeader, Packet, PacketKind, SPIN_BIT};
use crate::qlog::{Hex, Importance, Json, Object};
use crate::recovery::Space;

/// What to keep of a packet until it is protected: afterwards its content
/// cannot be read any more, before it is not sure that the packet leaves.
#[derive(Debug, Default)]
pub(super) struct Plaintext {
    /// The packet up to the end of its packet number.
    header: alloc::vec::Vec<u8>,
    frames: Json,
    len: usize,
    payload_len: usize,
}

/// The fields of a header that its bytes do not tell.
struct Header<'a> {
    level: EncryptionLevel,
    number: u64,
    /// The bytes up to the end of the packet number, and where that starts.
    bytes: &'a [u8],
    number_offset: usize,
    key_phase: Option<u64>,
    /// What kind of token an Initial packet has, if that is known.
    token_type: Option<&'static str>,
    logs_tokens: bool,
}

impl Connection {
    /// Reads a packet that is about to be protected.
    pub(in crate::connection) fn log_plaintext(
        &mut self,
        level: EncryptionLevel,
        packet: &[u8],
        number_offset: usize,
    ) {
        let Some(log) = &mut self.qlog else {
            return;
        };
        if !log.trace.logs(Importance::Core) {
            return;
        }
        if log.trace.is_full() {
            // It is left out, and only counted.
            log.plaintext = Some(Plaintext::default());
            return;
        }
        let start = number_offset + number_len(packet);
        let payload = &packet[start..packet.len() - TAG_LEN];
        let context = FrameContext {
            level,
            ack_delay_exponent: super::super::transmit::ACK_DELAY_EXPONENT,
            logs_tokens: log.trace.config().tokens,
        };
        log.plaintext = Some(Plaintext {
            header: packet[..start].to_vec(),
            frames: Json::array(|out| frames::write(out, payload, context)),
            len: packet.len(),
            payload_len: payload.len(),
        });
    }

    /// Logs that the packet of [`Self::log_plaintext`] leaves to `to`.
    pub(in crate::connection) fn log_sent(
        &mut self,
        level: EncryptionLevel,
        number: u64,
        is_ack_eliciting: bool,
        to: Addresses,
    ) {
        if self.qlog.is_none() {
            return;
        }
        self.log_keys();
        let is_probe = is_ack_eliciting && self.recovery.probes(Space::from(level)) > 0;
        let is_client = self.side.is_client();
        let id = self.control.id;
        let (is_retried, mtu) = (self.retry_src_id.is_some(), self.path.mtu.current());
        let key_phase = self
            .key_phase()
            .filter(|_| level == EncryptionLevel::OneRtt);
        let Some(log) = &mut self.qlog else {
            return;
        };
        let Some(plaintext) = log.plaintext.take() else {
            return;
        };
        let tuple = log.tuple(id, &to);
        let logs_tokens = log.trace.config().tokens;
        let name = "quic:packet_sent";
        log.trace.event(name, Importance::Core, |data| {
            data.object("header", |out| {
                let header = Header {
                    level,
                    number,
                    bytes: &plaintext.header,
                    number_offset: plaintext.header.len() - number_len(&plaintext.header),
                    key_phase,
                    token_type: is_client.then_some(if is_retried { "retry" } else { "new_token" }),
                    logs_tokens,
                };
                header.write(out);
            });
            data.field("frames", &plaintext.frames);
            raw(data, plaintext.len, Some(plaintext.payload_len));
            // Nothing else is larger than what the path is known to carry.
            let is_mtu_probe = plaintext.len > usize::from(mtu);
            data.field("is_mtu_probe_packet", is_mtu_probe.then_some(true));
            data.field("tuple", tuple.as_deref());
            data.field("trigger", is_probe.then_some("pto_probe"));
        });
    }

    /// Logs a packet that was opened and is new.
    pub(in crate::connection) fn log_received(
        &mut self,
        from: Addresses,
        had_to_wait: bool,
        packet: Opened,
        number_offset: usize,
        bytes: &[u8],
        payload: Range<usize>,
    ) {
        self.log_keys();
        // Before the handshake is over, the exponent is the default (RFC 9000
        // §18.2).
        let ack_delay_exponent = match packet.level {
            EncryptionLevel::OneRtt => self.peer.ack_delay_exponent,
            _ => 3,
        };
        let id = self.control.id;
        let Some(log) = &mut self.qlog else {
            return;
        };
        let tuple = log.tuple(id, &from);
        let logs_tokens = log.trace.config().tokens;
        let is_one_rtt = packet.level == EncryptionLevel::OneRtt;
        let name = "quic:packet_received";
        log.trace.event(name, Importance::Core, |data| {
            data.object("header", |out| {
                let header = Header {
                    level: packet.level,
                    number: packet.number,
                    bytes: &bytes[..payload.start],
                    number_offset,
                    key_phase: is_one_rtt.then_some(packet.key_generation),
                    token_type: None,
                    logs_tokens,
                };
                header.write(out);
            });
            let context = FrameContext {
                level: packet.level,
                ack_delay_exponent,
                logs_tokens,
            };
            data.array("frames", |out| {
                frames::write(out, &bytes[payload.clone()], context);
            });
            raw(data, bytes.len(), Some(payload.len()));
            data.field("tuple", tuple.as_deref());
            data.field("trigger", had_to_wait.then_some("keys_available"));
        });
    }

    /// Logs that a packet is ignored, or if it could not be read, what is left
    /// of its datagram.
    pub(in crate::connection) fn log_dropped(
        &mut self,
        from: Addresses,
        packet: Option<&Packet>,
        len: usize,
        trigger: &str,
    ) {
        let id = self.control.id;
        let Some(log) = &mut self.qlog else {
            return;
        };
        let tuple = log.tuple(id, &from);
        let name = "quic:packet_dropped";
        log.trace.event(name, Importance::Base, |data| {
            if let Some(packet) = packet {
                data.object("header", |out| unopened_header(out, packet));
            }
            raw(data, len, None);
            data.field("tuple", tuple.as_deref());
            data.field("trigger", trigger);
        });
    }

    /// Logs that a packet waits for its keys.
    pub(in crate::connection) fn log_buffered(&mut self, from: Addresses, packet: &Packet) {
        let id = self.control.id;
        let Some(log) = &mut self.qlog else {
            return;
        };
        let tuple = log.tuple(id, &from);
        let name = "quic:packet_buffered";
        log.trace.event(name, Importance::Base, |data| {
            data.object("header", |out| unopened_header(out, packet));
            raw(data, packet.len, None);
            data.field("tuple", tuple.as_deref());
            data.field("trigger", "keys_unavailable");
        });
    }

    /// Logs a Retry packet.
    pub(in crate::connection) fn log_retry(
        &mut self,
        from: Addresses,
        packet: &Packet,
        bytes: &[u8],
        is_used: bool,
    ) {
        if !is_used {
            self.log_dropped(from, Some(packet), packet.len, "invalid");
            return;
        }
        let PacketKind::Retry { token, .. } = &packet.kind else {
            return;
        };
        // The connection has other Initial keys now.
        if let Some(log) = &mut self.qlog {
            log.keys.on_retry(&mut log.trace, self.side);
        }
        self.log_unnumbered(from, |data, logs_tokens| {
            data.object("header", |out| {
                unopened_header(out, packet);
                out.object("token", |out| {
                    write_token(out, Some("retry"), &bytes[token.clone()], logs_tokens);
                });
            });
            raw(data, packet.len, Some(0));
        });
    }

    /// Logs a Version Negotiation packet, before the connection acts on it.
    pub(in crate::connection) fn log_version_negotiation(
        &mut self,
        from: Addresses,
        header: &InvariantHeader<'_>,
        len: usize,
    ) {
        let Some(versions) = self.negotiated_versions(header) else {
            self.log_dropped(from, None, len, "invalid");
            return;
        };
        self.log_unnumbered(from, |data, _| {
            data.object("header", |out| {
                out.field("packet_type", "version_negotiation");
                if let InvariantHeader::Long {
                    dst_cid, src_cid, ..
                } = header
                {
                    out.field("scid", Hex(src_cid)).field("dcid", Hex(dst_cid));
                }
            });
            data.array("supported_versions", |out| {
                for version in versions {
                    push_version(out, version);
                }
            });
            raw(data, len, None);
        });
    }

    /// Logs that a datagram is a stateless reset. `datagram` has its length and
    /// token, unless it was the endpoint that recognised it.
    pub(in crate::connection) fn log_reset(
        &mut self,
        from: Addresses,
        datagram: Option<(usize, Option<ResetToken>)>,
    ) {
        // It looked like a packet that cannot be read.
        if let Some(log) = &mut self.qlog
            && datagram.is_some()
        {
            log.trace.rewind(log.datagram_start);
        }
        self.log_unnumbered(from, |data, logs_tokens| {
            data.object("header", |out| {
                out.field("packet_type", "stateless_reset");
            });
            if let Some((len, token)) = &datagram {
                let token = token.as_ref().map(|token| Hex(token.as_bytes()));
                data.field("stateless_reset_token", token.filter(|_| logs_tokens));
                raw(data, *len, None);
            }
        });
    }

    fn log_unnumbered(&mut self, from: Addresses, write: impl FnOnce(&mut Object<'_>, bool)) {
        let id = self.control.id;
        let Some(log) = &mut self.qlog else {
            return;
        };
        let tuple = log.tuple(id, &from);
        let logs_tokens = log.trace.config().tokens;
        let name = "quic:packet_received";
        log.trace.event(name, Importance::Core, |data| {
            write(data, logs_tokens);
            data.field("tuple", tuple.as_deref());
        });
    }

    /// Logs a datagram before its packets.
    pub(in crate::connection) fn log_datagram_received(
        &mut self,
        len: usize,
        ecn: Option<EcnCodepoint>,
    ) {
        let Some(log) = &mut self.qlog else {
            return;
        };
        let name = "quic:udp_datagrams_received";
        log.trace.event(name, Importance::Extra, |data| {
            datagrams(data, 1, |_| len, ecn);
        });
        log.datagram_start = log.trace.mark();
    }

    /// Logs the datagrams that leave, after their packets.
    pub(in crate::connection) fn log_datagrams_sent(&mut self, transmit: &Transmit) {
        let Some(log) = &mut self.qlog else {
            return;
        };
        let segment = transmit.segment_size.unwrap_or(transmit.size).max(1);
        let count = transmit.size.div_ceil(segment);
        let name = "quic:udp_datagrams_sent";
        log.trace.event(name, Importance::Extra, |data| {
            let size = |index| segment.min(transmit.size - index * segment);
            datagrams(data, count, size, transmit.ecn);
        });
    }
}

fn datagrams(
    data: &mut Object<'_>,
    count: usize,
    size: impl Fn(usize) -> usize,
    ecn: Option<EcnCodepoint>,
) {
    data.field("count", count as u64);
    data.array("raw", |out| {
        for index in 0..count {
            out.object(|out| {
                out.field("length", size(index) as u64);
            });
        }
    });
    let ecn = match ecn {
        None => "Not-ECT",
        Some(EcnCodepoint::Ect0) => "ECT(0)",
        Some(EcnCodepoint::Ect1) => "ECT(1)",
        Some(EcnCodepoint::Ce) => "CE",
    };
    data.array("ecn", |out| {
        for _ in 0..count {
            out.push(ecn);
        }
    });
}

impl Header<'_> {
    /// Writes a PacketHeader (§8.8).
    fn write(&self, out: &mut Object<'_>) {
        out.field("packet_type", packet_type(self.level));
        if self.level == EncryptionLevel::OneRtt {
            let is_set = self
                .bytes
                .first()
                .is_some_and(|first| first & SPIN_BIT != 0);
            out.field("spin_bit", is_set);
        }
        out.field("key_phase", self.key_phase);
        out.field("packet_number_length", number_len(self.bytes) as u64);
        out.field("packet_number", self.number);
        match InvariantHeader::parse(self.bytes) {
            Ok(InvariantHeader::Long {
                version: value,
                dst_cid,
                src_cid,
                rest,
            }) => {
                if self.level == EncryptionLevel::Initial
                    && let Ok(token) = Reader::new(rest).varint_bytes()
                    && !token.is_empty()
                {
                    out.object("token", |out| {
                        write_token(out, self.token_type, token, self.logs_tokens);
                    });
                }
                out.object("version", |out| version(out, value));
                out.field("scid", Hex(src_cid)).field("dcid", Hex(dst_cid));
            }
            _ => {
                let id = self.bytes.get(1..self.number_offset).unwrap_or_default();
                out.field("dcid", Hex(id));
            }
        }
    }
}

/// Writes what is known of a header whose protection is in place.
fn unopened_header(out: &mut Object<'_>, packet: &Packet) {
    out.field("packet_type", packet.level().map_or("retry", packet_type));
    if let PacketKind::Long { src_cid, .. } | PacketKind::Retry { src_cid, .. } = &packet.kind {
        out.field("scid", src_cid);
    }
    out.field("dcid", packet.dst_cid);
}

/// Writes a Token (§8.9).
pub(super) fn write_token(out: &mut Object<'_>, ty: Option<&str>, token: &[u8], logs_tokens: bool) {
    out.field("type", ty);
    out.object("raw", |out| {
        out.field("length", token.len() as u64);
        out.field("data", hidden(token, logs_tokens));
    });
}

pub(super) fn packet_type(level: EncryptionLevel) -> &'static str {
    match level {
        EncryptionLevel::Initial => "initial",
        EncryptionLevel::ZeroRtt => "0RTT",
        EncryptionLevel::Handshake => "handshake",
        EncryptionLevel::OneRtt => "1RTT",
    }
}

fn raw(out: &mut Object<'_>, len: usize, payload_len: Option<usize>) {
    out.object("raw", |out| {
        out.field("length", len as u64);
        out.field("payload_length", payload_len.map(|len| len as u64));
    });
}

/// The length of the packet number, from the first byte of a packet without
/// header protection.
fn number_len(packet: &[u8]) -> usize {
    usize::from(packet.first().map_or(0, |first| first & 0x03)) + 1
}
