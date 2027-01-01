//! Events of HTTP/3 in the logs of `bluequic-core`
//! (draft-ietf-quic-qlog-h3-events-16).
//!
//! An HTTP/3 connection adds its events to the log of the QUIC connection
//! below, if that has one. Whoever configures the log puts [`HTTP3_SCHEMA`]
//! into [`event_schemas`](bluequic_core::qlog::Config::event_schemas), so that
//! tools know what to expect.
//!
//! The log has the names of all fields, and the priorities that a client asks for. Of their values it has only the
//! method, the scheme and the status, unless
//! [`application_data`](bluequic_core::qlog::Config::application_data) is set.
//! Values that are marked as [sensitive](crate::Field::sensitive) are never
//! logged, and content is only counted. Of the settings of a peer, it has the
//! first ones.

use alloc::string::String;
use alloc::vec::Vec;

use bluequic_core::qlog::{Array, Importance, Object, Trace};
use bluequic_core::{StreamId, VarInt};

use crate::codec::read_varint;
use crate::event::PushId;
use crate::fields::Fields;
use crate::frame::{stream_ty, ty};
use crate::priority::Priority;
use crate::settings::{self, Settings, is_reserved};
use crate::transport::Transport;

/// The event schema of the `http3` namespace.
pub const HTTP3_SCHEMA: &str = "urn:ietf:params:qlog:events:http3-16";

/// Settings of extensions that the schema knows (RFC 9220, RFC 9297).
const ENABLE_CONNECT_PROTOCOL: u32 = 0x08;
const H3_DATAGRAM: u32 = 0x33;

/// How many settings to log at most. The peer can send thousands, which would
/// take all the room that the log has.
const MAX_SETTINGS: usize = 32;

/// What has a priority.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Element {
    Stream(StreamId),
    Push(PushId),
}

impl Element {
    pub(crate) fn of(id: StreamId, push_id: Option<PushId>) -> Self {
        push_id.map_or(Self::Stream(id), Self::Push)
    }
}

/// Who gives something a priority.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Cause {
    /// The application on this side.
    Application,
    /// The client, which the server hears.
    Client,
    /// The response that the server sends (RFC 9218 §8).
    Response,
    /// The server, for a push, or nobody: it is the default.
    Other,
}

impl Cause {
    /// The cause of the priority of a new request with these fields.
    pub(crate) fn of_request(fields: &Fields, signal: Self) -> Self {
        fields.get("priority").map_or(Self::Other, |_| signal)
    }
}

/// The lines of a field section, if they are logged.
#[derive(Debug)]
pub(crate) struct Lines {
    lines: Option<Vec<Line>>,
    /// Whether the configuration asks for all values.
    with_values: bool,
}

#[derive(Debug)]
struct Line {
    name: Vec<u8>,
    /// `None` if it must stay out of the log.
    value: Option<Vec<u8>>,
}

impl Lines {
    pub(crate) fn new(quic: &mut dyn Transport) -> Self {
        let log = quic.qlog().filter(|log| log.logs(Importance::Core));
        Self {
            with_values: log.as_ref().is_some_and(|l| l.config().application_data),
            lines: log.map(|_| Vec::new()),
        }
    }

    pub(crate) fn push(&mut self, name: &[u8], value: &[u8], sensitive: bool) {
        if let Some(lines) = &mut self.lines {
            let is_harmless = matches!(name, b":method" | b":scheme" | b":status");
            let is_logged = !sensitive && (self.with_values || is_harmless);
            lines.push(Line {
                name: name.to_vec(),
                value: is_logged.then(|| value.to_vec()),
            });
        }
    }

    fn write(&self, out: &mut Array<'_>) {
        for line in self.lines.iter().flatten() {
            out.object(|out| {
                out.text("name", "name_bytes", &line.name);
                if let Some(value) = &line.value {
                    out.text("value", "value_bytes", value);
                }
            });
        }
    }
}

const fn initiator(is_local: bool) -> &'static str {
    if is_local { "local" } else { "remote" }
}

/// SETTINGS of this side when they are made, or those of the peer when they
/// arrive (§3.1).
pub(crate) fn parameters_set(quic: &mut dyn Transport, is_local: bool, settings: &Settings) {
    let Some(log) = quic.qlog() else { return };
    log.undated_event("http3:parameters_set", Importance::Base, |data| {
        data.field("initiator", initiator(is_local));
        let is_known = |id: &VarInt| [ENABLE_CONNECT_PROTOCOL, H3_DATAGRAM].contains(&small(*id));
        parameters(data, settings);
        let mut unknown = settings.others.iter().filter(|(id, _)| !is_known(id));
        if let Some(first) = unknown.next() {
            data.array("unknown_settings", |out| {
                for (id, value) in core::iter::once(first).chain(unknown).take(MAX_SETTINGS) {
                    setting(out, *id, *value);
                }
            });
        }
    });
}

/// The server's settings that a client remembers for 0-RTT (§3.2).
pub(crate) fn parameters_restored(quic: &mut dyn Transport, settings: &Settings) {
    let Some(log) = quic.qlog() else { return };
    log.undated_event("http3:parameters_restored", Importance::Base, |data| {
        parameters(data, settings);
    });
}

fn parameters(data: &mut Object<'_>, settings: &Settings) {
    let number = |value: Option<VarInt>| value.map(VarInt::into_u64);
    let other = |id: u32| number(settings.other(id.into()));
    let capacity = settings.qpack_max_table_capacity.into_u64();
    let blocked = settings.qpack_blocked_streams.into_u64();
    data.field(
        "max_field_section_size",
        number(settings.max_field_section_size),
    );
    data.field("max_table_capacity", capacity);
    data.field("blocked_streams_count", blocked);
    data.field("extended_connect", other(ENABLE_CONNECT_PROTOCOL));
    data.field("h3_datagram", other(H3_DATAGRAM));
}

/// An identifier as `u32`. Larger ones, which this module does not know, all
/// become the same.
fn small(id: VarInt) -> u32 {
    u32::try_from(id.into_u64()).unwrap_or(u32::MAX)
}

fn setting(out: &mut Array<'_>, id: VarInt, value: VarInt) {
    let name = match small(id) {
        settings::QPACK_MAX_TABLE_CAPACITY => "settings_qpack_max_table_capacity",
        settings::MAX_FIELD_SECTION_SIZE => "settings_max_field_section_size",
        settings::QPACK_BLOCKED_STREAMS => "settings_qpack_blocked_streams",
        ENABLE_CONNECT_PROTOCOL => "settings_enable_connect_protocol",
        H3_DATAGRAM => "settings_h3_datagram",
        _ if is_reserved(id) => "reserved",
        _ => "unknown",
    };
    let identifier = matches!(name, "reserved" | "unknown").then_some(id.into_u64());
    out.object(|out| {
        out.field("name", name).field("identifier", identifier);
        out.field("value", value.into_u64());
    });
}

/// What a stream is (§3.3). `ty` is `None` for a request stream.
fn stream_type_set(
    quic: &mut dyn Transport,
    id: StreamId,
    is_local: bool,
    ty: Option<VarInt>,
    push_id: Option<PushId>,
) {
    let Some(log) = quic.qlog() else { return };
    let name = match ty.map(small) {
        None => "request",
        Some(stream_ty::CONTROL) => "control",
        Some(stream_ty::PUSH) => "push",
        Some(stream_ty::QPACK_ENCODER) => "qpack_encode",
        Some(stream_ty::QPACK_DECODER) => "qpack_decode",
        Some(_) if ty.is_some_and(is_reserved) => "reserved",
        Some(_) => "unknown",
    };
    let value = ty.filter(|_| matches!(name, "reserved" | "unknown"));
    log.undated_event("http3:stream_type_set", Importance::Base, |data| {
        data.field("initiator", initiator(is_local));
        data.field("stream_id", id.into_u64());
        data.field("stream_type", name);
        data.field("stream_type_value", value.map(VarInt::into_u64));
        data.field("associated_push_id", push_id.map(|id| id.0.into_u64()));
    });
}

pub(crate) fn request_stream(quic: &mut dyn Transport, id: StreamId, is_local: bool) {
    stream_type_set(quic, id, is_local, None, None);
}

pub(crate) fn push_stream(quic: &mut dyn Transport, id: StreamId, push_id: PushId, is_local: bool) {
    let ty = VarInt::from_u32(stream_ty::PUSH);
    stream_type_set(quic, id, is_local, Some(ty), Some(push_id));
}

/// The peer sent the type of a stream. That of a push is logged with its ID,
/// which is still missing. Without `has_pushes` there will be none.
pub(crate) fn stream_type_received(
    quic: &mut dyn Transport,
    id: StreamId,
    ty: VarInt,
    has_pushes: bool,
) {
    if !has_pushes || small(ty) != stream_ty::PUSH {
        stream_type_set(quic, id, false, Some(ty), None);
    }
}

/// A stream opened on which `waiting` goes out: its type, and the frames of a
/// control stream that were made before.
pub(crate) fn critical_stream_opened(quic: &mut dyn Transport, id: StreamId, waiting: &[u8]) {
    let Some((stream_type, len)) = read_varint(waiting) else {
        return;
    };
    stream_type_set(quic, id, true, Some(stream_type), None);
    if small(stream_type) != stream_ty::CONTROL {
        return;
    }
    let mut rest = &waiting[len..];
    while let Some((ty, ty_len)) = read_varint(rest)
        && let Some((len, len_len)) = read_varint(&rest[ty_len..])
        && let Ok(len) = usize::try_from(len.into_u64())
        && let Some((payload, next)) = rest[ty_len + len_len..].split_at_checked(len)
    {
        control_frame_created(quic, id, ty.into_u64(), payload);
        rest = next;
    }
}

/// Something has a priority, or another one than before (§3.4).
pub(crate) fn priority_updated(
    quic: &mut dyn Transport,
    element: Element,
    old: Option<Priority>,
    new: Priority,
    cause: Cause,
) {
    let Some(log) = quic.qlog() else { return };
    let (trigger, reason) = match cause {
        Cause::Application => ("local", "local_policy"),
        Cause::Client => ("client_signal_received", "client_signal_only"),
        Cause::Response => ("local", "client_server_merged"),
        Cause::Other => ("other", "other"),
    };
    log.undated_event("http3:priority_updated", Importance::Base, |data| {
        match element {
            Element::Stream(id) => data.field("stream_id", id.into_u64()),
            Element::Push(id) => data.field("push_id", id.0.into_u64()),
        };
        data.field("old", old.map(priority).as_deref());
        data.field("new", &*priority(new));
        data.field("trigger", trigger).field("reason", reason);
    });
}

/// The value of a `priority` field that spells the urgency out even if it is
/// the default.
fn priority(priority: Priority) -> String {
    let incremental = if priority.is_incremental() { ", i" } else { "" };
    alloc::format!("u={}{incremental}", priority.urgency())
}

/// The lengths of a frame. That of the whole frame is known only if this side
/// made it, because the peer may have encoded the header in a longer form.
fn raw(data: &mut Object<'_>, header: Option<usize>, payload: u64) {
    data.object("raw", |raw| {
        raw.field("length", header.map(|header| header as u64 + payload));
        raw.field("payload_length", payload);
    });
}

fn header_len(ty: u64, payload: usize) -> usize {
    let mut header = Vec::new();
    crate::frame::put_header(&mut header, ty, payload);
    header.len()
}

/// Logs a frame that this side made or received (§3.5, §3.6).
fn frame(log: &mut Trace, is_created: bool, id: StreamId, write: impl FnOnce(&mut Object<'_>)) {
    let name = if is_created {
        "http3:frame_created"
    } else {
        "http3:frame_parsed"
    };
    log.undated_event(name, Importance::Core, |data| {
        data.field("stream_id", id.into_u64());
        data.object("frame", write);
    });
}

/// A DATA frame goes out.
pub(crate) fn data_created(quic: &mut dyn Transport, id: StreamId, header: usize, len: usize) {
    let Some(log) = quic.qlog() else { return };
    frame(log, true, id, |data| {
        data.field("frame_type", "data");
        raw(data, Some(header), len as u64);
    });
}

/// The header of a frame arrived. Frames whose payload has a meaning are
/// logged once that arrived too.
pub(crate) fn frame_header_parsed(quic: &mut dyn Transport, id: StreamId, ty: u64, len: u64) {
    if matches!(ty, ty::HEADERS | ty::PUSH_PROMISE) || is_control(ty) {
        return;
    }
    let Some(log) = quic.qlog() else { return };
    frame(log, false, id, |data| {
        if ty == ty::DATA {
            data.field("frame_type", "data");
        } else {
            unknown_frame(data, ty);
        }
        raw(data, None, len);
    });
}

fn unknown_frame(data: &mut Object<'_>, ty: u64) {
    let is_reserved = VarInt::from_u64(ty).is_some_and(is_reserved);
    let name = if is_reserved { "reserved" } else { "unknown" };
    data.field("frame_type", name).field("frame_type_value", ty);
}

const fn is_control(ty: u64) -> bool {
    matches!(
        ty,
        ty::SETTINGS
            | ty::GOAWAY
            | ty::MAX_PUSH_ID
            | ty::CANCEL_PUSH
            | ty::PRIORITY_UPDATE
            | ty::PRIORITY_UPDATE_PUSH
    )
}

pub(crate) fn section_created(
    quic: &mut dyn Transport,
    id: StreamId,
    push_id: Option<VarInt>,
    lines: &Lines,
    len: usize,
) {
    section(quic, true, id, push_id, lines, len);
}

pub(crate) fn section_parsed(
    quic: &mut dyn Transport,
    id: StreamId,
    push_id: Option<VarInt>,
    lines: &Lines,
    len: usize,
) {
    section(quic, false, id, push_id, lines, len);
}

/// A HEADERS frame, or a PUSH_PROMISE frame if there is a push ID.
fn section(
    quic: &mut dyn Transport,
    is_created: bool,
    id: StreamId,
    push_id: Option<VarInt>,
    lines: &Lines,
    len: usize,
) {
    let Some(log) = quic.qlog() else { return };
    let (ty, name) = match push_id {
        Some(_) => (ty::PUSH_PROMISE, "push_promise"),
        None => (ty::HEADERS, "headers"),
    };
    frame(log, is_created, id, |data| {
        data.field("frame_type", name);
        data.field("push_id", push_id.map(VarInt::into_u64));
        data.array("headers", |out| lines.write(out));
        raw(data, is_created.then(|| header_len(ty, len)), len as u64);
    });
}

pub(crate) fn control_frame_created(
    quic: &mut dyn Transport,
    id: StreamId,
    ty: u64,
    payload: &[u8],
) {
    control_frame(quic, true, id, ty, payload);
}

pub(crate) fn control_frame_parsed(
    quic: &mut dyn Transport,
    id: StreamId,
    ty: u64,
    payload: &[u8],
) {
    control_frame(quic, false, id, ty, payload);
}

/// A frame of the control stream. One with a payload that is not what its type
/// wants is left out; the connection ends with the reason.
fn control_frame(
    quic: &mut dyn Transport,
    is_created: bool,
    id: StreamId,
    ty: u64,
    payload: &[u8],
) {
    let Some(log) = quic.qlog() else { return };
    let first = read_varint(payload);
    let is_valid = match ty {
        ty::GOAWAY | ty::MAX_PUSH_ID | ty::CANCEL_PUSH => {
            first.is_some_and(|(_, len)| len == payload.len())
        }
        ty::PRIORITY_UPDATE | ty::PRIORITY_UPDATE_PUSH => first.is_some(),
        _ => true,
    };
    if !is_valid {
        return;
    }
    let (first, first_len) = first.unwrap_or_default();
    let first = first.into_u64();
    frame(log, is_created, id, |data| {
        match ty {
            ty::SETTINGS => {
                data.field("frame_type", "settings");
                data.array("settings", |out| settings(out, payload));
            }
            ty::GOAWAY => drop(data.field("frame_type", "goaway").field("id", first)),
            ty::MAX_PUSH_ID => drop(
                data.field("frame_type", "max_push_id")
                    .field("push_id", first),
            ),
            ty::CANCEL_PUSH => drop(
                data.field("frame_type", "cancel_push")
                    .field("push_id", first),
            ),
            ty::PRIORITY_UPDATE | ty::PRIORITY_UPDATE_PUSH => {
                let element = if ty == ty::PRIORITY_UPDATE {
                    "stream_id"
                } else {
                    "push_id"
                };
                let value = String::from_utf8_lossy(&payload[first_len..]);
                data.field("frame_type", "priority_update");
                data.field(element, first);
                data.field("priority_field_value", &*value);
            }
            _ => unknown_frame(data, ty),
        }
        let header = is_created.then(|| header_len(ty, payload.len()));
        raw(data, header, payload.len() as u64);
    });
}

/// The first settings of a frame, as far as they can be read.
fn settings(out: &mut Array<'_>, mut payload: &[u8]) {
    let mut count = 0;
    while count < MAX_SETTINGS
        && let Some((id, id_len)) = read_varint(payload)
        && let Some((value, value_len)) = read_varint(&payload[id_len..])
    {
        setting(out, id, value);
        payload = &payload[id_len + value_len..];
        count += 1;
    }
}

/// The application of a client used a push, or did not want it (§3.9).
pub(crate) fn push_resolved(quic: &mut dyn Transport, push_id: PushId, is_claimed: bool) {
    let Some(log) = quic.qlog() else { return };
    let decision = if is_claimed { "claimed" } else { "abandoned" };
    log.undated_event("http3:push_resolved", Importance::Extra, |data| {
        data.field("push_id", push_id.0.into_u64());
        data.field("decision", decision);
    });
}
