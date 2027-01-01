//! What HTTP/3 logs without the feature `qlog`: nothing.

use bluequic_core::{StreamId, VarInt};

use crate::event::PushId;
use crate::fields::Fields;
use crate::priority::Priority;
use crate::settings::Settings;
use crate::transport::Transport;

#[derive(Clone, Copy, Debug)]
pub(crate) enum Element {
    Stream(#[allow(dead_code)] StreamId),
    Push(#[allow(dead_code)] PushId),
}

impl Element {
    pub(crate) fn of(id: StreamId, push_id: Option<PushId>) -> Self {
        push_id.map_or(Self::Stream(id), Self::Push)
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Cause {
    Application,
    Client,
    Response,
    Other,
}

impl Cause {
    pub(crate) const fn of_request(_: &Fields, signal: Self) -> Self {
        signal
    }
}

#[derive(Debug)]
pub(crate) struct Lines(());

impl Lines {
    pub(crate) const fn new(_: &mut dyn Transport) -> Self {
        Self(())
    }

    pub(crate) const fn push(&mut self, _: &[u8], _: &[u8], _: bool) {}
}

type Quic<'a> = &'a mut dyn Transport;

pub(crate) const fn parameters_set(_: Quic<'_>, _: bool, _: &Settings) {}

pub(crate) const fn parameters_restored(_: Quic<'_>, _: &Settings) {}

pub(crate) const fn request_stream(_: Quic<'_>, _: StreamId, _: bool) {}

pub(crate) const fn push_stream(_: Quic<'_>, _: StreamId, _: PushId, _: bool) {}

pub(crate) const fn stream_type_received(_: Quic<'_>, _: StreamId, _: VarInt, _: bool) {}

pub(crate) const fn critical_stream_opened(_: Quic<'_>, _: StreamId, _: &[u8]) {}

pub(crate) const fn priority_updated(
    _: Quic<'_>,
    _: Element,
    _: Option<Priority>,
    _: Priority,
    _: Cause,
) {
}

pub(crate) const fn data_created(_: Quic<'_>, _: StreamId, _: usize, _: usize) {}

pub(crate) const fn frame_header_parsed(_: Quic<'_>, _: StreamId, _: u64, _: u64) {}

pub(crate) const fn section_created(
    _: Quic<'_>,
    _: StreamId,
    _: Option<VarInt>,
    _: &Lines,
    _: usize,
) {
}

pub(crate) const fn section_parsed(
    _: Quic<'_>,
    _: StreamId,
    _: Option<VarInt>,
    _: &Lines,
    _: usize,
) {
}

pub(crate) const fn control_frame_created(_: Quic<'_>, _: StreamId, _: u64, _: &[u8]) {}

pub(crate) const fn control_frame_parsed(_: Quic<'_>, _: StreamId, _: u64, _: &[u8]) {}

pub(crate) const fn push_resolved(_: Quic<'_>, _: PushId, _: bool) {}
