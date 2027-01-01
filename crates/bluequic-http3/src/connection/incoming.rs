//! The unidirectional streams of the peer (RFC 9114 §6.2).

use alloc::vec::Vec;

use bluequic_core::{Dir, StreamId, VarInt};

use super::Connection;
use crate::codec::read_varint;
use crate::error::{Error, ErrorCode};
use crate::event::Event;
use crate::frame::{
    CHUNK, HeaderReader, Interrupted, VarIntReader, read, read_payload, skip, stream_ty, ty,
};
use crate::qlog;
use crate::settings::Settings;
use crate::transport::Transport;

/// The largest frame on the control stream whose type is known. All but
/// SETTINGS are much smaller, and so are the settings in use.
const MAX_CONTROL_FRAME: u64 = 16 << 10;

/// What a stream of the peer is.
#[derive(Debug)]
pub(super) enum Incoming {
    /// Not known yet.
    Unknown(VarIntReader),
    Control(Control),
    QpackEncoder,
    QpackDecoder,
    /// A push stream before its push ID.
    Push(VarIntReader),
}

/// The control stream of the peer.
#[derive(Debug, Default)]
pub(super) struct Control {
    header: HeaderReader,
    /// The type of the frame that is being received, and what is missing.
    frame: Option<(u64, u64)>,
    payload: Vec<u8>,
}

/// Why reading from a stream ended.
enum Stop {
    Interrupted(Interrupted),
    Error(Error),
    /// Nobody wants the rest of the stream.
    Unwanted,
    /// It carries a message, which the application receives.
    Message,
}

impl From<Interrupted> for Stop {
    fn from(interrupted: Interrupted) -> Self {
        Self::Interrupted(interrupted)
    }
}

impl From<Error> for Stop {
    fn from(error: Error) -> Self {
        Self::Error(error)
    }
}

impl Connection {
    pub(super) fn accept_unidirectional(&mut self, quic: &mut dyn Transport) {
        while !self.has_failed
            && let Some(id) = quic.accept(Dir::Uni)
        {
            let incoming = Incoming::Unknown(VarIntReader::default());
            self.incoming.insert(id, incoming);
            self.read_incoming(quic, id);
        }
    }

    /// Processes what a unidirectional stream of the peer has.
    pub(super) fn read_incoming(&mut self, quic: &mut dyn Transport, id: StreamId) {
        let Some(mut incoming) = self.incoming.remove(&id) else {
            return;
        };
        let stop = loop {
            let result = match &mut incoming {
                Incoming::Unknown(ty) => match ty.read(quic, id) {
                    Ok(ty) => self.on_type(quic, id, ty).map(|known| incoming = known),
                    Err(interrupted) => Err(interrupted.into()),
                },
                Incoming::Control(control) => self.read_control(quic, id, control),
                Incoming::QpackEncoder => self.read_encoder(quic, id),
                Incoming::QpackDecoder => self.read_decoder(quic, id),
                Incoming::Push(push_id) => match push_id.read(quic, id) {
                    Ok(push_id) => match self.on_push_stream(quic, id, push_id) {
                        Ok(()) => Err(Stop::Message),
                        Err(error) => Err(error.into()),
                    },
                    Err(interrupted) => Err(interrupted.into()),
                },
            };
            if let Err(stop) = result {
                break stop;
            }
            if self.has_failed {
                return;
            }
        };
        let is_critical = !matches!(incoming, Incoming::Unknown(_) | Incoming::Push(_));
        match stop {
            Stop::Interrupted(Interrupted::Blocked) => {
                self.incoming.insert(id, incoming);
            }
            // A stream may end before its header is complete (RFC 9114 §6.2).
            Stop::Interrupted(_) if is_critical => self.fail(Error::new(
                ErrorCode::CLOSED_CRITICAL_STREAM,
                "the peer closed a stream that the connection needs",
            )),
            Stop::Interrupted(_) | Stop::Message => {}
            Stop::Unwanted => {
                let _ = quic.stop(id, ErrorCode::STREAM_CREATION_ERROR.into());
            }
            Stop::Error(error) => self.fail(error),
        }
    }

    /// Learns what a new stream is.
    fn on_type(
        &mut self,
        quic: &mut dyn Transport,
        id: StreamId,
        ty: VarInt,
    ) -> Result<Incoming, Stop> {
        qlog::stream_type_received(quic, id, ty, self.side.is_client());
        let creation_error = |reason| Error::new(ErrorCode::STREAM_CREATION_ERROR, reason);
        let (exists, incoming) = match u32::try_from(ty.into_u64()) {
            Ok(stream_ty::CONTROL) => {
                (&mut self.has_control, Incoming::Control(Control::default()))
            }
            Ok(stream_ty::QPACK_ENCODER) => (&mut self.has_encoder_stream, Incoming::QpackEncoder),
            Ok(stream_ty::QPACK_DECODER) => (&mut self.has_decoder_stream, Incoming::QpackDecoder),
            Ok(stream_ty::PUSH) if self.side.is_server() => {
                return Err(creation_error("the client opened a push stream").into());
            }
            Ok(stream_ty::PUSH) => return Ok(Incoming::Push(VarIntReader::default())),
            _ => return Err(Stop::Unwanted),
        };
        if core::mem::replace(exists, true) {
            return Err(creation_error("the peer opened a second stream of one kind").into());
        }
        Ok(incoming)
    }

    fn read_encoder(&mut self, quic: &mut dyn Transport, id: StreamId) -> Result<(), Stop> {
        let mut buffer = [0; CHUNK];
        let len = read(quic, id, &mut buffer)?;
        self.decoder.on_encoder_data(&buffer[..len])?;
        self.flush_decoder(quic);
        while !self.has_failed
            && let Some(id) = self.decoder.take_unblocked()
        {
            self.events.push_back(Event::Readable { id });
        }
        Ok(())
    }

    fn read_decoder(&mut self, quic: &mut dyn Transport, id: StreamId) -> Result<(), Stop> {
        let mut buffer = [0; CHUNK];
        let len = read(quic, id, &mut buffer)?;
        self.encoder.on_decoder_data(&buffer[..len])?;
        Ok(())
    }

    /// Reads and processes one frame of the control stream.
    fn read_control(
        &mut self,
        quic: &mut dyn Transport,
        id: StreamId,
        control: &mut Control,
    ) -> Result<(), Stop> {
        let (ty, left) = match &mut control.frame {
            Some(frame) => frame,
            None => {
                let (ty, len) = control.header.read(quic, id)?;
                qlog::frame_header_parsed(quic, id, ty, len);
                self.check_control_frame(ty, len)?;
                control.frame.insert((ty, len))
            }
        };
        if !is_control_frame(*ty) {
            skip(quic, id, left)?;
            control.frame = None;
            return Ok(());
        }
        read_payload(quic, id, &mut control.payload, left)?;
        let ty = *ty;
        control.frame = None;
        let payload = core::mem::take(&mut control.payload);
        qlog::control_frame_parsed(quic, id, ty, &payload);
        self.on_control_frame(quic, ty, &payload)?;
        Ok(())
    }

    /// Checks whether a frame may come now.
    fn check_control_frame(&self, ty: u64, len: u64) -> Result<(), Error> {
        let is_first = self.peer_settings.is_none();
        if is_first != (ty == ty::SETTINGS) {
            return Err(if is_first {
                let reason = "the control stream does not start with settings";
                Error::new(ErrorCode::MISSING_SETTINGS, reason)
            } else {
                Error::new(ErrorCode::FRAME_UNEXPECTED, "second SETTINGS frame")
            });
        }
        let is_misplaced = match ty {
            ty::DATA | ty::HEADERS | ty::PUSH_PROMISE => true,
            // Only a client sends it.
            ty::MAX_PUSH_ID | ty::PRIORITY_UPDATE | ty::PRIORITY_UPDATE_PUSH => {
                self.side.is_client()
            }
            _ => ty::is_from_http2(ty),
        };
        if is_misplaced {
            let reason = "frame not permitted on the control stream";
            return Err(Error::new(ErrorCode::FRAME_UNEXPECTED, reason));
        }
        if is_control_frame(ty) && len > MAX_CONTROL_FRAME {
            return Err(Error::new(
                ErrorCode::EXCESSIVE_LOAD,
                "control frame too large",
            ));
        }
        Ok(())
    }

    fn on_control_frame(
        &mut self,
        quic: &mut dyn Transport,
        ty: u64,
        payload: &[u8],
    ) -> Result<(), Error> {
        if ty == ty::SETTINGS {
            return self.on_settings(quic, payload);
        }
        if matches!(ty, ty::PRIORITY_UPDATE | ty::PRIORITY_UPDATE_PUSH) {
            return self.on_priority_update(quic, ty, payload);
        }
        // The others have one integer.
        let value = match read_varint(payload) {
            Some((value, len)) if len == payload.len() => value,
            _ => {
                return Err(Error::new(
                    ErrorCode::FRAME_ERROR,
                    "invalid length of a frame",
                ));
            }
        };
        match ty {
            ty::GOAWAY => self.on_goaway(quic, value),
            ty::MAX_PUSH_ID => self.on_max_push_id(value),
            _ => self.on_cancel_push(quic, value),
        }
    }

    fn on_settings(&mut self, quic: &mut dyn Transport, payload: &[u8]) -> Result<(), Error> {
        let settings = Settings::decode(payload).map_err(|error| {
            let code = if error.is_truncated() {
                ErrorCode::FRAME_ERROR
            } else {
                ErrorCode::SETTINGS_ERROR
            };
            Error::new(code, error.reason())
        })?;
        qlog::parameters_set(quic, false, &settings);
        if let Some(remembered) = &self.config.remembered_settings {
            // The server accepted 0-RTT, or this state would be gone.
            if !settings.permits_table_under(remembered) {
                // RFC 9204 §3.2.3.
                return Err(Error::new(
                    ErrorCode::QPACK_DECODER_STREAM_ERROR,
                    "the table capacity changed since the session of the 0-RTT data",
                ));
            }
            if !settings.permits_zero_rtt_under(remembered) {
                return Err(Error::new(
                    ErrorCode::SETTINGS_ERROR,
                    "a setting went down since the session of the 0-RTT data",
                ));
            }
        }
        self.encoder.set_peer_limits(
            settings.qpack_max_table_capacity.into(),
            settings.qpack_blocked_streams.into(),
        );
        self.flush_encoder(quic);
        self.peer_settings = Some(settings);
        self.events.push_back(Event::Settings);
        Ok(())
    }
}

/// Whether the payload of a control frame has a meaning.
const fn is_control_frame(ty: u64) -> bool {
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
