//! Receiving a message from a stream (RFC 9114 §4.1).

use alloc::vec::Vec;

use bluequic_core::{ReadError, StreamId, VarInt};

use crate::error::{Error, ErrorCode};
use crate::event::Received;
use crate::frame::{HeaderReader, Interrupted, read_part, read_payload, skip, ty};
use crate::message::{InvalidMessage, Kind, Request, Section, content_length};
use crate::qpack::{Decoded, Decoder};
use crate::transport::Transport;

/// What the message is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Role {
    Request,
    Response,
    /// The response to a HEAD request, which has no content.
    HeadResponse,
    /// The response to a CONNECT request. If it is successful, a tunnel
    /// follows.
    ConnectResponse,
}

impl Role {
    pub(super) fn response_to(request: &Request) -> Self {
        match request.method.as_str() {
            "HEAD" => Self::HeadResponse,
            "CONNECT" => Self::ConnectResponse,
            _ => Self::Response,
        }
    }
}

/// Why nothing was received.
#[derive(Clone, Copy, Debug)]
pub(super) enum Failure {
    Blocked,
    Closed,
    /// The peer reset the stream.
    Reset(VarInt),
    /// The message is of no use. The stream ends with the code.
    Malformed(InvalidMessage, ErrorCode),
    TooLarge,
    /// An error of the whole connection.
    Connection(Error),
}

const fn unexpected(reason: &'static str) -> Failure {
    Failure::Connection(Error::new(ErrorCode::FRAME_UNEXPECTED, reason))
}

const fn malformed(reason: &'static str) -> Failure {
    Failure::Malformed(InvalidMessage::new(reason), ErrorCode::MESSAGE_ERROR)
}

impl From<InvalidMessage> for Failure {
    fn from(error: InvalidMessage) -> Self {
        Self::Malformed(error, ErrorCode::MESSAGE_ERROR)
    }
}

/// What arrived of the message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// No final header section.
    Start,
    /// The header section, and maybe content.
    Content,
    /// The content of a tunnel, which has no trailers (RFC 9114 §4.4).
    Tunnel,
    Trailers,
}

/// Where in a frame the stream is.
#[derive(Debug)]
enum State {
    /// Between frames, or in the header of one.
    Header,
    /// In a HEADERS frame.
    Section { payload: Vec<u8>, left: u64 },
    /// In a DATA frame.
    Data { left: u64 },
    /// In a frame of an unknown type.
    Unknown { left: u64 },
}

#[derive(Debug)]
pub(super) struct Recv {
    role: Role,
    phase: Phase,
    state: State,
    header: HeaderReader,
    /// How much content the header section still announces.
    expected: Option<u64>,
}

/// How much larger than its decoded lines an encoded section may be: it has a
/// prefix, and an encoder need not choose the shortest encoding.
const SECTION_SLACK: u64 = 64;

impl Recv {
    pub(super) const fn new(role: Role) -> Self {
        Self {
            role,
            phase: Phase::Start,
            state: State::Header,
            header: HeaderReader::new(),
            expected: None,
        }
    }

    /// Receives the next part of the message.
    pub(super) fn receive(
        &mut self,
        quic: &mut dyn Transport,
        id: StreamId,
        decoder: &mut Decoder,
        max_size: usize,
        out: &mut [u8],
    ) -> Result<Received, Failure> {
        loop {
            let interrupted = match &mut self.state {
                State::Header => match self.header.read(quic, id) {
                    Ok((ty, len)) => {
                        self.on_header(ty, len, max_size)?;
                        continue;
                    }
                    Err(Interrupted::End) if !self.header.is_partial() => return self.on_end(),
                    Err(interrupted) => interrupted,
                },
                State::Section { payload, left } => match read_payload(quic, id, payload, left) {
                    Ok(()) => return self.on_section(quic, id, decoder, max_size),
                    Err(interrupted) => interrupted,
                },
                State::Data { left: 0 } | State::Unknown { left: 0 } => {
                    self.state = State::Header;
                    continue;
                }
                State::Data { .. } if out.is_empty() => return Ok(Received::Data(0)),
                State::Data { left } => match read_part(quic, id, out, left) {
                    Ok(len) => return Ok(Received::Data(len)),
                    Err(interrupted) => interrupted,
                },
                State::Unknown { left } => match skip(quic, id, left) {
                    Ok(()) => continue,
                    Err(interrupted) => interrupted,
                },
            };
            return Err(match interrupted {
                Interrupted::Blocked => Failure::Blocked,
                Interrupted::Closed => Failure::Closed,
                Interrupted::Reset(code) => Failure::Reset(code),
                Interrupted::End => Failure::Connection(Error::new(
                    ErrorCode::FRAME_ERROR,
                    "a stream ended inside a frame",
                )),
            });
        }
    }

    /// Checks whether a frame may come now, and gets ready for its payload.
    fn on_header(&mut self, ty: u64, len: u64, max_size: usize) -> Result<(), Failure> {
        self.state = match ty {
            ty::DATA => {
                if !matches!(self.phase, Phase::Content | Phase::Tunnel) {
                    return Err(unexpected("DATA frame before the header or after trailers"));
                }
                if let Some(expected) = &mut self.expected {
                    *expected = expected
                        .checked_sub(len)
                        .ok_or(malformed("more content than announced"))?;
                }
                State::Data { left: len }
            }
            ty::HEADERS => {
                if !matches!(self.phase, Phase::Start | Phase::Content) {
                    return Err(unexpected("HEADERS frame in a tunnel or after trailers"));
                }
                if len > (max_size as u64).saturating_add(SECTION_SLACK) {
                    return Err(Failure::TooLarge);
                }
                let payload = Vec::new();
                State::Section { payload, left: len }
            }
            ty::PUSH_PROMISE if self.role != Role::Request => {
                // No push ID was permitted.
                let reason = "push ID above the limit";
                return Err(Failure::Connection(Error::new(ErrorCode::ID_ERROR, reason)));
            }
            ty::PUSH_PROMISE
            | ty::CANCEL_PUSH
            | ty::SETTINGS
            | ty::GOAWAY
            | ty::MAX_PUSH_ID
            | ty::PRIORITY_UPDATE
            | ty::PRIORITY_UPDATE_PUSH => {
                return Err(unexpected("frame not permitted on this stream"));
            }
            _ if ty::is_from_http2(ty) => return Err(unexpected("frame of HTTP/2")),
            _ => State::Unknown { left: len },
        };
        Ok(())
    }

    /// Decodes a header or trailer section that arrived in full.
    fn on_section(
        &mut self,
        quic: &mut dyn Transport,
        id: StreamId,
        decoder: &mut Decoder,
        max_size: usize,
    ) -> Result<Received, Failure> {
        let State::Section { payload, .. } = &self.state else {
            return Err(Failure::Blocked);
        };
        let kind = match (self.phase, self.role) {
            (Phase::Start, Role::Request) => Kind::Request,
            (Phase::Start, _) => Kind::Response,
            _ => Kind::Trailers,
        };
        let mut section = Section::new(kind);
        let decoded = decoder.decode(id, payload, max_size, &mut |name, value, sensitive| {
            section.push(name, value, sensitive);
        });
        match decoded.map_err(Failure::Connection)? {
            Decoded::Done => self.state = State::Header,
            Decoded::Blocked => {
                // A reset makes the section useless.
                return Err(match quic.read(id, &mut []) {
                    Err(ReadError::Reset(code)) => Failure::Reset(code),
                    _ => Failure::Blocked,
                });
            }
            Decoded::TooLarge => return Err(Failure::TooLarge),
            Decoded::Unsupported => {
                return Err(Failure::Malformed(
                    InvalidMessage::new("field section with an integer out of range"),
                    ErrorCode::QPACK_DECOMPRESSION_FAILED,
                ));
            }
        }
        Ok(match kind {
            Kind::Request => {
                let request = section.into_request()?;
                if request.is_connect() {
                    self.phase = Phase::Tunnel;
                } else {
                    self.phase = Phase::Content;
                    self.expected = content_length(&request.fields)?;
                }
                Received::Request(request)
            }
            Kind::Response => {
                let response = section.into_response()?;
                if !response.is_interim() {
                    let is_success = (200..300).contains(&response.status);
                    self.phase = Phase::Content;
                    self.expected = match self.role {
                        Role::ConnectResponse if is_success => {
                            // RFC 9110 §9.3.6 has the client ignore the length.
                            self.phase = Phase::Tunnel;
                            None
                        }
                        Role::HeadResponse => Some(0),
                        _ if matches!(response.status, 204 | 304) => Some(0),
                        _ => content_length(&response.fields)?,
                    };
                }
                Received::Response(response)
            }
            Kind::Trailers => {
                let trailers = section.into_trailers()?;
                self.check_length()?;
                self.phase = Phase::Trailers;
                Received::Trailers(trailers)
            }
        })
    }

    fn check_length(&self) -> Result<(), Failure> {
        match self.expected {
            None | Some(0) => Ok(()),
            Some(_) => Err(malformed("less content than announced")),
        }
    }

    /// The stream ended between two frames.
    fn on_end(&self) -> Result<Received, Failure> {
        match (self.phase, self.role) {
            (Phase::Start, Role::Request) => Err(Failure::Malformed(
                InvalidMessage::new("the stream ended without a request"),
                ErrorCode::REQUEST_INCOMPLETE,
            )),
            (Phase::Start, _) => Err(malformed("the stream ended without a response")),
            _ => {
                self.check_length()?;
                Ok(Received::End)
            }
        }
    }
}
