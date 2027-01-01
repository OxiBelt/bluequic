//! Two state machines, or one and a hand-made peer, over a transport in
//! memory.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use alloc::vec;

use super::*;

mod control;
mod messages;
mod priorities;
mod push;
mod quic;
mod random;
mod shutdown;

use quic::{Quic, deliver};

pub(super) fn varint(value: u64) -> VarInt {
    VarInt::from_u64(value).unwrap()
}

pub(super) fn stream(id: u64) -> StreamId {
    StreamId::from_u64(id).unwrap()
}

/// One side.
pub(super) struct Peer {
    pub(super) http: Connection,
    pub(super) quic: Quic,
}

impl Peer {
    pub(super) fn new(side: Side, config: Config) -> Self {
        Self {
            http: Connection::new(side, config),
            quic: Quic::new(side),
        }
    }

    pub(super) fn start(&mut self) {
        self.http.start(&mut self.quic);
    }

    /// Hands over the events of the transport.
    pub(super) fn handle_events(&mut self) {
        while let Some(event) = self.quic.events.pop_front() {
            self.http.handle_event(&mut self.quic, event);
        }
    }

    pub(super) fn events(&mut self) -> Vec<Event> {
        core::iter::from_fn(|| self.http.poll()).collect()
    }

    /// The error that ended the connection.
    pub(super) fn error(&mut self) -> Option<ErrorCode> {
        self.events().into_iter().find_map(|event| match event {
            Event::Failed(error) => Some(error.code),
            _ => None,
        })
    }

    pub(super) fn receive(&mut self, id: StreamId) -> Result<Received, ReceiveError> {
        self.http.receive(&mut self.quic, id, &mut [0; 4096])
    }

    /// Everything that a stream has now, with the content in one piece.
    pub(super) fn receive_all(&mut self, id: StreamId) -> (Vec<Received>, Vec<u8>) {
        let (mut parts, mut content) = (Vec::new(), Vec::new());
        let mut buffer = [0; 100];
        loop {
            match self.http.receive(&mut self.quic, id, &mut buffer) {
                Ok(Received::Data(len)) => content.extend_from_slice(&buffer[..len]),
                Ok(Received::End) => {
                    parts.push(Received::End);
                    return (parts, content);
                }
                Ok(part) => parts.push(part),
                Err(ReceiveError::Blocked) => return (parts, content),
                Err(error) => panic!("{error}"),
            }
        }
    }

    pub(super) fn send_request(&mut self, request: &Request) -> StreamId {
        self.http.send_request(&mut self.quic, request).unwrap()
    }

    pub(super) fn send_response(&mut self, id: StreamId, status: u16) {
        let response = Response::new(status);
        let sent = self.http.send_response(&mut self.quic, id, &response);
        sent.unwrap();
    }

    pub(super) fn send_data(&mut self, id: StreamId, data: &[u8]) -> Result<usize, SendError> {
        self.http.send_data(&mut self.quic, id, data)
    }

    pub(super) fn finish(&mut self, id: StreamId) {
        self.http.finish(&mut self.quic, id).unwrap();
    }
}

pub(super) struct Pair {
    pub(super) client: Peer,
    pub(super) server: Peer,
}

impl Pair {
    /// Two sides that know the settings of each other.
    pub(super) fn new(client: Config, server: Config) -> Self {
        let mut pair = Self {
            client: Peer::new(Side::Client, client),
            server: Peer::new(Side::Server, server),
        };
        pair.client.start();
        pair.server.start();
        pair.run();
        assert_eq!(pair.client.events(), [Event::Settings]);
        assert_eq!(pair.server.events(), [Event::Settings]);
        pair
    }

    /// Delivers everything until nothing is left to deliver.
    pub(super) fn run(&mut self) {
        while deliver(&mut self.client.quic, &mut self.server.quic)
            | deliver(&mut self.server.quic, &mut self.client.quic)
        {
            self.client.handle_events();
            self.server.handle_events();
        }
    }
}

impl Default for Pair {
    fn default() -> Self {
        Self::new(Config::default(), Config::default())
    }
}

/// One side, and a transport on which a test writes bytes for it.
pub(super) struct Raw {
    pub(super) peer: Peer,
    pub(super) other: Quic,
}

impl Raw {
    /// A started side.
    pub(super) fn new(side: Side, config: Config) -> Self {
        let mut peer = Peer::new(side, config);
        peer.start();
        let other = Quic::new(!side);
        Self { peer, other }
    }

    /// A side that has the control stream of the peer with empty settings.
    /// Returns that stream too.
    pub(super) fn with_control(side: Side) -> (Self, StreamId) {
        let mut this = Self::new(side, Config::default());
        let control = this.open(Dir::Uni, &[0x00, 0x04, 0x00]);
        assert_eq!(this.peer.events(), [Event::Settings]);
        (this, control)
    }

    /// Opens a stream that begins with these bytes.
    pub(super) fn open(&mut self, dir: Dir, bytes: &[u8]) -> StreamId {
        let id = self.other.open(dir).unwrap();
        self.write(id, bytes);
        id
    }

    pub(super) fn write(&mut self, id: StreamId, bytes: &[u8]) {
        assert_eq!(self.other.write(id, bytes), Ok(bytes.len()));
        self.deliver();
    }

    pub(super) fn finish(&mut self, id: StreamId) {
        self.other.finish(id).unwrap();
        self.deliver();
    }

    pub(super) fn deliver(&mut self) {
        deliver(&mut self.other, &mut self.peer.quic);
        self.peer.handle_events();
        deliver(&mut self.peer.quic, &mut self.other);
    }

    /// Everything that the side sent on a stream and was not read yet.
    pub(super) fn read(&mut self, id: StreamId) -> Vec<u8> {
        let mut buffer = vec![0; 1 << 16];
        let len = self.other.read(id, &mut buffer).unwrap_or(0);
        buffer.truncate(len);
        buffer
    }
}

pub(super) fn get(path: &str) -> Request {
    Request::new("GET", "https", "example.com", path)
}

pub(super) fn frame(ty: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_frame(&mut out, ty, payload);
    out
}

/// A HEADERS frame with these lines.
pub(super) fn headers(lines: &[(&'static str, &str)]) -> Vec<u8> {
    let fields = lines.iter().map(|(name, value)| Field {
        name,
        value: value.as_bytes(),
        sensitive: false,
    });
    let mut section = Vec::new();
    Encoder::new(0).encode(stream(0), fields, 0, &mut section);
    frame(ty::HEADERS, &section)
}

/// A HEADERS frame with a request.
pub(super) fn request_frame() -> Vec<u8> {
    headers(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
    ])
}
