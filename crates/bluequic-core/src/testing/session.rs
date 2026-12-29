//! The cleartext handshake.
//!
//! The messages are each a type byte, a 16-bit length and a body:
//!
//! | Message | Sender | Level | Body |
//! |---|---|---|---|
//! | Hello | client | Initial | server name, protocols, transport parameters, ticket |
//! | Accept | server | Initial | empty |
//! | Parameters | server | Handshake | protocol, transport parameters, whether 0-RTT is accepted |
//! | Finished | client | Handshake | empty |
//! | Ticket | server | 1-RTT | ticket |
//!
//! With Extended Key Update, Hello and Parameters end with one more byte, and
//! the messages of `extended` follow at 1-RTT.
//!
//! A client that offers 0-RTT sends the ticket of an earlier connection. The
//! ticket is the server's transport parameters of then, after a byte that
//! tells an empty list from no ticket and the version of QUIC.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

#[cfg(feature = "extended-key-update")]
use super::extended;
use super::keys::{Phases, checksum, keys};
use super::{TICKET_MARK, TestCrypto};
use crate::crypto::{CryptoError, DirectionalKeys, EncryptionLevel, KeyChange, Session, TAG_LEN};
use crate::error::{TransportError, TransportErrorCode};
use crate::transport_parameters::TransportParameters;
use crate::types::{Side, Version};

const HELLO: u8 = 1;
const ACCEPT: u8 = 2;
const PARAMETERS: u8 = 3;
const FINISHED: u8 = 4;
const TICKET: u8 = 5;
#[cfg(feature = "extended-key-update")]
pub(super) const EXTENDED_KEY_UPDATE: u8 = 6;

const ZERO_RTT: &[u8] = b"0-rtt";

/// The TLS alerts the handshake raises (RFC 9846 §6).
pub(super) const UNEXPECTED_MESSAGE: u8 = 10;
const DECODE_ERROR: u8 = 50;
const NO_APPLICATION_PROTOCOL: u8 = 120;

/// A flight, and the level whose keys follow it.
struct Flight {
    bytes: Vec<u8>,
    next_level: Option<EncryptionLevel>,
    /// The keys of an Extended Key Update that follow it instead.
    #[cfg(feature = "extended-key-update")]
    exchanged: Option<extended::NewKeys>,
}

impl Flight {
    fn new(bytes: Vec<u8>, next_level: Option<EncryptionLevel>) -> Self {
        Self {
            bytes,
            next_level,
            #[cfg(feature = "extended-key-update")]
            exchanged: None,
        }
    }
}

/// A Hello whose answer depends on the version.
struct Undecided {
    hello: Message,
    transport_parameters: Vec<u8>,
}

/// A session of [`TestCrypto`](super::TestCrypto).
///
/// [`TestSession::hold`] makes it wait as a session does that needs an answer
/// from outside.
pub struct TestSession {
    side: Side,
    /// The version of QUIC that the session started in, and the one in use.
    original_version: Version,
    version: Version,
    /// Whether this server waits for its transport parameters once it has the
    /// Hello, and the Hello.
    is_open: bool,
    undecided: Option<Undecided>,
    transport_parameters: Vec<u8>,
    alpn_protocols: Vec<Vec<u8>>,
    server_name: String,
    peer_transport_parameters: Option<Vec<u8>>,
    alpn_protocol: Option<Vec<u8>>,
    /// A checksum of the Hello, which both sides know.
    secret: [u8; TAG_LEN],
    /// The message this side waits for; `None` once complete.
    expected: Option<u8>,
    received: Vec<u8>,
    held: bool,
    to_send: VecDeque<Flight>,
    /// Whether this server sends tickets and accepts 0-RTT.
    accepts_zero_rtt: bool,
    zero_rtt_accepted: Option<bool>,
    zero_rtt_keys: Option<DirectionalKeys>,
    /// On a client, the ticket it resumes with.
    ticket: Option<Vec<u8>>,
    received_ticket: Option<Vec<u8>>,
    /// Whether this client may resume with a ticket it receives.
    keeps_tickets: bool,
    #[cfg(feature = "extended-key-update")]
    extended: extended::Exchanges,
}

impl TestSession {
    pub(super) fn new(
        side: Side,
        version: Version,
        server_name: &str,
        transport_parameters: Vec<u8>,
        config: &TestCrypto,
    ) -> Self {
        let mut session = Self {
            side,
            original_version: version,
            version,
            is_open: false,
            undecided: None,
            transport_parameters,
            alpn_protocols: config.alpn_protocols.clone(),
            server_name: String::from(server_name),
            peer_transport_parameters: None,
            alpn_protocol: None,
            secret: [0; TAG_LEN],
            expected: Some(HELLO),
            received: Vec::new(),
            held: false,
            to_send: VecDeque::new(),
            accepts_zero_rtt: side.is_server() && config.zero_rtt && config.resumes(),
            zero_rtt_accepted: None,
            zero_rtt_keys: None,
            ticket: config
                .ticket
                .clone()
                .filter(|_| side.is_client() && config.resumes())
                .filter(|ticket| split_ticket(ticket).0 == Some(version)),
            received_ticket: None,
            keeps_tickets: config.resumes(),
            #[cfg(feature = "extended-key-update")]
            extended: extended::Exchanges::new(config.extended_key_update, config.seed),
        };
        if side.is_client() {
            let mut body = Vec::new();
            put_field(&mut body, server_name.as_bytes());
            let mut protocols = Vec::new();
            for protocol in &session.alpn_protocols {
                put_field(&mut protocols, protocol);
            }
            put_field(&mut body, &protocols);
            put_field(&mut body, &session.transport_parameters);
            put_field(&mut body, session.ticket.as_deref().unwrap_or_default());
            #[cfg(feature = "extended-key-update")]
            session.extended.put_flag(&mut body);
            session.secret = checksum(&[&body]);
            session.send(HELLO, &body, None);
            session.expected = Some(ACCEPT);
            if session.ticket.is_some() {
                let secret = session.level_secret(ZERO_RTT);
                session.zero_rtt_keys = Some(keys(secret, side).local);
            }
        }
        session
    }

    /// A server without its transport parameters.
    pub(super) fn open(version: Version, config: &TestCrypto) -> Self {
        let mut session = Self::new(Side::Server, version, "", Vec::new(), config);
        session.is_open = true;
        session
    }

    /// Makes the session wait: it buffers what it reads and does nothing with
    /// it until [`Self::release`].
    pub fn hold(&mut self) {
        self.held = true;
    }

    /// Whether the session waits for [`Self::release`].
    pub fn is_held(&self) -> bool {
        self.held
    }

    /// Ends the wait of [`Self::hold`]. The next
    /// [`write_handshake`](Session::write_handshake) processes what was
    /// buffered, and fails if that does.
    pub fn release(&mut self) {
        self.held = false;
    }

    /// The ticket this client received, for
    /// [`TestCrypto::with_ticket`](super::TestCrypto::with_ticket).
    pub fn ticket(&self) -> Option<&[u8]> {
        self.received_ticket.as_deref()
    }

    /// A server's ticket for its transport parameters.
    fn new_ticket(&self) -> Option<Vec<u8>> {
        let params = TransportParameters::decode(self.side, &self.transport_parameters).ok()?;
        let remembered = params.remembered_for_zero_rtt().encode(self.side).ok()?;
        let version = self.version.0.to_be_bytes();
        Some([&[TICKET_MARK], &version[..], &remembered].concat())
    }

    /// Whether this server accepts 0-RTT from a client with `ticket`.
    fn accepts(&self, ticket: &[u8]) -> bool {
        let (version, remembered) = split_ticket(ticket);
        let decode = |encoded| TransportParameters::decode(self.side, encoded);
        match (decode(&self.transport_parameters), decode(remembered)) {
            (Ok(now), Ok(then)) if version == Some(self.original_version) => {
                self.accepts_zero_rtt && now.permits_zero_rtt_under(&then)
            }
            _ => false,
        }
    }

    fn send(&mut self, message: u8, body: &[u8], next_level: Option<EncryptionLevel>) {
        let mut bytes = Vec::with_capacity(body.len() + 3);
        bytes.push(message);
        put_field(&mut bytes, body);
        self.to_send.push_back(Flight::new(bytes, next_level));
    }

    #[cfg(feature = "extended-key-update")]
    fn on_extended_key_update(&mut self, body: &[u8]) -> Result<(), TransportError> {
        if let Some(answer) = self.extended.read(self.side, body)? {
            self.send_extended_key_update(answer);
        }
        Ok(())
    }

    #[cfg(feature = "extended-key-update")]
    fn send_extended_key_update(&mut self, answer: extended::Answer) {
        let mut bytes = Vec::new();
        if !answer.body.is_empty() {
            bytes.push(EXTENDED_KEY_UPDATE);
            put_field(&mut bytes, &answer.body);
        }
        self.to_send.push_back(Flight {
            exchanged: answer.keys,
            ..Flight::new(bytes, None)
        });
    }

    fn process(&mut self) -> Result<(), TransportError> {
        while !self.held && !self.received.is_empty() {
            let Some(message) = Message::split_off(&mut self.received) else {
                break;
            };
            // It may follow another one, unlike the messages below.
            #[cfg(feature = "extended-key-update")]
            if message.kind == EXTENDED_KEY_UPDATE && self.expected.is_none() {
                self.on_extended_key_update(&message.body)?;
                continue;
            }
            // A client takes tickets once the handshake is complete.
            let expected = self.expected.or(self.side.is_client().then_some(TICKET));
            if expected != Some(message.kind) {
                return Err(alert(UNEXPECTED_MESSAGE, "unexpected test message"));
            }
            // What follows this message belongs to the next level.
            if !self.received.is_empty() {
                return Err(TransportError::new(
                    TransportErrorCode::PROTOCOL_VIOLATION,
                    "handshake data after a change of keys",
                ));
            }
            if self.is_open && message.kind == HELLO {
                self.expected = None;
                self.undecided = Some(Undecided {
                    transport_parameters: transport_parameters(&message)?,
                    hello: message,
                });
                return Ok(());
            }
            self.handle(&message)?;
        }
        Ok(())
    }

    fn handle(&mut self, message: &Message) -> Result<(), TransportError> {
        let mut body = message.body.as_slice();
        match message.kind {
            HELLO => {
                self.secret = checksum(&[body]);
                self.server_name =
                    String::from_utf8(take_field(&mut body)?.to_vec()).map_err(|_| malformed())?;
                let mut offered = take_field(&mut body)?;
                self.select_protocol(&mut offered)?;
                self.peer_transport_parameters = Some(take_field(&mut body)?.to_vec());
                let accepted = self.accepts(take_field(&mut body)?);
                self.zero_rtt_accepted = Some(accepted);
                if accepted {
                    let secret = self.level_secret(ZERO_RTT);
                    self.zero_rtt_keys = Some(keys(secret, self.side).remote);
                }
                #[cfg(feature = "extended-key-update")]
                self.extended.negotiate(&mut body);

                self.send(ACCEPT, &[], Some(EncryptionLevel::Handshake));
                let mut answer = Vec::new();
                put_field(
                    &mut answer,
                    self.alpn_protocol.as_deref().unwrap_or_default(),
                );
                put_field(&mut answer, &self.transport_parameters);
                put_field(&mut answer, &[accepted.into()]);
                #[cfg(feature = "extended-key-update")]
                if self.extended.is_negotiated() {
                    self.extended.put_flag(&mut answer);
                }
                self.send(PARAMETERS, &answer, Some(EncryptionLevel::OneRtt));
                self.expected = Some(FINISHED);
            }
            ACCEPT => {
                let next_level = Some(EncryptionLevel::Handshake);
                self.to_send.push_back(Flight::new(Vec::new(), next_level));
                self.expected = Some(PARAMETERS);
            }
            PARAMETERS => {
                let protocol = take_field(&mut body)?;
                self.alpn_protocol = (!protocol.is_empty()).then(|| protocol.to_vec());
                self.peer_transport_parameters = Some(take_field(&mut body)?.to_vec());
                self.zero_rtt_accepted = Some(take_field(&mut body)? == [1]);
                #[cfg(feature = "extended-key-update")]
                self.extended.negotiate(&mut body);
                self.send(FINISHED, &[], Some(EncryptionLevel::OneRtt));
                self.expected = None;
            }
            TICKET => {
                let ticket = take_field(&mut body)?.to_vec();
                self.received_ticket = self.keeps_tickets.then_some(ticket);
            }
            // `process` lets through only what is expected.
            _ => {
                self.expected = None;
                if let Some(ticket) = self.new_ticket().filter(|_| self.accepts_zero_rtt) {
                    let mut body = Vec::new();
                    put_field(&mut body, &ticket);
                    self.send(TICKET, &body, None);
                }
            }
        }
        if body.is_empty() {
            Ok(())
        } else {
            Err(malformed())
        }
    }

    /// The first of this server's protocols that the client offered.
    fn select_protocol(&mut self, offered: &mut &[u8]) -> Result<(), TransportError> {
        let mut client = Vec::new();
        while !offered.is_empty() {
            client.push(take_field(offered)?);
        }
        if client.is_empty() && self.alpn_protocols.is_empty() {
            return Ok(());
        }
        let selected = self
            .alpn_protocols
            .iter()
            .find(|protocol| client.contains(&protocol.as_slice()));
        self.alpn_protocol = selected.cloned();
        if self.alpn_protocol.is_none() {
            return Err(alert(NO_APPLICATION_PROTOCOL, "no common protocol"));
        }
        Ok(())
    }

    fn level_secret(&self, level: &[u8]) -> [u8; TAG_LEN] {
        let version = if level == ZERO_RTT {
            self.original_version
        } else {
            self.version
        };
        checksum(&[level, &version.0.to_be_bytes(), &self.secret])
    }
}

impl Session for TestSession {
    fn read_handshake(
        &mut self,
        level: EncryptionLevel,
        data: &[u8],
    ) -> Result<(), TransportError> {
        let expected_level = match self.expected {
            Some(HELLO | ACCEPT) => EncryptionLevel::Initial,
            Some(_) => EncryptionLevel::Handshake,
            None => EncryptionLevel::OneRtt,
        };
        if level != expected_level {
            return Err(TransportError::new(
                TransportErrorCode::PROTOCOL_VIOLATION,
                "handshake data at the wrong level",
            ));
        }
        self.received.extend_from_slice(data);
        self.process()
    }

    fn write_handshake(&mut self, out: &mut Vec<u8>) -> Result<Option<KeyChange>, TransportError> {
        // Does nothing unless the session was released.
        self.process()?;
        while let Some(flight) = self.to_send.pop_front() {
            out.extend_from_slice(&flight.bytes);
            #[cfg(feature = "extended-key-update")]
            if let Some(keys) = flight.exchanged {
                return Ok(Some(keys.into_change(self.side)));
            }
            match flight.next_level {
                Some(EncryptionLevel::Handshake) => {
                    let secret = self.level_secret(b"handshake");
                    return Ok(Some(KeyChange::Handshake(keys(secret, self.side))));
                }
                Some(_) => {
                    let secret = self.level_secret(b"1-rtt");
                    #[cfg(feature = "extended-key-update")]
                    if self.extended.is_negotiated() {
                        return Ok(Some(KeyChange::ExtendedOneRtt(keys(secret, self.side))));
                    }
                    return Ok(Some(KeyChange::OneRtt {
                        keys: keys(secret, self.side),
                        next: Box::new(Phases {
                            secret,
                            side: self.side,
                        }),
                    }));
                }
                None => {}
            }
        }
        Ok(None)
    }

    fn is_handshaking(&self) -> bool {
        self.expected.is_some() || self.undecided.is_some()
    }

    fn undecided_client_parameters(&self) -> Option<&[u8]> {
        let undecided = self.undecided.as_ref();
        undecided.map(|undecided| undecided.transport_parameters.as_slice())
    }

    fn set_version(&mut self, version: Version) -> Result<(), CryptoError> {
        if !version.is_supported() {
            return Err(CryptoError::UnsupportedVersion(version));
        }
        let is_early = self.undecided.is_some() || self.expected == Some(ACCEPT);
        if !is_early {
            return Err(CryptoError::Other("too late for another version".into()));
        }
        self.version = version;
        Ok(())
    }

    fn set_transport_parameters(&mut self, encoded: Vec<u8>) -> Result<(), TransportError> {
        self.transport_parameters = encoded;
        self.is_open = false;
        match self.undecided.take() {
            Some(undecided) => self.handle(&undecided.hello),
            None => Ok(()),
        }
    }

    fn peer_transport_parameters(&self) -> Option<&[u8]> {
        self.peer_transport_parameters.as_deref()
    }

    fn remembered_transport_parameters(&self) -> Option<&[u8]> {
        self.ticket.as_deref().map(|ticket| split_ticket(ticket).1)
    }

    fn zero_rtt_keys(&mut self) -> Option<DirectionalKeys> {
        self.zero_rtt_keys.take()
    }

    fn zero_rtt_accepted(&self) -> Option<bool> {
        self.zero_rtt_accepted
    }

    fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn_protocol.as_deref()
    }

    fn server_name(&self) -> Option<&str> {
        (self.side.is_server() && !self.server_name.is_empty()).then_some(&self.server_name)
    }

    fn export_keying_material(
        &self,
        out: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), CryptoError> {
        if self.is_handshaking() {
            return Err(CryptoError::NotReady);
        }
        export(&self.secret, out, label, context);
        Ok(())
    }

    #[cfg(feature = "extended-key-update")]
    fn start_extended_key_update(&mut self) -> Result<(), CryptoError> {
        if self.is_handshaking() || self.held {
            return Err(CryptoError::NotReady);
        }
        let request = self.extended.request(self.side)?;
        self.send_extended_key_update(request);
        Ok(())
    }

    #[cfg(feature = "extended-key-update")]
    fn confirm_extended_key_update(&mut self, generation: u64) -> Result<(), TransportError> {
        self.extended.confirm(generation)
    }

    #[cfg(feature = "extended-key-update")]
    fn export_generation_keying_material(
        &self,
        generation: u64,
        out: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), CryptoError> {
        if self.is_handshaking() {
            return Err(CryptoError::NotReady);
        }
        let secret = self.extended.exporter_secret(&self.secret, generation)?;
        export(&secret, out, label, context);
        Ok(())
    }

    #[cfg(feature = "extended-key-update")]
    fn discard_exporter(&mut self, generation: u64) {
        self.extended.discard_exporter(generation);
    }
}

fn export(secret: &[u8], out: &mut [u8], label: &[u8], context: Option<&[u8]>) {
    let context = context.unwrap_or_default();
    for (index, chunk) in (0u64..).zip(out.chunks_mut(TAG_LEN)) {
        let block = checksum(&[b"export", secret, label, context, &index.to_be_bytes()]);
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
}

impl fmt::Debug for TestSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestSession")
            .field("side", &self.side)
            .field("handshaking", &self.is_handshaking())
            .field("held", &self.held)
            .finish_non_exhaustive()
    }
}

/// The transport parameters in a Hello.
fn transport_parameters(hello: &Message) -> Result<Vec<u8>, TransportError> {
    let mut body = hello.body.as_slice();
    take_field(&mut body)?;
    take_field(&mut body)?;
    Ok(take_field(&mut body)?.to_vec())
}

struct Message {
    kind: u8,
    body: Vec<u8>,
}

impl Message {
    /// Takes the first message off `received`, if it is there in full.
    fn split_off(received: &mut Vec<u8>) -> Option<Self> {
        let (kind, mut rest) = received.split_first()?;
        let body = take_field(&mut rest).ok()?.to_vec();
        let message = Self { kind: *kind, body };
        received.drain(..message.body.len() + 3);
        Some(message)
    }
}

/// The version of QUIC that a ticket is from, and the transport parameters.
/// Nothing is in an empty ticket.
fn split_ticket(ticket: &[u8]) -> (Option<Version>, &[u8]) {
    let ticket = ticket.get(1..).unwrap_or_default();
    match ticket.split_first_chunk() {
        Some((version, params)) => (Some(Version(u32::from_be_bytes(*version))), params),
        None => (None, &[]),
    }
}

/// Appends a field with its length, cutting it at 65535 bytes.
fn put_field(out: &mut Vec<u8>, field: &[u8]) {
    let len = u16::try_from(field.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&field[..usize::from(len)]);
}

fn take_field<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], TransportError> {
    let (len, rest) = input.split_first_chunk().ok_or_else(malformed)?;
    let (field, rest) = rest
        .split_at_checked(usize::from(u16::from_be_bytes(*len)))
        .ok_or_else(malformed)?;
    *input = rest;
    Ok(field)
}

pub(super) fn malformed() -> TransportError {
    alert(DECODE_ERROR, "malformed test message")
}

pub(super) fn alert(alert: u8, reason: &'static str) -> TransportError {
    TransportError::new(TransportErrorCode::crypto(alert), reason)
}
