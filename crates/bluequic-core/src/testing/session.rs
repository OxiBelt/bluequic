//! The cleartext handshake.
//!
//! Three messages, each a type byte, a 16-bit length and a body:
//!
//! | Message | Sender | Level | Body |
//! |---|---|---|---|
//! | Hello | client | Initial | server name, protocols, transport parameters |
//! | Accept | server | Initial | empty |
//! | Parameters | server | Handshake | protocol, transport parameters |
//! | Finished | client | Handshake | empty |

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::keys::{Phases, checksum, keys};
use crate::crypto::{CryptoError, DirectionalKeys, EncryptionLevel, KeyChange, Session, TAG_LEN};
use crate::error::{TransportError, TransportErrorCode};
use crate::types::Side;

const HELLO: u8 = 1;
const ACCEPT: u8 = 2;
const PARAMETERS: u8 = 3;
const FINISHED: u8 = 4;

/// The TLS alerts the handshake raises (RFC 9846 §6).
const UNEXPECTED_MESSAGE: u8 = 10;
const DECODE_ERROR: u8 = 50;
const NO_APPLICATION_PROTOCOL: u8 = 120;

/// A flight, and the level whose keys follow it.
struct Flight {
    bytes: Vec<u8>,
    next_level: Option<EncryptionLevel>,
}

/// A session of [`TestCrypto`](super::TestCrypto).
///
/// [`TestSession::hold`] makes it wait as a session does that needs an answer
/// from outside.
pub struct TestSession {
    side: Side,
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
}

impl TestSession {
    pub(super) fn new(
        side: Side,
        server_name: &str,
        transport_parameters: Vec<u8>,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Self {
        let mut session = Self {
            side,
            transport_parameters,
            alpn_protocols,
            server_name: String::from(server_name),
            peer_transport_parameters: None,
            alpn_protocol: None,
            secret: [0; TAG_LEN],
            expected: Some(HELLO),
            received: Vec::new(),
            held: false,
            to_send: VecDeque::new(),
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
            session.secret = checksum(&[&body]);
            session.send(HELLO, &body, None);
            session.expected = Some(ACCEPT);
        }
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

    /// Ends the wait of [`Self::hold`] and processes what was buffered.
    pub fn release(&mut self) -> Result<(), TransportError> {
        self.held = false;
        self.process()
    }

    fn send(&mut self, message: u8, body: &[u8], next_level: Option<EncryptionLevel>) {
        let mut bytes = Vec::with_capacity(body.len() + 3);
        bytes.push(message);
        put_field(&mut bytes, body);
        self.to_send.push_back(Flight { bytes, next_level });
    }

    fn process(&mut self) -> Result<(), TransportError> {
        while !self.held && !self.received.is_empty() {
            let Some(message) = Message::split_off(&mut self.received) else {
                break;
            };
            if self.expected != Some(message.kind) {
                return Err(alert(UNEXPECTED_MESSAGE, "unexpected test message"));
            }
            // What follows this message belongs to the next level.
            if !self.received.is_empty() {
                return Err(TransportError::new(
                    TransportErrorCode::PROTOCOL_VIOLATION,
                    "handshake data after a change of keys",
                ));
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

                self.send(ACCEPT, &[], Some(EncryptionLevel::Handshake));
                let mut answer = Vec::new();
                put_field(
                    &mut answer,
                    self.alpn_protocol.as_deref().unwrap_or_default(),
                );
                put_field(&mut answer, &self.transport_parameters);
                self.send(PARAMETERS, &answer, Some(EncryptionLevel::OneRtt));
                self.expected = Some(FINISHED);
            }
            ACCEPT => {
                self.to_send.push_back(Flight {
                    bytes: Vec::new(),
                    next_level: Some(EncryptionLevel::Handshake),
                });
                self.expected = Some(PARAMETERS);
            }
            PARAMETERS => {
                let protocol = take_field(&mut body)?;
                self.alpn_protocol = (!protocol.is_empty()).then(|| protocol.to_vec());
                self.peer_transport_parameters = Some(take_field(&mut body)?.to_vec());
                self.send(FINISHED, &[], Some(EncryptionLevel::OneRtt));
                self.expected = None;
            }
            // `process` lets through only what is expected.
            _ => self.expected = None,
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
        checksum(&[level, &self.secret])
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

    fn write_handshake(&mut self, out: &mut Vec<u8>) -> Option<KeyChange> {
        while let Some(flight) = self.to_send.pop_front() {
            out.extend_from_slice(&flight.bytes);
            match flight.next_level {
                Some(EncryptionLevel::Handshake) => {
                    let secret = self.level_secret(b"handshake");
                    return Some(KeyChange::Handshake(keys(secret, self.side)));
                }
                Some(_) => {
                    let secret = self.level_secret(b"1-rtt");
                    return Some(KeyChange::OneRtt {
                        keys: keys(secret, self.side),
                        next: Box::new(Phases {
                            secret,
                            side: self.side,
                        }),
                    });
                }
                None => {}
            }
        }
        None
    }

    fn is_handshaking(&self) -> bool {
        self.expected.is_some()
    }

    fn peer_transport_parameters(&self) -> Option<&[u8]> {
        self.peer_transport_parameters.as_deref()
    }

    fn zero_rtt_keys(&mut self) -> Option<DirectionalKeys> {
        None
    }

    fn zero_rtt_accepted(&self) -> Option<bool> {
        self.peer_transport_parameters.is_some().then_some(false)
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
        let context = context.unwrap_or_default();
        for (index, chunk) in (0u64..).zip(out.chunks_mut(TAG_LEN)) {
            let block = checksum(&[
                b"export",
                &self.secret,
                label,
                context,
                &index.to_be_bytes(),
            ]);
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Ok(())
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

fn malformed() -> TransportError {
    alert(DECODE_ERROR, "malformed test message")
}

fn alert(alert: u8, reason: &'static str) -> TransportError {
    TransportError::new(TransportErrorCode::crypto(alert), reason)
}
