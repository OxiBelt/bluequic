//! Payloads and addresses only, for systems without an implementation of
//! their own.

use std::io;

use bluequic_core::Transmit;
use tokio::net::UdpSocket;

use super::{Received, canonical};

#[derive(Debug)]
pub(super) struct State;

impl State {
    pub(super) fn new(_: &UdpSocket, _: bool) -> io::Result<Self> {
        Ok(Self)
    }

    pub(super) fn send(
        &self,
        io: &UdpSocket,
        transmit: &Transmit,
        contents: &[u8],
        segment: usize,
    ) -> io::Result<()> {
        for datagram in contents.chunks(segment) {
            io.try_send_to(datagram, transmit.destination)?;
        }
        Ok(())
    }

    pub(super) fn recv(&self, io: &UdpSocket, buf: &mut [u8]) -> io::Result<Option<Received>> {
        let (len, remote) = io.try_recv_from(buf)?;
        // The system does not say whether it cut the datagram short. A
        // buffer of `MAX_UDP_PAYLOAD` bytes is never full.
        if len == buf.len() {
            return Ok(None);
        }
        Ok(Some(Received {
            remote: canonical(remote),
            local_ip: None,
            ecn: None,
            waited: None,
            len,
            stride: len,
        }))
    }

    pub(super) fn max_segments(&self) -> usize {
        1
    }

    pub(super) fn may_fragment(&self) -> bool {
        true
    }
}
