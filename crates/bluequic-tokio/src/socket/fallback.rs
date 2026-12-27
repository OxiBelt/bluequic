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
    ) -> io::Result<()> {
        let segment = transmit.segment_size.unwrap_or(contents.len()).max(1);
        for datagram in contents.chunks(segment) {
            io.try_send_to(datagram, transmit.destination)?;
        }
        Ok(())
    }

    pub(super) fn recv(&self, io: &UdpSocket, buf: &mut [u8]) -> io::Result<Option<Received>> {
        let (len, remote) = io.try_recv_from(buf)?;
        Ok(Some(Received {
            remote: canonical(remote),
            local_ip: None,
            ecn: None,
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
