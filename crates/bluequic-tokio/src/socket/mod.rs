//! The datagram layer under an endpoint.
//!
//! [`DatagramSocket`] is what an endpoint needs from its transport, and
//! [`UdpSocket`] implements it for a Tokio UDP socket. On Linux it reads
//! and writes the ECN field (RFC 9000 §13.4) and the local address of each
//! datagram, sets the Don't Fragment bit (RFC 9000 §14) and uses segmentation
//! offload in both directions. With the feature `receive-timestamps`, it also
//! reads when each datagram arrived. On other systems it moves payloads and
//! addresses only: received datagrams then report no ECN field, no local
//! address and no time, and [`DatagramSocket::may_fragment`] tells the
//! transport not to probe for a larger path MTU.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bluequic_core::{EcnCodepoint, Transmit};
use tokio::io::Interest;

#[cfg(not(target_os = "linux"))]
#[path = "fallback.rs"]
mod imp;
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod imp;
#[cfg(target_os = "linux")]
mod queue;

/// The largest payload of an ordinary UDP datagram, and the size a receive
/// buffer needs so that no datagram or coalesced batch is cut short.
pub const MAX_UDP_PAYLOAD: usize = 65_535;

/// What a receive put into the buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Received {
    /// The sender. An IPv4-mapped IPv6 address is reported as IPv4.
    pub remote: SocketAddr,
    /// The local address the datagrams were sent to, where the system
    /// reports it.
    pub local_ip: Option<IpAddr>,
    /// The ECN codepoint of the datagrams, where the system reports it.
    pub ecn: Option<EcnCodepoint>,
    /// How long the datagrams waited in the system before this receive, where
    /// that is known. Those of a batch arrived together, as far as the system
    /// tells. [`UdpSocket`] reports it on Linux with the feature
    /// `receive-timestamps`, which alone makes use of it.
    pub waited: Option<Duration>,
    /// The number of bytes received, at least one.
    pub len: usize,
    /// The size of each datagram except the last, which may be shorter.
    /// Never zero, and equal to `len` when one datagram was received.
    pub stride: usize,
}

/// The error of [`DatagramSocket::try_send`] for a datagram larger than the
/// network device takes.
///
/// An implementation returns it as an [`io::Error`] and only for a limit of this
/// host. What the network says about sizes, as in an ICMP message, can be
/// forged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DatagramTooLarge;

impl DatagramTooLarge {
    /// Whether this is the reason of `error`.
    pub fn is(error: &io::Error) -> bool {
        error.get_ref().is_some_and(|inner| inner.is::<Self>())
    }
}

impl fmt::Display for DatagramTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the datagram is larger than the network device takes")
    }
}

impl std::error::Error for DatagramTooLarge {}

impl From<DatagramTooLarge> for io::Error {
    fn from(error: DatagramTooLarge) -> Self {
        Self::other(error)
    }
}

/// A future that resolves once a send is worth trying again.
pub type Writable = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

/// The datagram transport of an endpoint.
///
/// One task receives and any number of tasks send. An implementation other
/// than [`UdpSocket`] can carry QUIC over another datagram service, or drop
/// and reorder datagrams in a test.
///
/// If it separates QUIC from other protocols on the same port by the first byte
/// of a datagram (RFC 9443), both roles have to turn off
/// [`TransportConfig::grease_quic_bit`](bluequic_core::TransportConfig::grease_quic_bit):
/// by default, peers may send any value of the bit that this relies on.
pub trait DatagramSocket: fmt::Debug + Send + Sync + 'static {
    /// Sends the first [`Transmit::size`] bytes of `buf` as `transmit` says,
    /// without waiting, or fails with [`io::ErrorKind::WouldBlock`]. An empty
    /// datagram is refused, as no QUIC packet is empty.
    ///
    /// Success means that the system took the datagrams, not that they
    /// arrive. Any other error concerns these datagrams alone, and part of
    /// them may have been sent. So may part of a transmit that holds more
    /// than [`max_segments`](Self::max_segments) before the socket is busy;
    /// sending it again repeats those datagrams, which QUIC tolerates.
    ///
    /// [`DatagramTooLarge`] says that datagrams of this size cannot leave this
    /// host, so that the connection need not find out by losing them.
    fn try_send(&self, transmit: &Transmit, buf: &[u8]) -> io::Result<()>;

    /// Waits until [`try_send`](Self::try_send) may succeed again. Each
    /// future has its own wakeup, so several tasks can wait at once.
    fn writable(self: Arc<Self>) -> Writable;

    /// Receives one datagram, or a batch of equal size from one sender.
    ///
    /// Only the last task to call this is woken. `buf` should hold
    /// [`MAX_UDP_PAYLOAD`] bytes; a datagram that does not fit is discarded,
    /// and so is an empty one.
    ///
    /// After an error, an endpoint tries a few more times and then ends. An
    /// error that a peer or the network can cause must not be returned.
    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<Received>>;

    /// The address the socket is bound to.
    fn local_addr(&self) -> io::Result<SocketAddr>;

    /// The most datagrams one [`Transmit`] may hold at present. Together they
    /// must still fit into one UDP payload.
    fn max_segments(&self) -> usize {
        1
    }

    /// Whether the network may fragment what this socket sends, in which
    /// case path MTU discovery would measure nothing.
    fn may_fragment(&self) -> bool {
        true
    }
}

/// A [`DatagramSocket`] over a Tokio UDP socket.
#[derive(Debug)]
pub struct UdpSocket {
    io: tokio::net::UdpSocket,
    ipv6: bool,
    state: imp::State,
}

impl UdpSocket {
    /// Binds a socket to `addr`.
    ///
    /// The system decides whether one bound to `[::]` carries IPv4 as well. By
    /// default it does on Linux and macOS, and not on Windows. For a certain
    /// choice, set `IPV6_V6ONLY` and use [`from_std`](Self::from_std).
    ///
    /// Fails outside a Tokio runtime with I/O enabled.
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        Self::from_std(std::net::UdpSocket::bind(addr)?)
    }

    /// Takes over a bound, unconnected socket, for options that
    /// [`bind`](Self::bind) does not set (a dual-stack socket, buffer sizes, a
    /// DSCP). On Linux, datagrams carry the DSCP that the socket has now; the
    /// ECN field next to it is the transport's. `IP_RECVERR` and
    /// `IPV6_RECVERR` are turned off.
    ///
    /// Fails outside a Tokio runtime with I/O enabled.
    pub fn from_std(socket: std::net::UdpSocket) -> io::Result<Self> {
        // `UdpSocket::from_std` panics without a runtime.
        tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
        socket.set_nonblocking(true)?;
        Self::new(tokio::net::UdpSocket::from_std(socket)?)
    }

    /// Takes over a bound, unconnected Tokio socket. A connected one is
    /// refused: it has one peer only, and the system would report forged ICMP
    /// messages as errors of what it sends.
    pub fn new(io: tokio::net::UdpSocket) -> io::Result<Self> {
        if io.peer_addr().is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the socket is connected",
            ));
        }
        let ipv6 = io.local_addr()?.is_ipv6();
        let state = imp::State::new(&io, ipv6)?;
        Ok(Self { io, ipv6, state })
    }
}

impl DatagramSocket for UdpSocket {
    fn try_send(&self, transmit: &Transmit, buf: &[u8]) -> io::Result<()> {
        let contents = buf
            .get(..transmit.size)
            .filter(|contents| !contents.is_empty())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "no datagram to send, or a buffer shorter than the datagrams",
                )
            })?;
        let segment = transmit
            .segment_size
            .filter(|&segment| segment > 0)
            .map_or(contents.len(), |segment| segment.min(contents.len()));
        let mut transmit = *transmit;
        transmit.destination = to_family(transmit.destination, self.ipv6);
        self.io.try_io(Interest::WRITABLE, || {
            self.state.send(&self.io, &transmit, contents, segment)
        })
    }

    fn writable(self: Arc<Self>) -> Writable {
        Box::pin(async move { self.io.writable().await })
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<Received>> {
        loop {
            match self.io.poll_recv_ready(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
            let received = self
                .io
                .try_io(Interest::READABLE, || self.state.recv(&self.io, &mut *buf));
            match received {
                Ok(Some(received)) if received.len > 0 => return Poll::Ready(Ok(received)),
                // Empty, cut short or without usable metadata.
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) if is_peer_error(&err) => {}
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn max_segments(&self) -> usize {
        self.state.max_segments()
    }

    fn may_fragment(&self) -> bool {
        self.state.may_fragment()
    }
}

/// Whether a receive error is one that a peer or an unauthenticated ICMP
/// message can cause, so that it must not end the endpoint (RFC 9000
/// §14.2.1).
fn is_peer_error(err: &io::Error) -> bool {
    // `WSAENETRESET`, for an ICMP Time Exceeded message, and `WSAEMSGSIZE`,
    // for a datagram larger than the buffer, have no kind of their own.
    if cfg!(windows) && matches!(err.raw_os_error(), Some(10_052 | 10_040)) {
        return true;
    }
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::Interrupted
    )
}

/// An IPv6 socket reaches IPv4 destinations through mapped addresses.
fn to_family(addr: SocketAddr, ipv6: bool) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) if ipv6 => {
            SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0).into()
        }
        other => other,
    }
}

/// Undoes [`to_family`], so that one host has one address. The scope of a
/// link-local address is kept.
fn canonical(addr: SocketAddr) -> SocketAddr {
    match addr.ip().to_canonical() {
        IpAddr::V4(ip) => SocketAddr::new(ip.into(), addr.port()),
        IpAddr::V6(_) => addr,
    }
}

#[cfg(test)]
mod tests;
