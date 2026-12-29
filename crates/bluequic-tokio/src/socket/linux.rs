//! Linux: `sendmsg` and `recvmsg` with control messages.

use std::io::{self, IoSlice, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use bluequic_core::{EcnCodepoint, Transmit};
use nix::errno::Errno;
use nix::libc;
use nix::sys::socket::{
    ControlMessage, ControlMessageOwned, MsgFlags, SockaddrStorage, getsockopt, recvmsg, sendmsg,
    setsockopt, sockopt,
};
use rustix::net::sockopt::{
    Ipv4PathMtuDiscovery, Ipv6PathMtuDiscovery, set_ip_mtu_discover, set_ipv6_mtu_discover,
};
use tokio::net::UdpSocket;

use super::queue::QueueTimer;
use super::{DatagramTooLarge, Received, canonical};

/// `UDP_MAX_SEGMENTS` of the first kernels with segmentation offload.
const MAX_SEGMENTS: usize = 64;
/// The most bytes the kernel takes at once, of an IPv4 packet at that.
const MAX_BATCH_LEN: usize = 65_507;

/// Room for every control message requested in [`State::new`], for both
/// address families, and for aligning the start.
const CONTROL_LEN: usize = 256;
const CONTROL_ALIGN: usize = align_of::<libc::cmsghdr>();

#[derive(Debug)]
pub(super) struct State {
    /// Whether `UDP_SEGMENT` works. A kernel that knows the option can
    /// still refuse it for a network device without checksum offload.
    gso: AtomicBool,
    may_fragment: bool,
    /// Whether `EMSGSIZE` tells the limit of the network device, and not what
    /// an ICMP message says.
    knows_device_limit: bool,
    classes: Classes,
    queue: QueueTimer,
}

/// The TOS byte and the traffic class that the application gave the socket.
/// Each datagram keeps their upper six bits (RFC 3168 §5), which the control
/// message for the ECN field would replace.
#[derive(Clone, Copy, Debug, Default)]
struct Classes {
    ipv4: u8,
    ipv6: u8,
}

impl Classes {
    fn of(io: &UdpSocket, ipv6: bool) -> Self {
        // Only the low byte has a meaning.
        let byte = |value: nix::Result<i32>| value.map_or(0, |value| (value & 0xff) as u8);
        Self {
            ipv4: byte(getsockopt(io, sockopt::Ipv4Tos)),
            ipv6: if ipv6 {
                byte(getsockopt(io, sockopt::Ipv6TClass))
            } else {
                0
            },
        }
    }

    /// The byte for a datagram, or `None` if the socket's own will do.
    fn with_ecn(self, ipv4: bool, ecn: Option<EcnCodepoint>) -> Option<u8> {
        let own = if ipv4 { self.ipv4 } else { self.ipv6 };
        let class = (own & !0b11) | ecn.map_or(0, EcnCodepoint::bits);
        (class != own).then_some(class)
    }
}

impl State {
    pub(super) fn new(io: &UdpSocket, ipv6: bool) -> io::Result<Self> {
        // An IPv6 socket carries IPv4 traffic too unless it is IPv6-only,
        // and the IPv4 options then apply to that traffic. A kernel that
        // refuses them there leaves IPv4 without ECN and local address.
        let tolerate = |result: nix::Result<()>| match result {
            Err(_) if ipv6 => Ok(()),
            other => other.map_err(io::Error::from),
        };
        tolerate(setsockopt(io, sockopt::IpRecvTos, &true))?;
        tolerate(setsockopt(io, sockopt::Ipv4PacketInfo, &true))?;
        // `PROBE` sets the Don't Fragment bit and ignores the kernel's path
        // MTU, which unauthenticated ICMP messages can lower.
        let mut fragment = set_ip_mtu_discover(io, Ipv4PathMtuDiscovery::PROBE).is_err();
        if ipv6 {
            setsockopt(io, sockopt::Ipv6RecvTClass, &true)?;
            setsockopt(io, sockopt::Ipv6RecvPacketInfo, &true)?;
            fragment |= set_ipv6_mtu_discover(io, Ipv6PathMtuDiscovery::PROBE).is_err();
        }
        // With it, an ICMP message that anyone can forge would make a send fail
        // as if the network device had refused the size.
        let mut reports_icmp = setsockopt(io, sockopt::Ipv4RecvErr, &false).is_err();
        if ipv6 {
            reports_icmp |= setsockopt(io, sockopt::Ipv6RecvErr, &false).is_err();
        }
        // What came before.
        let _ = io.take_error();
        // Optional: without it, datagrams arrive one at a time.
        let _ = setsockopt(io, sockopt::UdpGroSegment, &true);
        // Optional: without it, nobody knows how long datagrams waited. It has
        // the kernel stamp what every socket of the host receives, so only
        // those who use it turn it on.
        #[cfg(feature = "receive-timestamps")]
        let _ = setsockopt(io, sockopt::ReceiveTimestampns, &true);
        let gso = getsockopt(io, sockopt::UdpGsoSegment).is_ok();
        Ok(Self {
            gso: AtomicBool::new(gso),
            may_fragment: fragment,
            knows_device_limit: !fragment && !reports_icmp,
            classes: Classes::of(io, ipv6),
            queue: QueueTimer::new(),
        })
    }

    /// Sends `contents` as datagrams of `segment` bytes.
    pub(super) fn send(
        &self,
        io: &UdpSocket,
        transmit: &Transmit,
        contents: &[u8],
        segment: usize,
    ) -> io::Result<()> {
        self.send_segments(contents, segment, |contents, segment| {
            send_one(io, transmit, self.classes, contents, segment)
        })
    }

    fn send_segments(
        &self,
        contents: &[u8],
        segment: usize,
        mut send: impl FnMut(&[u8], Option<u16>) -> nix::Result<()>,
    ) -> io::Result<()> {
        // The kernel refuses larger batches, which says nothing about the
        // offload itself or the size of the datagrams.
        let segments = (MAX_BATCH_LEN / segment).clamp(1, MAX_SEGMENTS);
        for batch in contents.chunks(segment.saturating_mul(segments)) {
            let mut offload_failed = false;
            if batch.len() > segment
                && self.gso.load(Ordering::Relaxed)
                && let Ok(size) = u16::try_from(segment)
            {
                match send(batch, Some(size)) {
                    Ok(()) => continue,
                    Err(Errno::EIO | Errno::EINVAL) => offload_failed = true,
                    Err(err) => return Err(self.send_error(err)),
                }
            }
            for datagram in batch.chunks(segment) {
                send(datagram, None).map_err(|err| self.send_error(err))?;
            }
            if offload_failed {
                // The same datagrams went out one by one, so the offload was
                // at fault and not the destination or the source address.
                self.gso.store(false, Ordering::Relaxed);
            }
        }
        Ok(())
    }

    /// With the Don't Fragment bit set and the path MTU of the kernel ignored,
    /// only the network device limits the size. The kernel passes on ICMP
    /// messages only to sockets that are connected or have asked for them,
    /// which [`super::UdpSocket::new`] and [`State::new`] rule out.
    fn send_error(&self, err: Errno) -> io::Error {
        match err {
            Errno::EMSGSIZE if self.knows_device_limit => DatagramTooLarge.into(),
            err => err.into(),
        }
    }

    /// `None` for a datagram that cannot be used.
    pub(super) fn recv(&self, io: &UdpSocket, buf: &mut [u8]) -> io::Result<Option<Received>> {
        let mut control = [0u8; CONTROL_LEN + CONTROL_ALIGN];
        let start = control.as_ptr().align_offset(CONTROL_ALIGN);
        let control = control.get_mut(start..start + CONTROL_LEN);
        let mut iov = [IoSliceMut::new(buf)];
        let message =
            recvmsg::<SockaddrStorage>(io.as_raw_fd(), &mut iov, control, MsgFlags::empty())
                .inspect_err(|&errno| {
                    if errno == Errno::EAGAIN {
                        self.queue.on_empty();
                    }
                })?;
        if message.flags.contains(MsgFlags::MSG_TRUNC) {
            return Ok(None);
        }
        let Some(remote) = message.address.as_ref().and_then(socket_addr) else {
            return Ok(None);
        };
        let len = message.bytes;
        let mut received = Received {
            remote: canonical(remote),
            local_ip: None,
            ecn: None,
            waited: None,
            len,
            stride: len,
        };
        // Cut short only if the socket came with receive options of its own.
        // Without the stride, a batch would pass for one datagram.
        let Ok(controls) = message.cmsgs() else {
            return Ok(None);
        };
        for control in controls {
            match control {
                ControlMessageOwned::Ipv4Tos(tos) => {
                    received.ecn = EcnCodepoint::from_bits(tos);
                }
                ControlMessageOwned::Ipv6TClass(class) => {
                    received.ecn = EcnCodepoint::from_bits((class & 0b11) as u8);
                }
                ControlMessageOwned::Ipv4PacketInfo(info) => {
                    let ip = Ipv4Addr::from(info.ipi_addr.s_addr.to_ne_bytes());
                    received.local_ip = Some(ip.into());
                }
                ControlMessageOwned::Ipv6PacketInfo(info) => {
                    let ip = Ipv6Addr::from(info.ipi6_addr.s6_addr);
                    received.local_ip = Some(ip.to_canonical());
                }
                ControlMessageOwned::ScmTimestampns(time) => {
                    let arrived = UNIX_EPOCH.checked_add(Duration::from(time));
                    received.waited = arrived.and_then(|time| self.queue.waited(time));
                }
                ControlMessageOwned::UdpGroSegments(size) => {
                    if let Ok(size @ 1..) = usize::try_from(size) {
                        received.stride = size.min(len);
                    }
                }
                _ => {}
            }
        }
        Ok(Some(received))
    }

    pub(super) fn max_segments(&self) -> usize {
        if self.gso.load(Ordering::Relaxed) {
            MAX_SEGMENTS
        } else {
            1
        }
    }

    pub(super) fn may_fragment(&self) -> bool {
        self.may_fragment
    }
}

fn send_one(
    io: &UdpSocket,
    transmit: &Transmit,
    classes: Classes,
    contents: &[u8],
    segment: Option<u16>,
) -> nix::Result<()> {
    // IPv4 traffic takes the IPv4 control messages on an IPv6 socket too.
    let ipv4 = transmit.destination.ip().to_canonical().is_ipv4();
    let class = classes.with_ecn(ipv4, transmit.ecn);
    let wide_class = class.map(i32::from);
    let mut control = Vec::with_capacity(3);
    match (&class, &wide_class) {
        (Some(class), _) if ipv4 => control.push(ControlMessage::Ipv4Tos(class)),
        (_, Some(class)) => control.push(ControlMessage::Ipv6TClass(class)),
        _ => {}
    }
    let v4_info;
    let v6_info;
    match transmit.source_ip.map(|ip| ip.to_canonical()) {
        Some(IpAddr::V4(ip)) if ipv4 => {
            v4_info = libc::in_pktinfo {
                ipi_ifindex: 0,
                ipi_spec_dst: libc::in_addr {
                    s_addr: u32::from_ne_bytes(ip.octets()),
                },
                ipi_addr: libc::in_addr { s_addr: 0 },
            };
            control.push(ControlMessage::Ipv4PacketInfo(&v4_info));
        }
        Some(IpAddr::V6(ip)) if !ipv4 => {
            v6_info = libc::in6_pktinfo {
                ipi6_ifindex: 0,
                ipi6_addr: libc::in6_addr {
                    s6_addr: ip.octets(),
                },
            };
            control.push(ControlMessage::Ipv6PacketInfo(&v6_info));
        }
        _ => {}
    }
    if let Some(size) = &segment {
        control.push(ControlMessage::UdpGsoSegments(size));
    }
    let remote = SockaddrStorage::from(transmit.destination);
    sendmsg(
        io.as_raw_fd(),
        &[IoSlice::new(contents)],
        &control,
        MsgFlags::empty(),
        Some(&remote),
    )?;
    Ok(())
}

fn socket_addr(addr: &SockaddrStorage) -> Option<SocketAddr> {
    if let Some(v4) = addr.as_sockaddr_in() {
        Some(SocketAddr::new(v4.ip().into(), v4.port()))
    } else {
        // Without the flow information, which is not part of the peer's
        // address and would make one peer look like several.
        addr.as_sockaddr_in6()
            .map(|v6| SocketAddrV6::new(v6.ip(), v6.port(), 0, v6.scope_id()).into())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]

    use super::*;

    fn state() -> State {
        State {
            gso: AtomicBool::new(true),
            may_fragment: false,
            knows_device_limit: true,
            classes: Classes::default(),
            queue: QueueTimer::new(),
        }
    }

    /// Runs `send_segments` against a kernel that answers `answer`, and
    /// returns the length and offload size of each attempt.
    fn attempts(
        state: &State,
        len: usize,
        segment: usize,
        answer: impl Fn(Option<u16>) -> nix::Result<()>,
    ) -> (io::Result<()>, Vec<(usize, Option<u16>)>) {
        let mut attempts = Vec::new();
        let result = state.send_segments(&vec![0; len], segment, |contents, size| {
            attempts.push((contents.len(), size));
            answer(size)
        });
        (result, attempts)
    }

    #[tokio::test]
    async fn an_empty_socket_limits_how_long_datagrams_waited() {
        let io = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let state = State::new(&io, false).unwrap();
        let before = std::time::SystemTime::now();
        std::thread::sleep(Duration::from_millis(5));
        assert!(state.queue.waited(before).is_some());
        let error = state.recv(&io, &mut [0; 10]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(state.queue.waited(before), None);
    }

    #[test]
    fn device_without_offload_gets_single_datagrams_from_then_on() {
        for errno in [Errno::EIO, Errno::EINVAL] {
            let state = state();
            let refuse = |size: Option<u16>| if size.is_some() { Err(errno) } else { Ok(()) };
            let (result, sent) = attempts(&state, 25, 10, refuse);
            result.unwrap();
            assert_eq!(sent, [(25, Some(10)), (10, None), (10, None), (5, None)]);
            assert_eq!(state.max_segments(), 1);
            let (result, sent) = attempts(&state, 20, 10, refuse);
            result.unwrap();
            assert_eq!(sent, [(10, None), (10, None)]);
        }
    }

    #[test]
    fn unusable_address_does_not_disable_the_offload() {
        let state = state();
        let (result, _) = attempts(&state, 25, 10, |_| Err(Errno::EINVAL));
        result.unwrap_err();
        assert_eq!(state.max_segments(), MAX_SEGMENTS);
    }

    #[test]
    fn blocked_batch_is_not_sent_in_pieces() {
        let state = state();
        let (result, sent) = attempts(&state, 25, 10, |_| Err(Errno::EAGAIN));
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WouldBlock);
        assert_eq!(sent, [(25, Some(10))]);
    }

    #[test]
    fn oversized_batch_is_split_and_keeps_the_offload() {
        let state = state();
        let (result, sent) = attempts(&state, 1_300, 10, |_| Ok(()));
        result.unwrap();
        assert_eq!(sent, [(640, Some(10)), (640, Some(10)), (20, Some(10))]);
        assert_eq!(state.max_segments(), MAX_SEGMENTS);
        // Together they must fit into one packet.
        let (result, sent) = attempts(&state, 72_000, 9_000, |_| Ok(()));
        result.unwrap();
        assert_eq!(sent, [(63_000, Some(9_000)), (9_000, None)]);
    }

    #[test]
    fn only_a_refused_size_counts_as_too_large() {
        let state = state();
        // Kernels differ in what they answer to a batch.
        for batch in [Errno::EMSGSIZE, Errno::EINVAL] {
            let (result, _) = attempts(&state, 25, 10, |size| {
                Err(if size.is_some() {
                    batch
                } else {
                    Errno::EMSGSIZE
                })
            });
            assert!(DatagramTooLarge::is(&result.unwrap_err()));
        }
        assert_eq!(state.max_segments(), MAX_SEGMENTS);
        let (result, _) = attempts(&state, 25, 10, |_| Err(Errno::ENOBUFS));
        assert!(!DatagramTooLarge::is(&result.unwrap_err()));
        // An ICMP message could be the reason.
        let state = State {
            knows_device_limit: false,
            ..state
        };
        let (result, _) = attempts(&state, 25, 10, |_| Err(Errno::EMSGSIZE));
        assert!(!DatagramTooLarge::is(&result.unwrap_err()));
    }

    #[test]
    fn ecn_field_leaves_the_rest_of_the_byte_alone() {
        let ect0 = Some(EcnCodepoint::Ect0);
        let classes = Classes {
            ipv4: 0xb8,
            ipv6: 0x03,
        };
        assert_eq!(classes.with_ecn(true, None), None);
        assert_eq!(classes.with_ecn(true, ect0), Some(0xba));
        // What the socket says of ECN is not the transport's.
        assert_eq!(classes.with_ecn(false, None), Some(0));
        assert_eq!(classes.with_ecn(false, ect0), Some(0b10));
        assert_eq!(Classes::default().with_ecn(false, None), None);
    }
}
