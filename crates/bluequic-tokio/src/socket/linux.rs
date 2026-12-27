//! Linux: `sendmsg` and `recvmsg` with control messages.

use std::io::{self, IoSlice, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};

use bluequic_core::{EcnCodepoint, Transmit};
use nix::errno::Errno;
use nix::libc;
use nix::sys::socket::{
    ControlMessage, ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, sendmsg, setsockopt,
    sockopt,
};
use rustix::net::sockopt::{
    Ipv4PathMtuDiscovery, Ipv6PathMtuDiscovery, set_ip_mtu_discover, set_ipv6_mtu_discover,
};
use tokio::net::UdpSocket;

use super::{Received, canonical};

/// `UDP_MAX_SEGMENTS` of the first kernels with segmentation offload.
const MAX_SEGMENTS: usize = 64;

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
        // Optional: without it, datagrams arrive one at a time.
        let _ = setsockopt(io, sockopt::UdpGroSegment, &true);
        let gso = nix::sys::socket::getsockopt(io, sockopt::UdpGsoSegment).is_ok();
        Ok(Self {
            gso: AtomicBool::new(gso),
            may_fragment: fragment,
        })
    }

    pub(super) fn send(
        &self,
        io: &UdpSocket,
        transmit: &Transmit,
        contents: &[u8],
    ) -> io::Result<()> {
        let len = contents.len();
        let segment = match transmit.segment_size {
            Some(segment) if segment > 0 && segment < len => segment,
            _ => return Ok(send_one(io, transmit, contents, None)?),
        };
        if self.gso.load(Ordering::Relaxed)
            && let Ok(size) = u16::try_from(segment)
        {
            match send_one(io, transmit, contents, Some(size)) {
                Err(Errno::EIO | Errno::EINVAL) => {}
                other => return Ok(other?),
            }
            send_each(io, transmit, contents, segment)?;
            // The same datagrams went out one by one, so the offload was at
            // fault and not the destination or the source address.
            self.gso.store(false, Ordering::Relaxed);
            return Ok(());
        }
        send_each(io, transmit, contents, segment)
    }

    /// `None` for a datagram that cannot be used.
    pub(super) fn recv(&self, io: &UdpSocket, buf: &mut [u8]) -> io::Result<Option<Received>> {
        let mut control = [0u8; CONTROL_LEN + CONTROL_ALIGN];
        let start = control.as_ptr().align_offset(CONTROL_ALIGN);
        let control = control.get_mut(start..start + CONTROL_LEN);
        let mut iov = [IoSliceMut::new(buf)];
        let message =
            recvmsg::<SockaddrStorage>(io.as_raw_fd(), &mut iov, control, MsgFlags::empty())?;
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
            len,
            stride: len,
        };
        // Truncated control messages cannot be read; the payload still can.
        for control in message.cmsgs().into_iter().flatten() {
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

fn send_each(
    io: &UdpSocket,
    transmit: &Transmit,
    contents: &[u8],
    segment: usize,
) -> io::Result<()> {
    for datagram in contents.chunks(segment) {
        send_one(io, transmit, datagram, None)?;
    }
    Ok(())
}

fn send_one(
    io: &UdpSocket,
    transmit: &Transmit,
    contents: &[u8],
    segment: Option<u16>,
) -> nix::Result<()> {
    // IPv4 traffic takes the IPv4 control messages on an IPv6 socket too.
    let ipv4 = transmit.destination.ip().to_canonical().is_ipv4();
    let ecn = transmit.ecn.map_or(0, EcnCodepoint::bits);
    let class = i32::from(ecn);
    let mut control = Vec::with_capacity(3);
    if transmit.ecn.is_some() {
        control.push(if ipv4 {
            ControlMessage::Ipv4Tos(&ecn)
        } else {
            ControlMessage::Ipv6TClass(&class)
        });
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
