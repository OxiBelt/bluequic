#![allow(clippy::unwrap_used, clippy::panic, reason = "tests")]

use std::future::poll_fn;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use socket2::{Domain, Socket, Type};

use super::*;

fn localhost_v4() -> SocketAddr {
    (Ipv4Addr::LOCALHOST, 0).into()
}

async fn recv(socket: &UdpSocket) -> (Received, Vec<u8>) {
    let mut buf = vec![0; MAX_UDP_PAYLOAD];
    let received = tokio::time::timeout(
        Duration::from_secs(10),
        poll_fn(|cx| socket.poll_recv(cx, &mut buf)),
    )
    .await
    .unwrap()
    .unwrap();
    buf.truncate(received.len);
    (received, buf)
}

/// Waits for the socket's first readiness report, then sends.
async fn send(socket: &UdpSocket, transmit: &Transmit, contents: &[u8]) {
    loop {
        match socket.try_send(transmit, contents) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                socket.io.writable().await.unwrap();
            }
            other => return other.unwrap(),
        }
    }
}

async fn send_plain(socket: &UdpSocket, to: SocketAddr, contents: &[u8]) {
    send(socket, &Transmit::new(to, contents.len()), contents).await;
}

/// Sends over `from` to `to_addr` with every codepoint and checks what `to`
/// sees.
async fn exchange(from: &UdpSocket, to: &UdpSocket, to_addr: SocketAddr, seen_as: IpAddr) {
    for ecn in [
        None,
        Some(EcnCodepoint::Ect0),
        Some(EcnCodepoint::Ect1),
        Some(EcnCodepoint::Ce),
    ] {
        let mut transmit = Transmit::new(to_addr, 8);
        transmit.ecn = ecn;
        send(from, &transmit, b"datagram, cut to size").await;
        let (received, data) = recv(to).await;
        assert_eq!(data, b"datagram");
        assert_eq!(received.stride, 8);
        assert_eq!(received.remote.ip(), seen_as);
        assert_eq!(received.remote.port(), from.local_addr().unwrap().port());
        if cfg!(target_os = "linux") {
            assert_eq!(received.ecn, ecn);
            assert_eq!(received.local_ip, Some(to_addr.ip()));
        }
    }
}

#[tokio::test]
async fn ipv4_datagrams_keep_ecn_and_local_address() {
    let a = UdpSocket::bind(localhost_v4()).unwrap();
    let b = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0).into()).unwrap();
    let to = (Ipv4Addr::LOCALHOST, b.local_addr().unwrap().port()).into();
    exchange(&a, &b, to, Ipv4Addr::LOCALHOST.into()).await;
}

/// A dual-stack socket, which is not the default on Windows. `None` on a host
/// without IPv6, unless `BLUEQUIC_REQUIRE_IPV6` is set, as in CI.
fn bind_v6(ip: Ipv6Addr) -> Option<UdpSocket> {
    let bind = || {
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, None)?;
        socket.set_only_v6(false)?;
        socket.bind(&SocketAddr::from((ip, 0)).into())?;
        Ok::<_, io::Error>(socket)
    };
    match bind() {
        Ok(socket) => Some(UdpSocket::from_std(socket.into()).unwrap()),
        Err(err) => {
            let required = std::env::var_os("BLUEQUIC_REQUIRE_IPV6").is_some();
            assert!(!required, "IPv6 is required: {err}");
            None
        }
    }
}

#[tokio::test]
async fn ipv6_datagrams_keep_ecn_and_local_address() {
    let (Some(a), Some(b)) = (bind_v6(Ipv6Addr::LOCALHOST), bind_v6(Ipv6Addr::UNSPECIFIED)) else {
        eprintln!("skipped: no IPv6 loopback");
        return;
    };
    let to = (Ipv6Addr::LOCALHOST, b.local_addr().unwrap().port()).into();
    exchange(&a, &b, to, Ipv6Addr::LOCALHOST.into()).await;
}

#[tokio::test]
async fn dual_stack_socket_exchanges_ipv4_under_ipv4_addresses() {
    let v4 = UdpSocket::bind(localhost_v4()).unwrap();
    let Some(dual) = bind_v6(Ipv6Addr::UNSPECIFIED) else {
        eprintln!("skipped: no IPv6");
        return;
    };
    let to = (Ipv4Addr::LOCALHOST, dual.local_addr().unwrap().port()).into();
    exchange(&v4, &dual, to, Ipv4Addr::LOCALHOST.into()).await;
    let to = v4.local_addr().unwrap();
    exchange(&dual, &v4, to, Ipv4Addr::LOCALHOST.into()).await;

    if cfg!(target_os = "linux") {
        let source = IpAddr::from([127, 0, 0, 2]);
        let mut transmit = Transmit::new(to, 1);
        transmit.source_ip = Some(source);
        send(&dual, &transmit, b"x").await;
        assert_eq!(recv(&v4).await.0.remote.ip(), source);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn sends_from_the_chosen_local_address() {
    let a = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0).into()).unwrap();
    let b = UdpSocket::bind(localhost_v4()).unwrap();
    let source = IpAddr::from([127, 0, 0, 2]);
    let mut transmit = Transmit::new(b.local_addr().unwrap(), 1);
    transmit.source_ip = Some(source);
    send(&a, &transmit, b"x").await;
    assert_eq!(recv(&b).await.0.remote.ip(), source);
}

/// Receives a datagram that waited, and checks for how long.
#[cfg(all(target_os = "linux", feature = "receive-timestamps"))]
async fn exchange_late(from: &UdpSocket, to: &UdpSocket, to_addr: SocketAddr) {
    let wait = Duration::from_millis(30);
    // The socket reports that it is empty first, as an endpoint's does.
    let mut buf = [0; 10];
    let received = tokio::time::timeout(wait, poll_fn(|cx| to.poll_recv(cx, &mut buf)));
    assert!(received.await.is_err());
    let start = std::time::Instant::now();
    send_plain(from, to_addr, b"late").await;
    std::thread::sleep(wait);
    let waited = recv(to).await.0.waited.unwrap();
    assert!(waited >= wait && waited <= start.elapsed(), "{waited:?}");
}

#[cfg(all(target_os = "linux", feature = "receive-timestamps"))]
#[tokio::test]
async fn datagrams_tell_how_long_they_waited() {
    let a = UdpSocket::bind(localhost_v4()).unwrap();
    let b = UdpSocket::bind(localhost_v4()).unwrap();
    exchange_late(&a, &b, b.local_addr().unwrap()).await;
    let Some(dual) = bind_v6(Ipv6Addr::UNSPECIFIED) else {
        eprintln!("skipped: no IPv6");
        return;
    };
    let port = dual.local_addr().unwrap().port();
    exchange_late(&a, &dual, (Ipv4Addr::LOCALHOST, port).into()).await;
    let c = bind_v6(Ipv6Addr::LOCALHOST).unwrap();
    exchange_late(&c, &dual, (Ipv6Addr::LOCALHOST, port).into()).await;
}

#[tokio::test]
async fn segments_arrive_as_separate_datagrams() {
    let a = UdpSocket::bind(localhost_v4()).unwrap();
    let b = UdpSocket::bind(localhost_v4()).unwrap();
    let contents: Vec<u8> = (0..3_100u32).map(|i| (i / 1_000) as u8).collect();
    let mut transmit = Transmit::new(b.local_addr().unwrap(), contents.len());
    transmit.segment_size = Some(1_000);
    send(&a, &transmit, &contents).await;
    let mut sizes = Vec::new();
    let mut all = Vec::new();
    while all.len() < contents.len() {
        let (received, data) = recv(&b).await;
        sizes.extend(data.chunks(received.stride).map(<[u8]>::len));
        all.extend(data);
    }
    assert_eq!(sizes, [1_000, 1_000, 1_000, 100]);
    assert_eq!(all, contents);
}

#[tokio::test]
async fn empty_datagram_is_discarded() {
    let a = std::net::UdpSocket::bind(localhost_v4()).unwrap();
    let b = UdpSocket::bind(localhost_v4()).unwrap();
    a.send_to(b"", b.local_addr().unwrap()).unwrap();
    a.send_to(b"after", b.local_addr().unwrap()).unwrap();
    assert_eq!(recv(&b).await.1, b"after");
}

#[tokio::test]
async fn truncated_datagram_is_discarded() {
    let a = UdpSocket::bind(localhost_v4()).unwrap();
    let b = UdpSocket::bind(localhost_v4()).unwrap();
    let to = b.local_addr().unwrap();
    send_plain(&a, to, &[1; 100]).await;
    send_plain(&a, to, &[2; 10]).await;
    let mut buf = [0; 50];
    let received = poll_fn(|cx| b.poll_recv(cx, &mut buf)).await.unwrap();
    assert_eq!(received.len, 10);
    assert_eq!(buf[..10], [2; 10]);
}

#[test]
fn only_errors_that_a_peer_can_cause_are_ignored() {
    for kind in [
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::ConnectionRefused,
        io::ErrorKind::HostUnreachable,
        io::ErrorKind::NetworkUnreachable,
    ] {
        assert!(is_peer_error(&kind.into()), "{kind}");
    }
    for kind in [io::ErrorKind::PermissionDenied, io::ErrorKind::NotConnected] {
        assert!(!is_peer_error(&kind.into()), "{kind}");
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_reports_dont_fragment() {
    assert!(!UdpSocket::bind(localhost_v4()).unwrap().may_fragment());
}

#[tokio::test]
async fn short_buffer_and_empty_datagram_are_refused() {
    let a = UdpSocket::bind(localhost_v4()).unwrap();
    for size in [0, 2] {
        let transmit = Transmit::new(a.local_addr().unwrap(), size);
        let err = a.try_send(&transmit, b"x").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
}

#[tokio::test]
async fn oversized_datagram_is_refused_and_the_socket_goes_on() {
    let a = UdpSocket::bind(localhost_v4()).unwrap();
    let b = UdpSocket::bind(localhost_v4()).unwrap();
    let to = b.local_addr().unwrap();
    send_plain(&a, to, b"first").await;
    assert_eq!(recv(&b).await.1, b"first");
    let big = vec![0; MAX_UDP_PAYLOAD];
    let err = a.try_send(&Transmit::new(to, big.len()), &big).unwrap_err();
    assert_ne!(err.kind(), io::ErrorKind::WouldBlock);
    send_plain(&a, to, b"second").await;
    assert_eq!(recv(&b).await.1, b"second");
}

#[test]
fn needs_a_runtime() {
    assert!(UdpSocket::bind(localhost_v4()).is_err());
}

#[test]
fn addresses_convert_between_families() {
    let v4: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let mapped = to_family(v4, true);
    assert_eq!(mapped, "[::ffff:192.0.2.1]:443".parse().unwrap());
    assert_eq!(canonical(mapped), v4);
    assert_eq!(to_family(v4, false), v4);
    let scoped: SocketAddr = SocketAddrV6::new("fe80::1".parse().unwrap(), 1, 0, 3).into();
    assert_eq!(canonical(scoped), scoped);
}

/// Loopback takes any size that UDP does, so a smaller device would be needed
/// to see its limit.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_datagram_beyond_every_device_is_too_large() {
    let a = UdpSocket::bind(localhost_v4()).unwrap();
    let to = a.local_addr().unwrap();
    let big = vec![0; MAX_UDP_PAYLOAD];
    a.io.writable().await.unwrap();
    let err = a.try_send(&Transmit::new(to, big.len()), &big).unwrap_err();
    assert!(DatagramTooLarge::is(&err), "{err}");
    let err = a.try_send(&Transmit::new(to, 2), b"x").unwrap_err();
    assert!(!DatagramTooLarge::is(&err));
}

/// Other systems send one at a time, and may have no room for all of them.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn large_segments_arrive_in_more_than_one_batch() {
    let a = UdpSocket::bind(localhost_v4()).unwrap();
    let b = UdpSocket::bind(localhost_v4()).unwrap();
    let contents = vec![7; 10 * 9_000];
    let mut transmit = Transmit::new(b.local_addr().unwrap(), contents.len());
    transmit.segment_size = Some(9_000);
    send(&a, &transmit, &contents).await;
    let mut count = 0;
    while count < 10 {
        let (received, data) = recv(&b).await;
        assert_eq!(received.stride, 9_000);
        count += data.len() / 9_000;
    }
}

/// On such sockets, a forged ICMP message would look like the limit of the
/// network device.
#[tokio::test]
async fn a_socket_does_not_report_icmp_messages() {
    let connected = std::net::UdpSocket::bind(localhost_v4()).unwrap();
    connected.connect((Ipv4Addr::LOCALHOST, 9)).unwrap();
    let err = UdpSocket::from_std(connected).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    #[cfg(target_os = "linux")]
    {
        use nix::sys::socket::{getsockopt, setsockopt, sockopt};
        let asking = std::net::UdpSocket::bind(localhost_v4()).unwrap();
        setsockopt(&asking, sockopt::Ipv4RecvErr, &true).unwrap();
        let socket = UdpSocket::from_std(asking).unwrap();
        assert!(!getsockopt(&socket.io, sockopt::Ipv4RecvErr).unwrap());

        if bind_v6(Ipv6Addr::UNSPECIFIED).is_some() {
            let asking = std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).unwrap();
            setsockopt(&asking, sockopt::Ipv4RecvErr, &true).unwrap();
            setsockopt(&asking, sockopt::Ipv6RecvErr, &true).unwrap();
            let socket = UdpSocket::from_std(asking).unwrap();
            assert!(!getsockopt(&socket.io, sockopt::Ipv4RecvErr).unwrap());
            assert!(!getsockopt(&socket.io, sockopt::Ipv6RecvErr).unwrap());
        }
    }
}

/// The DSCP that the application gave the socket is not the transport's to
/// change (RFC 3168 §5).
#[cfg(target_os = "linux")]
#[tokio::test]
async fn ecn_keeps_the_dscp_of_the_socket() {
    use nix::sys::socket::{setsockopt, sockopt};

    /// Expedited Forwarding, and an ECN field that is not the application's
    /// to set.
    const CLASS: i32 = 0xb8 | 0b11;

    /// The class of the next datagram at `socket`.
    fn class(socket: &std::net::UdpSocket) -> u8 {
        use nix::sys::socket::{ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg};
        use std::os::fd::AsRawFd;
        let mut buf = [0; 8];
        let mut iov = [io::IoSliceMut::new(&mut buf)];
        let mut control = nix::cmsg_space!(i32);
        let flags = MsgFlags::empty();
        let fd = socket.as_raw_fd();
        let message = recvmsg::<SockaddrStorage>(fd, &mut iov, Some(&mut control), flags).unwrap();
        match message.cmsgs().unwrap().next().unwrap() {
            ControlMessageOwned::Ipv4Tos(class) => class,
            ControlMessageOwned::Ipv6TClass(class) => class as u8,
            other => panic!("{other:?}"),
        }
    }

    // Where the datagram goes, and what the sender is bound to.
    let mut pairs = vec![(localhost_v4(), localhost_v4())];
    if bind_v6(Ipv6Addr::LOCALHOST).is_some() {
        let localhost_v6 = (Ipv6Addr::LOCALHOST, 0).into();
        let dual_stack = (Ipv6Addr::UNSPECIFIED, 0).into();
        pairs.push((localhost_v6, localhost_v6));
        pairs.push((localhost_v4(), dual_stack));
    }
    for (addr, from) in pairs {
        let receiver = std::net::UdpSocket::bind(addr).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let sender = std::net::UdpSocket::bind(from).unwrap();
        if addr.is_ipv4() {
            setsockopt(&receiver, sockopt::IpRecvTos, &true).unwrap();
            setsockopt(&sender, sockopt::Ipv4Tos, &CLASS).unwrap();
        } else {
            setsockopt(&receiver, sockopt::Ipv6RecvTClass, &true).unwrap();
            setsockopt(&sender, sockopt::Ipv6TClass, &CLASS).unwrap();
        }
        let sender = UdpSocket::from_std(sender).unwrap();
        for (ecn, expected) in [
            (None, 0xb8),
            (Some(EcnCodepoint::Ect0), 0xba),
            (Some(EcnCodepoint::Ce), 0xbb),
        ] {
            let mut transmit = Transmit::new(receiver.local_addr().unwrap(), 1);
            transmit.ecn = ecn;
            send(&sender, &transmit, b"x").await;
            assert_eq!(class(&receiver), expected, "{addr} {from} {ecn:?}");
        }
    }
}
