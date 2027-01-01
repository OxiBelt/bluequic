//! A network in memory that loses, repeats, reorders and delays datagrams.
//!
//! Every decision comes from a seeded generator and time from Tokio's clock,
//! so a test on one thread with a paused clock runs the same way each time.

#![allow(dead_code, reason = "each test uses a part")]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bluequic_tokio::bluequic::{EcnCodepoint, Transmit};
use bluequic_tokio::socket::{DatagramSocket, DatagramTooLarge, Received, Writable};
use tokio::sync::mpsc;
use tokio::time::{Instant, Sleep, sleep, sleep_until};

/// How the network treats datagrams. Chances are out of 1,000.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Conditions {
    pub(crate) loss: u64,
    pub(crate) duplicate: u64,
    /// Marked as having met congestion, if sent with ECN.
    pub(crate) congestion: u64,
    /// A send finds the socket not ready.
    pub(crate) busy: u64,
    pub(crate) delay: Duration,
    /// Up to this much on top of `delay`, which reorders.
    pub(crate) jitter: Duration,
    /// Datagrams wait this long in the socket after they arrived.
    pub(crate) held: Duration,
    /// Larger datagrams disappear.
    pub(crate) mtu: usize,
    /// Sockets refuse larger datagrams, as the network device of a host does.
    pub(crate) device_mtu: usize,
    /// The way to each socket has a slow link.
    pub(crate) bottleneck: Option<Bottleneck>,
    /// Sockets say that datagrams may be fragmented.
    pub(crate) fragments: bool,
    /// Sockets fail.
    pub(crate) broken: bool,
}

/// A link that sends one datagram after the other, with a queue in front.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Bottleneck {
    /// Bytes per second.
    pub(crate) rate: u64,
    /// How many bytes wait at most. What comes on top is lost.
    pub(crate) queue: usize,
    /// With this many bytes waiting, datagrams sent with ECN are marked.
    pub(crate) mark_at: usize,
}

/// The use of a bottleneck.
#[derive(Clone, Copy, Debug)]
struct Link {
    /// When it has sent what waits.
    free_at: Instant,
    peak_queue: usize,
    marked: usize,
}

impl Bottleneck {
    fn time_for(&self, bytes: usize) -> Duration {
        Duration::from_secs_f64(bytes as f64 / self.rate as f64)
    }

    /// When a datagram has passed, and whether it was marked. `None` if there
    /// is no room for it.
    fn pass(&self, link: &mut Link, len: usize, has_ecn: bool) -> Option<(Instant, bool)> {
        let now = Instant::now();
        let start = link.free_at.max(now);
        let waiting = ((start - now).as_secs_f64() * self.rate as f64) as usize;
        if waiting + len > self.queue {
            return None;
        }
        let marked = has_ecn && waiting >= self.mark_at;
        link.free_at = start + self.time_for(len);
        link.peak_queue = link.peak_queue.max(waiting + len);
        link.marked += usize::from(marked);
        Some((link.free_at, marked))
    }
}

impl Default for Conditions {
    fn default() -> Self {
        Self {
            loss: 0,
            duplicate: 0,
            congestion: 0,
            busy: 0,
            delay: Duration::from_millis(10),
            jitter: Duration::ZERO,
            held: Duration::ZERO,
            mtu: 1_500,
            device_mtu: usize::MAX,
            bottleneck: None,
            fragments: false,
            broken: false,
        }
    }
}

#[derive(Debug)]
struct Datagram {
    due: Instant,
    from: SocketAddr,
    ecn: Option<EcnCodepoint>,
    data: Vec<u8>,
}

/// Where a datagram from this address goes.
type Balancer = Box<dyn Fn(SocketAddr, &[u8]) -> SocketAddr + Send>;

#[derive(Clone, Copy, Default)]
struct Sent {
    datagrams: usize,
    bytes: usize,
}

struct State {
    conditions: Conditions,
    random: u64,
    sockets: HashMap<SocketAddr, mpsc::UnboundedSender<Datagram>>,
    /// By destination.
    links: HashMap<SocketAddr, Link>,
    delivered: usize,
    lost: usize,
    /// Who sent a datagram whose QUIC bit is 0.
    greased: HashSet<SocketAddr>,
    /// Where each packet with a short header went, and its second byte, with
    /// which the connection ID starts.
    short_headers: Vec<(SocketAddr, u8)>,
    /// What left from each address.
    sent: HashMap<SocketAddr, Sent>,
    /// Nothing from or to these addresses arrives.
    unreachable: HashSet<SocketAddr>,
    /// Chooses the receiver of what is sent to an address.
    balancer: Option<(SocketAddr, Balancer)>,
}

impl State {
    /// xorshift64.
    fn random(&mut self) -> u64 {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        self.random
    }

    fn chance(&mut self, per_mille: u64) -> bool {
        self.random() % 1_000 < per_mille
    }

    fn carry(&mut self, from: SocketAddr, transmit: &Transmit, data: &[u8]) {
        let conditions = self.conditions;
        let sent = self.sent.entry(from).or_default();
        sent.datagrams += 1;
        sent.bytes += data.len();
        if data[0] & 0x40 == 0 {
            self.greased.insert(from);
        }
        if [from, transmit.destination]
            .iter()
            .any(|addr| self.unreachable.contains(addr))
        {
            self.lost += 1;
            return;
        }
        if data.len() > conditions.mtu || self.chance(conditions.loss) {
            self.lost += 1;
            return;
        }
        let mut leaves = Instant::now();
        let mut marked = false;
        if let Some(bottleneck) = conditions.bottleneck {
            let link = self.links.entry(transmit.destination).or_insert(Link {
                free_at: leaves,
                peak_queue: 0,
                marked: 0,
            });
            let Some(passed) = bottleneck.pass(link, data.len(), transmit.ecn.is_some()) else {
                self.lost += 1;
                return;
            };
            (leaves, marked) = passed;
        }
        let copies = 1 + usize::from(self.chance(conditions.duplicate));
        for _ in 0..copies {
            let jitter = conditions.jitter.as_micros() as u64;
            let extra = Duration::from_micros(self.random() % (jitter + 1));
            let congested = self.chance(conditions.congestion) || marked;
            let ecn = match transmit.ecn {
                Some(_) if congested => Some(EcnCodepoint::Ce),
                ecn => ecn,
            };
            let destination = match &self.balancer {
                Some((addr, balancer)) if *addr == transmit.destination => balancer(from, data),
                _ => transmit.destination,
            };
            // Nobody may listen at the address.
            if let Some(socket) = self.sockets.get(&destination)
                && socket
                    .send(Datagram {
                        due: leaves + conditions.delay + extra,
                        from,
                        ecn,
                        data: data.to_vec(),
                    })
                    .is_ok()
            {
                self.delivered += 1;
                if let [first, second, ..] = data
                    && first & 0x80 == 0
                {
                    self.short_headers.push((transmit.destination, *second));
                }
            }
        }
    }
}

#[derive(Clone)]
pub(crate) struct Network(Arc<Mutex<State>>);

impl std::fmt::Debug for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Network").finish_non_exhaustive()
    }
}

impl Network {
    pub(crate) fn new(seed: u64, conditions: Conditions) -> Self {
        Self(Arc::new(Mutex::new(State {
            conditions,
            // The generator stays at zero.
            random: seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1,
            sockets: HashMap::new(),
            links: HashMap::new(),
            delivered: 0,
            short_headers: Vec::new(),
            sent: HashMap::new(),
            unreachable: HashSet::new(),
            balancer: None,
            lost: 0,
            greased: HashSet::new(),
        })))
    }

    pub(crate) fn set(&self, change: impl FnOnce(&mut Conditions)) {
        change(&mut self.0.lock().unwrap().conditions);
    }

    /// Datagrams delivered and lost so far.
    pub(crate) fn counts(&self) -> (usize, usize) {
        let state = self.0.lock().unwrap();
        (state.delivered, state.lost)
    }

    /// The most bytes that waited at the bottleneck before `addr`, and how
    /// many datagrams it marked, since the last call.
    pub(crate) fn take_queue(&self, addr: SocketAddr) -> (usize, usize) {
        let mut state = self.0.lock().unwrap();
        let link = state.links.get_mut(&addr);
        link.map_or((0, 0), |link| {
            (
                std::mem::take(&mut link.peak_queue),
                std::mem::take(&mut link.marked),
            )
        })
    }

    /// How many datagrams came from this address so far.
    pub(crate) fn sent_by(&self, addr: SocketAddr) -> usize {
        let state = self.0.lock().unwrap();
        state.sent.get(&addr).map_or(0, |sent| sent.datagrams)
    }

    /// Whether a datagram whose QUIC bit is 0 came from this address.
    pub(crate) fn has_greased(&self, from: SocketAddr) -> bool {
        self.0.lock().unwrap().greased.contains(&from)
    }

    /// The first byte of the connection ID of each packet with a short header
    /// that went to `addr` since the last call.
    pub(crate) fn take_short_headers(&self, addr: SocketAddr) -> Vec<u8> {
        let headers = std::mem::take(&mut self.0.lock().unwrap().short_headers);
        let headers = headers.into_iter().filter(|(to, _)| *to == addr);
        headers.map(|(_, tag)| tag).collect()
    }

    /// Whether the socket that was created for this address still exists.
    pub(crate) fn is_open(&self, addr: SocketAddr) -> bool {
        let state = self.0.lock().unwrap();
        let socket = state.sockets.get(&addr);
        socket.is_some_and(|socket| !socket.is_closed())
    }

    /// The bytes that left from this address since the last call.
    pub(crate) fn take_sent(&self, addr: SocketAddr) -> usize {
        let mut state = self.0.lock().unwrap();
        let sent = state.sent.get_mut(&addr);
        sent.map_or(0, |sent| std::mem::take(&mut sent.bytes))
    }

    /// Loses everything from and to this address, or no longer.
    pub(crate) fn set_reachable(&self, addr: SocketAddr, reachable: bool) {
        let unreachable = &mut self.0.lock().unwrap().unreachable;
        if reachable {
            unreachable.remove(&addr);
        } else {
            unreachable.insert(addr);
        }
    }

    /// Has `balancer` choose the receiver of what is sent to `addr`.
    pub(crate) fn balance(
        &self,
        addr: SocketAddr,
        balancer: impl Fn(SocketAddr, &[u8]) -> SocketAddr + Send + 'static,
    ) {
        self.0.lock().unwrap().balancer = Some((addr, Box::new(balancer)));
    }

    pub(crate) fn socket(&self, addr: SocketAddr) -> Arc<Socket> {
        self.socket_as(addr, addr)
    }

    /// A socket that receives at `addr`, while others see `public`.
    pub(crate) fn socket_as(&self, addr: SocketAddr, public: SocketAddr) -> Arc<Socket> {
        let (sender, inbox) = mpsc::unbounded_channel();
        self.0.lock().unwrap().sockets.insert(addr, sender);
        Arc::new(Socket {
            network: self.clone(),
            addr: Mutex::new(public),
            broken: AtomicBool::new(false),
            stuck: AtomicBool::new(false),
            asked: AtomicUsize::new(0),
            receiving: Mutex::new(Receiving {
                inbox,
                waiting: BTreeMap::new(),
                count: 0,
                timer: Box::pin(sleep(Duration::ZERO)),
            }),
        })
    }
}

#[derive(Debug)]
pub(crate) struct Socket {
    network: Network,
    /// What the network sees, which a NAT can change.
    addr: Mutex<SocketAddr>,
    /// Fails, as with [`Conditions::broken`].
    pub(crate) broken: AtomicBool,
    /// Never takes a datagram.
    pub(crate) stuck: AtomicBool,
    /// How often a connection asked what the socket takes.
    pub(crate) asked: AtomicUsize,
    receiving: Mutex<Receiving>,
}

#[derive(Debug)]
struct Receiving {
    inbox: mpsc::UnboundedReceiver<Datagram>,
    /// By time of arrival, then in the order sent.
    waiting: BTreeMap<(Instant, u64), Datagram>,
    count: u64,
    timer: Pin<Box<Sleep>>,
}

impl Socket {
    /// Has the network see this address from now on, as when a NAT forgets
    /// about the socket. What is on its way to the old one is lost.
    pub(crate) fn rebind(&self, new: SocketAddr) {
        let old = std::mem::replace(&mut *self.addr.lock().unwrap(), new);
        let sockets = &mut self.network.0.lock().unwrap().sockets;
        let sender = sockets.remove(&old).unwrap();
        sockets.insert(new, sender);
    }
}

impl DatagramSocket for Socket {
    fn try_send(&self, transmit: &Transmit, buf: &[u8]) -> io::Result<()> {
        let addr = *self.addr.lock().unwrap();
        let mut state = self.network.0.lock().unwrap();
        if state.conditions.broken || self.broken.load(Ordering::Relaxed) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if self.stuck.load(Ordering::Relaxed) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let busy = state.conditions.busy;
        if state.chance(busy) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let contents = &buf[..transmit.size];
        // Of IPv4.
        assert!(contents.len() <= 65_507, "a batch is one payload");
        let segment = transmit.segment_size.unwrap_or(contents.len());
        if segment > state.conditions.device_mtu {
            return Err(DatagramTooLarge.into());
        }
        for datagram in contents.chunks(segment) {
            state.carry(addr, transmit, datagram);
        }
        Ok(())
    }

    fn writable(self: Arc<Self>) -> Writable {
        Box::pin(async move {
            if self.stuck.load(Ordering::Relaxed) {
                std::future::pending::<()>().await;
            }
            sleep(Duration::from_millis(1)).await;
            Ok(())
        })
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<Received>> {
        if self.broken.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let receiving = &mut *self.receiving.lock().unwrap();
        while let Poll::Ready(Some(datagram)) = receiving.inbox.poll_recv(cx) {
            receiving.count += 1;
            let key = (datagram.due, receiving.count);
            receiving.waiting.insert(key, datagram);
        }
        loop {
            let Some(next) = receiving.waiting.first_entry() else {
                return Poll::Pending;
            };
            let due = next.get().due;
            let read = due + self.network.0.lock().unwrap().conditions.held;
            if read > Instant::now() {
                receiving.timer.set(sleep_until(read));
                std::task::ready!(receiving.timer.as_mut().poll(cx));
                continue;
            }
            if self.network.0.lock().unwrap().conditions.broken {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            let datagram = next.remove();
            let len = datagram.data.len();
            buf[..len].copy_from_slice(&datagram.data);
            return Poll::Ready(Ok(Received {
                remote: datagram.from,
                local_ip: Some(self.addr.lock().unwrap().ip()),
                ecn: datagram.ecn,
                waited: Some(due.elapsed()),
                len,
                stride: len,
            }));
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(*self.addr.lock().unwrap())
    }

    fn max_segments(&self) -> usize {
        self.asked.fetch_add(1, Ordering::Relaxed);
        10
    }

    fn may_fragment(&self) -> bool {
        self.network.0.lock().unwrap().conditions.fragments
    }
}
