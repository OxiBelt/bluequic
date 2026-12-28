//! A network in memory that loses, repeats, reorders and delays datagrams.
//!
//! Every decision comes from a seeded generator and time from Tokio's clock,
//! so a test on one thread with a paused clock runs the same way each time.

#![allow(dead_code, reason = "each test uses a part")]

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bluequic_tokio::bluequic::{EcnCodepoint, Transmit};
use bluequic_tokio::socket::{DatagramSocket, Received, Writable};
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
    /// Larger datagrams disappear.
    pub(crate) mtu: usize,
    /// Sockets say that datagrams may be fragmented.
    pub(crate) fragments: bool,
    /// Sockets fail.
    pub(crate) broken: bool,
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
            mtu: 1_500,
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

#[derive(Debug)]
struct State {
    conditions: Conditions,
    random: u64,
    sockets: HashMap<SocketAddr, mpsc::UnboundedSender<Datagram>>,
    delivered: usize,
    lost: usize,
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
        if data.len() > conditions.mtu || self.chance(conditions.loss) {
            self.lost += 1;
            return;
        }
        let copies = 1 + usize::from(self.chance(conditions.duplicate));
        for _ in 0..copies {
            let jitter = conditions.jitter.as_micros() as u64;
            let extra = Duration::from_micros(self.random() % (jitter + 1));
            let congested = self.chance(conditions.congestion);
            let ecn = match transmit.ecn {
                Some(_) if congested => Some(EcnCodepoint::Ce),
                ecn => ecn,
            };
            // Nobody may listen at the address.
            if let Some(socket) = self.sockets.get(&transmit.destination)
                && socket
                    .send(Datagram {
                        due: Instant::now() + conditions.delay + extra,
                        from,
                        ecn,
                        data: data.to_vec(),
                    })
                    .is_ok()
            {
                self.delivered += 1;
            }
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Network(Arc<Mutex<State>>);

impl Network {
    pub(crate) fn new(seed: u64, conditions: Conditions) -> Self {
        Self(Arc::new(Mutex::new(State {
            conditions,
            // The generator stays at zero.
            random: seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1,
            sockets: HashMap::new(),
            delivered: 0,
            lost: 0,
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

    /// Whether the socket that was created for this address still exists.
    pub(crate) fn is_open(&self, addr: SocketAddr) -> bool {
        let state = self.0.lock().unwrap();
        let socket = state.sockets.get(&addr);
        socket.is_some_and(|socket| !socket.is_closed())
    }

    pub(crate) fn socket(&self, addr: SocketAddr) -> Arc<Socket> {
        let (sender, inbox) = mpsc::unbounded_channel();
        self.0.lock().unwrap().sockets.insert(addr, sender);
        Arc::new(Socket {
            network: self.clone(),
            addr: Mutex::new(addr),
            broken: AtomicBool::new(false),
            stuck: AtomicBool::new(false),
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
        for datagram in contents.chunks(transmit.segment_size.unwrap_or(contents.len())) {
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
            if due > Instant::now() {
                receiving.timer.set(sleep_until(due));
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
                len,
                stride: len,
            }));
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(*self.addr.lock().unwrap())
    }

    fn max_segments(&self) -> usize {
        10
    }

    fn may_fragment(&self) -> bool {
        self.network.0.lock().unwrap().conditions.fragments
    }
}
