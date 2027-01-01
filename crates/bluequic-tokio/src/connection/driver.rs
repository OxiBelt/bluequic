//! The task of one connection.

use std::fmt;
use std::future::Future;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bluequic_core::{
    Connection as Transport, ConnectionEvent, ConnectionHandle, EndpointEvent, Instant, Transmit,
    VarInt,
};
use tokio::sync::mpsc;
use tokio::time::{Sleep, sleep_until};

use super::Shared;
use crate::clock::Clock;
use crate::endpoint::{InUse, Links, SocketLink};
use crate::error::ConnectionError;
use crate::session::SessionDriver;
use crate::socket::{DatagramTooLarge, Writable};

/// The most datagrams handled, and the most send operations made, before the
/// task lets others run.
const BUDGET: usize = 64;

/// The most datagrams per send operation. More would gain little and hold up
/// the other connections of the socket.
const MAX_BATCH: usize = 16;

/// The most bytes per send operation: together, the datagrams must fit into
/// one UDP payload, of IPv4 at that.
const MAX_BATCH_LEN: usize = 65_507;

/// The shortest time between two looks at the timers. The transport may have
/// a deadline in the past while the socket takes nothing, and the task must
/// not spin on it. Tokio's timers are no finer.
pub(crate) const TIMER_GRANULARITY: Duration = Duration::from_millis(1);

const FAR_FUTURE: Instant = Instant::from_origin(Duration::MAX);

/// What a connection's task sends to the endpoint's task.
pub(crate) type Report = (ConnectionHandle, ReportKind);

#[derive(Debug)]
pub(crate) enum ReportKind {
    Event(EndpointEvent),
    /// The sockets it uses changed.
    Sockets(InUse),
    /// Once and last: the task is gone.
    Gone,
}

/// What the endpoint sends to a connection's task and must not get lost.
#[derive(Debug)]
pub(crate) enum Answer {
    Transport(ConnectionEvent),
    /// The endpoint moved to this socket or got it in addition.
    Socket(SocketLink),
}

/// What the endpoint's task sends to a connection's task.
#[derive(Debug)]
pub(crate) struct Inbox {
    /// Received datagrams. Bounded: what does not fit is dropped, as a
    /// congested network would.
    pub(crate) datagrams: mpsc::Receiver<ConnectionEvent>,
    /// Answers of the endpoint, no more than the connection asked for, and
    /// its new sockets, as many as the application gives it.
    pub(crate) answers: mpsc::UnboundedReceiver<Answer>,
}

/// Runs one connection until nothing is left of it.
///
/// Ends after the transport reports that the connection drained, or when the
/// endpoint's task is gone.
pub(crate) struct ConnectionDriver {
    shared: Arc<Shared>,
    handle: ConnectionHandle,
    clock: Clock,
    sockets: Links,
    /// What the endpoint knows about the use of them.
    in_use: InUse,
    /// A client has yet to move to the last main socket.
    wants_move: bool,
    inbox: Inbox,
    outbox: mpsc::UnboundedSender<Report>,
    session: Option<Box<dyn SessionDriver>>,
    /// The endpoint knows that the transport is done.
    drained: bool,
    /// Still set in `drop` if polling the task panicked.
    polling: bool,
    /// Datagrams the socket did not take yet are in `buf`.
    blocked: Option<(Transmit, Writable)>,
    buf: Vec<u8>,
    timer: Pin<Box<Sleep>>,
}

impl ConnectionDriver {
    #[allow(clippy::too_many_arguments, reason = "one caller")]
    pub(crate) fn new(
        transport: Transport,
        handle: ConnectionHandle,
        clock: Clock,
        sockets: Links,
        inbox: Inbox,
        outbox: mpsc::UnboundedSender<Report>,
        session: Option<Box<dyn SessionDriver>>,
    ) -> Self {
        Self {
            in_use: InUse {
                current: vec![transport.local_socket()],
                last_heard: sockets.last_main(),
            },
            shared: Shared::new(transport, clock),
            handle,
            clock,
            sockets,
            wants_move: false,
            inbox,
            outbox,
            session,
            drained: false,
            polling: false,
            blocked: None,
            buf: Vec::new(),
            timer: Box::pin(sleep_until(tokio::time::Instant::now())),
        }
    }

    pub(crate) fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }

    /// Hands received datagrams and answers to the transport. Returns
    /// whether more may be waiting, or an error if the endpoint is gone.
    fn receive(&mut self, cx: &mut Context<'_>) -> Result<bool, ConnectionError> {
        let state = &mut *self.shared.lock();
        let mut result = Ok(true);
        loop {
            match self.inbox.answers.poll_recv(cx) {
                Poll::Ready(Some(Answer::Transport(event))) => {
                    state.transport.handle_event(self.clock.now(), event);
                }
                Poll::Ready(Some(Answer::Socket(link))) => {
                    self.wants_move |= link.is_main && state.transport.side().is_client();
                    self.sockets.add(link);
                    if self.sockets.may_fragment() {
                        state.transport.disable_mtu_discovery();
                    }
                }
                Poll::Ready(None) => return Err(ConnectionError::EndpointStopped),
                Poll::Pending => break,
            }
        }
        for _ in 0..BUDGET {
            match self.inbox.datagrams.poll_recv(cx) {
                Poll::Ready(Some(datagram)) => {
                    state.transport.handle_event(self.clock.now(), datagram);
                }
                Poll::Ready(None) => return Err(ConnectionError::EndpointStopped),
                Poll::Pending => {
                    result = Ok(false);
                    break;
                }
            }
        }
        self.shared.process_events(state);
        result
    }

    /// Answers what the TLS session waits for. Called after the transport
    /// read what the peer sent, as that is what makes a session wait.
    fn drive_session(&mut self, cx: &mut Context<'_>) {
        let state = &mut *self.shared.lock();
        while let Some(session) = &mut self.session {
            if state.connected || state.error.is_some() {
                // Work in progress has no use any more, and may hold up that
                // of other connections.
                self.session = None;
                return;
            }
            let waiting = state.transport.session_mut();
            #[cfg(feature = "tls")]
            let chosen = crate::tls::poll_server_config(cx, waiting).is_ready();
            #[cfg(not(feature = "tls"))]
            let chosen = false;
            if !chosen && session.poll(cx, waiting).is_pending() {
                return;
            }
            state.transport.resume_handshake(self.clock.now());
            self.shared.process_events(state);
        }
    }

    /// Has a client go on from the last main socket, if it can by now.
    fn follow_endpoint(&mut self) {
        if !self.wants_move {
            return;
        }
        let state = &mut *self.shared.lock();
        if !self.sockets.follows_main(state.transport.local_socket()) {
            self.wants_move = false;
            return;
        }
        let (now, socket) = (self.clock.now(), self.sockets.last_main());
        if state.transport.change_local_address(now, socket) {
            self.wants_move = false;
            // The old socket may never take it, and must not hold up the rest.
            self.blocked = None;
            self.shared.process_events(state);
        }
    }

    /// Tells the endpoint which sockets are in use, if that changed.
    fn report_sockets(&mut self) {
        let current = self.shared.lock().transport.local_socket();
        let last_heard = self.sockets.last_main();
        if self.in_use.current != [current] || self.in_use.last_heard != last_heard {
            self.in_use = InUse {
                current: vec![current],
                last_heard,
            };
            let report = ReportKind::Sockets(self.in_use.clone());
            let _ = self.outbox.send((self.handle, report));
        }
    }

    /// Sends what the transport has to send. Returns whether more may be
    /// left.
    fn transmit(&mut self, cx: &mut Context<'_>) -> bool {
        for _ in 0..BUDGET {
            let transmit = match &mut self.blocked {
                Some((transmit, writable)) => match writable.as_mut().poll(cx) {
                    // An error shows again in the send below.
                    Poll::Ready(_) => *transmit,
                    Poll::Pending => return false,
                },
                None => {
                    let state = &mut *self.shared.lock();
                    let socket = self.sockets.get(state.transport.local_socket());
                    let batch = socket.map_or(1, |socket| socket.max_segments());
                    let size = usize::from(state.transport.max_datagram_size());
                    let batch = batch.min(MAX_BATCH_LEN / size.max(1)).clamp(1, MAX_BATCH);
                    let now = self.clock.now();
                    let transmit = state.transport.poll_transmit(now, &mut self.buf, batch);
                    self.shared.process_events(state);
                    match transmit {
                        Some(transmit) => transmit,
                        None => return false,
                    }
                }
            };
            let Some(socket) = self.sockets.get(transmit.socket) else {
                // It was closed, and the datagram is lost.
                self.blocked = None;
                continue;
            };
            self.blocked = match socket.try_send(&transmit, &self.buf) {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    Some((transmit, socket.writable()))
                }
                Err(err) if DatagramTooLarge::is(&err) => {
                    let state = &mut *self.shared.lock();
                    state.transport.handle_datagram_too_large(&transmit);
                    None
                }
                // Loss recovery deals with datagrams that did not go out,
                // and the idle timeout with a path that is gone.
                Ok(()) | Err(_) => None,
            };
        }
        true
    }

    /// Passes on what the transport tells the endpoint. Returns whether the
    /// connection drained.
    fn notify_endpoint(&mut self) -> bool {
        let state = &mut *self.shared.lock();
        while let Some(event) = state.transport.poll_endpoint_event() {
            self.drained |= event.is_drained();
            // `receive` notices when the endpoint is gone.
            let _ = self.outbox.send((self.handle, ReportKind::Event(event)));
        }
        self.drained
    }

    /// Has the transport end the connection without waiting for anything, so
    /// that the endpoint forgets it.
    fn drain(&mut self) {
        if !self.drained {
            let state = &mut *self.shared.lock();
            let code = VarInt::from_u32(0);
            state.transport.close(self.clock.now(), code, b"");
            // A closed connection only waits for time to pass.
            state.transport.handle_timeout(FAR_FUTURE);
            self.shared.process_events(state);
        }
        self.notify_endpoint();
    }

    /// Does what is due by now.
    fn run_timers(&mut self) {
        let state = &mut *self.shared.lock();
        let now = self.clock.now();
        if state.transport.poll_timeout().is_some_and(|at| at <= now) {
            state.transport.handle_timeout(now);
            self.shared.process_events(state);
        }
    }

    /// Has the task woken at the next deadline. Returns whether that is now.
    fn arm_timer(&mut self, cx: &mut Context<'_>) -> bool {
        let Some(deadline) = self.shared.lock().transport.poll_timeout() else {
            return false;
        };
        let soon = self.clock.now() + TIMER_GRANULARITY;
        let deadline = self.clock.to_tokio(deadline.max(soon));
        if self.timer.deadline() != deadline {
            self.timer.as_mut().reset(deadline);
        }
        self.timer.as_mut().poll(cx).is_ready()
    }
}

impl Future for ConnectionDriver {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.polling = true;
        let poll = self.run(cx);
        self.polling = false;
        poll
    }
}

impl ConnectionDriver {
    fn run(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        // First, so that a call from a handle during this poll wakes it.
        {
            let state = &mut *self.shared.lock();
            match &mut state.driver {
                Some(waker) => waker.clone_from(cx.waker()),
                None => state.driver = Some(cx.waker().clone()),
            }
        }
        let mut more = match self.receive(cx) {
            Ok(more) => more,
            Err(error) => {
                self.shared.end(&mut self.shared.lock(), error);
                return Poll::Ready(());
            }
        };
        // Datagrams came first: one may hold the acknowledgment that a timer
        // waits for.
        self.run_timers();
        // After both, as either can start a server's handshake.
        self.drive_session(cx);
        self.follow_endpoint();
        // Before the peer can answer to another socket.
        self.report_sockets();
        more |= self.transmit(cx);
        if self.notify_endpoint() {
            return Poll::Ready(());
        }
        // Last, because sending arms timers.
        more |= self.arm_timer(cx);
        if more {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

impl Drop for ConnectionDriver {
    /// The runtime can drop the task before the connection ended, and a
    /// panic ends it. In every case the endpoint hears that the connection is
    /// gone.
    fn drop(&mut self) {
        let error = if self.polling {
            ConnectionError::TaskFailed
        } else {
            ConnectionError::EndpointStopped
        };
        // If the transport itself panicked, it may do so again. That must not
        // end the process.
        let _ = catch_unwind(AssertUnwindSafe(|| self.drain()));
        self.shared.end(&mut self.shared.lock(), error);
        let _ = self.outbox.send((self.handle, ReportKind::Gone));
    }
}

impl fmt::Debug for ConnectionDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionDriver")
            .field("handle", &self.handle)
            .field("connection", &self.shared)
            .field("blocked", &self.blocked.is_some())
            .finish_non_exhaustive()
    }
}
