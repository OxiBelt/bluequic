//! The task of one connection.

use std::fmt;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bluequic_core::{
    Connection as Transport, ConnectionEvent, ConnectionHandle, EndpointEvent, PathInfo, SocketId,
    TransportErrorCode, VarInt,
};
use tokio::sync::mpsc;
use tokio::time::{Sleep, sleep_until};

use super::output::Output;
use super::trace::{LINGER, Trace};
use super::{Shared, TraceOutput};
use crate::clock::Clock;
use crate::endpoint::{EndpointRef, InUse, Links, SocketLink};
use crate::error::ConnectionError;
use crate::session::SessionDriver;

/// The most datagrams handled before the task lets others run.
const BUDGET: usize = 64;

/// The shortest time between two looks at the timers. The transport may have
/// a deadline in the past while the socket takes nothing, and the task must
/// not spin on it. Tokio's timers are no finer.
pub(crate) const TIMER_GRANULARITY: Duration = Duration::from_millis(1);

/// The longest time between two looks at the timers while a deadline stays in
/// the past. It hides later ones, which this delays.
const MAX_TIMER_PAUSE: Duration = Duration::from_millis(32);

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
    /// The endpoint closed this socket because it does not work.
    SocketFailed(SocketId),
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
    trace: Trace,
    /// The endpoint knows that the transport is done.
    drained: bool,
    /// Only the trace is left to do, until the timer fires.
    finishing: bool,
    /// Still set in `drop` if polling the task panicked.
    polling: bool,
    output: Output,
    timer: Pin<Box<Sleep>>,
    /// How long after this look at the timers the next one is due.
    timer_pause: Duration,
}

impl ConnectionDriver {
    #[allow(clippy::too_many_arguments, reason = "one caller")]
    pub(crate) fn new(
        transport: Transport,
        handle: ConnectionHandle,
        clock: Clock,
        endpoint: EndpointRef,
        sockets: Links,
        inbox: Inbox,
        outbox: mpsc::UnboundedSender<Report>,
        session: Option<Box<dyn SessionDriver>>,
        trace: TraceOutput,
    ) -> Self {
        Self {
            in_use: InUse {
                current: vec![transport.local_socket()],
                last_heard: sockets.last_main(),
            },
            shared: Shared::new(transport, clock, endpoint),
            handle,
            clock,
            sockets,
            wants_move: false,
            inbox,
            outbox,
            session,
            trace: Trace::New(trace),
            drained: false,
            finishing: false,
            polling: false,
            output: Output::default(),
            timer: Box::pin(sleep_until(tokio::time::Instant::now())),
            timer_pause: TIMER_GRANULARITY,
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
                Poll::Ready(Some(Answer::SocketFailed(id))) => {
                    self.sockets.close(id);
                    self.output.forget_unused(|used| used != id);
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

    /// Has the paths of a client that were on earlier main sockets go on from
    /// the last one, as far as they can by now.
    fn follow_endpoint(&mut self) {
        if !self.wants_move {
            return;
        }
        let state = &mut *self.shared.lock();
        let (now, main) = (self.clock.now(), self.sockets.last_main());
        self.wants_move = false;
        for path in state.transport.paths().collect::<Vec<_>>() {
            let from = path.local.socket;
            if !path.is_closing && from != main && self.sockets.follows_main(from) {
                self.wants_move |= !state.transport.move_path(now, path.id, main);
            }
        }
        self.shared.process_events(state);
    }

    /// Gives up the paths whose socket is closed, once there is another that
    /// works. Tells the endpoint which sockets are in use, if that changed, and
    /// drops what waits for the others.
    fn check_sockets(&mut self) {
        let state = &mut *self.shared.lock();
        let paths: Vec<_> = state.transport.paths().collect();
        let is_lost = |path: &PathInfo| self.sockets.is_closed(path.local.socket);
        let open = || paths.iter().filter(|path| !path.is_closing);
        if open().any(is_lost) && open().any(|path| path.is_validated && !is_lost(path)) {
            for path in open().filter(|path| is_lost(path)) {
                let code = TransportErrorCode::PATH_UNSTABLE_OR_POOR;
                // Fails only for the last path, which this is not. The path
                // keeps its socket in use until it is forgotten.
                let _ = (state.transport).abandon_path(self.clock.now(), path.id, code);
            }
            self.shared.process_events(state);
        }

        let last_heard = self.sockets.last_main();
        let used = || paths.iter().map(|path| path.local.socket);
        let current = &self.in_use.current;
        let is_same = self.in_use.last_heard == last_heard
            && used().all(|id| current.contains(&id))
            && current.iter().all(|id| used().any(|used| used == *id));
        if !is_same {
            let mut current: Vec<_> = used().collect();
            current.sort_unstable();
            current.dedup();
            self.output.forget_unused(|id| current.contains(&id));
            self.in_use = InUse {
                current,
                last_heard,
            };
            let report = ReportKind::Sockets(self.in_use.clone());
            let _ = self.outbox.send((self.handle, report));
        }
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
            if let Some(end) = state.transport.poll_timeout() {
                state.transport.handle_timeout(end);
            }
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
        let now = self.clock.now();
        self.timer_pause = if deadline <= now && self.timer.is_elapsed() {
            // The last look changed nothing.
            (self.timer_pause * 2).min(MAX_TIMER_PAUSE)
        } else {
            TIMER_GRANULARITY
        };
        let deadline = self.clock.to_tokio(deadline.max(now + self.timer_pause));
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
    /// Writes the end of the trace. Everything else is over.
    fn finish(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if !self.finishing {
            self.finishing = true;
            let until = tokio::time::Instant::now() + LINGER;
            self.timer.as_mut().reset(until);
        }
        if self.trace.finish(cx, &self.shared).is_ready() {
            return Poll::Ready(());
        }
        self.timer.as_mut().poll(cx)
    }

    fn run(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if self.finishing {
            return self.finish(cx);
        }
        // First, so that a call from a handle during this poll wakes it.
        {
            let state = &mut *self.shared.lock();
            match &mut state.driver {
                Some(waker) => waker.clone_from(cx.waker()),
                None => state.driver = Some(cx.waker().clone()),
            }
        }
        self.trace.open(&self.shared);
        let mut more = match self.receive(cx) {
            Ok(more) => more,
            Err(error) => {
                self.shared.end(&mut self.shared.lock(), error);
                self.drain();
                return self.finish(cx);
            }
        };
        // Datagrams came first: one may hold the acknowledgment that a timer
        // waits for.
        self.run_timers();
        // After both, as either can start a server's handshake.
        self.drive_session(cx);
        self.follow_endpoint();
        // Before the peer can answer to another socket.
        self.check_sockets();
        more |= (self.output).send(cx, &self.shared, &self.sockets, self.clock);
        if self.notify_endpoint() {
            return self.finish(cx);
        }
        // Whatever the output does not take now can wait.
        let _ = self.trace.write(cx, &self.shared);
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
        self.trace.stop(&self.shared);
        self.shared.end(&mut self.shared.lock(), error);
        let _ = self.outbox.send((self.handle, ReportKind::Gone));
    }
}

impl fmt::Debug for ConnectionDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionDriver")
            .field("handle", &self.handle)
            .field("connection", &self.shared)
            .field("blocked", &self.output.is_blocked())
            .finish_non_exhaustive()
    }
}
