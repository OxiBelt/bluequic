//! The task of an endpoint: it receives for all connections.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Duration;

use bluequic_core::{DatagramEvent, Instant, LocalAddress, SocketId};
use tokio::sync::mpsc;
use tokio::time::{Sleep, sleep};

use super::{Shared, State};
use crate::connection::{Answer, Report, ReportKind};
use crate::socket::{DatagramSocket, MAX_UDP_PAYLOAD, Received};

/// The most receive operations and the most events handled before the task
/// lets others run.
const BUDGET: usize = 32;

/// How many times in a row receiving may fail before the endpoint ends, and
/// how long it waits after each. The system can be short of memory for a
/// moment.
const MAX_FAILURES: u32 = 8;
const FAILURE_PAUSE: Duration = Duration::from_millis(50);

/// Receives datagrams and hands each to the connection it belongs to.
///
/// Ends when no handle and no connection is left, after the endpoint was
/// closed and its last connection is gone, or when a socket keeps failing that
/// new connections need.
pub(super) struct EndpointDriver {
    shared: Arc<Shared>,
    reports: mpsc::UnboundedReceiver<Report>,
    receivers: Vec<Receiver>,
    buf: Vec<u8>,
    /// For datagrams that answer without a connection.
    response: Vec<u8>,
}

/// What the task keeps for each socket.
struct Receiver {
    id: SocketId,
    socket: Arc<dyn DatagramSocket>,
    failures: u32,
    /// Receive again only after this.
    pause: Option<Pin<Box<Sleep>>>,
}

impl EndpointDriver {
    pub(super) fn new(shared: Arc<Shared>, reports: mpsc::UnboundedReceiver<Report>) -> Self {
        Self {
            shared,
            reports,
            receivers: Vec::new(),
            buf: vec![0; MAX_UDP_PAYLOAD],
            response: Vec::new(),
        }
    }

    /// Acts on what connections report. Returns whether more may be waiting.
    fn handle_events(&mut self, cx: &mut Context<'_>) -> bool {
        let state = &mut *self.shared.lock();
        for _ in 0..BUDGET {
            let Poll::Ready(Some((handle, event))) = self.reports.poll_recv(cx) else {
                return false;
            };
            let event = match event {
                ReportKind::Event(event) => event,
                ReportKind::Sockets(in_use) => {
                    if let Some(link) = state.connections.get_mut(&handle) {
                        link.sockets.on_report(&mut state.sockets, in_use);
                    }
                    continue;
                }
                ReportKind::Gone => {
                    if let Some(mut link) = state.connections.remove(&handle) {
                        link.sockets.release_all(&mut state.sockets);
                    }
                    if state.connections.is_empty() {
                        self.shared.idle.notify_waiters();
                    }
                    continue;
                }
            };
            if let Some(answer) = state.transport.handle_event(handle, event)
                && let Some(link) = state.connections.get(&handle)
            {
                // Fails when the connection's task just ended.
                let _ = link.answers.send(Answer::Transport(answer));
            }
        }
        true
    }

    /// Closes retired sockets that nothing needs, and brings
    /// [`Self::receivers`] up to date.
    fn update_receivers(&mut self, state: &mut State) {
        let transport = &state.transport;
        let sockets = &mut state.sockets;
        sockets.close_unused(|id| transport.has_incoming_at(id));
        self.receivers.retain(|r| sockets.get(r.id).is_some());
        for (id, socket) in sockets.iter() {
            if !self.receivers.iter().any(|receiver| receiver.id == id) {
                self.receivers.push(Receiver {
                    id,
                    socket: socket.clone(),
                    failures: 0,
                    pause: None,
                });
            }
        }
    }

    /// Receives datagrams at all sockets. Returns whether more may be waiting.
    fn receive(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
        let mut more = false;
        for receiver in &mut self.receivers {
            match receiver.receive(&self.shared, &mut self.buf, &mut self.response, cx) {
                Ok(received) => more |= received,
                Err(error) => {
                    let state = &mut *self.shared.lock();
                    if state.sockets.is_essential(receiver.id) {
                        return Err(error);
                    }
                    // Those who have no other path and cannot move away run into
                    // their idle timeout.
                    state.sockets.close(receiver.id);
                    for connection in state.connections.values() {
                        let failed = Answer::SocketFailed(receiver.id);
                        let _ = connection.answers.send(failed);
                    }
                    more = true;
                }
            }
        }
        Ok(more)
    }
}

impl Receiver {
    /// Receives datagrams. Returns whether more may be waiting.
    fn receive(
        &mut self,
        shared: &Shared,
        buf: &mut [u8],
        response: &mut Vec<u8>,
        cx: &mut Context<'_>,
    ) -> io::Result<bool> {
        if let Some(pause) = &mut self.pause {
            if pause.as_mut().poll(cx).is_pending() {
                return Ok(false);
            }
            self.pause = None;
        }
        for _ in 0..BUDGET {
            let received = match self.socket.poll_recv(cx, buf) {
                Poll::Ready(Ok(received)) => received,
                Poll::Ready(Err(error)) => {
                    self.failures += 1;
                    if self.failures > MAX_FAILURES {
                        return Err(error);
                    }
                    self.pause = Some(Box::pin(sleep(FAILURE_PAUSE)));
                    // Once more, to have the pause wake the task.
                    return Ok(true);
                }
                Poll::Pending => {
                    self.failures = 0;
                    return Ok(false);
                }
            };
            self.failures = 0;
            // Before waiting for the lock.
            let arrived = shared.clock.now() - received.waited.unwrap_or_default();
            let datagrams = buf.get(..received.len).unwrap_or_default();
            // Per receive, so that handles get their turn.
            let state = &mut *shared.lock();
            for datagram in datagrams.chunks(received.stride.max(1)) {
                dispatch(
                    shared, state, self.id, &received, arrived, datagram, response,
                );
            }
        }
        Ok(true)
    }
}

/// Hands one datagram to its connection, or answers it.
#[cfg_attr(
    not(feature = "receive-timestamps"),
    allow(unused_variables, reason = "nobody asks when it `arrived`")
)]
fn dispatch(
    shared: &Shared,
    state: &mut State,
    socket: SocketId,
    received: &Received,
    arrived: Instant,
    datagram: &[u8],
    response: &mut Vec<u8>,
) {
    let event = state.transport.handle_datagram(
        shared.clock.now(),
        received.remote,
        LocalAddress {
            socket,
            ip: received.local_ip,
        },
        received.ecn,
        datagram,
        response,
    );
    match event {
        Some(DatagramEvent::Connection(handle, event)) => {
            #[cfg(feature = "receive-timestamps")]
            let event = {
                let mut event = event;
                event.set_received_at(arrived);
                event
            };
            if let Some(link) = state.connections.get_mut(&handle) {
                link.sockets.on_datagram(&mut state.sockets, socket);
                // A full queue loses the datagram, as a congested network
                // would. A closed one belongs to a task that just ended.
                let _ = link.datagrams.try_send(event);
            }
        }
        Some(DatagramEvent::Incoming(incoming)) => {
            // At a retired socket, the endpoint only waits for the end.
            if state.closed || !state.sockets.is_available(socket) {
                Shared::refuse(state, incoming);
            } else {
                state.incoming.push_back(incoming);
                shared.incoming.notify_waiters();
            }
        }
        Some(DatagramEvent::Response(transmit)) => Shared::respond(state, Some(transmit), response),
        None => {}
    }
}

impl Future for EndpointDriver {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = &mut *self;
        this.shared.lock().driver = Some(cx.waker().clone());
        let mut more = this.handle_events(cx);
        let shared = this.shared.clone();
        {
            let state = &mut *shared.lock();
            // If not all are done, it wakes the task.
            let _ = state.poll_renewals(cx);
            this.update_receivers(state);
        }
        match this.receive(cx) {
            Ok(received) => more |= received,
            // `drop` tells everyone.
            Err(_) => return Poll::Ready(()),
        }
        {
            let state = &mut *shared.lock();
            // What arrived may have been the last thing to wait for.
            this.update_receivers(state);
            let unused = state.closed || shared.handles.load(Ordering::Acquire) == 0;
            if unused && state.connections.is_empty() {
                return Poll::Ready(());
            }
        }
        if more {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

impl Drop for EndpointDriver {
    /// Whatever ended the task, nobody may wait for it. Without their
    /// [`Link`](super::Link)s, the tasks of connections end too.
    fn drop(&mut self) {
        let state = &mut *self.shared.lock();
        self.shared.stop_accepting(state);
        state.connections.clear();
        self.shared.idle.notify_waiters();
    }
}
