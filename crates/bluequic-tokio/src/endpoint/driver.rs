//! The task of an endpoint: it receives for all connections.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Duration;

use bluequic_core::{DatagramEvent, LocalAddress, SocketId};
use tokio::sync::mpsc;
use tokio::time::{Sleep, sleep};

use super::{Shared, State};
use crate::connection::Report;
use crate::socket::{MAX_UDP_PAYLOAD, Received};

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
/// closed and its last connection is gone, or when the socket keeps failing.
pub(super) struct EndpointDriver {
    shared: Arc<Shared>,
    reports: mpsc::UnboundedReceiver<Report>,
    buf: Vec<u8>,
    failures: u32,
    /// Receive again only after this.
    pause: Option<Pin<Box<Sleep>>>,
    /// For datagrams that answer without a connection.
    response: Vec<u8>,
}

impl EndpointDriver {
    pub(super) fn new(shared: Arc<Shared>, reports: mpsc::UnboundedReceiver<Report>) -> Self {
        Self {
            shared,
            reports,
            buf: vec![0; MAX_UDP_PAYLOAD],
            failures: 0,
            pause: None,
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
            let Some(event) = event else {
                state.connections.remove(&handle);
                if state.connections.is_empty() {
                    self.shared.idle.notify_waiters();
                }
                continue;
            };
            if let Some(answer) = state.transport.handle_event(handle, event)
                && let Some(link) = state.connections.get(&handle)
            {
                // Fails when the connection's task just ended.
                let _ = link.answers.send(answer);
            }
        }
        true
    }

    /// Receives datagrams. Returns whether more may be waiting.
    fn receive(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
        if let Some(pause) = &mut self.pause {
            if pause.as_mut().poll(cx).is_pending() {
                return Ok(false);
            }
            self.pause = None;
        }
        for _ in 0..BUDGET {
            let received = match self.shared.socket.poll_recv(cx, &mut self.buf) {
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
            let datagrams = self.buf.get(..received.len).unwrap_or_default();
            // Per receive, so that handles get their turn.
            let state = &mut *self.shared.lock();
            for datagram in datagrams.chunks(received.stride.max(1)) {
                dispatch(&self.shared, state, &received, datagram, &mut self.response);
            }
        }
        Ok(true)
    }
}

/// Hands one datagram to its connection, or answers it.
fn dispatch(
    shared: &Shared,
    state: &mut State,
    received: &Received,
    datagram: &[u8],
    response: &mut Vec<u8>,
) {
    let event = state.transport.handle_datagram(
        shared.clock.now(),
        received.remote,
        LocalAddress {
            socket: SocketId::default(),
            ip: received.local_ip,
        },
        received.ecn,
        datagram,
        response,
    );
    match event {
        Some(DatagramEvent::Connection(handle, event)) => {
            if let Some(link) = state.connections.get(&handle) {
                // A full queue loses the datagram, as a congested network
                // would. A closed one belongs to a task that just ended.
                let _ = link.datagrams.try_send(event);
            }
        }
        Some(DatagramEvent::Incoming(incoming)) => {
            if state.closed {
                shared.refuse(state, incoming);
            } else {
                state.incoming.push_back(incoming);
                shared.incoming.notify_waiters();
            }
        }
        Some(DatagramEvent::Response(transmit)) => shared.respond(Some(transmit), response),
        None => {}
    }
}

impl Future for EndpointDriver {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = &mut *self;
        this.shared.lock().driver = Some(cx.waker().clone());
        let mut more = this.handle_events(cx);
        match this.receive(cx) {
            Ok(received) => more |= received,
            // `drop` tells everyone.
            Err(_) => return Poll::Ready(()),
        }
        {
            let state = this.shared.lock();
            let unused = state.closed || this.shared.handles.load(Ordering::Acquire) == 0;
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
