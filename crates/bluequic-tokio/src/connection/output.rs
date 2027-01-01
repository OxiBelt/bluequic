//! Sending the datagrams of one connection.

use std::io;
use std::task::Context;

use bluequic_core::{SocketId, Transmit};

use super::Shared;
use crate::clock::Clock;
use crate::endpoint::Links;
use crate::socket::{DatagramTooLarge, Writable};

/// The most send operations made before the task lets others run.
const BUDGET: usize = 64;

/// The most datagrams per send operation. More would gain little and hold up
/// the other connections of the socket.
const MAX_BATCH: usize = 16;

/// The most bytes per send operation: together, the datagrams must fit into
/// one UDP payload, of IPv4 at that.
const MAX_BATCH_LEN: usize = 65_507;

/// What a socket did not take yet.
struct Blocked {
    transmit: Transmit,
    data: Vec<u8>,
    writable: Writable,
}

/// The datagrams on their way from the transport to the sockets.
///
/// While a socket is busy, one send operation waits for it, and the transport
/// sends on the paths of other sockets.
#[derive(Default)]
pub(super) struct Output {
    /// At most one for each socket.
    blocked: Vec<Blocked>,
    buf: Vec<u8>,
}

impl Output {
    pub(super) fn is_blocked(&self) -> bool {
        !self.blocked.is_empty()
    }

    /// Drops what waits for sockets that are not in use any more: they may
    /// never take it, and would stay open for it.
    pub(super) fn forget_unused(&mut self, is_used: impl Fn(SocketId) -> bool) {
        self.blocked
            .retain(|blocked| is_used(blocked.transmit.socket));
    }

    /// Sends what the transport has to send. Returns whether more may be
    /// left.
    pub(super) fn send(
        &mut self,
        cx: &mut Context<'_>,
        shared: &Shared,
        sockets: &Links,
        clock: Clock,
    ) -> bool {
        let mut budget = BUDGET;
        // After a socket turned out to be busy, once more: that has the task
        // woken when the socket can send, and the others may have something.
        while self.retry(cx, shared, sockets, &mut budget) {
            loop {
                if budget == 0 {
                    return true;
                }
                budget -= 1;
                let Some(transmit) = self.poll_transport(shared, sockets, clock) else {
                    return false;
                };
                if let Some(writable) = try_send(shared, sockets, &transmit, &self.buf) {
                    self.blocked.push(Blocked {
                        transmit,
                        data: std::mem::take(&mut self.buf),
                        writable,
                    });
                    break;
                }
            }
        }
        true
    }

    /// Sends what waits for sockets that can send again. Returns whether there
    /// is budget left.
    fn retry(
        &mut self,
        cx: &mut Context<'_>,
        shared: &Shared,
        sockets: &Links,
        budget: &mut usize,
    ) -> bool {
        let mut index = 0;
        while let Some(blocked) = self.blocked.get_mut(index) {
            if *budget == 0 {
                return false;
            }
            // An error shows again in the send below.
            if blocked.writable.as_mut().poll(cx).is_pending() {
                index += 1;
                continue;
            }
            *budget -= 1;
            match try_send(shared, sockets, &blocked.transmit, &blocked.data) {
                Some(writable) => blocked.writable = writable,
                None => {
                    self.blocked.swap_remove(index);
                }
            }
        }
        true
    }

    /// Has the transport write datagrams for a socket that is not busy.
    fn poll_transport(
        &mut self,
        shared: &Shared,
        sockets: &Links,
        clock: Clock,
    ) -> Option<Transmit> {
        let Self { blocked, buf } = self;
        let state = &mut *shared.lock();
        let transport = &mut state.transport;
        let size = if transport.is_multipath() {
            let paths = transport.paths().map(|path| path.max_datagram_size);
            paths.max().unwrap_or_default()
        } else {
            transport.max_datagram_size()
        };
        let max_batch = (MAX_BATCH_LEN / usize::from(size).max(1)).clamp(1, MAX_BATCH);
        let limit = |id| {
            if blocked.iter().any(|blocked| blocked.transmit.socket == id) {
                return 0;
            }
            let batch = sockets.get(id).map_or(1, |socket| socket.max_segments());
            batch.clamp(1, max_batch)
        };
        let transmit = transport.poll_transmit_with(clock.now(), buf, limit);
        shared.process_events(state);
        transmit
    }
}

/// Sends datagrams, or returns what to wait for if the socket is busy.
fn try_send(
    shared: &Shared,
    sockets: &Links,
    transmit: &Transmit,
    data: &[u8],
) -> Option<Writable> {
    // If the socket was closed, the datagrams are lost.
    let socket = sockets.get(transmit.socket)?;
    match socket.try_send(transmit, data) {
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => Some(socket.writable()),
        Err(err) if DatagramTooLarge::is(&err) => {
            let state = &mut *shared.lock();
            state.transport.handle_datagram_too_large(transmit);
            None
        }
        // Loss recovery deals with datagrams that did not go out, and the idle
        // timeout with a path that is gone.
        Ok(()) | Err(_) => None,
    }
}
