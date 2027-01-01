//! Datagrams of the application (RFC 9221).

use std::collections::BTreeMap;
use std::future::poll_fn;
use std::task::{Context, Poll, Waker};

use bluequic_core::{ConnectionError as Lost, SendDatagramError as Refused};

use super::{Connection, Shared, State};
use crate::error::{ConnectionError, SendDatagramError};

/// The calls that wait to send a datagram.
///
/// Each time there is room, the first of them tries first. Otherwise small
/// datagrams could take the room again and again that a large one waits for. A
/// call that was woken but not polled since, as in a `select!` that is busy
/// elsewhere, holds up no other, so those that are polled before it overtake it.
#[derive(Debug, Default)]
pub(super) struct Senders {
    waiting: BTreeMap<u64, Waiting>,
    next_number: u64,
}

#[derive(Debug)]
struct Waiting {
    waker: Waker,
    /// It was woken and did not try again yet.
    woken: bool,
}

impl Senders {
    /// Has a call wait, with the next number or the one it has already.
    fn wait(&mut self, number: u64, waker: &Waker) {
        self.next_number = self.next_number.max(number + 1);
        let waiting = Waiting {
            waker: waker.clone(),
            woken: false,
        };
        self.waiting.insert(number, waiting);
    }

    /// Has all of them try again. The transport says that there is room only
    /// after an attempt failed, so one that is not polled must not be the only
    /// one that knows.
    pub(super) fn wake(&mut self) {
        for waiting in self.waiting.values_mut() {
            if !waiting.woken {
                waiting.woken = true;
                waiting.waker.wake_by_ref();
            }
        }
    }

    /// Whether every call before this one had its chance.
    fn is_turn(&self, number: u64) -> bool {
        self.waiting.range(..number).all(|(_, first)| first.woken)
    }
}

/// One call that sends a datagram, and its place among [`Senders`].
struct Sending<'a> {
    shared: &'a Shared,
    /// Set while it waits.
    number: Option<u64>,
}

impl Sending<'_> {
    fn poll(
        &mut self,
        cx: &Context<'_>,
        data: &[u8],
        priority: i32,
    ) -> Poll<Result<(), SendDatagramError>> {
        let state = &mut *self.shared.lock();
        let number = self.number.unwrap_or(state.datagram_senders.next_number);
        if state.error.is_some() || state.datagram_senders.is_turn(number) {
            match queue(state, data, priority) {
                Err(SendDatagramError::Blocked) => {}
                // The parameters of the peer are still to come.
                Err(SendDatagramError::Unsupported) if !state.connected => {}
                result => {
                    state.datagram_senders.waiting.remove(&number);
                    self.number = None;
                    return Poll::Ready(result);
                }
            }
        }
        state.datagram_senders.wait(number, cx.waker());
        self.number = Some(number);
        Poll::Pending
    }
}

impl Drop for Sending<'_> {
    fn drop(&mut self) {
        if let Some(number) = self.number {
            // If this call was the first, its failed attempt still has the
            // transport say when there is room, which wakes the others.
            let state = &mut *self.shared.lock();
            state.datagram_senders.waiting.remove(&number);
        }
    }
}

/// Datagrams, which are sent once and may be lost, reordered or dropped by the
/// receiver.
///
/// An endpoint receives them only if it sets
/// [`datagram_receive_buffer`](bluequic_core::TransportConfig::datagram_receive_buffer).
/// They belong to the connection as a whole: an application that needs several
/// flows puts an identifier into each datagram.
impl Connection {
    /// Queues a datagram, waiting while too many wait to be sent. During the
    /// handshake it also waits until it is known whether the peer receives
    /// any.
    ///
    /// The datagram goes out as soon as congestion control permits, which
    /// this does not wait for. Nothing tells whether it arrives. It goes before
    /// data of streams whose [priority](crate::SendStream::set_priority) is
    /// not higher.
    ///
    /// On a client that resumes a session with 0-RTT, the datagram can be
    /// early data, which can be replayed ([`Connecting::into_early`]) and is
    /// lost if the server refuses it or does not have the version of QUIC that
    /// the client starts in.
    ///
    /// Cancel safe: a call that did not complete sends nothing. Of several
    /// calls that wait, the first one goes on first, whatever its priority, but
    /// only if its future is polled in time: the others do not wait for that.
    ///
    /// [`Connecting::into_early`]: crate::Connecting::into_early
    pub async fn send_datagram(&self, data: &[u8], priority: i32) -> Result<(), SendDatagramError> {
        let mut sending = Sending {
            shared: &self.0.0,
            number: None,
        };
        poll_fn(|cx| sending.poll(cx, data, priority)).await
    }

    /// Queues a datagram if that is possible at once, like
    /// [`send_datagram`](Self::send_datagram). It can overtake calls that wait
    /// there.
    pub fn try_send_datagram(&self, data: &[u8], priority: i32) -> Result<(), SendDatagramError> {
        queue(&mut self.0.0.lock(), data, priority)
    }

    /// Waits for a datagram of the peer. Each goes to one caller.
    ///
    /// Datagrams that nobody reads in time are dropped, the oldest first.
    /// After the connection was lost, this returns those that arrived before,
    /// and then the error.
    ///
    /// Cancel safe: a call that did not complete took no datagram.
    pub async fn read_datagram(&self) -> Result<Vec<u8>, ConnectionError> {
        self.0
            .0
            .wait(&self.0.0.datagram_readable, |state| {
                if state.error == Some(Lost::ClosedLocally.into()) {
                    return None;
                }
                state.transport.read_datagram()
            })
            .await
    }

    /// The largest datagram that can be sent now, or `None` if the peer
    /// receives none or did not say so yet. It changes with the path. With
    /// several, it is what each of them can carry.
    pub fn max_datagram_payload(&self) -> Option<usize> {
        self.0.0.lock().transport.max_datagram_payload()
    }
}

fn queue(state: &mut State, data: &[u8], priority: i32) -> Result<(), SendDatagramError> {
    if let Some(error) = &state.error {
        return Err(error.clone().into());
    }
    match state.transport.send_datagram(data, priority) {
        Ok(()) => {
            state.wake_driver();
            Ok(())
        }
        Err(Refused::Unsupported) => Err(SendDatagramError::Unsupported),
        Err(Refused::TooLarge) => Err(SendDatagramError::TooLarge),
        Err(Refused::Blocked) => Err(SendDatagramError::Blocked),
        Err(_) => Err(ConnectionError::from(Lost::ClosedLocally).into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_waits_for_earlier_ones_that_had_no_chance() {
        let mut senders = Senders::default();
        for number in 0..3 {
            assert_eq!(senders.next_number, number);
            senders.wait(number, Waker::noop());
        }
        assert_eq!(
            [0, 1, 2, 3].map(|n| senders.is_turn(n)),
            [true, false, false, false]
        );
        // None of them holds up others while it is not polled.
        senders.wake();
        assert_eq!([0, 1, 2, 3].map(|n| senders.is_turn(n)), [true; 4]);
        // The first one tried, and there was too little room for it.
        senders.wait(0, Waker::noop());
        assert_eq!(
            [0, 1, 2, 3].map(|n| senders.is_turn(n)),
            [true, false, false, false]
        );
        senders.waiting.remove(&0);
        assert_eq!([1, 2, 3].map(|n| senders.is_turn(n)), [true; 3]);
        assert_eq!(senders.next_number, 3);
    }
}
