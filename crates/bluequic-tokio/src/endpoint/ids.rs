//! Changing the connection IDs that an endpoint issues.

use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bluequic_core::{ConnectionHandle, ConnectionIdGenerator, WrongConnectionIdLength};
use tokio::time::{Sleep, sleep};

use super::{Endpoint, State};
use crate::connection::Answer;

/// How many connections replace their connection IDs at once, and how long the
/// others wait after that. Each has the endpoint make several and sends them, so
/// all at once would hold up everything else.
const BATCH: usize = 32;
const PAUSE: Duration = Duration::from_millis(10);

/// The connections that have yet to replace their connection IDs.
#[derive(Default)]
pub(super) struct Renewals {
    queue: VecDeque<ConnectionHandle>,
    pause: Option<Pin<Box<Sleep>>>,
}

impl State {
    /// Has connections replace their connection IDs, as far as that is due.
    /// Ready when none is left.
    pub(super) fn poll_renewals(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        loop {
            if let Some(pause) = &mut self.renewals.pause {
                ready!(pause.as_mut().poll(cx));
                self.renewals.pause = None;
            }
            if self.renewals.queue.is_empty() {
                return Poll::Ready(());
            }
            self.renew_ids();
            self.renewals.pause = Some(Box::pin(sleep(PAUSE)));
        }
    }

    fn renew_ids(&mut self) {
        let batch = self.renewals.queue.len().min(BATCH);
        for handle in self.renewals.queue.drain(..batch) {
            if let Some(link) = self.connections.get(&handle)
                && let Some(event) = self.transport.renew_ids(handle)
            {
                // Fails when the connection's task just ended.
                let _ = link.answers.send(Answer::Transport(event));
            }
        }
    }
}

impl Endpoint {
    /// Has another generator choose the connection IDs from now on; without
    /// one, they are random. Existing connections replace those they issued.
    ///
    /// A server behind a load balancer that reads connection IDs needs this when
    /// its configuration changes. The connections do not all change at once, but
    /// about 3,000 in a second, and an old connection ID works until the peer has
    /// retired it.
    ///
    /// Fails if the connection IDs do not have the
    /// [length](bluequic_core::EndpointConfig::connection_id_len) of those of
    /// the endpoint. Then nothing changed.
    pub fn set_connection_ids(
        &self,
        generator: Option<Box<dyn ConnectionIdGenerator>>,
    ) -> Result<(), WrongConnectionIdLength> {
        let state = &mut *self.0.0.lock();
        state.transport.set_connection_ids(generator)?;
        // Those that still wait keep their place, so that each gets its turn
        // however often the generator changes.
        let queue = &mut state.renewals.queue;
        let waiting: HashSet<_> = queue.iter().copied().collect();
        queue.extend((state.connections.keys()).filter(|handle| !waiting.contains(handle)));
        state.wake_driver();
        Ok(())
    }

    /// How many more connection IDs the generator has, if it has a limit.
    /// Before there are none left, the endpoint needs
    /// [another one](Self::set_connection_ids).
    pub fn remaining_connection_ids(&self) -> Option<u64> {
        self.0.0.lock().transport.remaining_connection_ids()
    }
}
