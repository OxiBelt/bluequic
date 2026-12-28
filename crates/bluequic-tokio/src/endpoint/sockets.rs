//! The sockets of an endpoint, and which of them connections still need.

use std::sync::{Arc, Weak};

use bluequic_core::SocketId;

use crate::socket::DatagramSocket;

/// The sockets of an endpoint: the main one, those added to it, and earlier
/// main ones that connections still use.
#[derive(Debug)]
pub(super) struct Sockets {
    list: Vec<Entry>,
    main: SocketId,
    next: u64,
}

#[derive(Debug)]
struct Entry {
    id: SocketId,
    socket: Arc<dyn DatagramSocket>,
    /// Another one took its place as the main socket.
    is_retired: bool,
    /// How many connections hold it.
    users: usize,
}

impl Sockets {
    pub(super) fn new(main: Arc<dyn DatagramSocket>, others: Vec<Arc<dyn DatagramSocket>>) -> Self {
        let mut sockets = Self {
            list: Vec::new(),
            main: SocketId(0),
            next: 0,
        };
        sockets.add(main);
        for socket in others {
            sockets.add(socket);
        }
        sockets
    }

    fn add(&mut self, socket: Arc<dyn DatagramSocket>) -> SocketId {
        let id = SocketId(self.next);
        self.next += 1;
        self.list.push(Entry {
            id,
            socket,
            is_retired: false,
            users: 0,
        });
        id
    }

    /// Makes `socket` the main one, and retires the one before.
    pub(super) fn replace_main(&mut self, socket: Arc<dyn DatagramSocket>) -> SocketId {
        if let Some(entry) = self.entry(self.main) {
            entry.is_retired = true;
        }
        self.main = self.add(socket);
        self.main
    }

    /// The socket that connections of this side start from.
    pub(super) fn main(&self) -> SocketId {
        self.main
    }

    pub(super) fn get(&self, id: SocketId) -> Option<&Arc<dyn DatagramSocket>> {
        let entry = self.list.iter().find(|entry| entry.id == id);
        entry.map(|entry| &entry.socket)
    }

    /// Whether this is one of them.
    pub(super) fn has(&self, socket: &Arc<dyn DatagramSocket>) -> bool {
        self.list
            .iter()
            .any(|entry| Arc::ptr_eq(&entry.socket, socket))
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (SocketId, &Arc<dyn DatagramSocket>)> {
        self.list.iter().map(|entry| (entry.id, &entry.socket))
    }

    pub(super) fn is_retired(&self, id: SocketId) -> bool {
        let mut retired = self.list.iter().filter(|entry| entry.is_retired);
        retired.any(|entry| entry.id == id)
    }

    pub(super) fn has_retired(&self) -> bool {
        self.list.iter().any(|entry| entry.is_retired)
    }

    /// Closes the retired sockets that no connection holds, except those that
    /// `is_needed`.
    pub(super) fn close_unused(&mut self, is_needed: impl Fn(SocketId) -> bool) {
        self.list
            .retain(|entry| !entry.is_retired || entry.users > 0 || is_needed(entry.id));
    }

    /// Closes a socket that does not work.
    pub(super) fn close(&mut self, id: SocketId) {
        self.list.retain(|entry| entry.id != id);
    }

    fn entry(&mut self, id: SocketId) -> Option<&mut Entry> {
        self.list.iter_mut().find(|entry| entry.id == id)
    }
}

/// The sockets that one connection holds, so that they stay open.
///
/// The connection's task learns of new main sockets in the order of their
/// numbers, and reports the last one it heard of together with the one it
/// sends from. It holds that one, the last one it heard of, because a client
/// moves there when it can, and those it has yet to hear of.
#[derive(Debug)]
pub(super) struct Held {
    ids: Vec<SocketId>,
    current: SocketId,
    last_heard: SocketId,
    /// The one it sent from before. The peer may have sent datagrams there
    /// that have not arrived.
    left: Option<SocketId>,
}

impl Held {
    /// For a connection that starts on `current`.
    pub(super) fn new(sockets: &mut Sockets, current: SocketId) -> Self {
        let mut held = Self {
            ids: Vec::new(),
            current,
            last_heard: sockets.main,
            left: None,
        };
        held.add(sockets, current);
        held.add(sockets, held.last_heard);
        held
    }

    /// Holds one more. There may be no such socket any more.
    pub(super) fn add(&mut self, sockets: &mut Sockets, id: SocketId) {
        if !self.ids.contains(&id)
            && let Some(entry) = sockets.entry(id)
        {
            entry.users += 1;
            self.ids.push(id);
        }
    }

    /// Processes a report of the connection's task.
    pub(super) fn on_report(&mut self, sockets: &mut Sockets, report: InUse) {
        if report.current != self.current {
            self.left = Some(std::mem::replace(&mut self.current, report.current));
            self.add(sockets, report.current);
        }
        self.last_heard = report.last_heard;
        self.release(sockets);
    }

    /// Notes that a datagram for the connection arrived. If the peer sends to
    /// the socket in use, it no longer sends to the one before. The datagram
    /// may be forged: then what is still on its way there counts as lost.
    pub(super) fn on_datagram(&mut self, sockets: &mut Sockets, id: SocketId) {
        if self.left.is_some() && id == self.current {
            self.left = None;
            self.release(sockets);
        }
    }

    /// Lets all go, when the connection is gone.
    pub(super) fn release_all(&mut self, sockets: &mut Sockets) {
        self.retain(sockets, |_| false);
    }

    fn release(&mut self, sockets: &mut Sockets) {
        let (current, last_heard, left) = (self.current, self.last_heard, self.left);
        self.retain(sockets, |id| {
            id == current || id >= last_heard || Some(id) == left
        });
    }

    fn retain(&mut self, sockets: &mut Sockets, is_needed: impl Fn(SocketId) -> bool) {
        self.ids.retain(|&id| {
            let is_needed = is_needed(id);
            if !is_needed && let Some(entry) = sockets.entry(id) {
                entry.users -= 1;
            }
            is_needed
        });
    }
}

/// What a connection's task reports about the sockets it uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InUse {
    /// The one it sends from.
    pub(crate) current: SocketId,
    /// The last main socket it heard of.
    pub(crate) last_heard: SocketId,
}

/// The sockets as a connection's task sees them. They stay open as long as the
/// endpoint wants, not the connection.
#[derive(Debug)]
pub(crate) struct Links {
    list: Vec<(SocketId, Weak<dyn DatagramSocket>)>,
    last_main: SocketId,
}

impl Links {
    pub(super) fn new(sockets: &Sockets) -> Self {
        let links = sockets
            .iter()
            .map(|(id, socket)| (id, Arc::downgrade(socket)));
        Self {
            list: links.collect(),
            last_main: sockets.main,
        }
    }

    /// Adds the new main socket.
    pub(crate) fn add_main(&mut self, id: SocketId, socket: Weak<dyn DatagramSocket>) {
        self.list.retain(|(_, socket)| socket.strong_count() > 0);
        self.list.push((id, socket));
        self.last_main = id;
    }

    /// The last main socket the task heard of.
    pub(crate) fn last_main(&self) -> SocketId {
        self.last_main
    }

    /// The socket, if it is still open.
    pub(crate) fn get(&self, id: SocketId) -> Option<Arc<dyn DatagramSocket>> {
        let (_, socket) = self.list.iter().find(|(other, _)| *other == id)?;
        socket.upgrade()
    }

    /// Whether datagrams from any of them may be fragmented.
    pub(crate) fn may_fragment(&self) -> bool {
        let mut open = self.list.iter().filter_map(|(_, socket)| socket.upgrade());
        open.any(|socket| socket.may_fragment())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::socket::UdpSocket;

    fn socket() -> Arc<dyn DatagramSocket> {
        Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap())
    }

    /// Closes what is not needed, and returns what is left.
    fn open(sockets: &mut Sockets) -> Vec<u64> {
        sockets.close_unused(|_| false);
        sockets.iter().map(|(id, _)| id.0).collect()
    }

    fn report(current: u64, last_heard: u64) -> InUse {
        InUse {
            current: SocketId(current),
            last_heard: SocketId(last_heard),
        }
    }

    #[tokio::test]
    async fn a_socket_stays_while_a_connection_may_move_there() {
        let mut sockets = Sockets::new(socket(), vec![socket()]);
        let mut held = Held::new(&mut sockets, SocketId(0));
        // The connection waits to move to 2, and has not heard of 3.
        assert_eq!(sockets.replace_main(socket()), SocketId(2));
        held.add(&mut sockets, SocketId(2));
        held.on_report(&mut sockets, report(0, 2));
        let third = sockets.replace_main(socket());
        held.add(&mut sockets, third);
        assert_eq!(open(&mut sockets), [0, 1, 2, 3]);
        // It just did, and the peer may not know yet.
        held.on_report(&mut sockets, report(2, 2));
        held.on_datagram(&mut sockets, SocketId(0));
        assert_eq!(open(&mut sockets), [0, 1, 2, 3]);
        held.on_datagram(&mut sockets, SocketId(2));
        assert_eq!(open(&mut sockets), [1, 2, 3]);
        // On to 3, past a report about a socket that is gone.
        held.on_report(&mut sockets, report(0, 3));
        held.on_report(&mut sockets, report(3, 3));
        held.on_datagram(&mut sockets, SocketId(3));
        assert_eq!(open(&mut sockets), [1, 3]);

        // Another connection on the same socket counts for itself.
        let mut other = Held::new(&mut sockets, SocketId(3));
        sockets.replace_main(socket());
        held.release_all(&mut sockets);
        assert_eq!(open(&mut sockets), [1, 3, 4]);
        other.release_all(&mut sockets);
        assert_eq!(open(&mut sockets), [1, 4]);
    }

    #[tokio::test]
    async fn a_connection_does_not_keep_a_socket_open() {
        let mut sockets = Sockets::new(socket(), Vec::new());
        let mut links = Links::new(&sockets);
        assert!(links.get(SocketId(0)).is_some());
        let new = socket();
        let link = Arc::downgrade(&new);
        let id = sockets.replace_main(new);
        links.add_main(id, link);
        assert_eq!(links.last_main(), id);
        assert_eq!(open(&mut sockets), [1]);
        assert!(links.get(SocketId(0)).is_none() && links.get(id).is_some());
    }
}
