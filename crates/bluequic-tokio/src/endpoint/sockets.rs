//! The sockets of an endpoint, and which of them connections still need.

use std::sync::{Arc, Weak};

use bluequic_core::SocketId;

use crate::socket::DatagramSocket;

/// The sockets of an endpoint: the main one, those added to it, and retired
/// ones that connections still use.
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
    /// The endpoint cannot do its work without it.
    is_essential: bool,
    /// It only stays for those who use it already: another one took its place
    /// as the main socket, or the application gave it up.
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
        sockets.insert(main, true);
        for socket in others {
            sockets.insert(socket, true);
        }
        sockets
    }

    /// Adds one that the endpoint can do without.
    pub(super) fn add(&mut self, socket: Arc<dyn DatagramSocket>) -> SocketId {
        self.insert(socket, false)
    }

    fn insert(&mut self, socket: Arc<dyn DatagramSocket>, is_essential: bool) -> SocketId {
        let id = SocketId(self.next);
        self.next += 1;
        self.list.push(Entry {
            id,
            socket,
            is_essential,
            is_retired: false,
            users: 0,
        });
        id
    }

    /// Makes `socket` the main one, and retires the one before.
    pub(super) fn replace_main(&mut self, socket: Arc<dyn DatagramSocket>) -> SocketId {
        self.retire(self.main);
        self.main = self.insert(socket, true);
        self.main
    }

    /// Keeps a socket only for those who use it already.
    pub(super) fn retire(&mut self, id: SocketId) {
        if let Some(entry) = self.entry(id) {
            entry.is_essential = false;
            entry.is_retired = true;
        }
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

    /// Whether new connections can start and arrive at this socket.
    pub(super) fn is_available(&self, id: SocketId) -> bool {
        let mut available = self.list.iter().filter(|entry| !entry.is_retired);
        available.any(|entry| entry.id == id)
    }

    /// Whether the endpoint ends if this socket fails.
    pub(super) fn is_essential(&self, id: SocketId) -> bool {
        let mut essential = self.list.iter().filter(|entry| entry.is_essential);
        essential.any(|entry| entry.id == id)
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
/// numbers, and reports the last one it heard of together with those it sends
/// from. It holds these, the last one it heard of, because a client moves there
/// when it can, and those it has yet to hear of.
#[derive(Debug)]
pub(super) struct Held {
    ids: Vec<SocketId>,
    in_use: Vec<SocketId>,
    /// The last main socket it heard of, and those it has yet to hear of.
    mains: Vec<SocketId>,
    moves: Vec<Move>,
}

/// A change of the sockets that a connection sends from, while the peer may not
/// know of it.
#[derive(Debug)]
struct Move {
    /// Those it sent from before. The peer may have sent datagrams there that
    /// have not arrived.
    left: Vec<SocketId>,
    /// Those it sends from since. Another move takes away what it leaves, so no
    /// socket is in two moves.
    entered: Vec<SocketId>,
}

impl Held {
    /// For a connection that starts on `current`.
    pub(super) fn new(sockets: &mut Sockets, current: SocketId) -> Self {
        let mut held = Self {
            ids: Vec::new(),
            in_use: vec![current],
            mains: Vec::new(),
            moves: Vec::new(),
        };
        held.add(sockets, current);
        held.add_main(sockets, sockets.main);
        held
    }

    /// Holds the new main socket.
    pub(super) fn add_main(&mut self, sockets: &mut Sockets, id: SocketId) {
        self.mains.push(id);
        self.add(sockets, id);
    }

    /// Holds one more. There may be no such socket any more.
    fn add(&mut self, sockets: &mut Sockets, id: SocketId) {
        if !self.ids.contains(&id)
            && let Some(entry) = sockets.entry(id)
        {
            entry.users += 1;
            self.ids.push(id);
        }
    }

    /// Processes a report of the connection's task.
    pub(super) fn on_report(&mut self, sockets: &mut Sockets, report: InUse) {
        let before = std::mem::replace(&mut self.in_use, report.current);
        for index in 0..self.in_use.len() {
            self.add(sockets, self.in_use[index]);
        }
        let without = |ids: &[SocketId], others: &[SocketId]| -> Vec<_> {
            let ids = ids.iter().filter(|id| !others.contains(id));
            ids.copied().collect()
        };
        let left = without(&before, &self.in_use);
        let entered = without(&self.in_use, &before);
        self.moves.retain_mut(|earlier| {
            earlier.entered.retain(|id| self.in_use.contains(id));
            // Otherwise nothing will arrive to tell that the peer knows.
            !earlier.entered.is_empty()
        });
        if !left.is_empty() && !entered.is_empty() {
            self.moves.push(Move { left, entered });
        }
        self.mains.retain(|id| *id >= report.last_heard);
        self.release(sockets);
    }

    /// Notes that a datagram for the connection arrived. If the peer sends to
    /// the socket that the connection moved to, it no longer sends to the one
    /// before. The datagram may be forged: then what is still on its way there
    /// counts as lost.
    pub(super) fn on_datagram(&mut self, sockets: &mut Sockets, id: SocketId) {
        let count = self.moves.len();
        self.moves.retain(|earlier| !earlier.entered.contains(&id));
        if self.moves.len() < count {
            self.release(sockets);
        }
    }

    /// Lets all go, when the connection is gone.
    pub(super) fn release_all(&mut self, sockets: &mut Sockets) {
        Self::retain(&mut self.ids, sockets, |_| false);
    }

    fn release(&mut self, sockets: &mut Sockets) {
        let Self {
            ids,
            in_use,
            mains,
            moves,
        } = self;
        Self::retain(ids, sockets, |id| {
            in_use.contains(&id)
                || mains.contains(&id)
                || moves.iter().any(|earlier| earlier.left.contains(&id))
        });
    }

    fn retain(
        ids: &mut Vec<SocketId>,
        sockets: &mut Sockets,
        is_needed: impl Fn(SocketId) -> bool,
    ) {
        ids.retain(|&id| {
            let is_needed = is_needed(id);
            if !is_needed && let Some(entry) = sockets.entry(id) {
                entry.users -= 1;
            }
            is_needed
        });
    }
}

/// What a connection's task reports about the sockets it uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InUse {
    /// Those it sends from.
    pub(crate) current: Vec<SocketId>,
    /// The last main socket it heard of.
    pub(crate) last_heard: SocketId,
}

/// The sockets as a connection's task sees them. They stay open as long as the
/// endpoint wants, not the connection.
#[derive(Debug)]
pub(crate) struct Links {
    list: Vec<SocketLink>,
    last_main: SocketId,
    /// The last one of any kind that the task heard of.
    last: SocketId,
}

/// What the endpoint tells the tasks of its connections about a socket.
#[derive(Clone, Debug)]
pub(crate) struct SocketLink {
    pub(crate) id: SocketId,
    pub(crate) socket: Weak<dyn DatagramSocket>,
    /// It is the main socket, or was when the endpoint told of it.
    pub(crate) is_main: bool,
}

impl Links {
    pub(super) fn new(sockets: &Sockets) -> Self {
        let links = sockets.iter().map(|(id, socket)| SocketLink {
            id,
            socket: Arc::downgrade(socket),
            is_main: id == sockets.main,
        });
        Self {
            list: links.collect(),
            last_main: sockets.main,
            last: SocketId(sockets.next - 1),
        }
    }

    /// Adds a new socket.
    pub(crate) fn add(&mut self, link: SocketLink) {
        self.list.retain(|link| link.socket.strong_count() > 0);
        if link.is_main {
            self.last_main = link.id;
        }
        self.last = link.id;
        self.list.push(link);
    }

    /// Forgets a socket that does not work.
    pub(crate) fn close(&mut self, id: SocketId) {
        self.list.retain(|link| link.id != id);
    }

    /// Whether the endpoint closed the socket. `false` for one that the task has
    /// yet to hear of.
    pub(crate) fn is_closed(&self, id: SocketId) -> bool {
        let mut open = self.list.iter();
        id <= self.last && !open.any(|link| link.id == id && link.socket.strong_count() > 0)
    }

    /// Whether what uses this socket moves when the endpoint does. A socket
    /// that was added to the endpoint does not depend on the main one; if it
    /// is closed, the main one is worth a try.
    pub(crate) fn follows_main(&self, id: SocketId) -> bool {
        let mut added = self.list.iter().filter(|link| !link.is_main);
        !added.any(|link| link.id == id && link.socket.strong_count() > 0)
    }

    /// The last main socket the task heard of.
    pub(crate) fn last_main(&self) -> SocketId {
        self.last_main
    }

    /// The socket, if it is still open.
    pub(crate) fn get(&self, id: SocketId) -> Option<Arc<dyn DatagramSocket>> {
        let link = self.list.iter().find(|link| link.id == id)?;
        link.socket.upgrade()
    }

    /// Whether datagrams from any of them may be fragmented.
    pub(crate) fn may_fragment(&self) -> bool {
        let mut open = self.list.iter().filter_map(|link| link.socket.upgrade());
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
        report_all(&[current], last_heard)
    }

    fn report_all(current: &[u64], last_heard: u64) -> InUse {
        InUse {
            current: current.iter().copied().map(SocketId).collect(),
            last_heard: SocketId(last_heard),
        }
    }

    #[tokio::test]
    async fn a_socket_stays_while_a_connection_may_move_there() {
        let mut sockets = Sockets::new(socket(), vec![socket()]);
        let mut held = Held::new(&mut sockets, SocketId(0));
        // The connection waits to move to 2, and has not heard of 3.
        assert_eq!(sockets.replace_main(socket()), SocketId(2));
        held.add_main(&mut sockets, SocketId(2));
        held.on_report(&mut sockets, report(0, 2));
        let third = sockets.replace_main(socket());
        held.add_main(&mut sockets, third);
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
    async fn a_connection_holds_all_sockets_it_uses() {
        let mut sockets = Sockets::new(socket(), Vec::new());
        let mut held = Held::new(&mut sockets, SocketId(0));
        let (first, second) = (sockets.add(socket()), sockets.add(socket()));
        assert!(sockets.is_essential(SocketId(0)) && !sockets.is_essential(first));
        held.on_report(&mut sockets, report_all(&[0, first.0], 0));
        for id in [first, second] {
            sockets.retire(id);
            assert!(!sockets.is_available(id));
        }
        // Only the second one is unused.
        assert_eq!(open(&mut sockets), [0, 1]);

        // From 1 to 3, while 0 stays in use and says nothing about that.
        let third = sockets.add(socket());
        held.on_report(&mut sockets, report_all(&[0, third.0], 0));
        held.on_datagram(&mut sockets, SocketId(0));
        assert_eq!(open(&mut sockets), [0, 1, 3]);
        held.on_datagram(&mut sockets, third);
        assert_eq!(open(&mut sockets), [0, 3]);

        // From 3 to 4, which goes out of use before anything arrives there.
        sockets.retire(third);
        let fourth = sockets.add(socket());
        held.on_report(&mut sockets, report_all(&[0, fourth.0], 0));
        assert_eq!(open(&mut sockets), [0, 3, 4]);
        held.on_report(&mut sockets, report(0, 0));
        assert_eq!(open(&mut sockets), [0, 4]);
        sockets.retire(fourth);
        assert_eq!(open(&mut sockets), [0]);
    }

    #[tokio::test]
    async fn a_connection_can_move_twice_before_the_peer_knows() {
        let mut sockets = Sockets::new(socket(), Vec::new());
        let mut held = Held::new(&mut sockets, SocketId(0));
        let added: Vec<_> = (0..3).map(|_| sockets.add(socket())).collect();
        held.on_report(&mut sockets, report_all(&[1, 2], 0));
        added.iter().for_each(|id| sockets.retire(*id));
        // From 1 to 3, on another path than the one that left 0.
        let main = sockets.replace_main(socket());
        held.add_main(&mut sockets, main);
        held.on_report(&mut sockets, report_all(&[2, 3], main.0));
        assert_eq!(open(&mut sockets), [0, 1, 2, 3, 4]);
        held.on_datagram(&mut sockets, SocketId(3));
        assert_eq!(open(&mut sockets), [0, 2, 3, 4]);
        held.on_datagram(&mut sockets, SocketId(2));
        assert_eq!(open(&mut sockets), [2, 3, 4]);
    }

    #[tokio::test]
    async fn a_task_tells_closed_sockets_from_new_ones() {
        let mut sockets = Sockets::new(socket(), Vec::new());
        let added = sockets.add(socket());
        let mut links = Links::new(&sockets);
        let new = sockets.add(socket());
        assert!(!links.is_closed(SocketId(0)) && !links.is_closed(new));
        // Someone still has it, but it does not work.
        links.close(added);
        assert!(links.is_closed(added) && links.get(added).is_none());
        links.add(SocketLink {
            id: new,
            socket: Arc::downgrade(sockets.get(new).unwrap()),
            is_main: false,
        });
        assert!(!links.is_closed(new));
        sockets.close(new);
        assert!(links.is_closed(new) && !links.is_closed(SocketId(0)));
    }

    #[tokio::test]
    async fn what_uses_an_added_socket_does_not_follow_the_main_one() {
        let mut sockets = Sockets::new(socket(), Vec::new());
        let added = sockets.add(socket());
        let links = Links::new(&sockets);
        assert!(links.follows_main(SocketId(0)) && !links.follows_main(added));
        sockets.retire(added);
        assert_eq!(open(&mut sockets), [0]);
        assert!(links.follows_main(added));
    }

    #[tokio::test]
    async fn a_connection_does_not_keep_a_socket_open() {
        let mut sockets = Sockets::new(socket(), Vec::new());
        let mut links = Links::new(&sockets);
        assert!(links.get(SocketId(0)).is_some());
        let new = socket();
        let socket = Arc::downgrade(&new);
        let id = sockets.replace_main(new);
        links.add(SocketLink {
            id,
            socket,
            is_main: true,
        });
        assert_eq!(links.last_main(), id);
        assert_eq!(open(&mut sockets), [1]);
        assert!(links.get(SocketId(0)).is_none() && links.get(id).is_some());
    }
}
