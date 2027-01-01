//! Network paths, which qlog calls tuples (§4.6).
//!
//! With multiple paths (RFC 10069), what qlog has no field for is in fields of
//! bluequic: `path_id` tells the path that a tuple belongs to, and `tuple` is
//! in all events that are about one path. Both are left out for path 0.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::{Addresses, Connection, Log, endpoint_info};
use crate::qlog::Importance;

/// The tuples that have an ID.
#[derive(Debug, Default)]
pub(super) struct Tuples {
    /// Those in use, and packets of this call came from.
    known: Vec<Tuple>,
    next: u64,
}

#[derive(Debug)]
struct Tuple {
    addresses: Addresses,
    number: u64,
    /// The ID of its path.
    path: u32,
}

impl Log {
    /// The ID of a tuple as events have it. A tuple that is not known yet gets
    /// one, and belongs to the path `path`.
    pub(super) fn tuple(&mut self, path: u32, addresses: &Addresses) -> Option<String> {
        tuple_id(self.tuple_number(path, addresses))
    }

    /// The number that makes the ID of a tuple.
    pub(super) fn tuple_number(&mut self, path: u32, addresses: &Addresses) -> u64 {
        let mut known = self.tuples.known.iter();
        // A path may start where an abandoned one was.
        let is_it = |known: &&Tuple| known.path == path && known.addresses.matches(addresses);
        if let Some(known) = known.find(is_it) {
            return known.number;
        }
        let number = self.tuples.next;
        self.tuples.next += 1;
        self.tuples.known.push(Tuple {
            addresses: *addresses,
            number,
            path,
        });
        if number > 0 {
            self.log_tuple(number, path, addresses);
        }
        number
    }

    fn log_tuple(&mut self, number: u64, path: u32, addresses: &Addresses) {
        let logs_address = self.trace.config().addresses;
        let name = "quic:tuple_assigned";
        self.trace.event(name, Importance::Base, |data| {
            data.field("tuple_id", &*tuple_id(number).unwrap_or_default());
            data.object("tuple_remote", |out| {
                let address = logs_address.then_some(addresses.remote);
                endpoint_info(out, address, &[]);
            });
            data.field("path_id", (path > 0).then_some(path));
        });
    }
}

/// The ID of a tuple; `None` stands for that of the handshake, whose ID is empty
/// and may be left out.
pub(super) fn tuple_id(number: u64) -> Option<String> {
    (number > 0).then(|| format!("{number}"))
}

impl Connection {
    /// The tuples of all paths, with the ID of their path.
    fn tuples(&self) -> impl Iterator<Item = (u32, Addresses)> + '_ {
        self.views().flat_map(|view| {
            let paths = core::iter::once(view.path).chain(view.other);
            paths.map(move |path| (view.control.id, path.addresses))
        })
    }

    /// Gives the paths of the connection an ID.
    pub(super) fn log_tuples(&mut self) {
        // It is put back below.
        let Some(mut log) = self.qlog.take() else {
            return;
        };
        for (path, addresses) in self.tuples() {
            log.tuple_number(path, &addresses);
        }
        self.qlog = Some(log);
    }

    /// Takes the IDs of tuples away that are no paths of the connection.
    pub(super) fn log_old_tuples(&mut self) {
        // It is put back below.
        let Some(mut log) = self.qlog.take() else {
            return;
        };
        let trace = &mut log.trace;
        log.tuples.known.retain(|known| {
            let is_used = self
                .tuples()
                .any(|(path, used)| path == known.path && used.matches(&known.addresses));
            if !is_used {
                // An ID without a tuple is abandoned.
                trace.event("quic:tuple_assigned", Importance::Base, |data| {
                    data.field("tuple_id", &*tuple_id(known.number).unwrap_or_default());
                });
            }
            is_used
        });
        self.qlog = Some(log);
    }
}
