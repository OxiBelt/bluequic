//! Events of packet protection keys (§6). They never hold a key.

use super::Connection;
use crate::crypto::{KeysForLog, PhasesForLog};
use crate::qlog::{Importance, Trace};
use crate::types::Side;

const BOTH: [Side; 2] = [Side::Client, Side::Server];

/// What the last events told of keys.
#[derive(Debug)]
pub(super) struct KeyLog {
    keys: KeysForLog,
    /// Who made the last change of 1-RTT keys.
    updated_by: &'static str,
}

impl Default for KeyLog {
    fn default() -> Self {
        Self {
            keys: KeysForLog::default(),
            updated_by: "tls",
        }
    }
}

impl KeyLog {
    /// Logs that the Initial keys are gone. [`Connection::log_keys`] finds those
    /// that replace them.
    pub(super) fn on_retry(&mut self, trace: &mut Trace, side: Side) {
        let keys = KeysForLog {
            initial: false,
            ..self.keys
        };
        self.forget(trace, side, keys);
    }

    /// Logs that the client starts again, without any of its keys.
    pub(super) fn on_second_attempt(&mut self, trace: &mut Trace, side: Side) {
        self.forget(trace, side, KeysForLog::default());
    }

    /// Leaves only these keys, before they have successors.
    fn forget(&mut self, trace: &mut Trace, side: Side, keys: KeysForLog) {
        let old = core::mem::replace(&mut self.keys, keys);
        log_change(trace, side, old, keys, &mut self.updated_by);
    }

    /// Logs the Initial keys of another version of QUIC. Those of the first one
    /// still open packets, and go together with them.
    pub(super) fn on_new_version(&self, trace: &mut Trace) {
        for owner in BOTH {
            log_key(trace, true, owner, "initial", None, "tls");
        }
    }
}

impl Connection {
    /// The key phase in use for 1-RTT packets.
    pub(super) fn key_phase(&self) -> Option<u64> {
        let keys = self.protection.keys_for_log();
        keys.one_rtt.map(|phases| phases.generation)
    }

    /// Logs which keys came and went. It is called before each packet too, so
    /// that a packet comes after its keys.
    pub(super) fn log_keys(&mut self) {
        let Some(log) = &mut self.qlog else {
            return;
        };
        let new = self.protection.keys_for_log();
        let old = core::mem::replace(&mut log.keys.keys, new);
        if new != old {
            log_change(
                &mut log.trace,
                self.side,
                old,
                new,
                &mut log.keys.updated_by,
            );
        }
    }
}

fn log_change(
    trace: &mut Trace,
    side: Side,
    old: KeysForLog,
    new: KeysForLog,
    updated_by: &mut &'static str,
) {
    // Only clients send 0-RTT data.
    for (level, sides, had, has) in [
        ("initial", &BOTH[..], old.initial, new.initial),
        ("0rtt", &BOTH[..1], old.zero_rtt, new.zero_rtt),
        ("handshake", &BOTH[..], old.handshake, new.handshake),
    ] {
        if had != has {
            for owner in sides {
                log_key(trace, has, *owner, level, None, "tls");
            }
        }
    }
    let Some(now) = new.one_rtt else {
        return;
    };
    let before = match old.one_rtt {
        Some(before) => before,
        None => {
            for owner in BOTH {
                log_key(trace, true, owner, "1rtt", Some(0), "tls");
            }
            PhasesForLog {
                generation: 0,
                has_previous: false,
                peer_follows: false,
            }
        }
    };
    // The update that made the keys the previous ones is the reason why they
    // go, though the peer may have followed meanwhile.
    if before.has_previous && (!now.has_previous || now.generation > before.generation) {
        let old = before.generation.checked_sub(1);
        log_key(trace, false, !side, "1rtt", old, updated_by);
    }
    if now.generation > before.generation {
        // The peer's packets show an update that it started.
        *updated_by = if now.peer_follows {
            "remote_update"
        } else {
            "local_update"
        };
    }
    let trigger = *updated_by;
    for generation in before.generation..now.generation {
        // Both change at once, but late packets of the peer can still be read.
        log_key(trace, true, side, "1rtt", Some(generation + 1), trigger);
        log_key(trace, true, !side, "1rtt", Some(generation + 1), trigger);
        log_key(trace, false, side, "1rtt", Some(generation), trigger);
    }
}

fn log_key(
    trace: &mut Trace,
    is_new: bool,
    owner: Side,
    level: &str,
    phase: Option<u64>,
    trigger: &str,
) {
    let name = if is_new {
        "quic:key_updated"
    } else {
        "quic:key_discarded"
    };
    trace.event(name, Importance::Base, |data| {
        let owner = if owner.is_client() {
            "client"
        } else {
            "server"
        };
        data.field("key_type", &*alloc::format!("{owner}_{level}_secret"));
        data.field("key_phase", phase);
        data.field("trigger", trigger);
    });
}
