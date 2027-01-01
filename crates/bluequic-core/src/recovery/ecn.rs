//! ECN validation (RFC 9000 §13.4.2).

use crate::datagram::EcnCodepoint;
use crate::frame::EcnCounts;

/// How many packets test a path (RFC 9000 §13.4.2).
const TESTING_PACKETS: u64 = 10;

/// After how many probe timeouts in a row the marking counts as the reason.
const MAX_TIMEOUTS: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// The first packets are marked.
    Testing {
        marked: u64,
        lost: u64,
    },
    /// Enough packets are marked; the next acknowledgments decide.
    Unknown {
        marked: u64,
        lost: u64,
    },
    Capable,
    Failed,
}

/// Whether a path carries ECN markings.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Ecn {
    state: State,
    /// Probe timeouts while nothing says that marked packets arrive.
    timeouts: u8,
}

impl Ecn {
    pub(crate) const fn new(enabled: bool) -> Self {
        let state = if enabled {
            State::Testing { marked: 0, lost: 0 }
        } else {
            State::Failed
        };
        Self { state, timeouts: 0 }
    }

    /// The marking of the next datagram.
    pub(crate) const fn codepoint(&self) -> Option<EcnCodepoint> {
        match self.state {
            State::Testing { .. } | State::Capable => Some(EcnCodepoint::Ect0),
            State::Unknown { .. } | State::Failed => None,
        }
    }

    /// The state as RFC 9000 A.4 names it.
    #[cfg(feature = "qlog")]
    pub(crate) const fn state_name(&self) -> &'static str {
        match self.state {
            State::Testing { .. } => "testing",
            State::Unknown { .. } => "unknown",
            State::Capable => "capable",
            State::Failed => "failed",
        }
    }

    /// Whether the peer confirmed that markings arrive.
    pub(crate) fn is_capable(&self) -> bool {
        self.state == State::Capable
    }

    /// Notes a packet sent with a marking.
    pub(super) fn on_marked_sent(&mut self) {
        if let State::Testing { marked, lost } = self.state {
            let marked = marked + 1;
            self.state = if marked < TESTING_PACKETS {
                State::Testing { marked, lost }
            } else {
                State::Unknown { marked, lost }
            };
        }
    }

    /// Notes the loss of a marked packet. If all of them are lost, the marking
    /// is the likely reason.
    pub(super) fn on_marked_lost(&mut self) {
        if let State::Testing { marked, lost } | State::Unknown { marked, lost } = &mut self.state {
            *lost += 1;
            if *lost >= *marked && *marked >= TESTING_PACKETS {
                self.state = State::Failed;
            }
        }
    }

    /// Notes a probe timeout. Packets are lost only once others are
    /// acknowledged, so a path that drops all marked ones shows in this alone.
    pub(super) fn on_probe_timeout(&mut self) {
        if let State::Testing { marked, .. } | State::Unknown { marked, .. } = self.state
            && marked > 0
        {
            self.timeouts += 1;
            if self.timeouts >= MAX_TIMEOUTS {
                self.state = State::Failed;
            }
        }
    }

    /// Validates the counts of an ACK frame that raised the largest
    /// acknowledged packet number. Returns by how much the congestion mark
    /// count went up, if it can be trusted.
    ///
    /// `newly_acked` is how many marked packets the frame newly acknowledges,
    /// `sent` how many were sent in the packet number space.
    pub(super) fn on_ack(
        &mut self,
        counts: Option<EcnCounts>,
        last: &mut EcnCounts,
        newly_acked: u64,
        sent: u64,
    ) -> u64 {
        if self.state == State::Failed {
            return 0;
        }
        let Some(counts) = counts else {
            if newly_acked > 0 {
                self.state = State::Failed;
            }
            return 0;
        };
        let went_down = counts.ect0 < last.ect0 || counts.ect1 < last.ect1 || counts.ce < last.ce;
        let marks = counts.ect0.saturating_sub(last.ect0);
        let congestion = counts.ce.saturating_sub(last.ce);
        // This endpoint never sends ECT(1).
        if went_down
            || counts.ect1 > 0
            || counts.ect0 > sent
            || marks.saturating_add(congestion) < newly_acked
        {
            self.state = State::Failed;
            return 0;
        }
        *last = counts;
        if newly_acked > 0 {
            self.state = State::Capable;
        }
        congestion
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn counts(ect0: u64, ect1: u64, ce: u64) -> Option<EcnCounts> {
        Some(EcnCounts { ect0, ect1, ce })
    }

    fn tested() -> Ecn {
        let mut ecn = Ecn::new(true);
        for _ in 0..TESTING_PACKETS {
            assert_eq!(ecn.codepoint(), Some(EcnCodepoint::Ect0));
            ecn.on_marked_sent();
        }
        assert_eq!(ecn.codepoint(), None);
        ecn
    }

    #[test]
    fn matching_counts_validate_the_path() {
        let mut ecn = tested();
        let mut last = EcnCounts::default();
        assert_eq!(ecn.on_ack(counts(2, 0, 0), &mut last, 2, 10), 0);
        assert_eq!(ecn.codepoint(), Some(EcnCodepoint::Ect0));
        assert_eq!(ecn.on_ack(counts(3, 0, 1), &mut last, 2, 10), 1);
        assert_eq!(ecn.on_ack(counts(4, 0, 1), &mut last, 1, 10), 0);
        // Counts may run ahead of the acknowledgments that arrive.
        assert_eq!(ecn.on_ack(counts(9, 0, 1), &mut last, 1, 10), 0);
        assert_eq!(ecn.codepoint(), Some(EcnCodepoint::Ect0));
    }

    #[test]
    fn wrong_counts_end_the_marking() {
        for (counts, newly_acked) in [
            (None, 1),
            (counts(1, 0, 0), 2),
            (counts(1, 1, 0), 1),
            (counts(11, 0, 0), 1),
        ] {
            let mut ecn = tested();
            assert_eq!(
                ecn.on_ack(counts, &mut EcnCounts::default(), newly_acked, 10),
                0
            );
            assert_eq!(ecn.state, State::Failed, "{counts:?}");
        }
        let mut ecn = tested();
        ecn.on_ack(counts(2, 0, 1), &mut EcnCounts::default(), 0, 10);
        let mut last = EcnCounts {
            ce: 2,
            ..Default::default()
        };
        assert_eq!(ecn.on_ack(counts(2, 0, 1), &mut last, 0, 10), 0);
        assert_eq!(ecn.codepoint(), None);
    }

    #[test]
    fn a_path_that_drops_marked_packets_gets_no_more() {
        let mut ecn = tested();
        for _ in 0..TESTING_PACKETS {
            assert_ne!(ecn.state, State::Failed);
            ecn.on_marked_lost();
        }
        assert_eq!(ecn.state, State::Failed);

        let mut ecn = Ecn::new(true);
        ecn.on_probe_timeout();
        ecn.on_marked_sent();
        ecn.on_probe_timeout();
        assert_eq!(ecn.codepoint(), Some(EcnCodepoint::Ect0));
        ecn.on_marked_sent();
        ecn.on_probe_timeout();
        assert_eq!(ecn.codepoint(), None);
    }

    #[test]
    fn missing_counts_do_not_matter_without_marked_packets() {
        let mut ecn = Ecn::new(true);
        assert_eq!(ecn.on_ack(None, &mut EcnCounts::default(), 0, 0), 0);
        assert_eq!(ecn.codepoint(), Some(EcnCodepoint::Ect0));
    }
}
