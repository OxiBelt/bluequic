//! ECN validation (RFC 9000 §13.4.2).

use crate::datagram::EcnCodepoint;
use crate::frame::EcnCounts;

/// How many packets test a path (RFC 9000 §13.4.2).
const TESTING_PACKETS: u64 = 10;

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
pub(crate) struct Ecn(State);

impl Ecn {
    pub(crate) const fn new(enabled: bool) -> Self {
        Self(if enabled {
            State::Testing { marked: 0, lost: 0 }
        } else {
            State::Failed
        })
    }

    /// The marking of the next datagram.
    pub(crate) const fn codepoint(&self) -> Option<EcnCodepoint> {
        match self.0 {
            State::Testing { .. } | State::Capable => Some(EcnCodepoint::Ect0),
            State::Unknown { .. } | State::Failed => None,
        }
    }

    /// Notes a packet sent with a marking.
    pub(super) fn on_marked_sent(&mut self) {
        if let State::Testing { marked, lost } = self.0 {
            let marked = marked + 1;
            self.0 = if marked < TESTING_PACKETS {
                State::Testing { marked, lost }
            } else {
                State::Unknown { marked, lost }
            };
        }
    }

    /// Notes the loss of a marked packet. If all of them are lost, the marking
    /// is the likely reason.
    pub(super) fn on_marked_lost(&mut self) {
        if let State::Testing { marked, lost } | State::Unknown { marked, lost } = &mut self.0 {
            *lost += 1;
            if *lost >= *marked && *marked >= TESTING_PACKETS {
                self.0 = State::Failed;
            }
        }
    }

    /// Validates the counts of an ACK frame that raised the largest
    /// acknowledged packet number. Returns whether the congestion mark count
    /// can be trusted and went up.
    ///
    /// `newly_acked` is how many marked packets the frame newly acknowledges,
    /// `sent` how many were sent in the packet number space.
    pub(super) fn on_ack(
        &mut self,
        counts: Option<EcnCounts>,
        last: &mut EcnCounts,
        newly_acked: u64,
        sent: u64,
    ) -> bool {
        if self.0 == State::Failed {
            return false;
        }
        let Some(counts) = counts else {
            if newly_acked > 0 {
                self.0 = State::Failed;
            }
            return false;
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
            self.0 = State::Failed;
            return false;
        }
        *last = counts;
        if newly_acked > 0 {
            self.0 = State::Capable;
        }
        congestion > 0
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
        assert!(!ecn.on_ack(counts(2, 0, 0), &mut last, 2, 10));
        assert_eq!(ecn.codepoint(), Some(EcnCodepoint::Ect0));
        assert!(ecn.on_ack(counts(3, 0, 1), &mut last, 2, 10));
        assert!(!ecn.on_ack(counts(4, 0, 1), &mut last, 1, 10));
        // Counts may run ahead of the acknowledgments that arrive.
        assert!(!ecn.on_ack(counts(9, 0, 1), &mut last, 1, 10));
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
            assert!(!ecn.on_ack(counts, &mut EcnCounts::default(), newly_acked, 10));
            assert_eq!(ecn.0, State::Failed, "{counts:?}");
        }
        let mut ecn = tested();
        ecn.on_ack(counts(2, 0, 1), &mut EcnCounts::default(), 0, 10);
        let mut last = EcnCounts {
            ce: 2,
            ..Default::default()
        };
        assert!(!ecn.on_ack(counts(2, 0, 1), &mut last, 0, 10));
        assert_eq!(ecn.codepoint(), None);
    }

    #[test]
    fn a_path_that_drops_marked_packets_gets_no_more() {
        let mut ecn = tested();
        for _ in 0..TESTING_PACKETS {
            assert_ne!(ecn.0, State::Failed);
            ecn.on_marked_lost();
        }
        assert_eq!(ecn.0, State::Failed);
    }

    #[test]
    fn missing_counts_do_not_matter_without_marked_packets() {
        let mut ecn = Ecn::new(true);
        assert!(!ecn.on_ack(None, &mut EcnCounts::default(), 0, 0));
        assert_eq!(ecn.codepoint(), Some(EcnCodepoint::Ect0));
    }
}
