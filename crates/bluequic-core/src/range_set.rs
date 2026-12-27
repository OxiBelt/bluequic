//! Sets of integers that are mostly contiguous.

use alloc::collections::BTreeMap;
use core::ops::{Range, RangeInclusive};

/// A set of `u64` below `u64::MAX`, stored as disjoint ranges that do not
/// touch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RangeSet {
    /// The end (exclusive) of the range that starts at the key.
    ranges: BTreeMap<u64, u64>,
}

impl RangeSet {
    pub(crate) const fn new() -> Self {
        Self {
            ranges: BTreeMap::new(),
        }
    }

    /// Adds a range, merging it with those it touches.
    pub(crate) fn insert(&mut self, range: Range<u64>) {
        if range.is_empty() {
            return;
        }
        let Range { mut start, mut end } = range;
        while let Some((&other_start, &other_end)) = self.ranges.range(..=end).next_back() {
            if other_end < start {
                break;
            }
            self.ranges.remove(&other_start);
            start = start.min(other_start);
            end = end.max(other_end);
        }
        self.ranges.insert(start, end);
    }

    /// Takes a range out, splitting those it cuts.
    pub(crate) fn remove(&mut self, range: Range<u64>) {
        if range.is_empty() {
            return;
        }
        while let Some((&start, &end)) = self.ranges.range(..range.end).next_back() {
            if end <= range.start {
                break;
            }
            self.ranges.remove(&start);
            if end > range.end {
                self.ranges.insert(range.end, end);
            }
            if start < range.start {
                self.ranges.insert(start, range.start);
            }
        }
    }

    pub(crate) fn contains(&self, value: u64) -> bool {
        self.ranges
            .range(..=value)
            .next_back()
            .is_some_and(|(_, end)| value < *end)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// The number of ranges.
    pub(crate) fn range_count(&self) -> usize {
        self.ranges.len()
    }

    /// The first range.
    pub(crate) fn first(&self) -> Option<Range<u64>> {
        self.ranges.first_key_value().map(|(s, e)| *s..*e)
    }

    /// The largest member.
    #[cfg(test)]
    pub(crate) fn max(&self) -> Option<u64> {
        self.ranges.last_key_value().map(|(_, end)| end - 1)
    }

    /// Takes the first range out.
    pub(crate) fn pop_first(&mut self) -> Option<Range<u64>> {
        self.ranges.pop_first().map(|(start, end)| start..end)
    }

    /// The ranges with members in `range`, which may extend beyond it.
    pub(crate) fn overlapping(&self, range: Range<u64>) -> impl Iterator<Item = Range<u64>> + '_ {
        let first = self.ranges.range(..=range.start).next_back();
        let from = first.map_or(range.start, |(start, _)| *start);
        self.ranges
            .range(from..range.end.max(from))
            .map(|(start, end)| *start..*end)
            .filter(move |other| other.end > range.start)
    }

    /// The ranges in descending order, as an ACK frame lists them.
    pub(crate) fn descending(
        &self,
    ) -> impl ExactSizeIterator<Item = RangeInclusive<u64>> + Clone + '_ {
        self.ranges
            .iter()
            .rev()
            .map(|(start, end)| *start..=end - 1)
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;
    use alloc::vec::Vec;

    use super::*;

    fn ranges(set: &RangeSet) -> Vec<(u64, u64)> {
        set.ranges.iter().map(|(s, e)| (*s, *e)).collect()
    }

    #[test]
    fn touching_ranges_merge() {
        let mut set = RangeSet::new();
        set.insert(5..7);
        set.insert(9..10);
        set.insert(3..3);
        assert_eq!(ranges(&set), [(5, 7), (9, 10)]);
        set.insert(7..9);
        assert_eq!(ranges(&set), [(5, 10)]);
        set.remove(6..8);
        assert_eq!(ranges(&set), [(5, 6), (8, 10)]);
        assert_eq!(set.max(), Some(9));
        let overlapping = |range| {
            let found = set.overlapping(range);
            found.map(|r| (r.start, r.end)).collect::<Vec<_>>()
        };
        assert_eq!(overlapping(5..8), [(5, 6)]);
        assert_eq!(overlapping(9..20), [(8, 10)]);
        assert_eq!(overlapping(6..8), []);
        assert_eq!(overlapping(0..9), [(5, 6), (8, 10)]);
        assert_eq!(set.descending().collect::<Vec<_>>(), [8..=9, 5..=5]);
    }

    /// Compares with a set of single integers over many small operations.
    #[test]
    fn behaves_like_a_set_of_integers() {
        let mut state = 1u64;
        let mut random = |below: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            (state >> 33) % below
        };
        let (mut set, mut model) = (RangeSet::new(), BTreeSet::new());
        for _ in 0..5_000 {
            let start = random(60);
            let range = start..start + random(8);
            if random(2) == 0 {
                set.insert(range.clone());
                model.extend(range);
            } else {
                set.remove(range.clone());
                model.retain(|value| !range.contains(value));
            }
            for value in 0..70 {
                assert_eq!(set.contains(value), model.contains(&value));
            }
            let ranges = ranges(&set);
            assert!(ranges.windows(2).all(|pair| pair[0].1 < pair[1].0));
            assert!(ranges.iter().all(|(start, end)| start < end));
        }
    }
}
