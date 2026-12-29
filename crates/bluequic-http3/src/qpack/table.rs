//! The dynamic table (RFC 9204 §3.2).

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::fields::LINE_OVERHEAD;

/// A field line in the table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Entry {
    /// The name and the value.
    data: Vec<u8>,
    name_len: usize,
}

impl Entry {
    pub(super) fn new(name: &[u8], value: &[u8]) -> Self {
        let mut data = Vec::with_capacity(name.len() + value.len());
        data.extend_from_slice(name);
        data.extend_from_slice(value);
        Self {
            data,
            name_len: name.len(),
        }
    }

    pub(super) fn name(&self) -> &[u8] {
        &self.data[..self.name_len]
    }

    pub(super) fn value(&self) -> &[u8] {
        &self.data[self.name_len..]
    }

    /// The size by RFC 9204 §3.2.1.
    pub(super) fn size(&self) -> u64 {
        (self.data.len() + LINE_OVERHEAD) as u64
    }
}

/// Field lines, addressed by their absolute index: how many were inserted
/// before (RFC 9204 §3.2.4).
#[derive(Debug, Default)]
pub(super) struct Table {
    /// The oldest first.
    entries: VecDeque<Entry>,
    inserted: u64,
    size: u64,
    capacity: u64,
}

impl Table {
    /// How many entries were ever inserted (Insert Count).
    pub(super) const fn inserted(&self) -> u64 {
        self.inserted
    }

    pub(super) const fn size(&self) -> u64 {
        self.size
    }

    pub(super) const fn capacity(&self) -> u64 {
        self.capacity
    }

    /// The absolute index of the oldest entry.
    fn oldest(&self) -> u64 {
        self.inserted - self.entries.len() as u64
    }

    /// The entry with an absolute index, unless it was evicted or is not
    /// there yet.
    pub(super) fn get(&self, index: u64) -> Option<&Entry> {
        let offset = index.checked_sub(self.oldest())?;
        self.entries.get(usize::try_from(offset).ok()?)
    }

    /// The entries with their absolute indices, the oldest first.
    pub(super) fn iter(&self) -> impl DoubleEndedIterator<Item = (u64, &Entry)> {
        let oldest = self.oldest();
        let entries = self.entries.iter().enumerate();
        entries.map(move |(offset, entry)| (oldest + offset as u64, entry))
    }

    /// The newest entry with this name and value.
    pub(super) fn find_line(&self, name: &[u8], value: &[u8]) -> Option<u64> {
        let mut entries = self.iter().rev();
        let found = entries.find(|(_, entry)| entry.value() == value && entry.name() == name);
        found.map(|(index, _)| index)
    }

    /// The newest entry with this name.
    pub(super) fn find_name(&self, name: &[u8]) -> Option<u64> {
        let mut entries = self.iter().rev();
        let found = entries.find(|(_, entry)| entry.name() == name);
        found.map(|(index, _)| index)
    }

    /// Changes the capacity and evicts what no longer fits.
    pub(super) fn set_capacity(&mut self, capacity: u64) {
        self.capacity = capacity;
        self.evict_to(capacity);
    }

    /// Evicts what must go for `entry` and adds it. Returns whether it fits
    /// the capacity at all.
    pub(super) fn insert(&mut self, entry: Entry) -> bool {
        let size = entry.size();
        let Some(room) = self.capacity.checked_sub(size) else {
            return false;
        };
        self.evict_to(room);
        self.size += size;
        self.inserted += 1;
        self.entries.push_back(entry);
        true
    }

    fn evict_to(&mut self, size: u64) {
        while self.size > size
            && let Some(entry) = self.entries.pop_front()
        {
            self.size -= entry.size();
        }
    }
}

/// How many entries a table with this capacity can have (MaxEntries, RFC 9204
/// §4.5.1.1).
pub(super) const fn max_entries(capacity: u64) -> u64 {
    capacity / LINE_OVERHEAD as u64
}
