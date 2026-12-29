//! The encoder of field sections (RFC 9204 §2.1).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use bluequic_core::StreamId;

use super::prefix::{ReadError, Reader, put_integer, put_string};
use super::static_table::{self, Match};
use super::table::{Entry, Table, max_entries};
use crate::error::{Error, ErrorCode};
use crate::fields::Field;

/// How many sections with references to the dynamic table may wait for an
/// acknowledgment. More are encoded without references, so that a peer that
/// never acknowledges does not make this side keep more and more.
const MAX_SECTIONS: usize = 1024;

/// A section that the decoder has not acknowledged.
#[derive(Clone, Copy, Debug)]
struct Section {
    /// Its Required Insert Count.
    required: u64,
    /// The lowest absolute index it refers to.
    lowest: u64,
}

#[derive(Debug)]
pub(crate) struct Encoder {
    /// The largest table this side wants.
    wanted_capacity: u64,
    /// The largest table the peer permits.
    max_capacity: u64,
    max_blocked: u64,
    table: Table,
    /// How many insertions the decoder has (Known Received Count).
    known: u64,
    /// The sections with references that are not acknowledged, the oldest
    /// first.
    sections: BTreeMap<StreamId, VecDeque<Section>>,
    section_count: usize,
    /// How many sections have each `lowest`. What is below all of them can be
    /// evicted.
    lowest: BTreeMap<u64, usize>,
    /// The beginning of an instruction whose rest has not arrived.
    partial: Vec<u8>,
    /// Instructions for the encoder stream.
    output: Vec<u8>,
}

/// What to do with the value of a field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Policy {
    /// Keep it out of all tables, here and at later hops.
    Never,
    /// Do not insert it.
    Literal,
    Index,
}

fn policy(field: &Field<'_>) -> Policy {
    /// Cookies shorter than this could be guessed.
    const SHORT_COOKIE: usize = 20;
    match field.name {
        _ if field.sensitive => Policy::Never,
        "authorization" | "proxy-authorization" => Policy::Never,
        "cookie" if field.value.len() < SHORT_COOKIE => Policy::Never,
        // These rarely repeat.
        ":path" | "age" | "content-length" | "content-range" | "etag" | "if-modified-since"
        | "if-none-match" | "last-modified" | "location" | "set-cookie" => Policy::Literal,
        _ => Policy::Index,
    }
}

const fn decoder_stream_error(reason: &'static str) -> Error {
    Error::new(ErrorCode::QPACK_DECODER_STREAM_ERROR, reason)
}

impl Encoder {
    /// An encoder that uses only the static table until
    /// [`Self::set_peer_limits`].
    pub(crate) fn new(capacity: u32) -> Self {
        Self {
            wanted_capacity: capacity.into(),
            max_capacity: 0,
            max_blocked: 0,
            table: Table::default(),
            known: 0,
            sections: BTreeMap::new(),
            section_count: 0,
            lowest: BTreeMap::new(),
            partial: Vec::new(),
            output: Vec::new(),
        }
    }

    /// Applies the settings of the peer. The capacity changes at most once
    /// from zero.
    pub(crate) fn set_peer_limits(&mut self, max_capacity: u64, max_blocked: u64) {
        self.max_blocked = max_blocked;
        if self.max_capacity == 0 {
            self.max_capacity = max_capacity;
            let capacity = max_capacity.min(self.wanted_capacity);
            // Room for less than one entry is of no use.
            if max_entries(capacity) > 0 {
                self.table.set_capacity(capacity);
                // Set Dynamic Table Capacity.
                put_integer(&mut self.output, 0x20, 5, capacity);
            }
        }
    }

    /// What to send on the encoder stream.
    pub(crate) fn take_output(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.output)
    }

    #[cfg(test)]
    pub(super) const fn table(&self) -> &Table {
        &self.table
    }

    /// Encodes the lines as a field section of the stream, and appends it to
    /// `out`.
    ///
    /// `budget` is how many bytes of instructions the encoder stream takes
    /// right now. More are not made, because an instruction that waits for
    /// flow control could block the very stream that would open it (RFC 9204
    /// §2.1.3).
    pub(crate) fn encode<'a>(
        &mut self,
        id: StreamId,
        lines: impl Iterator<Item = Field<'a>>,
        budget: usize,
        out: &mut Vec<u8>,
    ) {
        let is_dynamic = self.table.capacity() > 0 && self.section_count < MAX_SECTIONS;
        let mut run = Run {
            base: self.table.inserted(),
            may_block: is_dynamic && self.may_block(id),
            is_dynamic,
            draining: self.draining(),
            instructions_end: budget.saturating_add(self.output.len()),
            section: Section {
                required: 0,
                lowest: u64::MAX,
            },
            lines: Vec::new(),
        };
        for line in lines {
            self.encode_line(&mut run, &line);
        }
        let section = run.section;
        if section.required == 0 {
            out.extend_from_slice(&[0, 0]);
        } else {
            let full_range = 2 * max_entries(self.max_capacity);
            put_integer(out, 0, 8, section.required % full_range + 1);
            match run.base.checked_sub(section.required) {
                Some(delta) => put_integer(out, 0, 7, delta),
                None => put_integer(out, 0x80, 7, section.required - run.base - 1),
            }
            self.sections.entry(id).or_default().push_back(section);
            self.section_count += 1;
            *self.lowest.entry(section.lowest).or_default() += 1;
        }
        out.extend_from_slice(&run.lines);
    }

    fn encode_line(&mut self, run: &mut Run, field: &Field<'_>) {
        let (name, value) = (field.name.as_bytes(), field.value);
        let policy = policy(field);
        let in_static = static_table::find(name, value);
        if policy != Policy::Never {
            if let Some(Match::Line(index)) = in_static {
                put_integer(&mut run.lines, 0xc0, 6, index);
                return;
            }
            if run.is_dynamic
                && let Some(index) = self.dynamic_line(run, field, policy, in_static)
            {
                run.refer(index);
                match run.base.checked_sub(index + 1) {
                    Some(relative) => put_integer(&mut run.lines, 0x80, 6, relative),
                    None => put_integer(&mut run.lines, 0x10, 4, index - run.base),
                }
                return;
            }
        }
        let never = policy == Policy::Never;
        match in_static {
            Some(Match::Line(index) | Match::Name(index)) => {
                let flags = 0x50 | if never { 0x20 } else { 0 };
                put_integer(&mut run.lines, flags, 4, index);
            }
            None => match self.usable_name(run, name) {
                Some(index) => {
                    run.refer(index);
                    match run.base.checked_sub(index + 1) {
                        Some(relative) => {
                            let flags = 0x40 | if never { 0x20 } else { 0 };
                            put_integer(&mut run.lines, flags, 4, relative);
                        }
                        None => {
                            let flags = if never { 0x08 } else { 0 };
                            put_integer(&mut run.lines, flags, 3, index - run.base);
                        }
                    }
                }
                None => {
                    let flags = 0x20 | if never { 0x10 } else { 0 };
                    put_string(&mut run.lines, flags, 4, name);
                }
            },
        }
        put_string(&mut run.lines, 0, 8, value);
    }

    /// Whether a section can refer to an entry.
    const fn is_usable(&self, run: &Run, index: u64) -> bool {
        index < self.known || run.may_block
    }

    /// The newest entry with this name that a section can refer to.
    fn usable_name(&self, run: &Run, name: &[u8]) -> Option<u64> {
        let mut entries = self.table.iter().rev();
        entries
            .find(|(index, entry)| {
                run.is_dynamic
                    && *index >= run.draining
                    && self.is_usable(run, *index)
                    && entry.name() == name
            })
            .map(|(index, _)| index)
    }

    /// Finds the line in the dynamic table, or inserts it. Returns its index
    /// if the section can refer to it.
    fn dynamic_line(
        &mut self,
        run: &mut Run,
        field: &Field<'_>,
        policy: Policy,
        in_static: Option<Match>,
    ) -> Option<u64> {
        let (name, value) = (field.name.as_bytes(), field.value);
        if let Some(index) = self.table.find_line(name, value) {
            if index < run.draining {
                // It is about to be evicted. A copy lasts longer.
                let relative = self.table.inserted() - index - 1;
                let mut instruction = Vec::new();
                put_integer(&mut instruction, 0, 5, relative);
                let copy = Entry::new(name, value);
                if let Some(index) = self.insert(run, copy, &instruction)
                    && run.may_block
                {
                    return Some(index);
                }
                // The copy may have replaced it.
                self.table.get(index)?;
            }
            return self.is_usable(run, index).then_some(index);
        }
        if policy != Policy::Index {
            return None;
        }
        let entry = Entry::new(name, value);
        // A large entry would drive out too many others.
        if entry.size() > self.table.capacity() / 4 * 3 {
            return None;
        }
        let mut instruction = Vec::new();
        match in_static {
            Some(Match::Line(index) | Match::Name(index)) => {
                put_integer(&mut instruction, 0xc0, 6, index);
            }
            None => match self.table.find_name(name) {
                Some(index) => {
                    let relative = self.table.inserted() - index - 1;
                    put_integer(&mut instruction, 0x80, 6, relative);
                }
                None => put_string(&mut instruction, 0x40, 6, name),
            },
        }
        put_string(&mut instruction, 0, 8, value);
        let index = self.insert(run, entry, &instruction)?;
        run.may_block.then_some(index)
    }

    /// Inserts an entry if its instruction can be sent and the entries that
    /// must go for it can be evicted (RFC 9204 §2.1.1).
    fn insert(&mut self, run: &Run, entry: Entry, instruction: &[u8]) -> Option<u64> {
        if self.output.len() + instruction.len() > run.instructions_end {
            return None;
        }
        let evictable = self.evictable().min(run.section.lowest);
        let mut free = self.table.capacity() - self.table.size();
        let mut entries = self.table.iter();
        while free < entry.size() {
            let (index, oldest) = entries.next()?;
            if index >= evictable {
                return None;
            }
            free += oldest.size();
        }
        drop(entries);
        let index = self.table.inserted();
        if !self.table.insert(entry) {
            return None;
        }
        self.output.extend_from_slice(instruction);
        Some(index)
    }

    /// Entries below this index can be evicted: the decoder has them, and no
    /// section that it may not have decoded refers to them.
    fn evictable(&self) -> u64 {
        let lowest = self.lowest.first_key_value().map(|(index, _)| *index);
        lowest.map_or(self.known, |lowest| lowest.min(self.known))
    }

    /// The first index to refer to. Older entries are left alone so that they
    /// can be evicted: with the unused space, a quarter of the table (RFC 9204
    /// §2.1.1.1).
    fn draining(&self) -> u64 {
        let target = self.table.capacity() / 4;
        let mut free = self.table.capacity() - self.table.size();
        for (index, entry) in self.table.iter() {
            free += entry.size();
            if free > target {
                return index;
            }
        }
        self.table.inserted()
    }

    /// Whether a section of this stream may refer to entries that the decoder
    /// may not have.
    fn may_block(&self, id: StreamId) -> bool {
        let is_at_risk =
            |sections: &VecDeque<Section>| sections.iter().any(|it| it.required > self.known);
        if self.sections.get(&id).is_some_and(is_at_risk) {
            return true;
        }
        let at_risk = self.sections.values().filter(|it| is_at_risk(it)).count();
        (at_risk as u64) < self.max_blocked
    }

    /// Processes data from the peer's decoder stream (RFC 9204 §4.4).
    pub(crate) fn on_decoder_data(&mut self, data: &[u8]) -> Result<(), Error> {
        let mut partial = core::mem::take(&mut self.partial);
        partial.extend_from_slice(data);
        let mut input = partial.as_slice();
        while let Some(first) = input.first().copied() {
            let mut reader = Reader::new(input);
            let bits = if first & 0x80 != 0 { 7 } else { 6 };
            let value = match reader.integer(bits) {
                Ok(value) => value,
                Err(ReadError::Incomplete) => break,
                Err(_) => return Err(decoder_stream_error("invalid decoder instruction")),
            };
            match first >> 6 {
                0b00 => self.on_increment(value)?,
                0b01 => self.on_cancel(value),
                _ => self.on_acknowledgment(value)?,
            }
            input = reader.rest;
        }
        self.partial = input.to_vec();
        Ok(())
    }

    fn on_increment(&mut self, increment: u64) -> Result<(), Error> {
        // Both are below 2^63.
        let known = self.known + increment;
        if increment == 0 || known > self.table.inserted() {
            return Err(decoder_stream_error("invalid insert count increment"));
        }
        self.known = known;
        Ok(())
    }

    fn on_acknowledgment(&mut self, id: u64) -> Result<(), Error> {
        let id = StreamId::from_u64(id);
        let sections = id.and_then(|id| Some((id, self.sections.get_mut(&id)?)));
        let Some((id, sections)) = sections else {
            return Err(decoder_stream_error("acknowledgment without a section"));
        };
        let section = sections.pop_front();
        if sections.is_empty() {
            self.sections.remove(&id);
        }
        if let Some(section) = section {
            self.known = self.known.max(section.required);
            self.forget(section);
        }
        Ok(())
    }

    fn on_cancel(&mut self, id: u64) {
        let sections = StreamId::from_u64(id).and_then(|id| self.sections.remove(&id));
        for section in sections.into_iter().flatten() {
            self.forget(section);
        }
    }

    fn forget(&mut self, section: Section) {
        self.section_count -= 1;
        if let Some(count) = self.lowest.get_mut(&section.lowest) {
            *count -= 1;
            if *count == 0 {
                self.lowest.remove(&section.lowest);
            }
        }
    }
}

/// The state while one section is encoded.
#[derive(Debug)]
struct Run {
    base: u64,
    /// Whether the section can use the dynamic table.
    is_dynamic: bool,
    /// Whether it may refer to entries that the decoder may not have.
    may_block: bool,
    /// See [`Encoder::draining`].
    draining: u64,
    /// The length that `Encoder::output` may reach.
    instructions_end: usize,
    section: Section,
    lines: Vec<u8>,
}

impl Run {
    fn refer(&mut self, index: u64) {
        self.section.required = self.section.required.max(index + 1);
        self.section.lowest = self.section.lowest.min(index);
    }
}
