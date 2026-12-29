//! The decoder of field sections (RFC 9204 §2.2).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use bluequic_core::StreamId;

use super::prefix::{ReadError, Reader, put_integer};
use super::static_table;
use super::table::{Entry, Table, max_entries};
use crate::error::{Error, ErrorCode};
use crate::fields::LINE_OVERHEAD;

/// What became of a field section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Decoded {
    /// All of its lines went to the sink.
    Done,
    /// It needs entries that have not arrived. [`Decoder::take_unblocked`]
    /// names the stream once they have.
    Blocked,
    /// It is larger than permitted. The stream has to be given up.
    TooLarge,
    /// It has a number beyond what this decoder supports. The stream has to be
    /// given up with QPACK_DECOMPRESSION_FAILED (RFC 9204 §7.4).
    Unsupported,
}

/// Takes the lines of a section: name, value, and whether the value must never
/// be indexed.
pub(crate) type Sink<'a> = dyn FnMut(&[u8], &[u8], bool) + 'a;

#[derive(Debug)]
pub(crate) struct Decoder {
    /// The capacity that the settings permit.
    max_capacity: u64,
    max_blocked: usize,
    table: Table,
    /// How many insertions the encoder knows about (Known Received Count).
    known: u64,
    /// The beginning of an instruction whose rest has not arrived.
    partial: Vec<u8>,
    /// The Required Insert Count of the sections that wait.
    blocked: BTreeMap<StreamId, u64>,
    /// Instructions for the decoder stream.
    output: Vec<u8>,
}

const fn encoder_stream_error(reason: &'static str) -> Error {
    Error::new(ErrorCode::QPACK_ENCODER_STREAM_ERROR, reason)
}

const fn section_error(reason: &'static str) -> Error {
    Error::new(ErrorCode::QPACK_DECOMPRESSION_FAILED, reason)
}

impl Decoder {
    pub(crate) fn new(max_capacity: u32, max_blocked: u32) -> Self {
        Self {
            max_capacity: max_capacity.into(),
            max_blocked: usize::try_from(max_blocked).unwrap_or(usize::MAX),
            table: Table::default(),
            known: 0,
            partial: Vec::new(),
            blocked: BTreeMap::new(),
            output: Vec::new(),
        }
    }

    /// What to send on the decoder stream.
    pub(crate) fn take_output(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.output)
    }

    /// Processes data from the peer's encoder stream.
    pub(crate) fn on_encoder_data(&mut self, data: &[u8]) -> Result<(), Error> {
        let mut partial = core::mem::take(&mut self.partial);
        let mut input = data;
        if !partial.is_empty() {
            partial.extend_from_slice(data);
            input = &partial;
        }
        while !input.is_empty() {
            let mut reader = Reader::new(input);
            match self.instruction(&mut reader) {
                Ok(()) => input = reader.rest,
                Err(InstructionError::Read(ReadError::Incomplete)) => break,
                Err(InstructionError::Read(_)) => {
                    return Err(encoder_stream_error("invalid encoder instruction"));
                }
                Err(InstructionError::Other(reason)) => return Err(encoder_stream_error(reason)),
            }
        }
        // It holds less than one instruction, which `string` bounds.
        self.partial = input.to_vec();
        let new = self.table.inserted() - self.known;
        if new > 0 {
            // Insert Count Increment.
            put_integer(&mut self.output, 0, 6, new);
            self.known = self.table.inserted();
        }
        Ok(())
    }

    /// Carries out one encoder instruction (RFC 9204 §4.3).
    fn instruction(&mut self, reader: &mut Reader<'_>) -> Result<(), InstructionError> {
        let first = reader.peek()?;
        // What an entry can have at most. Without a table, nothing fits.
        let room = self.table.capacity().saturating_sub(LINE_OVERHEAD as u64);
        let room = usize::try_from(room).unwrap_or(usize::MAX);
        let mut name = Vec::new();
        let entry = if first & 0x80 != 0 {
            // Insert with Name Reference.
            let index = reader.integer(6)?;
            if first & 0x40 != 0 {
                let (referenced, _) =
                    static_table::get(index).ok_or(InstructionError::REFERENCE)?;
                name.extend_from_slice(referenced);
            } else {
                name.extend_from_slice(self.relative(index)?.name());
            }
            let mut value = Vec::new();
            reader.string(8, room, &mut value)?;
            Entry::new(&name, &value)
        } else if first & 0x40 != 0 {
            // Insert with Literal Name.
            reader.string(6, room, &mut name)?;
            let mut value = Vec::new();
            reader.string(8, room, &mut value)?;
            Entry::new(&name, &value)
        } else if first & 0x20 != 0 {
            let capacity = reader.integer(5)?;
            if capacity > self.max_capacity {
                return Err(InstructionError::Other("table capacity above the limit"));
            }
            self.table.set_capacity(capacity);
            return Ok(());
        } else {
            // Duplicate.
            let index = reader.integer(5)?;
            self.relative(index)?.clone()
        };
        if self.table.insert(entry) {
            Ok(())
        } else {
            Err(InstructionError::Other("entry larger than the table"))
        }
    }

    /// The entry at an index relative to the last insertion.
    fn relative(&self, index: u64) -> Result<&Entry, InstructionError> {
        let index = self.table.inserted().checked_sub(index + 1);
        index
            .and_then(|index| self.table.get(index))
            .ok_or(InstructionError::REFERENCE)
    }

    /// Removes a stream whose section can now be decoded from those that
    /// wait.
    pub(crate) fn take_unblocked(&mut self) -> Option<StreamId> {
        let inserted = self.table.inserted();
        let mut blocked = self.blocked.iter();
        let id = blocked.find(|(_, required)| **required <= inserted)?.0;
        let id = *id;
        self.blocked.remove(&id);
        Some(id)
    }

    /// Decodes a complete field section of the stream, up to a size of
    /// `max_size` ([`Fields::size`](crate::Fields::size)).
    pub(crate) fn decode(
        &mut self,
        id: StreamId,
        section: &[u8],
        max_size: usize,
        sink: &mut Sink<'_>,
    ) -> Result<Decoded, Error> {
        let mut reader = Reader::new(section);
        let prefix = match self.prefix(&mut reader) {
            Ok(prefix) => prefix,
            Err(error) => return error.into_result(),
        };
        if prefix.required > self.table.inserted() {
            self.blocked.insert(id, prefix.required);
            if self.blocked.len() > self.max_blocked {
                return Err(section_error("too many blocked streams"));
            }
            return Ok(Decoded::Blocked);
        }
        self.blocked.remove(&id);
        let mut room = max_size;
        let (mut name, mut value) = (Vec::new(), Vec::new());
        while !reader.rest.is_empty() {
            let line = self.line(&mut reader, &prefix, room, &mut name, &mut value);
            let (line, sensitive) = match line {
                Ok(line) => line,
                Err(error) => return error.into_result(),
            };
            let size = line.name.len() + line.value.len() + LINE_OVERHEAD;
            let Some(left) = room.checked_sub(size) else {
                return Ok(Decoded::TooLarge);
            };
            room = left;
            sink(line.name, line.value, sensitive);
        }
        if prefix.required > 0 {
            // Section Acknowledgment.
            put_integer(&mut self.output, 0x80, 7, id.into_u64());
            self.known = self.known.max(prefix.required);
        }
        Ok(Decoded::Done)
    }

    /// Reads the prefix of a field section (RFC 9204 §4.5.1).
    fn prefix(&self, reader: &mut Reader<'_>) -> Result<Prefix, SectionError> {
        let encoded = reader.integer(8)?;
        let required = self.required_insert_count(encoded)?;
        let is_negative = reader.peek()? & 0x80 != 0;
        let delta = reader.integer(7)?;
        let base = if is_negative {
            required.checked_sub(delta + 1)
        } else {
            // Both are below 2^63.
            Some(required + delta)
        };
        Ok(Prefix {
            required,
            base: base.ok_or(SectionError::Invalid("negative base"))?,
        })
    }

    /// Recovers the Required Insert Count (RFC 9204 §4.5.1.1).
    fn required_insert_count(&self, encoded: u64) -> Result<u64, SectionError> {
        const ERROR: SectionError = SectionError::Invalid("invalid insert count");
        if encoded == 0 {
            return Ok(0);
        }
        let max_entries = max_entries(self.max_capacity);
        let full_range = 2 * max_entries;
        if encoded > full_range {
            return Err(ERROR);
        }
        let max_value = self.table.inserted() + max_entries;
        let max_wrapped = max_value / full_range * full_range;
        let mut required = max_wrapped + encoded - 1;
        if required > max_value {
            required = required.checked_sub(full_range).ok_or(ERROR)?;
        }
        if required == 0 {
            Err(ERROR)
        } else {
            Ok(required)
        }
    }

    /// Reads one field line (RFC 9204 §4.5.2 to §4.5.6), using `name` and
    /// `value` to hold literals of up to `room` bytes.
    fn line<'a>(
        &'a self,
        reader: &mut Reader<'_>,
        prefix: &Prefix,
        room: usize,
        name: &'a mut Vec<u8>,
        value: &'a mut Vec<u8>,
    ) -> Result<(LineRef<'a>, bool), SectionError> {
        name.clear();
        value.clear();
        let first = reader.peek()?;
        let is_static = |flag| first & flag != 0;
        let (reference, sensitive) = if first & 0x80 != 0 {
            // Indexed Field Line.
            let line = self.before_base(is_static(0x40), reader.integer(6)?, prefix)?;
            return Ok((line, false));
        } else if first & 0x40 != 0 {
            // Literal Field Line with Name Reference.
            let line = self.before_base(is_static(0x10), reader.integer(4)?, prefix)?;
            (Some(line.name), first & 0x20 != 0)
        } else if first & 0x20 != 0 {
            // Literal Field Line with Literal Name.
            reader.string(4, room, name)?;
            (None, first & 0x10 != 0)
        } else if first & 0x10 != 0 {
            // Indexed Field Line with Post-Base Index.
            return Ok((self.after_base(reader.integer(4)?, prefix)?, false));
        } else {
            // Literal Field Line with Post-Base Name Reference.
            let line = self.after_base(reader.integer(3)?, prefix)?;
            (Some(line.name), first & 0x08 != 0)
        };
        reader.string(8, room, value)?;
        let line = LineRef {
            name: reference.unwrap_or(name),
            value,
        };
        Ok((line, sensitive))
    }

    /// A line in the static table, or in the dynamic one before the base.
    fn before_base(
        &self,
        is_static: bool,
        index: u64,
        prefix: &Prefix,
    ) -> Result<LineRef<'_>, SectionError> {
        if is_static {
            let (name, value) = static_table::get(index).ok_or(SectionError::REFERENCE)?;
            return Ok(LineRef { name, value });
        }
        let index = prefix.base.checked_sub(index + 1);
        self.dynamic(index.ok_or(SectionError::REFERENCE)?, prefix)
    }

    fn after_base(&self, index: u64, prefix: &Prefix) -> Result<LineRef<'_>, SectionError> {
        // Both are below 2^63.
        self.dynamic(prefix.base + index, prefix)
    }

    fn dynamic(&self, index: u64, prefix: &Prefix) -> Result<LineRef<'_>, SectionError> {
        let entry = self.table.get(index);
        let entry = entry.filter(|_| index < prefix.required);
        let entry = entry.ok_or(SectionError::REFERENCE)?;
        Ok(LineRef {
            name: entry.name(),
            value: entry.value(),
        })
    }

    /// Notes that nothing more is decoded for a stream although it did not
    /// end, or that it had a section that was not decoded (RFC 9204
    /// §2.2.2.2).
    pub(crate) fn cancel(&mut self, id: StreamId) {
        self.blocked.remove(&id);
        if self.max_capacity > 0 {
            // Stream Cancellation.
            put_integer(&mut self.output, 0x40, 6, id.into_u64());
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Prefix {
    /// The Required Insert Count.
    required: u64,
    base: u64,
}

#[derive(Clone, Copy, Debug)]
struct LineRef<'a> {
    name: &'a [u8],
    value: &'a [u8],
}

/// Why an instruction was not carried out.
#[derive(Clone, Copy, Debug)]
enum InstructionError {
    Read(ReadError),
    Other(&'static str),
}

impl InstructionError {
    const REFERENCE: Self = Self::Other("reference to an entry that is not in the table");
}

impl From<ReadError> for InstructionError {
    fn from(error: ReadError) -> Self {
        Self::Read(error)
    }
}

/// Why a section was not decoded.
#[derive(Clone, Copy, Debug)]
enum SectionError {
    Invalid(&'static str),
    TooLarge,
    Unsupported,
}

impl SectionError {
    const REFERENCE: Self = Self::Invalid("reference to an entry that is not in the table");

    fn into_result(self) -> Result<Decoded, Error> {
        match self {
            Self::Invalid(reason) => Err(section_error(reason)),
            Self::TooLarge => Ok(Decoded::TooLarge),
            Self::Unsupported => Ok(Decoded::Unsupported),
        }
    }
}

impl From<ReadError> for SectionError {
    fn from(error: ReadError) -> Self {
        match error {
            ReadError::Incomplete => Self::Invalid("field section ends inside a line"),
            ReadError::Invalid => Self::Invalid("invalid Huffman code"),
            ReadError::TooLong => Self::TooLarge,
            ReadError::TooLarge => Self::Unsupported,
        }
    }
}
