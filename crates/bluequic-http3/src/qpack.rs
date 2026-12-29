//! QPACK, the compression of field sections (RFC 9204).
//!
//! An [`Encoder`] and a [`Decoder`] each work on one direction of the
//! connection. The encoder of one side and the decoder of the other keep the
//! same dynamic table, by instructions on two unidirectional streams. This
//! module takes and gives the bytes of those streams, but does not touch the
//! streams.

mod decoder;
mod encoder;
mod huffman;
mod prefix;
mod static_table;
mod table;

pub(crate) use decoder::{Decoded, Decoder};
pub(crate) use encoder::Encoder;

#[cfg(test)]
mod tests;
