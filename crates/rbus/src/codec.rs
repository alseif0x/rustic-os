// SPDX-License-Identifier: Apache-2.0
//! Bounded little-endian binary reader and writer primitives for shared-VMO payloads.

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::RBusError;

/// Maximum serialized payload size accepted by the binary VMO codecs (1 MiB).
pub const MAX_WIRE_PAYLOAD_BYTES: usize = 1024 * 1024;
/// Maximum number of items in a single encoded list, map, schema, or audit batch.
pub const MAX_COLLECTION_ITEMS: usize = 4096;
/// Maximum UTF-8 byte length of a single encoded string field (128 KiB).
pub const MAX_STRING_BYTES: usize = 131_072;
/// Maximum raw byte length of a single [`crate::wire::Value::Bytes`] field (256 KiB).
pub const MAX_BYTES_LEN: usize = 262_144;
/// Maximum structural nesting depth permitted for recursive [`crate::wire::Value`] trees.
pub const MAX_VALUE_DEPTH: usize = 32;

/// Bounded little-endian binary serializer writing into an owned byte buffer.
pub(crate) struct BinaryWriter {
    buf: Vec<u8>,
}

impl BinaryWriter {
    pub(crate) fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub(crate) fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    fn ensure_room(&self, additional: usize) -> Result<(), RBusError> {
        let total = self
            .buf
            .len()
            .checked_add(additional)
            .ok_or(RBusError::TooLarge)?;
        if total > MAX_WIRE_PAYLOAD_BYTES {
            return Err(RBusError::TooLarge);
        }
        Ok(())
    }

    pub(crate) fn write_raw(&mut self, bytes: &[u8]) -> Result<(), RBusError> {
        self.ensure_room(bytes.len())?;
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    pub(crate) fn write_u8(&mut self, value: u8) -> Result<(), RBusError> {
        self.ensure_room(1)?;
        self.buf.push(value);
        Ok(())
    }

    pub(crate) fn write_bool(&mut self, value: bool) -> Result<(), RBusError> {
        self.write_u8(u8::from(value))
    }

    pub(crate) fn write_u16(&mut self, value: u16) -> Result<(), RBusError> {
        self.write_raw(&value.to_le_bytes())
    }

    pub(crate) fn write_u32(&mut self, value: u32) -> Result<(), RBusError> {
        self.write_raw(&value.to_le_bytes())
    }

    pub(crate) fn write_u64(&mut self, value: u64) -> Result<(), RBusError> {
        self.write_raw(&value.to_le_bytes())
    }

    pub(crate) fn write_count(&mut self, count: usize) -> Result<(), RBusError> {
        if count > MAX_COLLECTION_ITEMS {
            return Err(RBusError::TooLarge);
        }
        let raw = u32::try_from(count).map_err(|_| RBusError::TooLarge)?;
        self.write_u32(raw)
    }

    pub(crate) fn write_str(&mut self, value: &str) -> Result<(), RBusError> {
        if value.len() > MAX_STRING_BYTES {
            return Err(RBusError::TooLarge);
        }
        let len = u32::try_from(value.len()).map_err(|_| RBusError::TooLarge)?;
        self.ensure_room(4 + value.len())?;
        self.buf.extend_from_slice(&len.to_le_bytes());
        self.buf.extend_from_slice(value.as_bytes());
        Ok(())
    }

    pub(crate) fn write_bytes(&mut self, value: &[u8]) -> Result<(), RBusError> {
        if value.len() > MAX_BYTES_LEN {
            return Err(RBusError::TooLarge);
        }
        let len = u32::try_from(value.len()).map_err(|_| RBusError::TooLarge)?;
        self.ensure_room(4 + value.len())?;
        self.buf.extend_from_slice(&len.to_le_bytes());
        self.buf.extend_from_slice(value);
        Ok(())
    }

    pub(crate) fn write_opt_u64(&mut self, value: Option<u64>) -> Result<(), RBusError> {
        match value {
            None => self.write_u8(0),
            Some(v) => {
                self.write_u8(1)?;
                self.write_u64(v)
            }
        }
    }

    pub(crate) fn write_opt_str(&mut self, value: Option<&str>) -> Result<(), RBusError> {
        match value {
            None => self.write_u8(0),
            Some(s) => {
                self.write_u8(1)?;
                self.write_str(s)
            }
        }
    }
}

/// Bounded little-endian binary deserializer guarding against truncation and OOM bombs.
pub(crate) struct BinaryReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BinaryReader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Result<Self, RBusError> {
        if buf.len() > MAX_WIRE_PAYLOAD_BYTES {
            return Err(RBusError::TooLarge);
        }
        Ok(Self { buf, pos: 0 })
    }

    pub(crate) fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub(crate) fn finish(self) -> Result<(), RBusError> {
        if self.pos != self.buf.len() {
            return Err(RBusError::ParseError);
        }
        Ok(())
    }

    pub(crate) fn read_exact(&mut self, len: usize) -> Result<&'a [u8], RBusError> {
        let end = self.pos.checked_add(len).ok_or(RBusError::ParseError)?;
        if end > self.buf.len() {
            return Err(RBusError::ParseError);
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub(crate) fn read_u8(&mut self) -> Result<u8, RBusError> {
        let slice = self.read_exact(1)?;
        Ok(slice[0])
    }

    pub(crate) fn read_bool(&mut self) -> Result<bool, RBusError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(RBusError::ParseError),
        }
    }

    pub(crate) fn read_u16(&mut self) -> Result<u16, RBusError> {
        let slice = self.read_exact(2)?;
        Ok(u16::from_le_bytes([slice[0], slice[1]]))
    }

    pub(crate) fn read_u32(&mut self) -> Result<u32, RBusError> {
        let slice = self.read_exact(4)?;
        Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    pub(crate) fn read_u64(&mut self) -> Result<u64, RBusError> {
        let slice = self.read_exact(8)?;
        Ok(u64::from_le_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]))
    }

    /// Reads an item count while verifying both [`MAX_COLLECTION_ITEMS`] and that the
    /// remaining buffer contains at least `count * min_item_bytes` bytes before allocation.
    pub(crate) fn read_count(&mut self, min_item_bytes: usize) -> Result<usize, RBusError> {
        let raw = self.read_u32()?;
        let count = usize::try_from(raw).map_err(|_| RBusError::TooLarge)?;
        if count > MAX_COLLECTION_ITEMS {
            return Err(RBusError::TooLarge);
        }
        let min_bytes = count
            .checked_mul(min_item_bytes)
            .ok_or(RBusError::TooLarge)?;
        if min_bytes > self.remaining() {
            return Err(RBusError::ParseError);
        }
        Ok(count)
    }

    pub(crate) fn read_str(&mut self) -> Result<String, RBusError> {
        let raw_len = self.read_u32()?;
        let len = usize::try_from(raw_len).map_err(|_| RBusError::TooLarge)?;
        if len > MAX_STRING_BYTES {
            return Err(RBusError::TooLarge);
        }
        let bytes = self.read_exact(len)?;
        let text = core::str::from_utf8(bytes).map_err(|_| RBusError::ParseError)?;
        Ok(String::from(text))
    }

    pub(crate) fn read_bytes(&mut self) -> Result<Vec<u8>, RBusError> {
        let raw_len = self.read_u32()?;
        let len = usize::try_from(raw_len).map_err(|_| RBusError::TooLarge)?;
        if len > MAX_BYTES_LEN {
            return Err(RBusError::TooLarge);
        }
        let bytes = self.read_exact(len)?;
        Ok(bytes.to_vec())
    }

    pub(crate) fn read_opt_u64(&mut self) -> Result<Option<u64>, RBusError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_u64()?)),
            _ => Err(RBusError::ParseError),
        }
    }

    pub(crate) fn read_opt_str(&mut self) -> Result<Option<String>, RBusError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_str()?)),
            _ => Err(RBusError::ParseError),
        }
    }
}
