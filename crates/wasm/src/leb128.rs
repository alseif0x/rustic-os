// SPDX-License-Identifier: Apache-2.0
//! Safe, bounded binary cursor and LEB128 decoders for WebAssembly 1.0.

use alloc::string::String;

/// Structural decoding error produced while parsing a `.wasm` binary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    UnexpectedEof,
    InvalidMagic,
    UnsupportedVersion,
    InvalidLeb128,
    InvalidUtf8,
    InvalidSectionId(u8),
    SectionOverrun,
    InvalidValType(u8),
    InvalidBlockType,
    InvalidImportKind(u8),
    InvalidExportKind(u8),
    InvalidLimitsFlag(u8),
    MemoryLimitExceeded,
    TableLimitExceeded,
    InvalidInitExpr,
    InvalidOpcode(u8),
    UnbalancedControlFlow,
    TooManyItems,
}

/// Bounds-checked binary cursor over a WebAssembly module slice.
#[derive(Clone, Copy, Debug)]
pub struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub const fn pos(&self) -> usize {
        self.pos
    }

    pub const fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    pub const fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    pub fn peek_u8(&self) -> Result<u8, DecodeError> {
        self.data
            .get(self.pos)
            .copied()
            .ok_or(DecodeError::UnexpectedEof)
    }

    pub fn read_u8(&mut self) -> Result<u8, DecodeError> {
        let b = self.peek_u8()?;
        self.pos += 1;
        Ok(b)
    }

    pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], DecodeError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(DecodeError::UnexpectedEof)?;
        if end > self.data.len() {
            return Err(DecodeError::UnexpectedEof);
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub fn read_u32_leb(&mut self) -> Result<u32, DecodeError> {
        let mut result: u32 = 0;
        let mut shift: u32 = 0;
        for _ in 0..5 {
            let byte = self.read_u8()?;
            let low = u32::from(byte & 0x7f);
            if shift == 28 && (byte & 0x70) != 0 {
                return Err(DecodeError::InvalidLeb128);
            }
            result |= low << shift;
            if (byte & 0x80) == 0 {
                return Ok(result);
            }
            shift += 7;
        }
        Err(DecodeError::InvalidLeb128)
    }

    pub fn read_i32_leb(&mut self) -> Result<i32, DecodeError> {
        let mut result: i64 = 0;
        let mut shift: u32 = 0;
        for _ in 0..5 {
            let byte = self.read_u8()?;
            result |= i64::from(byte & 0x7f) << shift;
            shift += 7;
            if (byte & 0x80) == 0 {
                if shift < 32 && (byte & 0x40) != 0 {
                    result |= !0i64 << shift;
                } else if shift >= 32 {
                    let sign = (byte & 0x08) != 0;
                    let upper = byte & 0x70;
                    if (!sign && upper != 0) || (sign && upper != 0x70) {
                        return Err(DecodeError::InvalidLeb128);
                    }
                    if sign {
                        result |= !0i64 << 32;
                    }
                }
                return Ok(result as i32);
            }
        }
        Err(DecodeError::InvalidLeb128)
    }

    pub fn read_i64_leb(&mut self) -> Result<i64, DecodeError> {
        let mut result: u64 = 0;
        let mut shift: u32 = 0;
        for _ in 0..10 {
            let byte = self.read_u8()?;
            if shift == 63 {
                let sign = (byte & 0x01) != 0;
                let upper = byte & 0x7e;
                if (!sign && upper != 0) || (sign && upper != 0x7e) || (byte & 0x80) != 0 {
                    return Err(DecodeError::InvalidLeb128);
                }
                result |= u64::from(byte & 0x01) << 63;
                return Ok(result as i64);
            }
            result |= u64::from(byte & 0x7f) << shift;
            shift += 7;
            if (byte & 0x80) == 0 {
                if shift < 64 && (byte & 0x40) != 0 {
                    result |= !0u64 << shift;
                }
                return Ok(result as i64);
            }
        }
        Err(DecodeError::InvalidLeb128)
    }

    pub fn read_f32_le(&mut self) -> Result<f32, DecodeError> {
        let bytes = self.read_bytes(4)?;
        Ok(f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub fn read_f64_le(&mut self) -> Result<f64, DecodeError> {
        let bytes = self.read_bytes(8)?;
        Ok(f64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    pub fn read_name(&mut self) -> Result<String, DecodeError> {
        let len = self.read_u32_leb()? as usize;
        if len > 4096 {
            return Err(DecodeError::TooManyItems);
        }
        let raw = self.read_bytes(len)?;
        let s = core::str::from_utf8(raw).map_err(|_| DecodeError::InvalidUtf8)?;
        Ok(String::from(s))
    }
}
