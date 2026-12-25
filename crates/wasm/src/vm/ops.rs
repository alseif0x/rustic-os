// SPDX-License-Identifier: Apache-2.0
//! WebAssembly 1.0, sign-extension, saturating-truncation, and bulk-memory instruction execution.
//!
//! Pure `#![no_std]` + `#![forbid(unsafe_code)]` with exact IEEE-754 scalar rounding/sqrt
//! helpers and strict bounds checks on every linear-memory access.

use alloc::vec::Vec;

use crate::{leb128::Cursor, module::DataSegment};

use super::{Trap, Val, mem_slice, mem_slice_mut, pop_f32, pop_f64, pop_i32, pop_i64, push_val};

const TWO_POW_63_F32: f32 = 9_223_372_036_854_775_808.0;
const TWO_POW_64_F32: f32 = 18_446_744_073_709_551_616.0;
const TWO_POW_63_F64: f64 = 9_223_372_036_854_775_808.0;
const TWO_POW_64_F64: f64 = 18_446_744_073_709_551_616.0;

pub(super) fn exec_load(op: u8, memory: &[u8], addr: usize) -> Result<Val, Trap> {
    Ok(match op {
        0x28 => {
            let b = mem_slice(memory, addr, 4)?;
            Val::I32(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        }
        0x29 => {
            let b = mem_slice(memory, addr, 8)?;
            Val::I64(i64::from_le_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ]))
        }
        0x2a => {
            let b = mem_slice(memory, addr, 4)?;
            Val::F32(f32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        }
        0x2b => {
            let b = mem_slice(memory, addr, 8)?;
            Val::F64(f64::from_le_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ]))
        }
        0x2c => Val::I32(i32::from(mem_slice(memory, addr, 1)?[0] as i8)),
        0x2d => Val::I32(i32::from(mem_slice(memory, addr, 1)?[0])),
        0x2e => {
            let b = mem_slice(memory, addr, 2)?;
            Val::I32(i32::from(i16::from_le_bytes([b[0], b[1]])))
        }
        0x2f => {
            let b = mem_slice(memory, addr, 2)?;
            Val::I32(i32::from(u16::from_le_bytes([b[0], b[1]])))
        }
        0x30 => Val::I64(i64::from(mem_slice(memory, addr, 1)?[0] as i8)),
        0x31 => Val::I64(i64::from(mem_slice(memory, addr, 1)?[0])),
        0x32 => {
            let b = mem_slice(memory, addr, 2)?;
            Val::I64(i64::from(i16::from_le_bytes([b[0], b[1]])))
        }
        0x33 => {
            let b = mem_slice(memory, addr, 2)?;
            Val::I64(i64::from(u16::from_le_bytes([b[0], b[1]])))
        }
        0x34 => {
            let b = mem_slice(memory, addr, 4)?;
            Val::I64(i64::from(i32::from_le_bytes([b[0], b[1], b[2], b[3]])))
        }
        0x35 => {
            let b = mem_slice(memory, addr, 4)?;
            Val::I64(i64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])))
        }
        other => return Err(Trap::UnsupportedOpcode(other)),
    })
}

pub(super) fn exec_store(op: u8, memory: &mut [u8], addr: usize, val: Val) -> Result<(), Trap> {
    match op {
        0x36 => mem_slice_mut(memory, addr, 4)?.copy_from_slice(&val.as_i32()?.to_le_bytes()),
        0x37 => mem_slice_mut(memory, addr, 8)?.copy_from_slice(&val.as_i64()?.to_le_bytes()),
        0x38 => mem_slice_mut(memory, addr, 4)?.copy_from_slice(&val.as_f32()?.to_le_bytes()),
        0x39 => mem_slice_mut(memory, addr, 8)?.copy_from_slice(&val.as_f64()?.to_le_bytes()),
        0x3a => mem_slice_mut(memory, addr, 1)?[0] = val.as_i32()? as u8,
        0x3b => {
            mem_slice_mut(memory, addr, 2)?.copy_from_slice(&(val.as_i32()? as u16).to_le_bytes())
        }
        0x3c => mem_slice_mut(memory, addr, 1)?[0] = val.as_i64()? as u8,
        0x3d => {
            mem_slice_mut(memory, addr, 2)?.copy_from_slice(&(val.as_i64()? as u16).to_le_bytes())
        }
        0x3e => {
            mem_slice_mut(memory, addr, 4)?.copy_from_slice(&(val.as_i64()? as u32).to_le_bytes())
        }
        other => return Err(Trap::UnsupportedOpcode(other)),
    }
    Ok(())
}

pub(super) fn exec_fc_prefix(
    sub: u32,
    cur: &mut Cursor<'_>,
    vstack: &mut Vec<Val>,
    memory: &mut [u8],
    data_segments: &[DataSegment],
    dropped_data: &mut [bool],
) -> Result<(), Trap> {
    match sub {
        0 => {
            // i32.trunc_sat_f32_s
            let x = pop_f32(vstack)?;
            let r = if x.is_nan() {
                0
            } else if x >= 2_147_483_648.0 {
                i32::MAX
            } else if x <= -2_147_483_648.0 {
                i32::MIN
            } else {
                x as i32
            };
            push_val(vstack, Val::I32(r))
        }
        1 => {
            // i32.trunc_sat_f32_u
            let x = pop_f32(vstack)?;
            let r = if x.is_nan() || x <= 0.0 {
                0u32
            } else if x >= 4_294_967_296.0 {
                u32::MAX
            } else {
                x as u32
            };
            push_val(vstack, Val::I32(r as i32))
        }
        2 => {
            // i32.trunc_sat_f64_s
            let x = pop_f64(vstack)?;
            let r = if x.is_nan() {
                0
            } else if x >= 2_147_483_647.0 {
                i32::MAX
            } else if x <= -2_147_483_648.0 {
                i32::MIN
            } else {
                x as i32
            };
            push_val(vstack, Val::I32(r))
        }
        3 => {
            // i32.trunc_sat_f64_u
            let x = pop_f64(vstack)?;
            let r = if x.is_nan() || x <= 0.0 {
                0u32
            } else if x >= 4_294_967_296.0 {
                u32::MAX
            } else {
                x as u32
            };
            push_val(vstack, Val::I32(r as i32))
        }
        4 => {
            // i64.trunc_sat_f32_s
            let x = pop_f32(vstack)?;
            let r = if x.is_nan() {
                0
            } else if x >= TWO_POW_63_F32 {
                i64::MAX
            } else if x <= -TWO_POW_63_F32 {
                i64::MIN
            } else {
                x as i64
            };
            push_val(vstack, Val::I64(r))
        }
        5 => {
            // i64.trunc_sat_f32_u
            let x = pop_f32(vstack)?;
            let r = if x.is_nan() || x <= 0.0 {
                0u64
            } else if x >= TWO_POW_64_F32 {
                u64::MAX
            } else {
                x as u64
            };
            push_val(vstack, Val::I64(r as i64))
        }
        6 => {
            // i64.trunc_sat_f64_s
            let x = pop_f64(vstack)?;
            let r = if x.is_nan() {
                0
            } else if x >= TWO_POW_63_F64 {
                i64::MAX
            } else if x <= -TWO_POW_63_F64 {
                i64::MIN
            } else {
                x as i64
            };
            push_val(vstack, Val::I64(r))
        }
        7 => {
            // i64.trunc_sat_f64_u
            let x = pop_f64(vstack)?;
            let r = if x.is_nan() || x <= 0.0 {
                0u64
            } else if x >= TWO_POW_64_F64 {
                u64::MAX
            } else {
                x as u64
            };
            push_val(vstack, Val::I64(r as i64))
        }
        8 => {
            // memory.init seg_idx, mem_idx
            let seg_idx = cur.read_u32_leb().map_err(|_| Trap::MalformedBytecode)? as usize;
            let _mem_idx = cur.read_u8().map_err(|_| Trap::MalformedBytecode)?;
            let len = pop_i32(vstack)? as u32 as usize;
            let src = pop_i32(vstack)? as u32 as usize;
            let dst = pop_i32(vstack)? as u32 as usize;
            let seg = data_segments.get(seg_idx).ok_or(Trap::MalformedBytecode)?;
            let seg_bytes: &[u8] = if *dropped_data.get(seg_idx).unwrap_or(&true) {
                &[]
            } else {
                &seg.data
            };
            let src_end = src.checked_add(len).ok_or(Trap::MemoryOutOfBounds)?;
            let dst_end = dst.checked_add(len).ok_or(Trap::MemoryOutOfBounds)?;
            if src_end > seg_bytes.len() || dst_end > memory.len() {
                return Err(Trap::MemoryOutOfBounds);
            }
            memory[dst..dst_end].copy_from_slice(&seg_bytes[src..src_end]);
            Ok(())
        }
        9 => {
            // data.drop seg_idx
            let seg_idx = cur.read_u32_leb().map_err(|_| Trap::MalformedBytecode)? as usize;
            let slot = dropped_data
                .get_mut(seg_idx)
                .ok_or(Trap::MalformedBytecode)?;
            *slot = true;
            Ok(())
        }
        10 => {
            // memory.copy
            let _dst_mem = cur.read_u8().map_err(|_| Trap::MalformedBytecode)?;
            let _src_mem = cur.read_u8().map_err(|_| Trap::MalformedBytecode)?;
            let len = pop_i32(vstack)? as u32 as usize;
            let src = pop_i32(vstack)? as u32 as usize;
            let dst = pop_i32(vstack)? as u32 as usize;
            let src_end = src.checked_add(len).ok_or(Trap::MemoryOutOfBounds)?;
            let dst_end = dst.checked_add(len).ok_or(Trap::MemoryOutOfBounds)?;
            if src_end > memory.len() || dst_end > memory.len() {
                return Err(Trap::MemoryOutOfBounds);
            }
            memory.copy_within(src..src_end, dst);
            Ok(())
        }
        11 => {
            // memory.fill
            let _mem = cur.read_u8().map_err(|_| Trap::MalformedBytecode)?;
            let len = pop_i32(vstack)? as u32 as usize;
            let byte = pop_i32(vstack)? as u8;
            let dst = pop_i32(vstack)? as u32 as usize;
            let dst_end = dst.checked_add(len).ok_or(Trap::MemoryOutOfBounds)?;
            if dst_end > memory.len() {
                return Err(Trap::MemoryOutOfBounds);
            }
            memory[dst..dst_end].fill(byte);
            Ok(())
        }
        _ => Err(Trap::UnsupportedOpcode(0xfc)),
    }
}

pub(super) fn exec_numeric(op: u8, vstack: &mut Vec<Val>) -> Result<(), Trap> {
    let out = match op {
        // i32 comparisons
        0x45 => Val::I32(i32::from(pop_i32(vstack)? == 0)),
        0x46 => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            Val::I32(i32::from(a == b))
        }
        0x47 => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            Val::I32(i32::from(a != b))
        }
        0x48 => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            Val::I32(i32::from(a < b))
        }
        0x49 => {
            let (b, a) = (pop_i32(vstack)? as u32, pop_i32(vstack)? as u32);
            Val::I32(i32::from(a < b))
        }
        0x4a => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            Val::I32(i32::from(a > b))
        }
        0x4b => {
            let (b, a) = (pop_i32(vstack)? as u32, pop_i32(vstack)? as u32);
            Val::I32(i32::from(a > b))
        }
        0x4c => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            Val::I32(i32::from(a <= b))
        }
        0x4d => {
            let (b, a) = (pop_i32(vstack)? as u32, pop_i32(vstack)? as u32);
            Val::I32(i32::from(a <= b))
        }
        0x4e => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            Val::I32(i32::from(a >= b))
        }
        0x4f => {
            let (b, a) = (pop_i32(vstack)? as u32, pop_i32(vstack)? as u32);
            Val::I32(i32::from(a >= b))
        }

        // i64 comparisons
        0x50 => Val::I32(i32::from(pop_i64(vstack)? == 0)),
        0x51 => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            Val::I32(i32::from(a == b))
        }
        0x52 => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            Val::I32(i32::from(a != b))
        }
        0x53 => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            Val::I32(i32::from(a < b))
        }
        0x54 => {
            let (b, a) = (pop_i64(vstack)? as u64, pop_i64(vstack)? as u64);
            Val::I32(i32::from(a < b))
        }
        0x55 => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            Val::I32(i32::from(a > b))
        }
        0x56 => {
            let (b, a) = (pop_i64(vstack)? as u64, pop_i64(vstack)? as u64);
            Val::I32(i32::from(a > b))
        }
        0x57 => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            Val::I32(i32::from(a <= b))
        }
        0x58 => {
            let (b, a) = (pop_i64(vstack)? as u64, pop_i64(vstack)? as u64);
            Val::I32(i32::from(a <= b))
        }
        0x59 => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            Val::I32(i32::from(a >= b))
        }
        0x5a => {
            let (b, a) = (pop_i64(vstack)? as u64, pop_i64(vstack)? as u64);
            Val::I32(i32::from(a >= b))
        }

        // f32 comparisons
        0x5b => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::I32(i32::from(a == b))
        }
        0x5c => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::I32(i32::from(a != b))
        }
        0x5d => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::I32(i32::from(a < b))
        }
        0x5e => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::I32(i32::from(a > b))
        }
        0x5f => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::I32(i32::from(a <= b))
        }
        0x60 => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::I32(i32::from(a >= b))
        }

        // f64 comparisons
        0x61 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::I32(i32::from(a == b))
        }
        0x62 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::I32(i32::from(a != b))
        }
        0x63 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::I32(i32::from(a < b))
        }
        0x64 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::I32(i32::from(a > b))
        }
        0x65 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::I32(i32::from(a <= b))
        }
        0x66 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::I32(i32::from(a >= b))
        }

        // i32 arithmetic & bitwise
        0x67 => Val::I32(pop_i32(vstack)?.leading_zeros() as i32),
        0x68 => Val::I32(pop_i32(vstack)?.trailing_zeros() as i32),
        0x69 => Val::I32(pop_i32(vstack)?.count_ones() as i32),
        0x6a => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            Val::I32(a.wrapping_add(b))
        }
        0x6b => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            Val::I32(a.wrapping_sub(b))
        }
        0x6c => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            Val::I32(a.wrapping_mul(b))
        }
        0x6d => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            if b == 0 {
                return Err(Trap::IntegerDivideByZero);
            }
            if a == i32::MIN && b == -1 {
                return Err(Trap::IntegerOverflow);
            }
            Val::I32(a.wrapping_div(b))
        }
        0x6e => {
            let (b, a) = (pop_i32(vstack)? as u32, pop_i32(vstack)? as u32);
            if b == 0 {
                return Err(Trap::IntegerDivideByZero);
            }
            Val::I32((a / b) as i32)
        }
        0x6f => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            if b == 0 {
                return Err(Trap::IntegerDivideByZero);
            }
            Val::I32(if a == i32::MIN && b == -1 {
                0
            } else {
                a.wrapping_rem(b)
            })
        }
        0x70 => {
            let (b, a) = (pop_i32(vstack)? as u32, pop_i32(vstack)? as u32);
            if b == 0 {
                return Err(Trap::IntegerDivideByZero);
            }
            Val::I32((a % b) as i32)
        }
        0x71 => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            Val::I32(a & b)
        }
        0x72 => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            Val::I32(a | b)
        }
        0x73 => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            Val::I32(a ^ b)
        }
        0x74 => {
            let (b, a) = (pop_i32(vstack)? as u32, pop_i32(vstack)?);
            Val::I32(a.wrapping_shl(b))
        }
        0x75 => {
            let (b, a) = (pop_i32(vstack)? as u32, pop_i32(vstack)?);
            Val::I32(a.wrapping_shr(b))
        }
        0x76 => {
            let (b, a) = (pop_i32(vstack)? as u32, pop_i32(vstack)? as u32);
            Val::I32(a.wrapping_shr(b) as i32)
        }
        0x77 => {
            let (b, a) = (pop_i32(vstack)? as u32, pop_i32(vstack)? as u32);
            Val::I32(a.rotate_left(b) as i32)
        }
        0x78 => {
            let (b, a) = (pop_i32(vstack)? as u32, pop_i32(vstack)? as u32);
            Val::I32(a.rotate_right(b) as i32)
        }

        // i64 arithmetic & bitwise
        0x79 => Val::I64(i64::from(pop_i64(vstack)?.leading_zeros())),
        0x7a => Val::I64(i64::from(pop_i64(vstack)?.trailing_zeros())),
        0x7b => Val::I64(i64::from(pop_i64(vstack)?.count_ones())),
        0x7c => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            Val::I64(a.wrapping_add(b))
        }
        0x7d => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            Val::I64(a.wrapping_sub(b))
        }
        0x7e => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            Val::I64(a.wrapping_mul(b))
        }
        0x7f => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            if b == 0 {
                return Err(Trap::IntegerDivideByZero);
            }
            if a == i64::MIN && b == -1 {
                return Err(Trap::IntegerOverflow);
            }
            Val::I64(a.wrapping_div(b))
        }
        0x80 => {
            let (b, a) = (pop_i64(vstack)? as u64, pop_i64(vstack)? as u64);
            if b == 0 {
                return Err(Trap::IntegerDivideByZero);
            }
            Val::I64((a / b) as i64)
        }
        0x81 => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            if b == 0 {
                return Err(Trap::IntegerDivideByZero);
            }
            Val::I64(if a == i64::MIN && b == -1 {
                0
            } else {
                a.wrapping_rem(b)
            })
        }
        0x82 => {
            let (b, a) = (pop_i64(vstack)? as u64, pop_i64(vstack)? as u64);
            if b == 0 {
                return Err(Trap::IntegerDivideByZero);
            }
            Val::I64((a % b) as i64)
        }
        0x83 => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            Val::I64(a & b)
        }
        0x84 => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            Val::I64(a | b)
        }
        0x85 => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            Val::I64(a ^ b)
        }
        0x86 => {
            let (b, a) = (pop_i64(vstack)? as u32, pop_i64(vstack)?);
            Val::I64(a.wrapping_shl(b))
        }
        0x87 => {
            let (b, a) = (pop_i64(vstack)? as u32, pop_i64(vstack)?);
            Val::I64(a.wrapping_shr(b))
        }
        0x88 => {
            let (b, a) = (pop_i64(vstack)? as u32, pop_i64(vstack)? as u64);
            Val::I64(a.wrapping_shr(b) as i64)
        }
        0x89 => {
            let (b, a) = (pop_i64(vstack)? as u32, pop_i64(vstack)? as u64);
            Val::I64(a.rotate_left(b) as i64)
        }
        0x8a => {
            let (b, a) = (pop_i64(vstack)? as u32, pop_i64(vstack)? as u64);
            Val::I64(a.rotate_right(b) as i64)
        }

        // f32 arithmetic (complete WebAssembly 1.0, pure core no_std)
        0x8b => Val::F32(f32::from_bits(pop_f32(vstack)?.to_bits() & 0x7fff_ffff)),
        0x8c => Val::F32(-pop_f32(vstack)?),
        0x8d => Val::F32(ceil_f32(pop_f32(vstack)?)),
        0x8e => Val::F32(floor_f32(pop_f32(vstack)?)),
        0x8f => Val::F32(trunc_f32(pop_f32(vstack)?)),
        0x90 => Val::F32(nearest_f32(pop_f32(vstack)?)),
        0x91 => Val::F32(sqrt_f32(pop_f32(vstack)?)),
        0x92 => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::F32(a + b)
        }
        0x93 => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::F32(a - b)
        }
        0x94 => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::F32(a * b)
        }
        0x95 => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::F32(a / b)
        }
        0x96 => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::F32(f32_min(a, b))
        }
        0x97 => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::F32(f32_max(a, b))
        }
        0x98 => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::F32(f32::from_bits(
                (a.to_bits() & 0x7fff_ffff) | (b.to_bits() & 0x8000_0000),
            ))
        }

        // f64 arithmetic (complete WebAssembly 1.0, pure core no_std)
        0x99 => Val::F64(f64::from_bits(
            pop_f64(vstack)?.to_bits() & 0x7fff_ffff_ffff_ffff,
        )),
        0x9a => Val::F64(-pop_f64(vstack)?),
        0x9b => Val::F64(ceil_f64(pop_f64(vstack)?)),
        0x9c => Val::F64(floor_f64(pop_f64(vstack)?)),
        0x9d => Val::F64(trunc_f64(pop_f64(vstack)?)),
        0x9e => Val::F64(nearest_f64(pop_f64(vstack)?)),
        0x9f => Val::F64(sqrt_f64(pop_f64(vstack)?)),
        0xa0 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::F64(a + b)
        }
        0xa1 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::F64(a - b)
        }
        0xa2 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::F64(a * b)
        }
        0xa3 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::F64(a / b)
        }
        0xa4 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::F64(f64_min(a, b))
        }
        0xa5 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::F64(f64_max(a, b))
        }
        0xa6 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::F64(f64::from_bits(
                (a.to_bits() & 0x7fff_ffff_ffff_ffff) | (b.to_bits() & 0x8000_0000_0000_0000),
            ))
        }

        // Conversions & sign-extensions (complete WebAssembly 1.0 + sign-extension)
        0xa7 => Val::I32(pop_i64(vstack)? as i32),
        0xa8 => {
            let x = pop_f32(vstack)?;
            if x.is_nan() || !(-2_147_483_648.0..2_147_483_648.0).contains(&x) {
                return Err(Trap::InvalidConversion);
            }
            Val::I32(x as i32)
        }
        0xa9 => {
            let x = pop_f32(vstack)?;
            if x.is_nan() || !(0.0..4_294_967_296.0).contains(&x) {
                return Err(Trap::InvalidConversion);
            }
            Val::I32((x as u32) as i32)
        }
        0xaa => {
            let x = pop_f64(vstack)?;
            if x.is_nan() || !(-2_147_483_649.0..2_147_483_648.0).contains(&x) {
                return Err(Trap::InvalidConversion);
            }
            Val::I32(x as i32)
        }
        0xab => {
            let x = pop_f64(vstack)?;
            if x.is_nan() || !(-1.0..4_294_967_296.0).contains(&x) {
                return Err(Trap::InvalidConversion);
            }
            Val::I32((x as u32) as i32)
        }
        0xac => Val::I64(i64::from(pop_i32(vstack)?)),
        0xad => Val::I64(i64::from(pop_i32(vstack)? as u32)),
        0xae => {
            // i64.trunc_f32_s
            let x = pop_f32(vstack)?;
            if x.is_nan() || x >= TWO_POW_63_F32 || x < -TWO_POW_63_F32 {
                return Err(Trap::InvalidConversion);
            }
            Val::I64(x as i64)
        }
        0xaf => {
            // i64.trunc_f32_u
            let x = pop_f32(vstack)?;
            if x.is_nan() || x >= TWO_POW_64_F32 || x <= -1.0 {
                return Err(Trap::InvalidConversion);
            }
            Val::I64((x as u64) as i64)
        }
        0xb0 => {
            // i64.trunc_f64_s
            let x = pop_f64(vstack)?;
            if x.is_nan() || x >= TWO_POW_63_F64 || x < -TWO_POW_63_F64 {
                return Err(Trap::InvalidConversion);
            }
            Val::I64(x as i64)
        }
        0xb1 => {
            // i64.trunc_f64_u
            let x = pop_f64(vstack)?;
            if x.is_nan() || x >= TWO_POW_64_F64 || x <= -1.0 {
                return Err(Trap::InvalidConversion);
            }
            Val::I64((x as u64) as i64)
        }
        0xb2 => Val::F32(pop_i32(vstack)? as f32),
        0xb3 => Val::F32((pop_i32(vstack)? as u32) as f32),
        0xb4 => Val::F32(pop_i64(vstack)? as f32),
        0xb5 => Val::F32((pop_i64(vstack)? as u64) as f32),
        0xb6 => Val::F32(pop_f64(vstack)? as f32),
        0xb7 => Val::F64(f64::from(pop_i32(vstack)?)),
        0xb8 => Val::F64(f64::from(pop_i32(vstack)? as u32)),
        0xb9 => Val::F64(pop_i64(vstack)? as f64),
        0xba => Val::F64((pop_i64(vstack)? as u64) as f64),
        0xbb => Val::F64(f64::from(pop_f32(vstack)?)),
        0xbc => Val::I32(pop_f32(vstack)?.to_bits() as i32),
        0xbd => Val::I64(pop_f64(vstack)?.to_bits() as i64),
        0xbe => Val::F32(f32::from_bits(pop_i32(vstack)? as u32)),
        0xbf => Val::F64(f64::from_bits(pop_i64(vstack)? as u64)),
        0xc0 => Val::I32(i32::from(pop_i32(vstack)? as i8)),
        0xc1 => Val::I32(i32::from(pop_i32(vstack)? as i16)),
        0xc2 => Val::I64(i64::from(pop_i64(vstack)? as i8)),
        0xc3 => Val::I64(i64::from(pop_i64(vstack)? as i16)),
        0xc4 => Val::I64(i64::from(pop_i64(vstack)? as i32)),
        other => return Err(Trap::UnsupportedOpcode(other)),
    };
    push_val(vstack, out)
}

fn abs_f32(x: f32) -> f32 {
    f32::from_bits(x.to_bits() & 0x7fff_ffff)
}

fn abs_f64(x: f64) -> f64 {
    f64::from_bits(x.to_bits() & 0x7fff_ffff_ffff_ffff)
}

fn f32_min(a: f32, b: f32) -> f32 {
    if a.is_nan() || b.is_nan() {
        f32::NAN
    } else if a == 0.0 && b == 0.0 {
        if a.is_sign_negative() || b.is_sign_negative() {
            -0.0
        } else {
            0.0
        }
    } else if a < b {
        a
    } else {
        b
    }
}

fn f32_max(a: f32, b: f32) -> f32 {
    if a.is_nan() || b.is_nan() {
        f32::NAN
    } else if a == 0.0 && b == 0.0 {
        if a.is_sign_positive() || b.is_sign_positive() {
            0.0
        } else {
            -0.0
        }
    } else if a > b {
        a
    } else {
        b
    }
}

fn f64_min(a: f64, b: f64) -> f64 {
    if a.is_nan() || b.is_nan() {
        f64::NAN
    } else if a == 0.0 && b == 0.0 {
        if a.is_sign_negative() || b.is_sign_negative() {
            -0.0
        } else {
            0.0
        }
    } else if a < b {
        a
    } else {
        b
    }
}

fn f64_max(a: f64, b: f64) -> f64 {
    if a.is_nan() || b.is_nan() {
        f64::NAN
    } else if a == 0.0 && b == 0.0 {
        if a.is_sign_positive() || b.is_sign_positive() {
            0.0
        } else {
            -0.0
        }
    } else if a > b {
        a
    } else {
        b
    }
}

fn trunc_f32(x: f32) -> f32 {
    let bits = x.to_bits();
    let exp = ((bits >> 23) & 0xff) as i32 - 127;
    if exp >= 23 {
        return x;
    }
    if exp < 0 {
        return f32::from_bits(bits & 0x8000_0000);
    }
    let mask = !((1u32 << (23 - exp)) - 1);
    f32::from_bits(bits & mask)
}

fn floor_f32(x: f32) -> f32 {
    let t = trunc_f32(x);
    if x.is_nan() || x.is_infinite() || x == t {
        return t;
    }
    if x < 0.0 { t - 1.0 } else { t }
}

fn ceil_f32(x: f32) -> f32 {
    let t = trunc_f32(x);
    if x.is_nan() || x.is_infinite() || x == t {
        return t;
    }
    if x > 0.0 { t + 1.0 } else { t }
}

fn nearest_f32(x: f32) -> f32 {
    if x.is_nan() || x.is_infinite() || x == 0.0 {
        return x;
    }
    let t = trunc_f32(x);
    let frac = abs_f32(x - t);
    if frac < 0.5 || (frac == 0.5 && abs_f32(t) % 2.0 == 0.0) {
        t
    } else if x.is_sign_negative() {
        t - 1.0
    } else {
        t + 1.0
    }
}

fn trunc_f64(x: f64) -> f64 {
    let bits = x.to_bits();
    let exp = ((bits >> 52) & 0x7ff) as i32 - 1023;
    if exp >= 52 {
        return x;
    }
    if exp < 0 {
        return f64::from_bits(bits & (1u64 << 63));
    }
    let mask = !((1u64 << (52 - exp)) - 1);
    f64::from_bits(bits & mask)
}

fn floor_f64(x: f64) -> f64 {
    let t = trunc_f64(x);
    if x.is_nan() || x.is_infinite() || x == t {
        return t;
    }
    if x < 0.0 { t - 1.0 } else { t }
}

fn ceil_f64(x: f64) -> f64 {
    let t = trunc_f64(x);
    if x.is_nan() || x.is_infinite() || x == t {
        return t;
    }
    if x > 0.0 { t + 1.0 } else { t }
}

fn nearest_f64(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() || x == 0.0 {
        return x;
    }
    let t = trunc_f64(x);
    let frac = abs_f64(x - t);
    if frac < 0.5 || (frac == 0.5 && abs_f64(t) % 2.0 == 0.0) {
        t
    } else if x.is_sign_negative() {
        t - 1.0
    } else {
        t + 1.0
    }
}

fn sqrt_f64(x: f64) -> f64 {
    if x.is_nan() {
        return f64::NAN;
    }
    if x == 0.0 {
        return x;
    }
    if x < 0.0 {
        return f64::NAN;
    }
    if x.is_infinite() {
        return f64::INFINITY;
    }
    let mut val = x;
    let mut exp_adjust: i32 = 0;
    if ((val.to_bits() >> 52) & 0x7ff) == 0 {
        // Subnormal: scale up by 2^54 (even exponent).
        val *= f64::from_bits((1023u64 + 54) << 52);
        exp_adjust = -54;
    }
    let bits = val.to_bits();
    let mut exp = (((bits >> 52) & 0x7ff) as i32) - 1023 + exp_adjust;
    let mut mant_bits = (bits & ((1u64 << 52) - 1)) | (1023u64 << 52);
    if (exp & 1) != 0 {
        exp -= 1;
        // Shift mantissa into [2.0, 4.0) so exp is even.
        mant_bits = (bits & ((1u64 << 52) - 1)) | (1024u64 << 52);
    }
    let m = f64::from_bits(mant_bits);
    let mut y = 0.5 * (m + 1.0);
    for _ in 0..8 {
        y = 0.5 * (y + m / y);
    }
    let scale = f64::from_bits(((exp / 2 + 1023) as u64) << 52);
    y * scale
}

fn sqrt_f32(x: f32) -> f32 {
    if x.is_nan() {
        return f32::NAN;
    }
    if x == 0.0 {
        return x;
    }
    if x < 0.0 {
        return f32::NAN;
    }
    if x.is_infinite() {
        return f32::INFINITY;
    }
    sqrt_f64(f64::from(x)) as f32
}
