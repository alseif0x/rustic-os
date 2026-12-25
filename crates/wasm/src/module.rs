// SPDX-License-Identifier: Apache-2.0
//! WebAssembly 1.0 binary module parser and O(1) structured control-flow index.

use alloc::{collections::BTreeMap, string::String, vec::Vec};

use crate::leb128::{Cursor, DecodeError};

/// Standard WebAssembly 1.0 magic header (`\0asm`).
pub const WASM_MAGIC: [u8; 4] = [0x00, 0x61, 0x73, 0x6d];
/// WebAssembly binary format version 1.
pub const WASM_VERSION: [u8; 4] = [0x01, 0x00, 0x00, 0x00];
/// Size of one WebAssembly linear memory page (64 KiB).
pub const PAGE_SIZE: usize = 65_536;
/// Hard ceiling on linear memory per module instance (128 pages = 8 MiB).
pub const MAX_MEMORY_PAGES: u32 = 128;
/// Hard ceiling on table entries per module instance.
pub const MAX_TABLE_ELEMS: u32 = 4096;
/// Hard ceiling on decoded items per section vector.
pub const MAX_SECTION_ITEMS: usize = 16_384;

/// WebAssembly 1.0 scalar value type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValType {
    I32,
    I64,
    F32,
    F64,
}

impl ValType {
    pub fn from_byte(b: u8) -> Result<Self, DecodeError> {
        match b {
            0x7f => Ok(Self::I32),
            0x7e => Ok(Self::I64),
            0x7d => Ok(Self::F32),
            0x7c => Ok(Self::F64),
            other => Err(DecodeError::InvalidValType(other)),
        }
    }
}

/// Structured block result signature (`block` / `loop` / `if`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockType {
    Empty,
    Val(ValType),
    TypeIdx(u32),
}

/// Function signature `(params) -> (results)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuncType {
    pub params: Vec<ValType>,
    pub results: Vec<ValType>,
}

/// Imported function descriptor (e.g. `wasi_snapshot_preview1::fd_write`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuncImport {
    pub module: String,
    pub name: String,
    pub type_idx: u32,
}

/// Linear memory limits `(min_pages, max_pages)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryLimits {
    pub min: u32,
    pub max: Option<u32>,
}

/// Indirect-call table limits (`funcref`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableLimits {
    pub min: u32,
    pub max: Option<u32>,
}

/// Constant initializer expression supported in Globals, Elements, and Data segments.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ConstExpr {
    I32(i32),
    I64(i64),
    F32(f32),
    F64(f64),
    GlobalGet(u32),
}

/// Defined global variable.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GlobalDef {
    pub ty: ValType,
    pub mutable: bool,
    pub init: ConstExpr,
}

/// Export kind discriminator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportKind {
    Func,
    Table,
    Memory,
    Global,
}

/// Named export entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Export {
    pub name: String,
    pub kind: ExportKind,
    pub index: u32,
}

/// Table element segment (active when `offset` is `Some`).
#[derive(Clone, Debug, PartialEq)]
pub struct ElemSegment {
    pub offset: Option<ConstExpr>,
    pub func_indices: Vec<u32>,
}

/// Memory data segment (active when `offset` is `Some`).
#[derive(Clone, Debug, PartialEq)]
pub struct DataSegment {
    pub offset: Option<ConstExpr>,
    pub data: Vec<u8>,
}

/// Precomputed structured branch targets for `block`, `loop`, `if`, and `else`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlTarget {
    /// Byte offset immediately after matching `else` (for `if` with `else`).
    pub else_pc: Option<usize>,
    /// Byte offset immediately after matching `end`.
    pub end_pc: usize,
}

/// Decoded function body ready for O(1) structured execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuncBody {
    pub locals: Vec<ValType>,
    pub code: Vec<u8>,
    /// Maps instruction PC of `block`/`loop`/`if`/`else` to its jump targets.
    pub control: BTreeMap<usize, ControlTarget>,
}

/// Parsed, structurally verified WebAssembly 1.0 module.
#[derive(Clone, Debug)]
pub struct Module {
    pub types: Vec<FuncType>,
    pub func_imports: Vec<FuncImport>,
    pub func_type_indices: Vec<u32>,
    pub table: Option<TableLimits>,
    pub memory: Option<MemoryLimits>,
    pub globals: Vec<GlobalDef>,
    pub exports: Vec<Export>,
    pub start: Option<u32>,
    pub elements: Vec<ElemSegment>,
    pub bodies: Vec<FuncBody>,
    pub data: Vec<DataSegment>,
}

impl Module {
    /// Parses and structurally validates a raw WebAssembly 1.0 binary.
    pub fn parse(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut cur = Cursor::new(bytes);
        let magic = cur.read_bytes(4)?;
        if magic != WASM_MAGIC {
            return Err(DecodeError::InvalidMagic);
        }
        let version = cur.read_bytes(4)?;
        if version != WASM_VERSION {
            return Err(DecodeError::UnsupportedVersion);
        }

        let mut module = Self {
            types: Vec::new(),
            func_imports: Vec::new(),
            func_type_indices: Vec::new(),
            table: None,
            memory: None,
            globals: Vec::new(),
            exports: Vec::new(),
            start: None,
            elements: Vec::new(),
            bodies: Vec::new(),
            data: Vec::new(),
        };

        while !cur.is_empty() {
            let sec_id = cur.read_u8()?;
            let sec_len = cur.read_u32_leb()? as usize;
            let sec_bytes = cur.read_bytes(sec_len)?;
            let mut sec = Cursor::new(sec_bytes);

            match sec_id {
                0 => {
                    // Custom section (debug names, producers, etc.): safely skipped.
                }
                1 => parse_type_section(&mut sec, &mut module.types)?,
                2 => parse_import_section(&mut sec, &mut module)?,
                3 => parse_function_section(&mut sec, &mut module.func_type_indices)?,
                4 => parse_table_section(&mut sec, &mut module.table)?,
                5 => parse_memory_section(&mut sec, &mut module.memory)?,
                6 => parse_global_section(&mut sec, &mut module.globals)?,
                7 => parse_export_section(&mut sec, &mut module.exports)?,
                8 => {
                    let start_idx = sec.read_u32_leb()?;
                    module.start = Some(start_idx);
                }
                9 => parse_element_section(&mut sec, &mut module.elements)?,
                10 => parse_code_section(&mut sec, &mut module.bodies)?,
                11 => parse_data_section(&mut sec, &mut module.data)?,
                12 => {
                    // DataCount section (bulk memory): read count and skip.
                    let _ = sec.read_u32_leb()?;
                }
                other => return Err(DecodeError::InvalidSectionId(other)),
            }

            if sec_id != 0 && !sec.is_empty() {
                return Err(DecodeError::SectionOverrun);
            }
        }

        if module.func_type_indices.len() != module.bodies.len() {
            return Err(DecodeError::SectionOverrun);
        }
        Ok(module)
    }

    /// Returns the total number of functions (imports + defined).
    pub fn total_funcs(&self) -> usize {
        self.func_imports.len() + self.func_type_indices.len()
    }

    /// Looks up the [`FuncType`] for any function index (imported or defined).
    pub fn func_type(&self, func_idx: u32) -> Option<&FuncType> {
        let idx = func_idx as usize;
        let type_idx = if idx < self.func_imports.len() {
            self.func_imports[idx].type_idx
        } else {
            *self.func_type_indices.get(idx - self.func_imports.len())?
        };
        self.types.get(type_idx as usize)
    }

    /// Finds an exported function index by exact UTF-8 name.
    pub fn find_export_func(&self, name: &str) -> Option<u32> {
        self.exports
            .iter()
            .find(|e| e.kind == ExportKind::Func && e.name == name)
            .map(|e| e.index)
    }
}

fn read_vec_len(cur: &mut Cursor<'_>) -> Result<usize, DecodeError> {
    let n = cur.read_u32_leb()? as usize;
    if n > MAX_SECTION_ITEMS {
        return Err(DecodeError::TooManyItems);
    }
    Ok(n)
}

fn read_limits(cur: &mut Cursor<'_>) -> Result<(u32, Option<u32>), DecodeError> {
    let flags = cur.read_u8()?;
    let min = cur.read_u32_leb()?;
    let max = match flags {
        0x00 => None,
        0x01 => {
            let m = cur.read_u32_leb()?;
            if m < min {
                return Err(DecodeError::InvalidLimitsFlag(flags));
            }
            Some(m)
        }
        other => return Err(DecodeError::InvalidLimitsFlag(other)),
    };
    Ok((min, max))
}

fn read_const_expr(cur: &mut Cursor<'_>) -> Result<ConstExpr, DecodeError> {
    let op = cur.read_u8()?;
    let expr = match op {
        0x41 => ConstExpr::I32(cur.read_i32_leb()?),
        0x42 => ConstExpr::I64(cur.read_i64_leb()?),
        0x43 => ConstExpr::F32(cur.read_f32_le()?),
        0x44 => ConstExpr::F64(cur.read_f64_le()?),
        0x23 => ConstExpr::GlobalGet(cur.read_u32_leb()?),
        _ => return Err(DecodeError::InvalidInitExpr),
    };
    if cur.read_u8()? != 0x0b {
        return Err(DecodeError::InvalidInitExpr);
    }
    Ok(expr)
}

pub(crate) fn read_block_type(cur: &mut Cursor<'_>) -> Result<BlockType, DecodeError> {
    let b = cur.peek_u8()?;
    match b {
        0x40 => {
            let _ = cur.read_u8()?;
            Ok(BlockType::Empty)
        }
        0x7c..=0x7f => {
            let _ = cur.read_u8()?;
            Ok(BlockType::Val(ValType::from_byte(b)?))
        }
        _ => {
            let idx = cur.read_i64_leb()?;
            if idx < 0 || idx > i64::from(u32::MAX) {
                return Err(DecodeError::InvalidBlockType);
            }
            Ok(BlockType::TypeIdx(idx as u32))
        }
    }
}

fn parse_type_section(cur: &mut Cursor<'_>, out: &mut Vec<FuncType>) -> Result<(), DecodeError> {
    let count = read_vec_len(cur)?;
    for _ in 0..count {
        let form = cur.read_u8()?;
        if form != 0x60 {
            return Err(DecodeError::InvalidValType(form));
        }
        let n_params = read_vec_len(cur)?;
        let mut params = Vec::with_capacity(n_params);
        for _ in 0..n_params {
            params.push(ValType::from_byte(cur.read_u8()?)?);
        }
        let n_results = read_vec_len(cur)?;
        let mut results = Vec::with_capacity(n_results);
        for _ in 0..n_results {
            results.push(ValType::from_byte(cur.read_u8()?)?);
        }
        out.push(FuncType { params, results });
    }
    Ok(())
}

fn parse_import_section(cur: &mut Cursor<'_>, module: &mut Module) -> Result<(), DecodeError> {
    let count = read_vec_len(cur)?;
    for _ in 0..count {
        let mod_name = cur.read_name()?;
        let field_name = cur.read_name()?;
        let kind = cur.read_u8()?;
        match kind {
            0x00 => {
                let type_idx = cur.read_u32_leb()?;
                module.func_imports.push(FuncImport {
                    module: mod_name,
                    name: field_name,
                    type_idx,
                });
            }
            0x01 => {
                let _elem_type = cur.read_u8()?;
                let (min, max) = read_limits(cur)?;
                if min > MAX_TABLE_ELEMS {
                    return Err(DecodeError::TableLimitExceeded);
                }
                module.table = Some(TableLimits { min, max });
            }
            0x02 => {
                let (min, max) = read_limits(cur)?;
                if min > MAX_MEMORY_PAGES {
                    return Err(DecodeError::MemoryLimitExceeded);
                }
                module.memory = Some(MemoryLimits { min, max });
            }
            0x03 => {
                let ty = ValType::from_byte(cur.read_u8()?)?;
                let mutable = cur.read_u8()? != 0;
                module.globals.push(GlobalDef {
                    ty,
                    mutable,
                    init: ConstExpr::I32(0),
                });
            }
            other => return Err(DecodeError::InvalidImportKind(other)),
        }
    }
    Ok(())
}

fn parse_function_section(cur: &mut Cursor<'_>, out: &mut Vec<u32>) -> Result<(), DecodeError> {
    let count = read_vec_len(cur)?;
    for _ in 0..count {
        out.push(cur.read_u32_leb()?);
    }
    Ok(())
}

fn parse_table_section(
    cur: &mut Cursor<'_>,
    out: &mut Option<TableLimits>,
) -> Result<(), DecodeError> {
    let count = read_vec_len(cur)?;
    for _ in 0..count {
        let elem_type = cur.read_u8()?;
        if elem_type != 0x70 {
            return Err(DecodeError::InvalidValType(elem_type));
        }
        let (min, max) = read_limits(cur)?;
        if min > MAX_TABLE_ELEMS {
            return Err(DecodeError::TableLimitExceeded);
        }
        *out = Some(TableLimits { min, max });
    }
    Ok(())
}

fn parse_memory_section(
    cur: &mut Cursor<'_>,
    out: &mut Option<MemoryLimits>,
) -> Result<(), DecodeError> {
    let count = read_vec_len(cur)?;
    for _ in 0..count {
        let (min, max) = read_limits(cur)?;
        if min > MAX_MEMORY_PAGES {
            return Err(DecodeError::MemoryLimitExceeded);
        }
        *out = Some(MemoryLimits { min, max });
    }
    Ok(())
}

fn parse_global_section(cur: &mut Cursor<'_>, out: &mut Vec<GlobalDef>) -> Result<(), DecodeError> {
    let count = read_vec_len(cur)?;
    for _ in 0..count {
        let ty = ValType::from_byte(cur.read_u8()?)?;
        let mut_byte = cur.read_u8()?;
        if mut_byte > 1 {
            return Err(DecodeError::InvalidValType(mut_byte));
        }
        let init = read_const_expr(cur)?;
        out.push(GlobalDef {
            ty,
            mutable: mut_byte == 1,
            init,
        });
    }
    Ok(())
}

fn parse_export_section(cur: &mut Cursor<'_>, out: &mut Vec<Export>) -> Result<(), DecodeError> {
    let count = read_vec_len(cur)?;
    for _ in 0..count {
        let name = cur.read_name()?;
        let kind = match cur.read_u8()? {
            0x00 => ExportKind::Func,
            0x01 => ExportKind::Table,
            0x02 => ExportKind::Memory,
            0x03 => ExportKind::Global,
            other => return Err(DecodeError::InvalidExportKind(other)),
        };
        let index = cur.read_u32_leb()?;
        out.push(Export { name, kind, index });
    }
    Ok(())
}

fn parse_element_section(
    cur: &mut Cursor<'_>,
    out: &mut Vec<ElemSegment>,
) -> Result<(), DecodeError> {
    let count = read_vec_len(cur)?;
    for _ in 0..count {
        let flags = cur.read_u32_leb()?;
        match flags {
            0 => {
                let offset = read_const_expr(cur)?;
                let n_funcs = read_vec_len(cur)?;
                let mut func_indices = Vec::with_capacity(n_funcs);
                for _ in 0..n_funcs {
                    func_indices.push(cur.read_u32_leb()?);
                }
                out.push(ElemSegment {
                    offset: Some(offset),
                    func_indices,
                });
            }
            1 | 3 => {
                // Passive / declarative funcref segment (elemkind byte + vec(funcidx)).
                let _elemkind = cur.read_u8()?;
                let n_funcs = read_vec_len(cur)?;
                let mut func_indices = Vec::with_capacity(n_funcs);
                for _ in 0..n_funcs {
                    func_indices.push(cur.read_u32_leb()?);
                }
                out.push(ElemSegment {
                    offset: None,
                    func_indices,
                });
            }
            2 => {
                let _table_idx = cur.read_u32_leb()?;
                let offset = read_const_expr(cur)?;
                let _elemkind = cur.read_u8()?;
                let n_funcs = read_vec_len(cur)?;
                let mut func_indices = Vec::with_capacity(n_funcs);
                for _ in 0..n_funcs {
                    func_indices.push(cur.read_u32_leb()?);
                }
                out.push(ElemSegment {
                    offset: Some(offset),
                    func_indices,
                });
            }
            other => return Err(DecodeError::InvalidLimitsFlag(other as u8)),
        }
    }
    Ok(())
}

fn parse_code_section(cur: &mut Cursor<'_>, out: &mut Vec<FuncBody>) -> Result<(), DecodeError> {
    let count = read_vec_len(cur)?;
    for _ in 0..count {
        let body_len = cur.read_u32_leb()? as usize;
        let body_bytes = cur.read_bytes(body_len)?;
        let mut bcur = Cursor::new(body_bytes);
        let decl_groups = read_vec_len(&mut bcur)?;
        let mut locals = Vec::new();
        for _ in 0..decl_groups {
            let n = bcur.read_u32_leb()? as usize;
            let ty = ValType::from_byte(bcur.read_u8()?)?;
            if locals.len().saturating_add(n) > 4096 {
                return Err(DecodeError::TooManyItems);
            }
            for _ in 0..n {
                locals.push(ty);
            }
        }
        let code = bcur.read_bytes(bcur.remaining())?.to_vec();
        let control = precompute_control_map(&code)?;
        out.push(FuncBody {
            locals,
            code,
            control,
        });
    }
    Ok(())
}

fn parse_data_section(cur: &mut Cursor<'_>, out: &mut Vec<DataSegment>) -> Result<(), DecodeError> {
    let count = read_vec_len(cur)?;
    for _ in 0..count {
        let flags = cur.read_u32_leb()?;
        let offset = match flags {
            0 => Some(read_const_expr(cur)?),
            1 => None,
            2 => {
                let _mem_idx = cur.read_u32_leb()?;
                Some(read_const_expr(cur)?)
            }
            other => return Err(DecodeError::InvalidLimitsFlag(other as u8)),
        };
        let len = cur.read_u32_leb()? as usize;
        if len > (MAX_MEMORY_PAGES as usize) * PAGE_SIZE {
            return Err(DecodeError::MemoryLimitExceeded);
        }
        let data = cur.read_bytes(len)?.to_vec();
        out.push(DataSegment { offset, data });
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct OpenFrame {
    open_pc: usize,
    is_if: bool,
    else_pc: Option<usize>,
}

/// Walks a function's raw bytecode once to compute exact O(1) structured jump
/// targets for `block`, `loop`, `if`, and `else`, skipping all instruction immediates.
fn precompute_control_map(code: &[u8]) -> Result<BTreeMap<usize, ControlTarget>, DecodeError> {
    let mut map = BTreeMap::new();
    let mut stack: Vec<OpenFrame> = Vec::new();
    let mut cur = Cursor::new(code);

    while !cur.is_empty() {
        let pc = cur.pos();
        let op = cur.read_u8()?;
        match op {
            0x02 | 0x03 => {
                // block / loop
                let _ = read_block_type(&mut cur)?;
                stack.push(OpenFrame {
                    open_pc: pc,
                    is_if: false,
                    else_pc: None,
                });
            }
            0x04 => {
                // if
                let _ = read_block_type(&mut cur)?;
                stack.push(OpenFrame {
                    open_pc: pc,
                    is_if: true,
                    else_pc: None,
                });
            }
            0x05 => {
                // else
                let top = stack.last_mut().ok_or(DecodeError::UnbalancedControlFlow)?;
                if !top.is_if || top.else_pc.is_some() {
                    return Err(DecodeError::UnbalancedControlFlow);
                }
                top.else_pc = Some(cur.pos());
            }
            0x0b => {
                // end
                let after_end = cur.pos();
                if let Some(frame) = stack.pop() {
                    map.insert(
                        frame.open_pc,
                        ControlTarget {
                            else_pc: frame.else_pc,
                            end_pc: after_end,
                        },
                    );
                    if let Some(else_body_pc) = frame.else_pc {
                        // Store target keyed by the `else` opcode position itself.
                        map.insert(
                            else_body_pc - 1,
                            ControlTarget {
                                else_pc: None,
                                end_pc: after_end,
                            },
                        );
                    }
                } else if !cur.is_empty() {
                    // Extra bytes after the function-closing `end`.
                    return Err(DecodeError::UnbalancedControlFlow);
                }
            }
            0x0c | 0x0d | 0x10 | 0x20..=0x24 => {
                let _ = cur.read_u32_leb()?;
            }
            0x0e => {
                // br_table
                let count = cur.read_u32_leb()? as usize;
                if count > MAX_SECTION_ITEMS {
                    return Err(DecodeError::TooManyItems);
                }
                for _ in 0..=count {
                    let _ = cur.read_u32_leb()?;
                }
            }
            0x11 => {
                // call_indirect: type_idx, table_idx
                let _ = cur.read_u32_leb()?;
                let _ = cur.read_u32_leb()?;
            }
            0x1c => {
                // typed select
                let n = cur.read_u32_leb()? as usize;
                let _ = cur.read_bytes(n)?;
            }
            0x28..=0x3e => {
                // memarg: align, offset
                let _ = cur.read_u32_leb()?;
                let _ = cur.read_u32_leb()?;
            }
            0x3f | 0x40 => {
                let _ = cur.read_u8()?;
            }
            0x41 => {
                let _ = cur.read_i32_leb()?;
            }
            0x42 => {
                let _ = cur.read_i64_leb()?;
            }
            0x43 => {
                let _ = cur.read_bytes(4)?;
            }
            0x44 => {
                let _ = cur.read_bytes(8)?;
            }
            0xfc => {
                let sub = cur.read_u32_leb()?;
                match sub {
                    0..=7 => {}
                    8 => {
                        let _ = cur.read_u32_leb()?;
                        let _ = cur.read_u8()?;
                    }
                    9 => {
                        let _ = cur.read_u32_leb()?;
                    }
                    10 => {
                        let _ = cur.read_u8()?;
                        let _ = cur.read_u8()?;
                    }
                    11 => {
                        let _ = cur.read_u8()?;
                    }
                    12 | 14 => {
                        let _ = cur.read_u32_leb()?;
                        let _ = cur.read_u32_leb()?;
                    }
                    13 | 15..=17 => {
                        let _ = cur.read_u32_leb()?;
                    }
                    _ => return Err(DecodeError::InvalidOpcode(0xfc)),
                }
            }
            0x00 | 0x01 | 0x0f | 0x1a | 0x1b | 0x45..=0xc4 => {}
            other => return Err(DecodeError::InvalidOpcode(other)),
        }
    }

    if !stack.is_empty() || code.last() != Some(&0x0b) {
        return Err(DecodeError::UnbalancedControlFlow);
    }
    Ok(map)
}
